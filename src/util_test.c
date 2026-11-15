/* neosocksd (c) 2023-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/* Unit tests for util.c; mocked: resolver and device binding; links version.c. */

#include "util.h"

#include "resolver.h"
#include "transfer.h"

#include "meta/arraysize.h"
#include "utils/slog.h"
#include "utils/testing.h"

#include <ev.h>

#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* -------------------------------------------------------------------------
 * mock - stubs for the resolver symbols referenced by util.c.
 * ---------------------------------------------------------------------- */

static unsigned resolver_init_calls, resolver_cleanup_calls;

void resolver_init(void)
{
	resolver_init_calls++;
}

void resolver_cleanup(void)
{
	resolver_cleanup_calls++;
}

#ifdef SO_BINDTODEVICE
static struct {
	unsigned calls;
	int fd;
	socklen_t len;
	char name[IFNAMSIZ];
} device_option;
#endif

int test_util_setsockopt(
	int fd, int level, int option, const void *value, socklen_t len)
{
#ifdef SO_BINDTODEVICE
	if (level == SOL_SOCKET && option == SO_BINDTODEVICE) {
		device_option.calls++;
		device_option.fd = fd;
		device_option.len = len;
		if (len <= sizeof(device_option.name)) {
			memcpy(device_option.name, value, len);
		}
		if (fd >= 0) {
			return 0;
		}
	}
#endif /* SO_BINDTODEVICE */
	return setsockopt(fd, level, option, value, len);
}

/* -------------------------------------------------------------------------
 * fuzz - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * regression - io-event helpers and formatting cases.
 * ---------------------------------------------------------------------- */

struct util_fixture {
	struct ev_loop *loop;
	int sv[2];
	ev_io io;
	ev_periodic periodic;
};

static unsigned fixture_cleanup_count;

static void cleanup_fixture(void *data)
{
	struct util_fixture *f = data;
	if (f->loop != NULL) {
		ev_io_stop(f->loop, &f->io);
		if (ev_is_active(&f->periodic)) {
			ev_ref(f->loop);
			ev_periodic_stop(f->loop, &f->periodic);
		}
		ev_loop_destroy(f->loop);
	}
	for (size_t i = 0; i < ARRAY_SIZE(f->sv); i++) {
		if (f->sv[i] != -1) {
			T_CHECK(close(f->sv[i]) == 0);
		}
	}
	free(f);
	fixture_cleanup_count++;
}

static struct util_fixture *new_fixture(struct testing_ctx *_t_)
{
	struct util_fixture *f = calloc(1, sizeof(*f));
	T_CHECK(f != NULL);
	f->sv[0] = -1;
	f->sv[1] = -1;
	T_CLEANUP(cleanup_fixture, f);
	return f;
}

static void dummy_io_cb(struct ev_loop *loop, ev_io *w, const int revents)
{
	(void)loop;
	(void)w;
	(void)revents;
}

T_DECLARE_CASE(util_modify_io_events_stop)
{
	struct util_fixture *fixture = new_fixture(_t_);
	int *sv = fixture->sv;
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	struct ev_loop *loop = ev_loop_new(0);
	fixture->loop = loop;
	T_CHECK(loop != NULL);

	ev_io *w = &fixture->io;
	ev_io_init(w, dummy_io_cb, sv[0], EV_READ);
	ev_io_start(loop, w);
	T_EXPECT(ev_is_active(w));

	modify_io_events(loop, w, EV_NONE);
	T_EXPECT(!ev_is_active(w));
}

T_DECLARE_CASE(util_modify_io_events_change)
{
	struct util_fixture *fixture = new_fixture(_t_);
	int *sv = fixture->sv;
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	struct ev_loop *loop = ev_loop_new(0);
	fixture->loop = loop;
	T_CHECK(loop != NULL);

	ev_io *w = &fixture->io;
	ev_io_init(w, dummy_io_cb, sv[0], EV_READ);
	ev_io_start(loop, w);

	modify_io_events(loop, w, EV_WRITE);
	T_EXPECT(ev_is_active(w));
	T_EXPECT_EQ(w->events & (EV_READ | EV_WRITE), EV_WRITE);

	modify_io_events(loop, w, EV_NONE);
	T_EXPECT(!ev_is_active(w));
}

/* Switch LC_NUMERIC to the first installed locale that spells the decimal point
 * with something other than '.', and return its name; NULL when the host has
 * none. LC_NUMERIC is left in the C locale either way. */
static const char *find_comma_locale(void)
{
	static const char *const names[] = {
		"de_DE.UTF-8", "de_DE.utf8",  "de_DE",	     "de_DE@euro",
		"fr_FR.UTF-8", "fr_FR.utf8",  "fr_FR",	     "es_ES.UTF-8",
		"it_IT.UTF-8", "nl_NL.UTF-8", "pt_BR.UTF-8", "ru_RU.UTF-8",
	};
	const char *found = NULL;
	for (size_t i = 0; found == NULL && i < ARRAY_SIZE(names); i++) {
		if (setlocale(LC_NUMERIC, names[i]) == NULL) {
			continue;
		}
		if (localeconv()->decimal_point[0] != '.') {
			found = names[i];
		}
	}
	(void)setlocale(LC_NUMERIC, "C");
	return found;
}

static struct {
	bool had_lc_all;
	char lc_all[256];
} saved_env;

static void restore_locale(void *data)
{
	(void)data;
	if (saved_env.had_lc_all) {
		(void)setenv("LC_ALL", saved_env.lc_all, 1);
	} else {
		(void)unsetenv("LC_ALL");
	}
	(void)setlocale(LC_ALL, "C");
}

/* init() adopts the environment's locale but keeps LC_NUMERIC in "C": the
 * configuration dump writes numbers with "%.17g" for Lua to read back, and the
 * numeric options go through strtod(). With a comma-decimal locale in the
 * environment, setlocale(LC_ALL, "") really moves LC_NUMERIC, so dropping or
 * reordering the pin fails here; on a host with no such locale installed only
 * the unmoved half can be checked. */
T_DECLARE_CASE(util_init_pins_lc_numeric_to_c)
{
	const char *const comma = find_comma_locale();
	const char *const lc_all = getenv("LC_ALL");
	saved_env.had_lc_all = (lc_all != NULL);
	if (lc_all != NULL) {
		T_CHECK(strlen(lc_all) < sizeof(saved_env.lc_all));
		(void)snprintf(
			saved_env.lc_all, sizeof(saved_env.lc_all), "%s",
			lc_all);
	}
	T_CLEANUP(restore_locale, NULL);
	if (comma != NULL) {
		T_LOGF("LC_ALL=%s", comma);
		T_CHECK(setenv("LC_ALL", comma, 1) == 0);
	} else {
		T_LOG("no installed locale uses a non-'.' decimal point");
	}

	init(0, NULL);

	const char *const numeric = setlocale(LC_NUMERIC, NULL);
	T_CHECK(numeric != NULL);
	T_EXPECT_STREQ(numeric, "C");
	T_EXPECT_STREQ(localeconv()->decimal_point, ".");
	if (comma != NULL) {
		/* The environment did reach init(): only LC_NUMERIC was pinned */
		const char *const monetary = setlocale(LC_MONETARY, NULL);
		T_CHECK(monetary != NULL);
		T_EXPECT_STREQ(monetary, comma);
	}

	/* The conversions the pin exists for */
	char *end = NULL;
	T_EXPECT(strtod("30.5", &end) == 30.5);
	T_EXPECT_EQ(*end, '\0');
	char dump[32];
	(void)snprintf(dump, sizeof(dump), "%.17g", 12.5);
	T_EXPECT_STREQ(dump, "12.5");
}

struct escape_case {
	const char *in;
	size_t len;
	size_t maxlen;
	const char *out;
};

/* log_escape() renders byte by byte per its contract, stopping on a whole
 * escape when the buffer runs out rather than splitting one. */
T_DECLARE_CASE(util_log_escape_table)
{
	static const struct escape_case cases[] = {
		/* Passthrough, and the printable-range boundaries */
		{ "host.example", 12, 64, "host.example" },
		{ " ~", 2, 64, " ~" },
		{ "\x1f", 1, 64, "\\x1f" },
		{ "\x7f", 1, 64, "\\x7f" },
		{ "\x00\x80\xff", 3, 64, "\\x00\\x80\\xff" },
		/* Short forms, and the quote and backslash */
		{ "\n\r\t", 3, 64, "\\n\\r\\t" },
		{ "\\'", 2, 64, "\\\\\\'" },
		{ "a\tb", 3, 64, "a\\tb" },
		/* Empty input, and a buffer with room for the terminator only */
		{ "", 0, 1, "" },
		{ "", 0, 64, "" },
		{ "ab", 2, 1, "" },
		{ "\n", 1, 1, "" },
		/* truncation: exact fit, and one byte short of a short form */
		{ "ab\n", 3, 5, "ab\\n" },
		{ "ab\n", 3, 4, "ab" },
		{ "ab", 2, 2, "a" },
		/* A hex escape is dropped whole, at every short length */
		{ "a\x01", 2, 6, "a\\x01" },
		{ "a\x01", 2, 5, "a" },
		{ "a\x01", 2, 4, "a" },
		{ "a\x01", 2, 3, "a" },
		/* Output stops at the first escape that does not fit, even when a
		 * narrower byte after it would */
		{ "a\x01"
		  "b",
		  3, 5, "a" },
		{ "a'b", 3, 3, "a" },
	};
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		const struct escape_case *const c = &cases[i];
		char buf[80];
		(void)memset(buf, 'Z', sizeof(buf));
		T_CHECK(c->maxlen < sizeof(buf));
		const size_t n = log_escape(buf, c->maxlen, c->in, c->len);
		if (strcmp(buf, c->out) != 0) {
			T_LOGF("case %zu: \"%s\"", i, buf);
		}
		T_EXPECT_STREQ(buf, c->out);
		T_EXPECT_EQ(n, strlen(c->out));
		/* Nothing is written past maxlen */
		T_EXPECT_EQ(buf[c->maxlen], 'Z');
	}
}

/* A buffer of LOG_ESCAPE_STRLEN(len) + 1 bytes holds the widest rendering of
 * len bytes, and every byte value, untruncated. */
T_DECLARE_CASE(util_log_escape_strlen_bound)
{
	char in[256];
	(void)memset(in, '\x80', sizeof(in));
	char buf[LOG_ESCAPE_STRLEN(sizeof(in)) + 1];
	size_t n = log_escape(buf, sizeof(buf), in, sizeof(in));
	/* Every byte took the four-character \xHH form */
	T_EXPECT_EQ(n, 4 * sizeof(in));
	T_EXPECT_EQ(strlen(buf), n);
	T_EXPECT_MEMEQ(buf + n - 4, "\\x80", 4);

	size_t want = 0;
	for (size_t i = 0; i < sizeof(in); i++) {
		const unsigned char c = (unsigned char)i;
		in[i] = (char)c;
		if (c == '\n' || c == '\r' || c == '\t' || c == '\\' ||
		    c == '\'') {
			want += 2;
		} else if (c < 0x20 || c > 0x7e) {
			want += 4;
		} else {
			want += 1;
		}
	}
	n = log_escape(buf, sizeof(buf), in, sizeof(in));
	T_EXPECT_EQ(n, want);
	T_EXPECT_EQ(strlen(buf), n);
	/* The last byte, 0xff, is the last escape: nothing was cut off */
	T_EXPECT_MEMEQ(buf + n - 4, "\\xff", 4);
}

T_DECLARE_CASE(util_loadlibs_unloadlibs)
{
	resolver_init_calls = resolver_cleanup_calls = 0;
	loadlibs();
	T_EXPECT_EQ(resolver_init_calls, 1u);
	T_EXPECT_EQ(resolver_cleanup_calls, 0u);
	unloadlibs();
	T_EXPECT_EQ(resolver_init_calls, 1u);
	T_EXPECT_EQ(resolver_cleanup_calls, 1u);
}

T_DECLARE_CASE(util_modify_io_events_no_op_stop)
{
	/* Calling modify_io_events with EV_NONE on an inactive watcher
	 * is a no-op: the watcher must remain inactive. */
	struct util_fixture *fixture = new_fixture(_t_);
	int *sv = fixture->sv;
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	struct ev_loop *loop = ev_loop_new(0);
	fixture->loop = loop;
	T_CHECK(loop != NULL);

	ev_io *w = &fixture->io;
	ev_io_init(w, dummy_io_cb, sv[0], EV_READ);
	/* Watcher is inactive; do NOT call ev_io_start */
	T_EXPECT(!ev_is_active(w));

	modify_io_events(loop, w, EV_NONE);
	T_EXPECT(!ev_is_active(w));
}

T_DECLARE_CASE(util_modify_io_events_start_inactive)
{
	struct util_fixture *fixture = new_fixture(_t_);
	int *sv = fixture->sv;
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	struct ev_loop *loop = ev_loop_new(0);
	fixture->loop = loop;
	T_CHECK(loop != NULL);

	ev_io *w = &fixture->io;
	ev_io_init(w, dummy_io_cb, sv[0], EV_READ);

	modify_io_events(loop, w, EV_READ);
	T_EXPECT(ev_is_active(w));
	T_EXPECT_EQ(w->events & (EV_READ | EV_WRITE), EV_READ);

	ev_io_stop(loop, w);
}

T_DECLARE_CASE(util_modify_io_events_same_events_noop)
{
	/* Setting the same events on an active watcher must not stop/restart it. */
	struct util_fixture *fixture = new_fixture(_t_);
	int *sv = fixture->sv;
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	struct ev_loop *loop = ev_loop_new(0);
	fixture->loop = loop;
	T_CHECK(loop != NULL);

	ev_io *w = &fixture->io;
	ev_io_init(w, dummy_io_cb, sv[0], EV_READ);
	ev_io_start(loop, w);
	T_EXPECT(ev_is_active(w));

	modify_io_events(loop, w, EV_READ);
	T_EXPECT(ev_is_active(w));
	T_EXPECT_EQ(w->events & (EV_READ | EV_WRITE), EV_READ);

	ev_io_stop(loop, w);
}

/* Calibrate the kernel's rounding/clamping for the requested size, then leave
 * a different baseline so an omitted buffer setter cannot pass the test. */
static int prepare_socket_buffer(const int fd, const int opt, const int size)
{
	T_CHECK(setsockopt(fd, SOL_SOCKET, opt, &size, sizeof(size)) == 0);
	int expected = 0;
	socklen_t len = sizeof(expected);
	T_CHECK(getsockopt(fd, SOL_SOCKET, opt, &expected, &len) == 0);
	const int baseline = 1;
	T_CHECK(setsockopt(fd, SOL_SOCKET, opt, &baseline, sizeof(baseline)) ==
		0);
	int actual = 0;
	T_CHECK(getsockopt(fd, SOL_SOCKET, opt, &actual, &len) == 0);
	T_CHECK(actual != expected);
	return expected;
}

T_DECLARE_CASE(util_socket_tune_tcp_applies_config)
{
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	T_CHECK(fd >= 0);
	struct config conf = {
		.tcp_nodelay = true,
		.tcp_keepalive = true,
		.tcp_sndbuf = 16384,
		.tcp_rcvbuf = 32768,
#if WITH_TCP_KEEPALIVE_PARAMS
		.tcp_keepidle = 7,
		.tcp_keepintvl = 3,
		.tcp_keepcnt = 2,
#endif
	};
	const int expected_sndbuf =
		prepare_socket_buffer(fd, SO_SNDBUF, conf.tcp_sndbuf);
	const int expected_rcvbuf =
		prepare_socket_buffer(fd, SO_RCVBUF, conf.tcp_rcvbuf);
	socket_tune_tcp(fd, &conf);
	int nodelay = 0, keepalive = 0, sndbuf = 0, rcvbuf = 0;
	socklen_t len = sizeof(int);
	T_CHECK(getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, &len) == 0);
	T_CHECK(getsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &keepalive, &len) ==
		0);
	T_CHECK(getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, &len) == 0);
	T_CHECK(getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, &len) == 0);
#if WITH_TCP_KEEPALIVE_PARAMS
	int idle = 0, intvl = 0, cnt = 0;
	T_CHECK(getsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, &len) == 0);
	T_CHECK(getsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, &len) == 0);
	T_CHECK(getsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, &len) == 0);
#endif
	conf.tcp_nodelay = false;
	conf.tcp_keepalive = false;
	socket_tune_tcp(fd, &conf);
	int disabled_nodelay = 1, disabled_keepalive = 1;
	T_CHECK(getsockopt(
			fd, IPPROTO_TCP, TCP_NODELAY, &disabled_nodelay,
			&len) == 0);
	T_CHECK(getsockopt(
			fd, SOL_SOCKET, SO_KEEPALIVE, &disabled_keepalive,
			&len) == 0);
	T_CHECK(close(fd) == 0);

	T_EXPECT_EQ(nodelay, 1);
	T_EXPECT_EQ(keepalive, 1);
	T_EXPECT_EQ(sndbuf, expected_sndbuf);
	T_EXPECT_EQ(rcvbuf, expected_rcvbuf);
#if WITH_TCP_KEEPALIVE_PARAMS
	T_EXPECT_EQ(idle, conf.tcp_keepidle);
	T_EXPECT_EQ(intvl, conf.tcp_keepintvl);
	T_EXPECT_EQ(cnt, conf.tcp_keepcnt);
#endif
	T_EXPECT_EQ(disabled_nodelay, 0);
	T_EXPECT_EQ(disabled_keepalive, 0);
}

static char device_warning[512];

static void
capture_device_warning(void *data, const unsigned char *buf, size_t len)
{
	(void)data;
	T_CHECK(len < sizeof(device_warning));
	memcpy(device_warning, buf, len);
	device_warning[len] = '\0';
}

static void observe_device_bind(int fd, const char *name)
{
#ifdef SO_BINDTODEVICE
	memset(&device_option, 0, sizeof(device_option));
#endif
	device_warning[0] = '\0';
	slog_setoutput(SLOG_OUTPUT_WRITER, capture_device_warning, NULL);
	slog_setlevel(LOG_LEVEL_WARNING);
	socket_bind_netdev(fd, name);
	slog_setlevel(LOG_LEVEL_SILENCE);
	slog_setoutput(SLOG_OUTPUT_DISCARD);
}

T_DECLARE_CASE(util_socket_bind_netdev_invalid_fd)
{
	observe_device_bind(-1, "lo");
#ifdef SO_BINDTODEVICE
	T_EXPECT_EQ(device_option.calls, 1u);
	T_EXPECT_EQ(device_option.fd, -1);
	T_EXPECT(
		device_option.len >= sizeof("lo") &&
		device_option.len <= IFNAMSIZ);
	T_EXPECT(memcmp(device_option.name, "lo", sizeof("lo")) == 0);
	T_EXPECT(strstr(device_warning, "[fd:-1] SO_BINDTODEVICE:") != NULL);
	T_EXPECT(strstr(device_warning, strerror(EBADF)) != NULL);
#else
	T_EXPECT(
		strstr(device_warning, "SO_BINDTODEVICE: not supported") !=
		NULL);
#endif /* SO_BINDTODEVICE */
	T_EXPECT_EQ(device_warning[0], 'W');
}

T_DECLARE_CASE(util_socket_bind_netdev_empty_name)
{
	observe_device_bind(7, "");
#ifdef SO_BINDTODEVICE
	T_EXPECT_EQ(device_option.calls, 1u);
	T_EXPECT_EQ(device_option.fd, 7);
	T_EXPECT(device_option.len >= 1 && device_option.len <= IFNAMSIZ);
	T_EXPECT_EQ(device_option.name[0], '\0');
#endif
	T_EXPECT_STREQ(device_warning, "");
}

#ifdef SO_BINDTODEVICE
T_DECLARE_CASE(util_socket_bind_netdev_name_limit)
{
	char name[IFNAMSIZ + 1];
	memset(name, 'x', IFNAMSIZ);
	name[IFNAMSIZ] = '\0';
	observe_device_bind(7, name);
	T_EXPECT_EQ(device_option.calls, 0u);
	T_EXPECT(
		strstr(device_warning, "SO_BINDTODEVICE: name too long") !=
		NULL);

	name[IFNAMSIZ - 1] = '\0';
	observe_device_bind(7, name);
	T_EXPECT_EQ(device_option.calls, 1u);
	T_EXPECT_EQ(device_option.len, sizeof(device_option.name));
	T_EXPECT(memcmp(device_option.name, name, IFNAMSIZ) == 0);
	T_EXPECT_STREQ(device_warning, "");
}
#endif /* SO_BINDTODEVICE */

T_DECLARE_CASE(util_socket_set_transparent_invalid_fd_aborts)
{
	/* socket_set_transparent is fatal on error by design: setsockopt
	 * fails with EBADF where IP_TRANSPARENT exists, the CHECKMSGF guard
	 * fails where it does not. Fork so the abort is contained. */
	const pid_t pid = fork();
	T_CHECK(pid >= 0);
	if (pid == 0) {
		/* child: suppress the expected fatal log, then trigger it */
		slog_setoutput(SLOG_OUTPUT_DISCARD);
		socket_set_transparent(-1, true);
		_exit(EXIT_SUCCESS); /* Not reached */
	}
	int status = 0;
	T_CHECK(waitpid(pid, &status, 0) == pid);
	T_EXPECT(WIFSIGNALED(status));
	T_EXPECT_EQ(WTERMSIG(status), SIGABRT);
}

/* The time-jump sentinel must sit far enough in the future that it can never
 * become pending -- its callback is a hard failure if it ever runs. */
T_DECLARE_CASE(util_loop_watch_timejump_never_pending)
{
	struct util_fixture *fixture = new_fixture(_t_);
	struct ev_loop *loop = ev_loop_new(0);
	fixture->loop = loop;
	T_CHECK(loop != NULL);

	ev_periodic *w = &fixture->periodic;
	loop_watch_timejump(loop, w);
	T_EXPECT(ev_is_active(w));
	T_EXPECT(ev_periodic_at(w) > (ev_tstamp)TIMEJUMP_SENTINEL_AT / 2.0);

	/* An iteration that would dispatch it aborts in timejump_cb */
	ev_run(loop, EVRUN_NOWAIT);
	T_EXPECT(!ev_is_pending(w));

	/* The sentinel is unref'd, so re-ref before stopping it */
	ev_ref(loop);
	ev_periodic_stop(loop, w);
}

/* The sentinel is unref'd, so it must not keep an otherwise-empty loop alive:
 * ev_run must return rather than block on it. Run in a child under an alarm so
 * a regression fails the test instead of hanging it. */
T_DECLARE_CASE(util_loop_watch_timejump_does_not_hold_loop)
{
	const pid_t pid = fork();
	T_CHECK(pid >= 0);
	if (pid == 0) {
		struct ev_loop *loop = ev_loop_new(0);
		if (loop == NULL) {
			_exit(EXIT_FAILURE);
		}
		ev_periodic w;
		loop_watch_timejump(loop, &w);
		alarm(5);
		ev_run(loop, 0);
		alarm(0);
		_exit(EXIT_SUCCESS);
	}
	int status = 0;
	T_CHECK(waitpid(pid, &status, 0) == pid);
	T_EXPECT(WIFEXITED(status));
	T_EXPECT_EQ(WEXITSTATUS(status), EXIT_SUCCESS);
}

#if WITH_TCP_KEEPALIVE_PARAMS
static int getsockopt_int(const int fd, const int optname)
{
	int value = -1;
	socklen_t len = sizeof(value);
	T_CHECK(getsockopt(fd, IPPROTO_TCP, optname, &value, &len) == 0);
	return value;
}

T_DECLARE_CASE(util_socket_set_keepalive_applies_each_param)
{
	struct util_fixture *fixture = new_fixture(_t_);
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	fixture->sv[0] = fd;
	T_CHECK(fd >= 0);

	socket_set_keepalive(fd, 300, 30, 5);
	T_EXPECT_EQ(getsockopt_int(fd, TCP_KEEPIDLE), 300);
	T_EXPECT_EQ(getsockopt_int(fd, TCP_KEEPINTVL), 30);
	T_EXPECT_EQ(getsockopt_int(fd, TCP_KEEPCNT), 5);
}

/* A non-positive value leaves that parameter at the system default. */
T_DECLARE_CASE(util_socket_set_keepalive_keeps_defaults)
{
	struct util_fixture *fixture = new_fixture(_t_);
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	fixture->sv[0] = fd;
	T_CHECK(fd >= 0);

	const int idle = getsockopt_int(fd, TCP_KEEPIDLE);
	const int intvl = getsockopt_int(fd, TCP_KEEPINTVL);

	socket_set_keepalive(fd, 0, -1, 7);
	T_EXPECT_EQ(getsockopt_int(fd, TCP_KEEPIDLE), idle);
	T_EXPECT_EQ(getsockopt_int(fd, TCP_KEEPINTVL), intvl);
	T_EXPECT_EQ(getsockopt_int(fd, TCP_KEEPCNT), 7);
}
#endif /* WITH_TCP_KEEPALIVE_PARAMS */

/* forward_readahead delivers a whole buffer over a socketpair, and counts
 * every delivered byte into the uplink counter -- these bytes bypass the
 * relay, so this call site is the only place they can be counted. */
T_DECLARE_CASE(util_forward_readahead_full_delivery)
{
	struct util_fixture *fixture = new_fixture(_t_);
	int *sv = fixture->sv;
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	static const char msg[] = "hello upstream";
	xfer_counter byt = 0;
	T_EXPECT(forward_readahead(sv[0], msg, sizeof(msg) - 1, &byt));
	T_EXPECT_EQ((uintmax_t)byt, (uintmax_t)(sizeof(msg) - 1));

	char buf[sizeof(msg)] = { 0 };
	const ssize_t n = recv(sv[1], buf, sizeof(msg) - 1, 0);
	T_EXPECT_EQ(n, (ssize_t)(sizeof(msg) - 1));
	T_EXPECT(memcmp(buf, msg, sizeof(msg) - 1) == 0);
}

/* A NULL counter is accepted: the caller may not have one to feed. */
T_DECLARE_CASE(util_forward_readahead_null_counter)
{
	struct util_fixture *fixture = new_fixture(_t_);
	int *sv = fixture->sv;
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	static const char msg[] = "no counter";
	T_EXPECT(forward_readahead(sv[0], msg, sizeof(msg) - 1, NULL));
}

/* A send error (here EBADF on an invalid fd) makes forward_readahead return
 * false rather than silently dropping the bytes, and counts nothing: no byte
 * reached the wire. */
T_DECLARE_CASE(util_forward_readahead_send_error_fails)
{
	static const char msg[] = "x";
	xfer_counter byt = 0;
	T_EXPECT(!forward_readahead(-1, msg, sizeof(msg) - 1, &byt));
	T_EXPECT_EQ((uintmax_t)byt, (uintmax_t)0);
}

/* A buffer larger than the socket's send capacity, with the peer never
 * draining, drives successful partial sends until EAGAIN/EWOULDBLOCK prevents
 * further progress. The remaining bytes are not queued. */
T_DECLARE_CASE(util_forward_readahead_backpressure_fails)
{
	struct util_fixture *fixture = new_fixture(_t_);
	int *sv = fixture->sv;
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	/* Shrink both ends and make the sender nonblocking so the send returns
	 * EAGAIN instead of blocking once the buffers fill */
	const int lo = 2048;
	(void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &lo, sizeof(lo));
	(void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &lo, sizeof(lo));
	const int flags = fcntl(sv[0], F_GETFL, 0);
	T_CHECK(flags >= 0);
	T_CHECK(fcntl(sv[0], F_SETFL, flags | O_NONBLOCK) == 0);

	static unsigned char big[1u << 20]; /* 1 MiB, far beyond the buffers */
	xfer_counter byt = 0;
	T_EXPECT(!forward_readahead(sv[0], big, sizeof(big), &byt));
	/* The bytes that made it out before the backpressure are counted, so a
	 * partial delivery is neither dropped from nor rounded up in the total */
	T_EXPECT((uintmax_t)byt > 0);
	T_EXPECT((uintmax_t)byt < (uintmax_t)sizeof(big));
}

/* -------------------------------------------------------------------------
 * bench - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * main - test runner.
 * ---------------------------------------------------------------------- */

static int failure_sockets[2];

T_DECLARE_CASE(util_fixture_intentional_failure)
{
	struct util_fixture *f = new_fixture(_t_);
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, f->sv) == 0);
	memcpy(failure_sockets, f->sv, sizeof(failure_sockets));
	f->loop = ev_loop_new(0);
	T_CHECK(f->loop != NULL);
	ev_io_init(&f->io, dummy_io_cb, f->sv[0], EV_READ);
	ev_io_start(f->loop, &f->io);
	T_EXPECT(false);
}

T_DECLARE_CASE(util_failed_expectation_cleans_fixture)
{
	const unsigned before = fixture_cleanup_count;
	T_DECLARE_CTX(nested);
	T_RUN_CASE(nested, util_fixture_intentional_failure);
	T_EXPECT_EQ(nested.failed, 1);
	T_EXPECT_EQ(fixture_cleanup_count, before + 1);
	for (size_t i = 0; i < ARRAY_SIZE(failure_sockets); i++) {
		T_EXPECT_EQ(fcntl(failure_sockets[i], F_GETFD), -1);
		T_EXPECT_EQ(errno, EBADF);
	}
	T_RUN_CASE(nested, util_modify_io_events_start_inactive);
	T_RUN_CASE(nested, util_forward_readahead_full_delivery);
	T_EXPECT_EQ(nested.passed, 2);
}

static const struct testing_suite suite[] = {
	T_CASE(util_failed_expectation_cleans_fixture),
	T_CASE(util_modify_io_events_stop),
	T_CASE(util_modify_io_events_change),
	T_CASE(util_modify_io_events_no_op_stop),
	T_CASE(util_modify_io_events_start_inactive),
	T_CASE(util_modify_io_events_same_events_noop),
	T_CASE(util_init_pins_lc_numeric_to_c),
	T_CASE(util_log_escape_table),
	T_CASE(util_log_escape_strlen_bound),
	T_CASE(util_loadlibs_unloadlibs),
	T_CASE(util_socket_tune_tcp_applies_config),
	T_CASE(util_socket_bind_netdev_invalid_fd),
	T_CASE(util_socket_bind_netdev_empty_name),
#ifdef SO_BINDTODEVICE
	T_CASE(util_socket_bind_netdev_name_limit),
#endif
	T_CASE(util_socket_set_transparent_invalid_fd_aborts),
	T_CASE(util_loop_watch_timejump_never_pending),
	T_CASE(util_loop_watch_timejump_does_not_hold_loop),
#if WITH_TCP_KEEPALIVE_PARAMS
	T_CASE(util_socket_set_keepalive_applies_each_param),
	T_CASE(util_socket_set_keepalive_keeps_defaults),
#endif
	T_CASE(util_forward_readahead_full_delivery),
	T_CASE(util_forward_readahead_null_counter),
	T_CASE(util_forward_readahead_send_error_fails),
	T_CASE(util_forward_readahead_backpressure_fails),
	T_SUITE_END,
};

int main(int argc, char **argv)
{
	return testing_main(argc, argv, suite);
}
