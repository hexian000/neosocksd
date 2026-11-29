/* neosocksd (c) 2023-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/* Unit tests for http_proxy.c; mocked: dialer, transfer, ruleset, server. */

#include "http_proxy.h"

#include "conf.h"
#include "dialer.h"
#include "ruleset/ruleset.h"
#include "server.h"
#include "transfer.h"

#include "codec/base64.h"
#include "meta/arraysize.h"
#include "os/socket.h"
#include "utils/gc.h"
#include "utils/slog.h"
#include "utils/testing.h"

#include <ev.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static bool context_alloc_fail;

void *test_context_malloc(const size_t size)
{
	if (context_alloc_fail) {
		context_alloc_fail = false;
		return NULL;
	}
	return malloc(size);
}

/* -------------------------------------------------------------------------
 * virtual clock - fire the connection idle/connect/process timeouts (ev_timers
 * inside production ctx structs the test cannot reach) deterministically, with
 * no wall-clock wait. The strong-symbol interposers return a test-advanced
 * virtual time while enabled and pass through to the real clock otherwise, so
 * non-timeout cases are unaffected.
 * ---------------------------------------------------------------------- */

static bool g_vclock_on = false;
static double g_vclock_sec = 0.0;

enum { TEST_MAX_STEPS = 1024 };

/* Read the real clock for the pass-through path. Both clock_gettime() and
 * gettimeofday() are interposed here, so the underlying clock has to be reached
 * through a third entry point: ISO C11 timespec_get(), which libc services from
 * its own internal clock rather than through the shadowed symbols. It is also
 * the only such entry point that stays declared under the strict
 * _POSIX_C_SOURCE the FORCE_POSIX build selects. */
static int real_clock(struct timespec *restrict ts)
{
	if (timespec_get(ts, TIME_UTC) != TIME_UTC) {
		errno = EINVAL;
		return -1;
	}
	return 0;
}

int clock_gettime(clockid_t clk, struct timespec *ts)
{
	if (g_vclock_on) {
		ts->tv_sec = (time_t)g_vclock_sec;
		ts->tv_nsec = (long)((g_vclock_sec - (double)ts->tv_sec) * 1e9);
		return 0;
	}
	(void)clk;
	return real_clock(ts);
}

int gettimeofday(struct timeval *tv, void *tz)
{
	if (g_vclock_on) {
		tv->tv_sec = (time_t)g_vclock_sec;
		tv->tv_usec = (long)((g_vclock_sec - (double)tv->tv_sec) * 1e6);
		return 0;
	}
	(void)tz;
	struct timespec ts;
	if (real_clock(&ts) != 0) {
		return -1;
	}
	tv->tv_sec = ts.tv_sec;
	tv->tv_usec = (long)(ts.tv_nsec / 1000);
	return 0;
}

/* Freeze virtual time at the current real instant. Engage it before the case
 * arms the timer under test, so both the arming and the crossing happen on
 * virtual time; a case that must first drive real-time reads engages it later
 * and instead keeps its timeout too large for real elapsed time to reach. */
static void vclock_freeze_now(void)
{
	struct timespec ts;
	T_CHECK(real_clock(&ts) == 0);
	g_vclock_sec = (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
	g_vclock_on = true;
}

static void vclock_advance(const double sec)
{
	g_vclock_sec += sec;
}

static void vclock_stop(void)
{
	g_vclock_on = false;
}

/* Watchers invoked during the current drive_loop() round, via a custom
 * invoke-pending callback, so a round that invokes none marks quiescence. */
static unsigned int g_drive_invoked;

static void drive_invoke_pending(struct ev_loop *loop)
{
	g_drive_invoked += ev_pending_count(loop);
	ev_invoke_pending(loop);
}

/* -------------------------------------------------------------------------
 * mock - collaborator stubs (dialer, transfer, ruleset, server) and shared fixtures.
 * ---------------------------------------------------------------------- */

#if !defined(_GNU_SOURCE)
static void *test_memmem(
	const void *haystack, const size_t haystack_len, const void *needle,
	const size_t needle_len)
{
	if (needle_len == 0) {
		return (void *)haystack;
	}
	if (haystack_len < needle_len) {
		return NULL;
	}
	const unsigned char *const h = haystack;
	const unsigned char *const n = needle;
	for (size_t i = 0; i + needle_len <= haystack_len; i++) {
		if (h[i] == n[0] && memcmp(h + i, n, needle_len) == 0) {
			return (void *)(h + i);
		}
	}
	return NULL;
}
#define memmem test_memmem
#endif /* !defined(_GNU_SOURCE) */

/* Test-only definition of struct globals, used to stub G.conf/G.ruleset */
struct globals {
	const struct config *conf;
	struct resolver *resolver;
	struct ruleset *ruleset;
	struct server *server;
	struct dialreq *basereq;
};

struct globals G = { 0 };

static struct config test_conf = {
	.timeout = 1.0,
	.auth_required = false,
};

/* Watchdog bound on real-time predicate waits. Frozen-clock waits and loop
 * quiescence use TEST_MAX_STEPS independently of time. */
static const ev_tstamp TEST_WAIT_RECV_SEC = 0.128;

const char *const proxy_protocol_str[PROTO_MAX] = {
	[PROTO_HTTP] = "http",
	[PROTO_SOCKS4A] = "socks4a",
	[PROTO_SOCKS5] = "socks5",
};

struct stub_state {
	const struct dialreq *dialreq_base;
	struct dialreq *dialreq_created;
	const struct dialreq *dialed_request;
	struct dialreq *ruleset_reply_request;
	size_t dialreq_extra_slots;
	unsigned dialreq_new_calls;
	bool dialreq_new_ok;
	bool dialaddr_parse_ok;
	bool dialer_invoke_now;
	bool dialer_result_transferred;
	int dialer_result_fd;
	uint_least64_t *dialer_byt_sent, *dialer_byt_recv;
	struct ev_loop *dialer_loop;
	struct dialer *dialer_ptr;
	const struct config *dialer_conf;
	struct resolver *dialer_resolver;
	struct server *dialer_server;
	enum dialer_error dialer_err;
	int dialer_syserr;
	int_least32_t dialreq_free_calls;
	int_least32_t dialreq_invalid_free_calls;
	bool xfer_serve_fail;
	bool ruleset_resolve_ok;
	bool ruleset_reply_with_req;
	bool ruleset_finish_now;
	bool ruleset_state_nonnull;
	struct ev_loop *ruleset_loop;
	struct ruleset_state *ruleset_state_ptr;
	/* The ctx's callback and the ctx->ruleset_state slot, captured at
	 * dispatch so a case can emulate the ruleset completing out of band */
	struct ruleset_callback *ruleset_cb_ptr;
	struct ruleset_state **ruleset_state_slot;
	/* The published state is still attached to its callback, i.e. a Lua
	 * collection of it would still complete it (ruleset_state_gc) */
	bool ruleset_state_live;
	int_least32_t ruleset_cancel_calls;
	int_least32_t dialer_cancel_calls;
	int_least32_t dialer_do_calls;
	/* The last request-target handed to dialaddr_parse(), and the address
	 * string the ruleset entry point was called with */
	int_least32_t dialaddr_parse_calls;
	char parsed_target[512];
	int_least32_t ruleset_resolve_calls;
	struct ruleset *captured_ruleset;
	char captured_request[DIALADDR_STRLEN + 1];
	bool captured_creds;
	char captured_username[512];
	size_t captured_username_len;
	char captured_password[512];
	size_t captured_password_len;
};

static struct stub_state S = {
	.dialreq_new_ok = false,
	.dialaddr_parse_ok = true,
	.dialer_invoke_now = true,
	.dialer_result_fd = -1,
	.dialer_err = DIALER_ERR_CONNECT,
	.dialer_syserr = ECONNREFUSED,
	.xfer_serve_fail = false,
	.ruleset_resolve_ok = false,
	.ruleset_reply_with_req = false,
	.ruleset_finish_now = false,
	.ruleset_state_nonnull = false,
	.ruleset_loop = NULL,
	.ruleset_state_ptr = NULL,
	.ruleset_cb_ptr = NULL,
	.ruleset_state_slot = NULL,
	.ruleset_state_live = false,
	.ruleset_cancel_calls = 0,
	.dialer_cancel_calls = 0,
	.dialer_do_calls = 0,
};

static int_fast32_t ruleset_state_token = 0;
static struct dialreq *dialreq_allocations[32];
static size_t num_dialreq_allocations = 0;

static void reset_dialreq_allocations(void)
{
	num_dialreq_allocations = 0;
	memset((void *)dialreq_allocations, 0, sizeof(dialreq_allocations));
}

static void track_dialreq_allocation(struct dialreq *restrict req)
{
	T_CHECK(num_dialreq_allocations < ARRAY_SIZE(dialreq_allocations));
	dialreq_allocations[num_dialreq_allocations++] = req;
}

static bool untrack_dialreq_allocation(struct dialreq *restrict req)
{
	for (size_t i = 0; i < num_dialreq_allocations; i++) {
		if (dialreq_allocations[i] != req) {
			continue;
		}
		num_dialreq_allocations--;
		dialreq_allocations[i] =
			dialreq_allocations[num_dialreq_allocations];
		dialreq_allocations[num_dialreq_allocations] = NULL;
		return true;
	}
	return false;
}

static int stub_xfer_count = 0;

/* Set the minimal server fields required by production code */
static void test_server_init(struct server *restrict s)
{
	s->conf = &test_conf;
	s->resolver = NULL;
	s->xfer = transfer_create(s->loop, 1);
	s->ruleset = G.ruleset;
	s->basereq = NULL;
}

static void reset_stub_state(void)
{
	/* Clear a virtual clock a prior timeout case may have left enabled on a
	 * T_EXPECT failure path */
	vclock_stop();
	S.dialreq_base = NULL;
	S.dialreq_created = NULL;
	S.dialed_request = NULL;
	S.ruleset_reply_request = NULL;
	S.dialreq_extra_slots = 0;
	S.dialreq_new_calls = 0;
	S.dialreq_new_ok = false;
	S.dialaddr_parse_ok = true;
	S.dialer_invoke_now = true;
	S.dialer_result_fd = -1;
	S.dialer_result_transferred = false;
	S.dialer_byt_sent = NULL;
	S.dialer_byt_recv = NULL;
	S.dialer_loop = NULL;
	S.dialer_ptr = NULL;
	S.dialer_conf = NULL;
	S.dialer_resolver = NULL;
	S.dialer_server = NULL;
	S.dialer_err = DIALER_ERR_CONNECT;
	S.dialer_syserr = ECONNREFUSED;
	S.dialreq_free_calls = 0;
	S.dialreq_invalid_free_calls = 0;
	S.xfer_serve_fail = false;
	stub_xfer_count = 0;
	S.ruleset_resolve_ok = false;
	S.ruleset_reply_with_req = false;
	S.ruleset_finish_now = false;
	S.ruleset_state_nonnull = false;
	S.ruleset_loop = NULL;
	S.ruleset_state_ptr = NULL;
	S.ruleset_cb_ptr = NULL;
	S.ruleset_state_slot = NULL;
	S.ruleset_state_live = false;
	S.ruleset_cancel_calls = 0;
	S.dialer_cancel_calls = 0;
	S.dialer_do_calls = 0;
	S.dialaddr_parse_calls = 0;
	S.parsed_target[0] = '\0';
	S.ruleset_resolve_calls = 0;
	S.captured_ruleset = NULL;
	S.captured_request[0] = '\0';
	S.captured_creds = false;
	S.captured_username[0] = '\0';
	S.captured_username_len = 0;
	S.captured_password[0] = '\0';
	S.captured_password_len = 0;
	reset_dialreq_allocations();
	test_conf.timeout = 1.0;
	test_conf.auth_required = false;
	G.ruleset = NULL;
}

const char *dialer_strerror(const enum dialer_error err)
{
	(void)err;
	return "stub";
}

struct dialreq *dialreq_new(const struct dialreq *base, const size_t num_proxy)
{
	S.dialreq_base = base;
	S.dialreq_extra_slots = num_proxy;
	S.dialreq_new_calls++;
	if (!S.dialreq_new_ok) {
		return NULL;
	}
	const size_t num_base = base != NULL ? base->num_proxy : 0;
	struct dialreq *restrict req =
		calloc(1, sizeof(*req) + (num_base + num_proxy) *
						 sizeof(req->proxy[0]));
	if (req == NULL) {
		return NULL;
	}
	req->num_proxy = num_base;
	req->num_proxy_max = num_base + num_proxy;
	if (base != NULL) {
		req->addr = base->addr;
		/* These fixtures use credential-free proxies. */
		for (size_t i = 0; i < num_base; i++) {
			req->proxy[i] = base->proxy[i];
		}
	}
	track_dialreq_allocation(req);
	S.dialreq_created = req;
	return req;
}

bool dialreq_addproxy(
	struct dialreq *restrict req, const char *restrict proxy_uri,
	const size_t urilen)
{
	(void)req;
	(void)proxy_uri;
	(void)urilen;
	return false;
}

struct dialreq *
dialreq_parse(const char *restrict addr, const char *restrict csv)
{
	(void)addr;
	(void)csv;
	return NULL;
}

int dialreq_format(
	char *restrict s, const size_t maxlen, const struct dialreq *restrict r)
{
	(void)s;
	(void)maxlen;
	(void)r;
	return -1;
}

void dialreq_free(struct dialreq *req)
{
	if (req == NULL) {
		return;
	}
	if (!untrack_dialreq_allocation(req)) {
		S.dialreq_invalid_free_calls++;
		return;
	}
	S.dialreq_free_calls++;
	free(req);
}

bool dialaddr_parse(
	struct dialaddr *restrict addr, const char *restrict s,
	const size_t len)
{
	S.dialaddr_parse_calls++;
	T_CHECK(len < sizeof(S.parsed_target));
	memcpy(S.parsed_target, s, len);
	S.parsed_target[len] = '\0';
	if (!S.dialaddr_parse_ok) {
		return false;
	}
	/* A fixed address unrelated to the target, so a caller that forwards
	 * the parsed address is distinguishable from one forwarding the bytes */
	addr->type = ATYP_DOMAIN;
	addr->port = 80;
	addr->domain.len = 7;
	(void)memcpy(addr->domain.name, "example", 7);
	return true;
}

bool dialaddr_set(
	struct dialaddr *restrict addr, const struct sockaddr *restrict sa,
	const socklen_t len)
{
	(void)addr;
	(void)sa;
	(void)len;
	return false;
}

void dialaddr_copy(
	struct dialaddr *restrict dst, const struct dialaddr *restrict src)
{
	*dst = *src;
}

int dialaddr_format(
	char *restrict s, const size_t maxlen,
	const struct dialaddr *restrict addr)
{
	T_CHECK(addr->type == ATYP_DOMAIN);
	return snprintf(
		s, maxlen, "%.*s:%" PRIuLEAST16, (int)addr->domain.len,
		addr->domain.name, addr->port);
}

void dialer_init(
	struct dialer *restrict d, const struct dialer_cb *callback,
	uint_least64_t *byt_sent, uint_least64_t *byt_recv)
{
	S.dialer_byt_sent = byt_sent;
	S.dialer_byt_recv = byt_recv;
	d->finish_cb = *callback;
	d->err = DIALER_OK;
	d->syserr = 0;
}

void dialer_do(
	struct dialer *d, struct ev_loop *loop, const struct dialreq *req,
	const struct config *conf, struct resolver *resolver,
	struct server *server)
{
	d->req = req;
	S.dialed_request = req;
	S.dialer_do_calls++;
	S.dialer_loop = loop;
	S.dialer_ptr = d;
	S.dialer_conf = conf;
	S.dialer_resolver = resolver;
	S.dialer_server = server;
	d->err = S.dialer_err;
	d->syserr = S.dialer_syserr;
	if (!S.dialer_invoke_now) {
		return;
	}
	S.dialer_result_transferred = true;
	d->finish_cb.func(loop, d->finish_cb.data, S.dialer_result_fd);
}

void dialer_cancel(struct dialer *restrict d, struct ev_loop *restrict loop)
{
	T_CHECK(d == S.dialer_ptr);
	T_CHECK(loop == S.dialer_loop);
	S.dialer_cancel_calls++;
}

struct transfer *
transfer_create(struct ev_loop *restrict loop, const unsigned int nworkers)
{
	(void)loop;
	(void)nworkers;
	static int token;
	return (struct transfer *)&token;
}

void transfer_join(struct transfer *restrict xfer)
{
	(void)xfer;
}

bool transfer_serve(
	struct transfer *restrict xfer, const int acc_fd, const int dial_fd,
	const struct transfer_opts *restrict opts)
{
	(void)xfer;
	(void)opts;
	if (S.xfer_serve_fail) {
		return false;
	}
	stub_xfer_count++;
	/* The real transfer_serve takes ownership of both fds on success and
	 * closes them in release_ctx; emulate that so they do not leak */
	(void)close(acc_fd);
	(void)close(dial_fd);
	return true;
}

void ruleset_cancel(struct ev_loop *loop, struct ruleset_state *restrict state)
{
	(void)loop;
	S.ruleset_cancel_calls++;
	if (state == S.ruleset_state_ptr) {
		/* Production detaches the state from its callback here, which
		 * is what makes a later ruleset_state_gc() a no-op */
		S.ruleset_state_live = false;
	}
}

void ruleset_request_cancel(
	struct ev_loop *loop, struct ruleset_state **restrict state,
	struct ruleset_callback *restrict cb)
{
	if (*state != NULL) {
		ruleset_cancel(loop, *state);
		*state = NULL;
	}
	if (!ev_is_pending(&cb->w_finish)) {
		return;
	}
	dialreq_free(cb->request.req);
	cb->request.req = NULL;
	ev_clear_pending(loop, &cb->w_finish);
}

/* Copy a credential field http_proxy.c handed on, so the assertion outlives
 * the decode buffer it points into. */
static size_t capture_credential(
	char *restrict dst, const size_t bufsize, const char *restrict s,
	const size_t len)
{
	if (s == NULL) {
		dst[0] = '\0';
		return 0;
	}
	T_CHECK(len < bufsize);
	memcpy(dst, s, len);
	dst[len] = '\0';
	return len;
}

bool ruleset_resolve(
	struct ruleset *restrict r, struct ruleset_state **state,
	const char *restrict request,
	const struct ruleset_credentials *restrict creds,
	struct ruleset_callback *callback)
{
	S.captured_ruleset = r;
	S.ruleset_resolve_calls++;
	T_CHECK(strlen(request) < sizeof(S.captured_request));
	(void)snprintf(
		S.captured_request, sizeof(S.captured_request), "%s", request);
	S.captured_creds = true;
	S.captured_username_len = capture_credential(
		S.captured_username, sizeof(S.captured_username),
		creds->username, creds->username_len);
	S.captured_password_len = capture_credential(
		S.captured_password, sizeof(S.captured_password),
		creds->password, creds->password_len);
	S.ruleset_cb_ptr = callback;
	S.ruleset_state_slot = state;
	if (S.ruleset_state_nonnull) {
		S.ruleset_state_ptr =
			(struct ruleset_state *)&ruleset_state_token;
		*state = S.ruleset_state_ptr;
		S.ruleset_state_live = true;
	} else {
		*state = NULL;
	}
	if (!S.ruleset_resolve_ok) {
		return false;
	}
	callback->request.req = NULL;
	if (S.ruleset_reply_request != NULL) {
		callback->request.req = S.ruleset_reply_request;
		S.ruleset_reply_request = NULL;
	} else if (S.ruleset_reply_with_req) {
		callback->request.req = dialreq_new(NULL, 0);
	}
	if (S.ruleset_finish_now && S.ruleset_loop != NULL) {
		/* Production's state_complete() detaches the state before the
		 * consumer's callback runs */
		S.ruleset_state_live = false;
		callback->w_finish.cb(
			S.ruleset_loop, &callback->w_finish, EV_CUSTOM);
	}
	return true;
}

bool ruleset_route(
	struct ruleset *restrict r, struct ruleset_state **state,
	const char *restrict request,
	const struct ruleset_credentials *restrict creds,
	struct ruleset_callback *callback)
{
	(void)r;
	(void)state;
	(void)request;
	(void)creds;
	(void)callback;
	return false;
}

bool ruleset_route6(
	struct ruleset *restrict r, struct ruleset_state **state,
	const char *restrict request,
	const struct ruleset_credentials *restrict creds,
	struct ruleset_callback *callback)
{
	(void)r;
	(void)state;
	(void)request;
	(void)creds;
	(void)callback;
	return false;
}

struct test_watchdog {
	bool fired;
};

static void
test_watchdog_cb(struct ev_loop *loop, struct ev_timer *w, const int revents)
{
	struct test_watchdog *const watchdog = w->data;
	(void)revents;
	watchdog->fired = true;
	ev_break(loop, EVBREAK_ONE);
}

/* Quiescence is a round with no callbacks. Bound the number of nonblocking
 * rounds independently of time so a frozen clock cannot hide runaway work. */
static bool drive_loop_until_quiet(struct ev_loop *loop)
{
	bool quiet = false;
	ev_set_invoke_pending_cb(loop, drive_invoke_pending);
	for (unsigned int step = 0; step < TEST_MAX_STEPS; step++) {
		g_drive_invoked = 0;
		ev_run(loop, EVRUN_NOWAIT);
		if (g_drive_invoked == 0) {
			quiet = true;
			break;
		}
	}
	ev_set_invoke_pending_cb(loop, ev_invoke_pending);
	return quiet;
}

static void drive_loop(struct ev_loop *loop)
{
	T_CHECK(drive_loop_until_quiet(loop));
}

static void logcap_stop(void);

struct proxy_fixture {
	struct server server;
	struct config config;
	max_align_t resolver_tag;
	struct ev_loop *loop;
	int peer_fd;
	int upstream_fd;
};

static unsigned fixture_cleanup_count;

static void fixture_close_fd(int *fd)
{
	if (*fd != -1) {
		T_CHECK(close(*fd) == 0);
		*fd = -1;
	}
}

static void fixture_cleanup(void *data)
{
	context_alloc_fail = false;
	struct proxy_fixture *f = data;
	fixture_close_fd(&f->peer_fd);
	fixture_close_fd(&f->upstream_fd);
	if (f->loop != NULL) {
		/* Finalize without dispatching callbacks carrying case-local data. */
		(void)gc_finalizeall();
		T_CHECK(f->server.stats.num_halfopen == 0);
		ev_loop_destroy(f->loop);
	}
	if (!S.dialer_result_transferred) {
		fixture_close_fd(&S.dialer_result_fd);
	}
	dialreq_free(f->server.basereq);
	dialreq_free(S.ruleset_reply_request);
	reset_stub_state();
	logcap_stop();
	free(f);
	fixture_cleanup_count++;
}

static struct proxy_fixture *fixture_new(struct testing_ctx *_t_)
{
	struct proxy_fixture *f = calloc(1, sizeof(*f));
	T_CHECK(f != NULL);
	f->peer_fd = -1;
	f->upstream_fd = -1;
	T_CLEANUP(fixture_cleanup, f);
	return f;
}

/* Drain peer EOF and finalize unfinished requests while their server and loop
 * still exist. Observation-only ruleset cases deliberately leave work pending. */
static void fixture_destroy(struct proxy_fixture *fixture)
{
	struct ev_loop *loop = fixture->loop;
	struct server *s = &fixture->server;
	drive_loop(loop);
	(void)gc_finalizeall();
	T_CHECK(s->stats.num_halfopen == 0);
	T_CHECK(gc_finalizeall() == 0);
	T_CHECK(!ev_run(loop, EVRUN_NOWAIT));
	ev_loop_destroy(loop);
	fixture->loop = NULL;
}

static bool test_wait_until(
	struct ev_loop *loop, bool (*predicate)(void *), void *data,
	const ev_tstamp timeout_sec)
{
	struct test_watchdog watchdog = { 0 };
	struct ev_timer w_timeout;
	unsigned int steps = 0;

	ev_timer_init(&w_timeout, test_watchdog_cb, timeout_sec, 0.0);
	w_timeout.data = &watchdog;
	ev_timer_start(loop, &w_timeout);
	while (!watchdog.fired && !predicate(data) &&
	       (!g_vclock_on || steps++ < TEST_MAX_STEPS)) {
		ev_run(loop, g_vclock_on ? EVRUN_NOWAIT : EVRUN_ONCE);
	}
	ev_timer_stop(loop, &w_timeout);
	return predicate(data);
}

struct server_success_wait_ctx {
	const struct server *s;
	int_least32_t expected;
};

static bool server_success_reached(void *data)
{
	const struct server_success_wait_ctx *const ctx = data;
	return (int_least32_t)ctx->s->stats.num_success >= ctx->expected;
}

static void init_server(struct proxy_fixture *fixture, struct ev_loop **loop)
{
	struct server *s = &fixture->server;
	*loop = ev_loop_new(0);
	T_CHECK(*loop != NULL);
	fixture->loop = *loop;
	s->loop = *loop;
	test_server_init(s);
}

static void start_serve(
	struct ev_loop *loop, struct proxy_fixture *fixture,
	int *restrict peer_fd)
{
	struct server *s = &fixture->server;
	int sv[2] = { -1, -1 };
	struct sockaddr_in sa = { .sin_family = AF_INET };

	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	T_CHECK(socket_set_cloexec(sv[0]) == 0);
	T_CHECK(socket_set_nonblock(sv[0]) == 0);
	T_CHECK(socket_set_cloexec(sv[1]) == 0);
	T_CHECK(socket_set_nonblock(sv[1]) == 0);
	S.ruleset_loop = loop;
	http_proxy_serve(s, loop, sv[0], (const struct sockaddr *)&sa);
	*peer_fd = sv[1];
	fixture->peer_fd = sv[1];
}

static int write_all(const int fd, const void *buf, size_t len)
{
	const unsigned char *p = buf;
	while (len > 0) {
		const ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				/* Transient send-buffer backpressure on the
				 * nonblocking socketpair: wait for writability
				 * rather than failing on the first short window */
				struct pollfd pfd = { .fd = fd,
						      .events = POLLOUT };
				if (poll(&pfd, 1, 1000) <= 0) {
					return -1;
				}
				continue;
			}
			return -1;
		}
		if (n == 0) {
			return -1;
		}
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static void serve_payload(
	struct ev_loop *loop, struct proxy_fixture *fixture,
	const char *restrict req, int *restrict peer_fd)
{
	struct server *s = &fixture->server;
	int sv[2] = { -1, -1 };
	struct sockaddr_in sa = { .sin_family = AF_INET };

	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	T_CHECK(socket_set_cloexec(sv[0]) == 0);
	T_CHECK(socket_set_nonblock(sv[0]) == 0);
	T_CHECK(socket_set_cloexec(sv[1]) == 0);
	T_CHECK(socket_set_nonblock(sv[1]) == 0);
	S.ruleset_loop = loop;
	http_proxy_serve(s, loop, sv[0], (const struct sockaddr *)&sa);
	T_CHECK(write_all(sv[1], req, strlen(req)) == 0);

	*peer_fd = sv[1];
	fixture->peer_fd = sv[1];
}

/* serve_payload() with the proxy-side descriptor handed back and its send
 * buffer shrunk to the kernel minimum, so a case can wedge the response write.
 * The context owns that descriptor and closes it; the case must not. */
static void serve_payload_wedged(
	struct ev_loop *loop, struct proxy_fixture *fixture,
	const char *restrict req, int *restrict peer_fd, int *restrict srv_fd)
{
	struct server *s = &fixture->server;
	int sv[2] = { -1, -1 };
	struct sockaddr_in sa = { .sin_family = AF_INET };
	const int sndbuf = 1;

	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	T_CHECK(socket_set_cloexec(sv[0]) == 0);
	T_CHECK(socket_set_nonblock(sv[0]) == 0);
	T_CHECK(socket_set_cloexec(sv[1]) == 0);
	T_CHECK(socket_set_nonblock(sv[1]) == 0);
	T_CHECK(setsockopt(
			sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf,
			sizeof(sndbuf)) == 0);
	S.ruleset_loop = loop;
	http_proxy_serve(s, loop, sv[0], (const struct sockaddr *)&sa);
	T_CHECK(write_all(sv[1], req, strlen(req)) == 0);

	*peer_fd = sv[1];
	fixture->peer_fd = sv[1];
	*srv_fd = sv[0];
}

/* Fill fd's send buffer so nothing the proxy queues afterward can leave. The
 * descriptor is nonblocking and its buffer is bounded, so this terminates. */
static size_t wedge_send_buffer(const int fd)
{
	static const unsigned char pad[4096] = { 0 };
	size_t total = 0;
	for (;;) {
		const ssize_t n = send(fd, pad, sizeof(pad), MSG_DONTWAIT);
		if (n > 0) {
			total += (size_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR) {
			continue;
		}
		return total;
	}
}

/* Drain everything currently readable on fd into buf without blocking. */
static size_t drain_fd(
	const int fd, unsigned char *restrict buf, size_t off, const size_t cap)
{
	while (off < cap) {
		const ssize_t n = recv(fd, buf + off, cap - off, MSG_DONTWAIT);
		if (n > 0) {
			off += (size_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR) {
			continue;
		}
		break; /* EOF or EAGAIN: nothing more buffered right now */
	}
	return off;
}

/* Drive the loop to quiescence -- every reachable round of in-loop I/O is
 * processed, so the server has written its full response into fd's socket
 * buffer -- then drain fd. Completion tracks the loop reaching a fixed point
 * (drive_loop's ev_pending_count pump), not a magic quiet-tick count.
 * min_bytes is the caller's asserted floor; a short read fails the caller. */
static ssize_t recv_at_least(
	struct ev_loop *loop, const int fd, unsigned char *restrict buf,
	const size_t cap, const size_t min_bytes)
{
	size_t off = 0;
	/* Drive the proxy and drain until the caller's floor is met, the buffer
	 * fills, or a round makes no progress (data source exhausted); each
	 * round has drive_loop's independent progress bound. */
	for (;;) {
		drive_loop(loop);
		const size_t got = drain_fd(fd, buf, off, cap);
		if (got >= min_bytes || got == off || got >= cap) {
			return (ssize_t)got;
		}
		off = got;
	}
}

static bool has_http_status(
	const unsigned char *restrict rsp, const size_t n,
	const char *restrict code_str)
{
	return n >= 13 && strlen(code_str) == 3 &&
	       memcmp(rsp, "HTTP/1.", 7) == 0 &&
	       (rsp[7] == '0' || rsp[7] == '1') && rsp[8] == ' ' &&
	       memcmp(rsp + 9, code_str, 3) == 0 && rsp[12] == ' ';
}

static bool assert_response_status(
	struct ev_loop *loop, const int peer_fd, const char *restrict status)
{
	unsigned char rsp[1024];
	/* Expect at least: "HTTP/1.1 200 OK\r\n\r\n" (17 bytes minimum) */
	const ssize_t n = recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 17);
	if (n <= 0) {
		return false;
	}
	/* Finish sending on the peer; only the received status is checked. */
	(void)shutdown(peer_fd, SHUT_WR);
	return has_http_status(rsp, (size_t)n, status);
}

static void make_fd_pair(int *restrict a, int *restrict b)
{
	int sv[2] = { -1, -1 };
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	T_CHECK(socket_set_cloexec(sv[0]) == 0);
	T_CHECK(socket_set_nonblock(sv[0]) == 0);
	T_CHECK(socket_set_cloexec(sv[1]) == 0);
	T_CHECK(socket_set_nonblock(sv[1]) == 0);
	*a = sv[0];
	*b = sv[1];
}

/* -------------------------------------------------------------------------
 * fuzz - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * regression - request-form handling, CONNECT tunneling and proxy behavior.
 * ---------------------------------------------------------------------- */

T_DECLARE_CASE(status_assertion_uses_leading_status_field)
{
	static const struct {
		const char *response;
		bool matches;
	} cases[] = {
		{ "HTTP/1.1 400 Bad Request\r\n\r\n", true },
		{ "HTTP/1.0 400 Bad Request\r\n\r\n", true },
		{ "HTTP/1.1 500 Error\r\nContent-Length: 400\r\n\r\n", false },
		{ "HTTP/1.1 500 Error\r\n\r\n400", false },
		{ "HTTP/1.1 500 Error 400 \r\n\r\n", false },
		{ "junk HTTP/1.1 400 Bad Request\r\n\r\n", false },
		{ "HTTP/1.1 4000 Bad Request\r\n\r\n", false },
		{ "HTTP/1.1 400Bad Request\r\n\r\n", false },
		{ "HTTP/1.x 400 Bad Request\r\n\r\n", false },
		{ "HTTP/1.1 400", false },
	};
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		T_EXPECT_EQ(
			has_http_status(
				(const unsigned char *)cases[i].response,
				strlen(cases[i].response), "400"),
			cases[i].matches);
	}
}

/* Both proxies differ from the parsed destination and from each other. */
static struct dialreq *new_chained_request(void)
{
	struct dialreq *const req = dialreq_new(NULL, 2);
	T_CHECK(req != NULL);
	req->addr = (struct dialaddr){
		.type = ATYP_DOMAIN,
		.port = 8000,
		.domain = { .len = 9, .name = "base.test" },
	};
	req->num_proxy = 2;
	req->proxy[0] = (struct proxyreq){
		.proto = PROTO_HTTP,
		.addr = {
			.type = ATYP_DOMAIN, .port = 8080,
			.domain = { .len = 10, .name = "first.test" },
		},
	};
	req->proxy[1] = (struct proxyreq){
		.proto = PROTO_SOCKS5,
		.addr = {
			.type = ATYP_INET, .port = 1080,
			.in = { .s_addr = htonl(UINT32_C(0x7f000002)) },
		},
	};
	return req;
}

T_DECLARE_SUBCASE(expect_chained_request, const struct dialreq *req)
{
	T_EXPECT_EQ(req->num_proxy, 2);
	T_EXPECT_EQ(req->proxy[0].proto, PROTO_HTTP);
	T_EXPECT_EQ(req->proxy[0].addr.type, ATYP_DOMAIN);
	T_EXPECT_EQ(req->proxy[0].addr.port, 8080);
	T_EXPECT_EQ(req->proxy[0].addr.domain.len, 10);
	T_EXPECT_MEMEQ(req->proxy[0].addr.domain.name, "first.test", 10);
	T_EXPECT_EQ(req->proxy[1].proto, PROTO_SOCKS5);
	T_EXPECT_EQ(req->proxy[1].addr.type, ATYP_INET);
	T_EXPECT_EQ(req->proxy[1].addr.port, 1080);
	T_EXPECT_EQ(req->proxy[1].addr.in.s_addr, htonl(UINT32_C(0x7f000002)));
}

T_DECLARE_SUBCASE(expect_dialer_handoff, const struct server *s)
{
	T_EXPECT(S.dialer_byt_sent == &s->stats.byt_dial_send);
	T_EXPECT(S.dialer_byt_recv == &s->stats.byt_dial_recv);
	T_EXPECT(S.dialer_loop == s->loop);
	T_EXPECT(S.dialer_conf == s->conf);
	T_EXPECT(S.dialer_resolver == s->resolver);
	T_EXPECT(S.dialer_server == s);
}

T_DECLARE_CASE(connect_copies_destination_and_base_proxy_chain)
{
	reset_stub_state();
	struct proxy_fixture *const fixture = fixture_new(_t_);
	struct ev_loop *loop = NULL;
	int peer_fd = -1;
	S.dialreq_new_ok = true;
	S.dialer_invoke_now = false;
	init_server(fixture, &loop);
	fixture->config = test_conf;
	fixture->server.conf = &fixture->config;
	fixture->server.resolver = (struct resolver *)&fixture->resolver_tag;
	struct dialreq *const base = new_chained_request();
	fixture->server.basereq = base;
	serve_payload(
		loop, fixture,
		"CONNECT destination.test:8443 HTTP/1.1\r\nHost: test\r\n\r\n",
		&peer_fd);
	drive_loop(loop);

	T_EXPECT_EQ(S.dialreq_new_calls, 2);
	T_EXPECT(S.dialreq_base == base);
	T_EXPECT_EQ(S.dialreq_extra_slots, 0);
	T_EXPECT_EQ(S.dialer_do_calls, 1);
	T_CALL_SUBCASE(expect_dialer_handoff, &fixture->server);
	const struct dialreq *const dialed = S.dialed_request;
	T_EXPECT(dialed == S.dialreq_created);
	T_EXPECT(dialed != base);
	T_CHECK(dialed != NULL);
	T_EXPECT_EQ(dialed->addr.type, ATYP_DOMAIN);
	T_EXPECT_EQ(dialed->addr.port, 80);
	T_EXPECT_EQ(dialed->addr.domain.len, 7);
	T_EXPECT_MEMEQ(dialed->addr.domain.name, "example", 7);
	T_CALL_SUBCASE(expect_chained_request, dialed);
	T_EXPECT_EQ(base->addr.port, 8000);
	T_EXPECT_MEMEQ(base->addr.domain.name, "base.test", 9);
	T_EXPECT_EQ(num_dialreq_allocations, 2);

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
	T_EXPECT_EQ(S.dialreq_free_calls, 1);
	T_EXPECT_EQ(S.dialreq_invalid_free_calls, 0);
	T_EXPECT_EQ(num_dialreq_allocations, 1);
}

T_DECLARE_CASE(ruleset_request_reaches_dialer_unchanged)
{
	reset_stub_state();
	struct proxy_fixture *const fixture = fixture_new(_t_);
	struct ev_loop *loop = NULL;
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.dialreq_new_ok = true;
	S.dialer_invoke_now = false;
	S.ruleset_resolve_ok = true;
	S.ruleset_finish_now = true;
	init_server(fixture, &loop);
	struct dialreq *const resolved = new_chained_request();
	resolved->addr = (struct dialaddr){
		.type = ATYP_DOMAIN,
		.port = 9443,
		.domain = { .len = 11, .name = "routed.test" },
	};
	S.ruleset_reply_request = resolved;
	serve_payload(
		loop, fixture,
		"CONNECT destination.test:8443 HTTP/1.1\r\nHost: test\r\n\r\n",
		&peer_fd);
	ev_run(loop, EVRUN_NOWAIT);
	T_CHECK(fixture->server.stats.num_request == 1);
	T_CHECK(S.ruleset_resolve_calls == 0);
	static max_align_t replacement;
	fixture->server.ruleset = (struct ruleset *)&replacement;
	drive_loop(loop);

	T_EXPECT_EQ(S.ruleset_resolve_calls, 1);
	T_EXPECT(S.captured_ruleset == (struct ruleset *)&replacement);
	T_EXPECT_EQ(S.dialreq_new_calls, 1);
	T_EXPECT_EQ(S.dialer_do_calls, 1);
	T_EXPECT(S.dialed_request == resolved);
	T_EXPECT(S.ruleset_reply_request == NULL);
	T_EXPECT_EQ(S.dialed_request->addr.type, ATYP_DOMAIN);
	T_EXPECT_EQ(S.dialed_request->addr.port, 9443);
	T_EXPECT_EQ(S.dialed_request->addr.domain.len, 11);
	T_EXPECT_MEMEQ(S.dialed_request->addr.domain.name, "routed.test", 11);
	T_CALL_SUBCASE(expect_chained_request, S.dialed_request);

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
	T_EXPECT_EQ(S.dialreq_free_calls, 1);
	T_EXPECT_EQ(S.dialreq_invalid_free_calls, 0);
	T_EXPECT_EQ(num_dialreq_allocations, 0);
}

T_DECLARE_CASE(host_validation_before_connect_dispatch)
{
	static const struct {
		const char *headers;
		const char *version;
		const char *status;
	} cases[] = {
		{ "", "HTTP/1.1", "400" },
		{ "Host: test\r\nhOsT: test\r\n", "HTTP/1.1", "400" },
		{ "Host: user@test\r\n", "HTTP/1.1", "400" },
		{ "Host: bad host\r\n", "HTTP/1.1", "400" },
		{ "Host: [broken]\r\n", "HTTP/1.1", "400" },
		{ "Host: test:abc\r\n", "HTTP/1.1", "400" },
		{ "", "HTTP/1.0", "502" },
		{ "Host: test\r\nHost: other\r\n", "HTTP/1.0", "400" },
		{ "Host: test/path\r\n", "HTTP/1.0", "400" },
		{ "Host: [::1]:80\r\n", "HTTP/1.1", "502" },
		{ "Host:\r\n", "HTTP/1.1", "502" },
	};
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct ev_loop *loop = NULL;
		struct proxy_fixture *fixture = fixture_new(_t_);
		struct server *s = &fixture->server;
		int peer_fd = -1;
		char req[256];
		reset_stub_state();
		S.dialreq_new_ok = true;
		S.dialer_result_fd = -1;
		init_server(fixture, &loop);
		const int n = snprintf(
			req, sizeof(req), "CONNECT example.com:80 %s\r\n%s\r\n",
			cases[i].version, cases[i].headers);
		T_CHECK(n > 0 && (size_t)n < sizeof(req));
		serve_payload(loop, fixture, req, &peer_fd);
		const bool ok =
			assert_response_status(loop, peer_fd, cases[i].status);
		const uintmax_t dispatched = s->stats.num_request;
		fixture_close_fd(&fixture->peer_fd);
		fixture_destroy(fixture);
		T_EXPECT(ok);
		T_EXPECT_EQ(
			dispatched,
			strcmp(cases[i].status, "502") == 0 ? 1 : 0);
	}
}

T_DECLARE_CASE(head_error_has_no_wire_payload)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	unsigned char rsp[2048];
	const char req[] = "HEAD / HTTP/1.1\r\nHost: test\r\n\r\n";
	reset_stub_state();
	init_server(fixture, &loop);
	start_serve(loop, fixture, &peer_fd);
	T_CHECK(write_all(peer_fd, req, sizeof(req) - 1) == 0);
	const ssize_t n = recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 17);
	T_CHECK(n > 0);
	T_EXPECT(has_http_status(rsp, (size_t)n, "501"));
	const unsigned char *end = memmem(rsp, (size_t)n, "\r\n\r\n", 4);
	T_CHECK(end != NULL);
	const bool no_payload = (size_t)n == (size_t)(end - rsp) + 4;
	T_EXPECT(memmem(rsp, (size_t)n, "Connection: close\r\n", 19) != NULL);
	unsigned char byte;
	T_EXPECT_EQ(recv(peer_fd, &byte, 1, MSG_DONTWAIT), 0);
	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
	T_EXPECT(no_payload);
}

T_DECLARE_CASE(split_request_is_parsed_incrementally)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;

	reset_stub_state();
	init_server(fixture, &loop);
	start_serve(loop, fixture, &peer_fd);

	T_CHECK(write_all(peer_fd, "GET / HTTP/1.1\r\nHost: ex", 24) == 0);
	drive_loop(loop);
	T_CHECK(write_all(peer_fd, "ample\r\n\r\n", 9) == 0);
	drive_loop(loop);

	/* A non-CONNECT method is not implemented → 501 */
	T_EXPECT(assert_response_status(loop, peer_fd, "501"));

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* RFC 9110 §11.4 makes the credentials part optional, so a scheme-only
 * Proxy-Authorization is a conforming value. The proxy has nothing to decode
 * from it, but the request must proceed -- reaching the dialer (502 here) --
 * rather than being failed with a 400. */
T_DECLARE_CASE(scheme_only_proxy_authorization_is_ignored)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "Proxy-Authorization: BasicOnly\r\n"
			   "\r\n";

	reset_stub_state();
	S.dialreq_new_ok = true;
	S.dialer_result_fd = -1;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "502"));

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* A CONNECT carrying a TE the proxy does not offer must not fail the request:
 * it reaches the dialer (502 here) rather than being rejected with a 400. */
T_DECLARE_CASE(connect_with_te_hint_is_accepted)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "TE: gzip\r\n"
			   "\r\n";

	reset_stub_state();
	S.dialreq_new_ok = true;
	S.dialer_result_fd = -1;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "502"));

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* An unparsable client-supplied CONNECT target is a client error (400), not a
 * server error (500). dialreq_new succeeds; only the address parse fails. */
T_DECLARE_CASE(connect_with_invalid_target_returns_400)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	const char req[] = "CONNECT not-a-valid-hostport HTTP/1.1\r\n"
			   "Host: ignored\r\n"
			   "\r\n";

	reset_stub_state();
	S.dialaddr_parse_ok = false;
	S.dialreq_new_ok = true; /* The failure is the target parse, not OOM */
	init_server(fixture, &loop);

	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop);

	{
		unsigned char rsp[1024];
		const ssize_t n =
			recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 17);
		T_EXPECT(n >= 17);
		T_EXPECT(has_http_status(rsp, (size_t)n, "400"));
		(void)shutdown(peer_fd, SHUT_WR);
	}

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* Drive one CONNECT whose request-target the address parser refuses, with a
 * ruleset configured, and require the front end to answer the client itself. */
T_DECLARE_SUBCASE(
	expect_target_refused_before_ruleset, const char *restrict target)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	char req[512];
	T_CHECK(snprintf(
			req, sizeof(req),
			"CONNECT %s HTTP/1.1\r\nHost: test\r\n\r\n",
			target) > 0);

	reset_stub_state();
	S.dialaddr_parse_ok = false;
	S.dialreq_new_ok = true;
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.ruleset_resolve_ok = true;
	S.ruleset_state_nonnull = true;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "400"));
	/* The raw request-target is what the address parser judged */
	T_EXPECT_EQ(S.dialaddr_parse_calls, 1);
	T_EXPECT_STREQ(S.parsed_target, target);
	/* And the ruleset was never handed it */
	T_EXPECT_EQ(S.ruleset_resolve_calls, 0);

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* Regression: RFC 9110 §9.3.6 admits only the authority-form request-target for
 * CONNECT, and the no-ruleset path has always answered 400 for anything else.
 * The ruleset path instead handed ctx->conn.msg.req.url straight to
 * ruleset_resolve(), so configuring a ruleset silently weakened the front end's
 * input validation: a portless, origin-form, absolute-form, empty-host or
 * over-long target reached the ruleset as policy input in a shape the API says
 * cannot occur. Every such target must now be refused before the ruleset runs,
 * with the same 400 the no-ruleset path gives. */
T_DECLARE_CASE(ruleset_malformed_connect_target_returns_400)
{
	/* Past DIALADDR_STRLEN, which the address parser bounds */
	char overlong[300 + sizeof(":80")];
	memset(overlong, 'x', 300);
	(void)memcpy(overlong + 300, ":80", sizeof(":80"));

	static const char *const bad[] = {
		"example.com", /* No port */
		"/path", /* Origin-form */
		"http://example.com/", /* Absolute-form */
		"*", /* Asterisk-form */
		"a:b:c", /* Unbracketed multi-colon */
		"[foo]:80", /* Bracketed non-literal */
		":80", /* Empty host */
		"example.com:99999", /* Port out of range */
	};
	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		T_CALL_SUBCASE(expect_target_refused_before_ruleset, bad[i]);
	}
	T_CALL_SUBCASE(expect_target_refused_before_ruleset, overlong);
}

/* Regression: the ruleset must see the parsed address rendered by
 * dialaddr_format() -- the canonical "host:port" src/socks.c hands over -- not
 * the client's raw request-target bytes. The parse stub maps every target onto
 * one fixed address, so the rendering is what tells the two apart. */
T_DECLARE_CASE(ruleset_receives_the_parsed_authority)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	const char req[] =
		"CONNECT www.example.org:8443 HTTP/1.1\r\nHost: test\r\n"
		"\r\n";

	reset_stub_state();
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.ruleset_resolve_ok = true;
	S.ruleset_state_nonnull = true;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop);

	T_EXPECT_EQ(S.dialaddr_parse_calls, 1);
	T_EXPECT_STREQ(S.parsed_target, "www.example.org:8443");
	T_EXPECT_EQ(S.ruleset_resolve_calls, 1);
	T_EXPECT_STREQ(S.captured_request, "example:80");

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* The no-ruleset path's OOM arm: dialreq_new() failing is a server error
 * (500), distinct from the unparsable-target 400 above. */
T_DECLARE_CASE(connect_dialreq_oom_returns_500)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "\r\n";

	reset_stub_state();
	S.dialreq_new_ok = false; /* The allocation, not the target, fails */

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "500"));

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(valid_connect_dialer_error_returns_502)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\n"
			   "Host: ignored\r\n"
			   "\r\n";

	reset_stub_state();
	S.dialreq_new_ok = true;
	S.dialer_result_fd = -1;
	S.dialer_err = DIALER_ERR_CONNECT;
	S.dialer_syserr = ECONNREFUSED;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "502"));

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(valid_connect_established_with_hijack)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int upstream_fd = -1;
	int dialed_fd = -1;
	unsigned char rsp[1024];
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\n"
			   "Host: ignored\r\n"
			   "\r\n";

	reset_stub_state();
	S.dialreq_new_ok = true;
	make_fd_pair(&dialed_fd, &upstream_fd);
	fixture->upstream_fd = upstream_fd;
	S.dialer_result_fd = dialed_fd;
	S.dialer_err = DIALER_OK;
	S.dialer_syserr = 0;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop);

	{
		const ssize_t n =
			recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 30);
		T_EXPECT(n >= 30);
		T_EXPECT(
			memmem(rsp, (size_t)n, "200 Connection established",
			       26) != NULL);
		(void)shutdown(peer_fd, SHUT_WR);
	}

	fixture_close_fd(&fixture->peer_fd);
	fixture_close_fd(&fixture->upstream_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(connect_hijack_finalize_does_not_touch_overwritten_dialreq)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int upstream_fd = -1;
	int dialed_fd = -1;
	unsigned char rsp[1024];
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\n"
			   "Host: ignored\r\n"
			   "\r\n";

	reset_stub_state();
	S.dialreq_new_ok = true;
	make_fd_pair(&dialed_fd, &upstream_fd);
	fixture->upstream_fd = upstream_fd;
	S.dialer_result_fd = dialed_fd;
	S.dialer_err = DIALER_OK;
	S.dialer_syserr = 0;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop);

	{
		const ssize_t n =
			recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 30);
		T_EXPECT(n >= 30);
		T_EXPECT(
			memmem(rsp, (size_t)n, "200 Connection established",
			       26) != NULL);
		(void)shutdown(peer_fd, SHUT_WR);
	}
	T_EXPECT_EQ(S.dialreq_free_calls, 1);
	T_EXPECT_EQ(S.dialreq_invalid_free_calls, 0);

	fixture_close_fd(&fixture->peer_fd);
	fixture_close_fd(&fixture->upstream_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(connect_with_transfer_encoding_chunked_is_accepted)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "Connection: close\r\n"
			   "Keep-Alive: timeout=1\r\n"
			   "Transfer-Encoding: chunked\r\n"
			   "Authorization: Basic dXNlcjpwYXNz\r\n"
			   "\r\n";

	reset_stub_state();
	S.dialreq_new_ok = true;
	S.dialer_result_fd = -1;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "502"));

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* A CONNECT tunnel ignores request headers the proxy does not consume; an
 * Authorization header (even a malformed one) must not fail the request. */
T_DECLARE_CASE(connect_ignores_malformed_authorization)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int upstream_fd = -1;
	int dialed_fd = -1;
	unsigned char rsp[1024];
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "Authorization: BasicOnly\r\n"
			   "\r\n";

	reset_stub_state();
	S.dialreq_new_ok = true;
	make_fd_pair(&dialed_fd, &upstream_fd);
	fixture->upstream_fd = upstream_fd;
	S.dialer_result_fd = dialed_fd;
	S.dialer_err = DIALER_OK;
	S.dialer_syserr = 0;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop);

	{
		const ssize_t n =
			recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 30);
		T_EXPECT(n >= 30);
		T_EXPECT(
			memmem(rsp, (size_t)n, "200 Connection established",
			       26) != NULL);
		(void)shutdown(peer_fd, SHUT_WR);
	}

	fixture_close_fd(&fixture->peer_fd);
	fixture_close_fd(&fixture->upstream_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(ruleset_auth_required_without_basic_credentials_returns_407)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "Proxy-Authorization: Bearer token\r\n"
			   "\r\n";

	reset_stub_state();
	test_conf.auth_required = true;
	G.ruleset = (struct ruleset *)&ruleset_stub;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "407"));

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(ruleset_auth_required_with_invalid_basic_returns_407)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "Proxy-Authorization: Basic dXNlcm9ubHk=\r\n"
			   "\r\n";

	reset_stub_state();
	test_conf.auth_required = true;
	G.ruleset = (struct ruleset *)&ruleset_stub;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "407"));

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* auth_required with valid Basic credentials: the decoded username/password
 * must reach the ruleset verbatim (exercises parse_proxy_auth's decode/split). */
T_DECLARE_CASE(ruleset_auth_required_valid_basic_decodes_credentials)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	/* "user:pass" base64-encoded */
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
			   "\r\n";

	reset_stub_state();
	test_conf.auth_required = true;
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.ruleset_resolve_ok = true;
	S.ruleset_state_nonnull = true;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop);

	T_EXPECT(S.captured_creds);
	T_EXPECT_EQ(S.captured_username_len, sizeof("user") - 1);
	T_EXPECT_STREQ(S.captured_username, "user");
	T_EXPECT_EQ(S.captured_password_len, sizeof("pass") - 1);
	T_EXPECT_STREQ(S.captured_password, "pass");

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* The credentials are split at the first colon and measured from the decoded
 * length, so a colon inside the password and an empty password both reach the
 * ruleset with the right byte counts. */
T_DECLARE_CASE(ruleset_auth_basic_credential_lengths_reach_ruleset)
{
	static const struct {
		const char *credentials;
		const char *username;
		const char *password;
	} cases[] = {
		/* base64 of "user:pa:ss" and "user:" */
		{ "dXNlcjpwYTpzcw==", "user", "pa:ss" },
		{ "dXNlcjo=", "user", "" },
	};
	for (size_t k = 0; k < ARRAY_SIZE(cases); ++k) {
		struct ev_loop *loop = NULL;
		struct proxy_fixture *fixture = fixture_new(_t_);
		int peer_fd = -1;
		int_fast32_t ruleset_stub = 0;
		char req[128];
		(void)snprintf(
			req, sizeof(req),
			"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			"Proxy-Authorization: Basic %s\r\n"
			"\r\n",
			cases[k].credentials);

		reset_stub_state();
		test_conf.auth_required = true;
		G.ruleset = (struct ruleset *)&ruleset_stub;
		S.ruleset_resolve_ok = true;
		S.ruleset_state_nonnull = true;

		init_server(fixture, &loop);
		serve_payload(loop, fixture, req, &peer_fd);
		drive_loop(loop);

		T_EXPECT(S.captured_creds);
		T_EXPECT_EQ(S.captured_username_len, strlen(cases[k].username));
		T_EXPECT_STREQ(S.captured_username, cases[k].username);
		T_EXPECT_EQ(S.captured_password_len, strlen(cases[k].password));
		T_EXPECT_STREQ(S.captured_password, cases[k].password);

		fixture_close_fd(&fixture->peer_fd);
		fixture_destroy(fixture);
	}
}

/* Regression: RFC 9110 §11.1 makes the authentication scheme token
 * case-insensitive. Lower- and mixed-case "Basic" must be accepted like the
 * canonical spelling, so the decoded credentials still reach the ruleset.
 * Pre-fix the case-sensitive scheme match dropped them and, with auth_required,
 * the request was answered 407. */
T_DECLARE_CASE(ruleset_auth_scheme_is_case_insensitive)
{
	/* "user:pass" base64-encoded, varying only the scheme token case */
	static const char *const schemes[] = { "basic", "BASIC", "bAsIc" };
	for (size_t k = 0; k < ARRAY_SIZE(schemes); ++k) {
		struct ev_loop *loop = NULL;
		struct proxy_fixture *fixture = fixture_new(_t_);
		int peer_fd = -1;
		int_fast32_t ruleset_stub = 0;
		char req[128];
		(void)snprintf(
			req, sizeof(req),
			"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			"Proxy-Authorization: %s dXNlcjpwYXNz\r\n"
			"\r\n",
			schemes[k]);

		reset_stub_state();
		test_conf.auth_required = true;
		G.ruleset = (struct ruleset *)&ruleset_stub;
		S.ruleset_resolve_ok = true;
		S.ruleset_state_nonnull = true;

		init_server(fixture, &loop);
		serve_payload(loop, fixture, req, &peer_fd);
		drive_loop(loop);

		T_EXPECT(S.captured_creds);
		T_EXPECT_STREQ(S.captured_username, "user");
		T_EXPECT_STREQ(S.captured_password, "pass");

		fixture_close_fd(&fixture->peer_fd);
		fixture_destroy(fixture);
	}
}

/* Regression: RFC 9110 §11.4 spells credentials as
 * `auth-scheme [ 1*SP ( token68 / #auth-param ) ]`, so a run of SP between the
 * scheme and the credentials is conforming. Pre-fix only the first SP was
 * consumed, the rest stayed in the base64 input, the decode failed, and with
 * auth_required the conforming client was answered 407. */
T_DECLARE_CASE(ruleset_auth_accepts_extra_space_before_credentials)
{
	/* "user:pass" base64-encoded, varying only the scheme separator */
	static const char *const seps[] = { " ", "  ", "     " };
	for (size_t k = 0; k < ARRAY_SIZE(seps); ++k) {
		struct ev_loop *loop = NULL;
		struct proxy_fixture *fixture = fixture_new(_t_);
		int peer_fd = -1;
		int_fast32_t ruleset_stub = 0;
		char req[128];
		(void)snprintf(
			req, sizeof(req),
			"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			"Proxy-Authorization: Basic%sdXNlcjpwYXNz\r\n"
			"\r\n",
			seps[k]);

		reset_stub_state();
		test_conf.auth_required = true;
		G.ruleset = (struct ruleset *)&ruleset_stub;
		S.ruleset_resolve_ok = true;
		S.ruleset_state_nonnull = true;

		init_server(fixture, &loop);
		serve_payload(loop, fixture, req, &peer_fd);
		drive_loop(loop);

		T_EXPECT(S.captured_creds);
		T_EXPECT_STREQ(S.captured_username, "user");
		T_EXPECT_STREQ(S.captured_password, "pass");

		fixture_close_fd(&fixture->peer_fd);
		fixture_destroy(fixture);
	}
}

/* Regression: RFC 7617 §2 forbids control characters in the user-id and the
 * password, so credentials carrying a null byte are malformed. Pre-fix
 * "us:pass\0y" reached the ruleset as ("us", "pass"), aliasing onto the shorter
 * identity; a null byte anywhere in the decoded credentials must leave them
 * unset instead, i.e. 407 under auth_required. */
T_DECLARE_CASE(ruleset_auth_rejects_basic_credentials_with_nul)
{
	/* base64 of "us\0er:pass", "us:pass\0y", "us\0er:pass\0y", "us\0:pass\0" */
	static const char *const credentials[] = {
		"dXMAZXI6cGFzcw==",
		"dXM6cGFzcwB5",
		"dXMAZXI6cGFzcwB5",
		"dXMAOnBhc3MA",
	};
	for (size_t k = 0; k < ARRAY_SIZE(credentials); ++k) {
		struct ev_loop *loop = NULL;
		struct proxy_fixture *fixture = fixture_new(_t_);
		int peer_fd = -1;
		int_fast32_t ruleset_stub = 0;
		char req[128];
		(void)snprintf(
			req, sizeof(req),
			"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			"Proxy-Authorization: Basic %s\r\n"
			"\r\n",
			credentials[k]);

		reset_stub_state();
		test_conf.auth_required = true;
		G.ruleset = (struct ruleset *)&ruleset_stub;
		S.ruleset_resolve_ok = true;
		S.ruleset_state_nonnull = true;

		init_server(fixture, &loop);
		serve_payload(loop, fixture, req, &peer_fd);
		drive_loop(loop);

		/* The truncated prefix never reached the ruleset */
		T_EXPECT(!S.captured_creds);
		T_EXPECT(assert_response_status(loop, peer_fd, "407"));

		fixture_close_fd(&fixture->peer_fd);
		fixture_destroy(fixture);
	}
}

/* Only the null byte is unrepresentable: the decoded credentials otherwise
 * reach the ruleset verbatim, bytes outside ASCII included. */
T_DECLARE_CASE(ruleset_auth_basic_high_byte_credentials_reach_ruleset)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	/* "hi\xff:pw\xfe" base64-encoded */
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "Proxy-Authorization: Basic aGn/OnB3/g==\r\n"
			   "\r\n";

	reset_stub_state();
	test_conf.auth_required = true;
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.ruleset_resolve_ok = true;
	S.ruleset_state_nonnull = true;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop);

	T_EXPECT(S.captured_creds);
	T_EXPECT_EQ(S.captured_username_len, sizeof("hi\xff") - 1);
	T_EXPECT_STREQ(S.captured_username, "hi\xff");
	T_EXPECT_EQ(S.captured_password_len, sizeof("pw\xfe") - 1);
	T_EXPECT_STREQ(S.captured_password, "pw\xfe");

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(ruleset_resolve_failure_returns_500)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
			   "\r\n";

	reset_stub_state();
	test_conf.auth_required = true;
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.ruleset_resolve_ok = false;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "500"));
	T_EXPECT_EQ(fixture->server.stats.num_reject_ruleset, 1);
	T_EXPECT_EQ(fixture->server.stats.num_reject_timeout, 0);
	T_EXPECT_EQ(fixture->server.stats.num_halfopen, 0);

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* Emulate ruleset_state_gc(): a published state the consumer never canceled
 * stays reachable only from the Lua heap, and the next collection completes it
 * through the callback -- which is the consumer's context, freed or not. */
static void emulate_ruleset_state_gc(struct ev_loop *loop)
{
	if (!S.ruleset_state_live) {
		return;
	}
	S.ruleset_state_live = false;
	struct ruleset_callback *restrict cb = S.ruleset_cb_ptr;
	cb->request.req = NULL;
	if (S.ruleset_state_slot != NULL) {
		*S.ruleset_state_slot = NULL;
	}
	ev_feed_event(loop, &cb->w_finish, EV_CUSTOM);
}

/* Regression: ruleset_resolve() publishes its state before its last fallible
 * startup steps, so a false return can still leave a live state whose callback
 * targets this ctx. Answering 500 moves the ctx to STATE_RESPONSE, where a
 * teardown keyed on the STATE_PROCESS arm never cancels it, and the next Lua
 * collection completes the orphan into the freed ctx. */
T_DECLARE_CASE(ruleset_resolve_failure_cancels_published_state)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "\r\n";

	reset_stub_state();
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.ruleset_resolve_ok = false;
	/* The failed start published its state anyway */
	S.ruleset_state_nonnull = true;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "500"));
	/* The ctx is gone with the response, so collecting the state now must
	 * be a no-op rather than a write through the callback into freed
	 * memory -- which a sanitizer build reports here */
	emulate_ruleset_state_gc(loop);
	drive_loop(loop);
	/* Only a cancel before the ctx was released can have made it one */
	T_EXPECT_EQ(S.ruleset_cancel_calls, 1);
	T_EXPECT_EQ(fixture->server.stats.num_reject_ruleset, 1);
	T_EXPECT_EQ(fixture->server.stats.num_reject_timeout, 0);
	T_EXPECT_EQ(fixture->server.stats.num_halfopen, 0);

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(ruleset_finish_without_req_returns_403)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "\r\n";

	reset_stub_state();
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.ruleset_resolve_ok = true;
	S.ruleset_reply_with_req = false;
	S.ruleset_finish_now = true;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "403"));

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(ruleset_finish_with_req_and_dialer_error_returns_502)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "\r\n";

	reset_stub_state();
	S.dialreq_new_ok = true;
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.ruleset_resolve_ok = true;
	S.ruleset_reply_with_req = true;
	S.ruleset_finish_now = true;
	S.dialer_result_fd = -1;
	S.dialer_err = DIALER_ERR_CONNECT;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	T_EXPECT(assert_response_status(loop, peer_fd, "502"));

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* await.forward()'s commit hook: instead of resolving a dial request, the
 * ruleset hands back an already-connected descriptor, and the tunnel opens
 * straight from STATE_PROCESS -- a state no other path commits from. */
T_DECLARE_CASE(ruleset_forward_commit_establishes_tunnel)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	struct server_success_wait_ctx wait_ctx = { 0 };
	int peer_fd = -1;
	int upstream_fd = -1;
	int dialed_fd = -1;
	int_fast32_t ruleset_stub = 0;
	unsigned char rsp[1024];
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "\r\n";

	reset_stub_state();
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.ruleset_resolve_ok = true;
	S.ruleset_finish_now = false;
	S.ruleset_state_nonnull = true;
	make_fd_pair(&dialed_fd, &upstream_fd);
	fixture->upstream_fd = upstream_fd;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop); /* -> STATE_PROCESS, the request still pending */
	T_CHECK(S.ruleset_cb_ptr != NULL);
	T_CHECK(S.ruleset_cb_ptr->forward != NULL);

	/* Emulate await.forward() committing a connected upstream */
	S.ruleset_cb_ptr->forward(loop, S.ruleset_cb_ptr, dialed_fd);

	wait_ctx.s = s;
	wait_ctx.expected = 1;
	T_EXPECT(test_wait_until(
		loop, server_success_reached, &wait_ctx, TEST_WAIT_RECV_SEC));

	{
		const ssize_t n =
			recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 30);
		T_EXPECT(n >= 30);
		T_EXPECT(
			memmem(rsp, (size_t)n, "200 Connection established",
			       26) != NULL);
		(void)shutdown(peer_fd, SHUT_WR);
	}
	T_EXPECT_EQ((uintmax_t)s->stats.num_success, (uintmax_t)1);
	T_EXPECT_EQ((uintmax_t)s->stats.num_halfopen, (uintmax_t)0);
	T_EXPECT_EQ(S.ruleset_cancel_calls, 0);

	fixture_close_fd(&fixture->peer_fd);
	fixture_close_fd(&fixture->upstream_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(timeout_in_process_state_cancels_ruleset)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "\r\n";

	reset_stub_state();
	test_conf.timeout = 10.0;
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.ruleset_resolve_ok = true;
	S.ruleset_reply_with_req = true;
	S.ruleset_finish_now = false;
	S.ruleset_state_nonnull = true;

	/* Engage the virtual clock before the loop exists, so w_timeout is armed
	 * on virtual time and no amount of real setup time can cross it */
	vclock_freeze_now();
	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	/* Drive to the process state (ruleset pending, w_timeout armed), then
	 * cross the deadline on the virtual clock and fire it -- no real wait */
	drive_loop(loop);
	vclock_advance(test_conf.timeout + 1.0);
	drive_loop(loop);
	/* The 504 reply is queued on w_send; restore real time so it flushes */
	vclock_stop();

	T_EXPECT(S.ruleset_cancel_calls > 0);
	T_EXPECT_EQ((uintmax_t)s->stats.num_reject_timeout, (uintmax_t)1);
	/* The request parsed, so a stalled route answers 504 like a stalled
	 * dial rather than closing with no status */
	{
		unsigned char b[1024];
		const ssize_t n =
			recv_at_least(loop, peer_fd, b, sizeof(b), 17);
		T_EXPECT(n >= 17);
		T_EXPECT(has_http_status(b, (size_t)n, "504"));
	}
	T_EXPECT_EQ((uintmax_t)s->stats.num_halfopen, (uintmax_t)0);

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}
T_DECLARE_CASE(ruleset_removed_before_processing)
{
	for (int auth = 0; auth < 2; auth++) {
		reset_stub_state();
		S.dialreq_new_ok = true;
		G.ruleset = (struct ruleset *)&test_conf;
		struct ev_loop *loop = NULL;
		struct proxy_fixture *fixture = fixture_new(_t_);
		struct server *s = &fixture->server;
		int peer_fd = -1;
		init_server(fixture, &loop);
		serve_payload(
			loop, fixture,
			"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			"Proxy-Authorization: Basic dTpw\r\n\r\n",
			&peer_fd);
		ev_run(loop, EVRUN_NOWAIT);
		T_CHECK(s->stats.num_request == 1);
		T_CHECK(S.ruleset_resolve_calls == 0);
		s->ruleset = NULL;
		test_conf.auth_required = auth != 0;
		unsigned char rsp[2048];
		const ssize_t n =
			recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 17);
		T_EXPECT(n >= 17);
		T_EXPECT(has_http_status(rsp, (size_t)n, auth ? "407" : "502"));
		T_EXPECT_EQ(S.ruleset_resolve_calls, 0);
		T_EXPECT_EQ(S.dialer_do_calls, auth ? 0 : 1);
		fixture_close_fd(&fixture->peer_fd);
		fixture_destroy(fixture);
	}
	G.ruleset = NULL;
}

/* The deadline can also cross before the idle watcher that starts the ruleset
 * has run (idle watchers starve while other events are pending). The 504 moves
 * the context out of STATE_PROCESS, so the pending start must be withdrawn too,
 * or it later routes a request the client was already answered for. */
T_DECLARE_CASE(timeout_before_ruleset_start_answers_504)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "\r\n";

	reset_stub_state();
	test_conf.timeout = 10.0;
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.ruleset_resolve_ok = true;
	S.ruleset_finish_now = false;

	vclock_freeze_now();
	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	/* Single iterations: the one that parses the request starts the idle
	 * watcher, which libev queues no earlier than the next iteration */
	for (unsigned int step = 0;
	     s->stats.num_request == 0 && step < TEST_MAX_STEPS; step++) {
		ev_run(loop, EVRUN_NOWAIT);
	}
	T_CHECK(s->stats.num_request != 0);
	T_CHECK(S.ruleset_resolve_calls == 0);
	/* The expired timer is pending in this iteration, so the idle watcher
	 * is not queued alongside it */
	vclock_advance(test_conf.timeout + 1.0);
	ev_run(loop, EVRUN_NOWAIT);
	vclock_stop();

	{
		unsigned char b[1024];
		const ssize_t n =
			recv_at_least(loop, peer_fd, b, sizeof(b), 17);
		T_EXPECT(n >= 17);
		T_EXPECT(has_http_status(b, (size_t)n, "504"));
	}
	/* The ruleset was never started for the answered request */
	T_EXPECT_EQ(S.ruleset_resolve_calls, 0);
	T_EXPECT_EQ((uintmax_t)s->stats.num_reject_timeout, (uintmax_t)1);
	T_EXPECT_EQ((uintmax_t)s->stats.num_halfopen, (uintmax_t)0);

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* Emulate ruleset state_complete() from an ev_check: hand the request over,
 * detach the caller's ruleset_state, and queue the completion event.
 *
 * The timing is the point. libev flushes events fed before ev_run() ahead of
 * that sweep's timers, so feeding w_finish from the case body would dispatch it
 * before the deadline expires -- the opposite of the window under test. A check
 * watcher is queued after the timers are, so running it at EV_MAXPRI (and
 * w_finish at EV_MINPRI) leaves w_finish pending exactly while the timeout
 * callback tears the ctx down, which is what a ruleset worker completing a
 * request just as its deadline expires produces in production. */
static void
complete_ruleset_cb(struct ev_loop *loop, ev_check *watcher, const int revents)
{
	(void)revents;
	ev_check_stop(loop, watcher);
	*S.ruleset_state_slot = NULL;
	S.ruleset_cb_ptr->request.req = dialreq_new(NULL, 0);
	T_CHECK(S.ruleset_cb_ptr->request.req != NULL);
	ev_set_priority(&S.ruleset_cb_ptr->w_finish, EV_MINPRI);
	ev_feed_event(loop, &S.ruleset_cb_ptr->w_finish, EV_CUSTOM);
}

/* Regression: ruleset_cancel() reaches an operation only while it is still
 * pending. Once the request completes, state_complete() has already detached
 * the caller's ruleset_state and fed w_finish, which stays queued with the
 * delivered dialreq. If the ctx is torn down in that window, http_ctx_stop must
 * also ruleset_request_cancel(), or the pending event later fires ruleset_cb()
 * on the freed ctx and the delivered request leaks. */
T_DECLARE_CASE(process_teardown_cancels_completed_ruleset_request)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	int peer_fd = -1;
	int_fast32_t ruleset_stub = 0;
	ev_check w_complete;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "\r\n";

	reset_stub_state();
	test_conf.timeout = 10.0;
	G.ruleset = (struct ruleset *)&ruleset_stub;
	S.dialreq_new_ok = true;
	S.ruleset_resolve_ok = true;
	S.ruleset_reply_with_req = false; /* Delivered by complete_ruleset_cb */
	S.ruleset_finish_now = false;
	S.ruleset_state_nonnull = true;

	vclock_freeze_now();
	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop); /* -> STATE_PROCESS, the request still pending */
	T_CHECK(S.ruleset_cb_ptr != NULL);
	T_CHECK(S.ruleset_state_slot != NULL);

	/* Complete the request and cross the deadline in the same sweep */
	ev_check_init(&w_complete, complete_ruleset_cb);
	ev_set_priority(&w_complete, EV_MAXPRI);
	ev_check_start(loop, &w_complete);
	vclock_advance(test_conf.timeout + 1.0);
	drive_loop(loop);

	/* The state was already detached, so the teardown could not have gone
	 * through ruleset_cancel... */
	T_EXPECT_EQ(S.ruleset_cancel_calls, 0);
	/* ...the completion never dispatched into the torn-down ctx, so no dial
	 * was ever started from it... */
	T_EXPECT_EQ(S.dialer_do_calls, 0);
	/* ...yet the delivered request was released rather than leaked, which
	 * only ruleset_request_cancel() does */
	T_EXPECT_EQ(S.dialreq_free_calls, 1);
	T_EXPECT_EQ(S.dialreq_invalid_free_calls, 0);

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
	vclock_stop();
}

T_DECLARE_CASE(timeout_in_connect_state_cancels_dialer)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "\r\n";

	reset_stub_state();
	test_conf.timeout = 10.0;
	S.dialreq_new_ok = true;
	S.dialer_invoke_now = false;

	/* Engage the virtual clock before the loop exists, so w_timeout is armed
	 * on virtual time and no amount of real setup time can cross it */
	vclock_freeze_now();
	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);

	/* Drive to the connect state (dialer pending, w_timeout armed), then
	 * cross the deadline on the virtual clock and fire it -- no real wait */
	drive_loop(loop);
	vclock_advance(test_conf.timeout + 1.0);
	drive_loop(loop);
	/* Restore the real clock after driving the deadline and its response. */
	vclock_stop();

	T_EXPECT(S.dialer_cancel_calls > 0);
	T_EXPECT_EQ((uintmax_t)s->stats.num_reject_timeout, (uintmax_t)1);
	/* The dial deadline answers 504 rather than closing with no status */
	{
		unsigned char b[1024];
		const ssize_t n =
			recv_at_least(loop, peer_fd, b, sizeof(b), 17);
		T_EXPECT(n >= 17);
		T_EXPECT(has_http_status(b, (size_t)n, "504"));
	}

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* Regression: the connect deadline is a one-shot timer, so libev has already
 * stopped it when timeout_cb() queues the 504. That response is written
 * asynchronously, so unless the deadline is rearmed the context is left with
 * none: a client that never reads holds the accepted descriptor and its
 * num_halfopen slot forever, and num_halfopen gates every new accept. */
static void timeout_response_is_deadline_bounded(
	struct testing_ctx *restrict _t_, const bool routing)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	int srv_fd = -1;
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "\r\n";

	reset_stub_state();
	test_conf.timeout = 10.0;
	S.dialreq_new_ok = true;
	S.dialer_invoke_now = false; /* The dial never completes */
	if (routing) {
		G.ruleset = (struct ruleset *)fixture;
		S.ruleset_resolve_ok = true;
		S.ruleset_state_nonnull = true;
	}

	/* Engage the virtual clock before the loop exists, so w_timeout is armed
	 * on virtual time and no amount of real setup time can cross it */
	vclock_freeze_now();
	init_server(fixture, &loop);
	serve_payload_wedged(loop, fixture, req, &peer_fd, &srv_fd);
	/* The proxy can queue the error page but never drain it */
	T_CHECK(wedge_send_buffer(srv_fd) > 0);

	drive_loop(loop); /* Routing or dialing is pending, w_timeout armed */
	T_EXPECT_EQ((uintmax_t)s->stats.num_halfopen, (uintmax_t)1);

	vclock_advance(test_conf.timeout + 1.0);
	drive_loop(loop); /* The dial deadline: 504 queued, unsendable */
	if (routing) {
		T_EXPECT_EQ(S.ruleset_cancel_calls, 1);
		T_EXPECT_EQ(S.dialer_cancel_calls, 0);
	} else {
		T_EXPECT_EQ(S.dialer_cancel_calls, 1);
	}
	T_EXPECT_EQ(s->stats.num_reject_timeout, 1);
	T_EXPECT_EQ((uintmax_t)s->stats.num_halfopen, (uintmax_t)1);

	/* The response phase must carry a deadline of its own; crossing it
	 * releases the context instead of pinning the descriptor and the slot */
	vclock_advance(test_conf.timeout + 1.0);
	drive_loop(loop);
	T_EXPECT_EQ((uintmax_t)s->stats.num_halfopen, (uintmax_t)0);
	T_EXPECT_EQ(s->stats.num_reject_timeout, 1);
	T_EXPECT_EQ(s->stats.num_reject_ruleset, 0);

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
	vclock_stop();
}

T_DECLARE_CASE(connect_timeout_response_is_deadline_bounded)
{
	timeout_response_is_deadline_bounded(_t_, false);
}

T_DECLARE_CASE(process_timeout_response_is_deadline_bounded)
{
	timeout_response_is_deadline_bounded(_t_, true);
}

/*
 * Regression: a client that doesn't wait for the "200 Connection
 * established" reply before sending payload (e.g. TCP fast open) has its
 * CONNECT request and payload delivered in a single recv(). Any bytes past
 * the request/headers must be replayed to the upstream once the tunnel opens,
 * not silently dropped.
 */
T_DECLARE_CASE(connect_pipelined_bytes_forwarded_to_upstream)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	struct server_success_wait_ctx wait_ctx = { 0 };
	int peer_fd = -1;
	int upstream_fd = -1;
	int dialed_fd = -1;
	static const char payload[] = "hello upstream";
	const char req[] =
		"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n\r\n"
		"hello upstream";

	reset_stub_state();
	S.dialreq_new_ok = true;
	make_fd_pair(&dialed_fd, &upstream_fd);
	fixture->upstream_fd = upstream_fd;
	S.dialer_result_fd = dialed_fd;
	S.dialer_err = DIALER_OK;
	S.dialer_syserr = 0;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);
	wait_ctx.s = s;
	wait_ctx.expected = 1;
	T_EXPECT(test_wait_until(
		loop, server_success_reached, &wait_ctx, TEST_WAIT_RECV_SEC));

	T_EXPECT(s->stats.num_success == 1);
	{
		unsigned char got[sizeof(payload) - 1] = { 0 };
		const ssize_t n = recv_at_least(
			loop, upstream_fd, got, sizeof(got), sizeof(got));
		T_EXPECT_EQ(n, (ssize_t)sizeof(got));
		T_EXPECT(memcmp(got, payload, sizeof(got)) == 0);
	}
	/* The replayed bytes bypass the relay, so only the readahead call site
	 * can count them; uncounted, they would be missing from the uplink */
	T_EXPECT((uintmax_t)s->byt_up >= (uintmax_t)(sizeof(payload) - 1));

	fixture_close_fd(&fixture->peer_fd);
	fixture_close_fd(&fixture->upstream_fd);
	fixture_destroy(fixture);
}

/* A successful CONNECT tunnel must count exactly one success (dialer_cb must
 * not double-increment before mark_ready). */
T_DECLARE_CASE(connect_success_counted_once)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	struct server_success_wait_ctx wait_ctx = { 0 };
	int peer_fd = -1;
	int upstream_fd = -1;
	int dialed_fd = -1;
	const char req[] =
		"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n\r\n";

	reset_stub_state();
	S.dialreq_new_ok = true;
	make_fd_pair(&dialed_fd, &upstream_fd);
	fixture->upstream_fd = upstream_fd;
	S.dialer_result_fd = dialed_fd;
	S.dialer_err = DIALER_OK;
	S.dialer_syserr = 0;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);
	wait_ctx.s = s;
	wait_ctx.expected = 1;
	T_EXPECT(test_wait_until(
		loop, server_success_reached, &wait_ctx, TEST_WAIT_RECV_SEC));

	T_EXPECT(s->stats.num_success == 1);

	fixture_close_fd(&fixture->peer_fd);
	fixture_close_fd(&fixture->upstream_fd);
	fixture_destroy(fixture);
}

/* http_ctx_start_transfer()'s failure arm: server_commit_session() has already
 * closed both descriptors and dropped the context, and num_halfopen was
 * decremented before the call, so every counter must land back at zero rather
 * than underflow. */
T_DECLARE_CASE(connect_commit_xfer_serve_failure_recovers)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	int upstream_fd = -1;
	int dialed_fd = -1;
	const char req[] =
		"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n\r\n";

	reset_stub_state();
	S.dialreq_new_ok = true;
	S.xfer_serve_fail = true;
	make_fd_pair(&dialed_fd, &upstream_fd);
	fixture->upstream_fd = upstream_fd;
	S.dialer_result_fd = dialed_fd;
	S.dialer_err = DIALER_OK;
	S.dialer_syserr = 0;

	init_server(fixture, &loop);
	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop);

	T_EXPECT_EQ(stub_xfer_count, 0);
	T_EXPECT_EQ((uintmax_t)s->stats.num_request, (uintmax_t)1);
	T_EXPECT_EQ((uintmax_t)s->stats.num_success, (uintmax_t)0);
	T_EXPECT_EQ((uintmax_t)s->stats.num_halfopen, (uintmax_t)0);
	T_EXPECT_EQ((uintmax_t)s->num_sessions, (uintmax_t)0);
	/* The dialreq was released exactly once, by the ordinary teardown */
	T_EXPECT_EQ(S.dialreq_free_calls, 1);
	T_EXPECT_EQ(S.dialreq_invalid_free_calls, 0);

	/* Both descriptors were closed by the recovery path */
	fixture_close_fd(&fixture->peer_fd);
	fixture_close_fd(&fixture->upstream_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(request_header_value_with_bare_cr_is_rejected)
{
	struct ev_loop *loop = ev_loop_new(0);
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	fixture->loop = loop;
	int peer_fd = -1;
	/* Bare CR in a field value is a CTL; RFC 9112 §2.2 SHOULD reject.
	 * The \r before "Injected" is not followed by \n so strstr("\r\n")
	 * finds the real CRLF later; value = "foo\rInjected: bar". */
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "X-Custom: foo\r"
			   "Injected: bar\r\n"
			   "\r\n";

	T_CHECK(loop != NULL);
	s->loop = loop;
	reset_stub_state();
	test_server_init(s);

	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop);

	{
		unsigned char rsp[1024];
		const ssize_t n =
			recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 17);
		T_EXPECT(n >= 17);
		T_EXPECT(has_http_status(rsp, (size_t)n, "400"));
		(void)shutdown(peer_fd, SHUT_WR);
	}

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(request_header_value_with_ctl_is_rejected)
{
	struct ev_loop *loop = ev_loop_new(0);
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	fixture->loop = loop;
	int peer_fd = -1;
	/* SOH (0x01) in value is a CTL; must be rejected */
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "X-Custom: foo\x01"
			   "bar\r\n"
			   "\r\n";

	T_CHECK(loop != NULL);
	s->loop = loop;
	reset_stub_state();
	test_server_init(s);

	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop);

	{
		unsigned char rsp[1024];
		const ssize_t n =
			recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 17);
		T_EXPECT(n >= 17);
		T_EXPECT(has_http_status(rsp, (size_t)n, "400"));
		(void)shutdown(peer_fd, SHUT_WR);
	}

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

T_DECLARE_CASE(request_header_name_with_invalid_token_is_rejected)
{
	struct ev_loop *loop = ev_loop_new(0);
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	fixture->loop = loop;
	int peer_fd = -1;
	/* Space in field name is not a tchar; RFC 7230 §3.2.6 requires rejection */
	const char req[] = "CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			   "X Invalid: foo\r\n"
			   "\r\n";

	T_CHECK(loop != NULL);
	s->loop = loop;
	reset_stub_state();
	test_server_init(s);

	serve_payload(loop, fixture, req, &peer_fd);
	drive_loop(loop);

	{
		unsigned char rsp[1024];
		const ssize_t n =
			recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 17);
		T_EXPECT(n >= 17);
		T_EXPECT(has_http_status(rsp, (size_t)n, "400"));
		(void)shutdown(peer_fd, SHUT_WR);
	}

	fixture_close_fd(&fixture->peer_fd);
	fixture_destroy(fixture);
}

/* RFC 9112 §2.3: the proxy speaks HTTP/1.x only. A request whose version is not
 * HTTP/1.x must be rejected with 400 rather than mis-parsed. */
T_DECLARE_CASE(request_unsupported_http_version_returns_400)
{
	static const char *const versions[] = {
		"HTTP/2.0", "HTTP/0.9",	 "HTTP/1",
		"HTTP/3",   "HTTPS/1.1", "ICE/1.0",
	};
	for (size_t i = 0; i < ARRAY_SIZE(versions); i++) {
		struct ev_loop *loop = NULL;
		struct proxy_fixture *fixture = fixture_new(_t_);
		int peer_fd = -1;
		char req[128];
		(void)snprintf(
			req, sizeof(req),
			"GET http://example.com/ %s\r\n"
			"Host: example.com\r\n\r\n",
			versions[i]);

		reset_stub_state();
		init_server(fixture, &loop);
		serve_payload(loop, fixture, req, &peer_fd);
		drive_loop(loop);

		unsigned char rsp[1024];
		const ssize_t n =
			recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 17);
		T_EXPECT(n >= 17);
		/* Version `%s' must be rejected */
		T_EXPECT(has_http_status(rsp, (size_t)n, "400"));
		(void)shutdown(peer_fd, SHUT_WR);

		fixture_close_fd(&fixture->peer_fd);
		fixture_destroy(fixture);
	}
}

/* transfer_serve() takes ownership of both descriptors and closes them; the
 * lowest free descriptor must therefore be back where it started once the case
 * has closed its own ends. */
static int probe_lowest_fd(void)
{
	const int fd = dup(STDIN_FILENO);
	if (fd >= 0) {
		(void)close(fd);
	}
	return fd;
}

T_DECLARE_CASE(connect_success_releases_descriptors)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	struct server_success_wait_ctx wait_ctx = { 0 };
	int peer_fd = -1;
	int upstream_fd = -1;
	int dialed_fd = -1;
	const char req[] =
		"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n\r\n";

	reset_stub_state();
	S.dialreq_new_ok = true;
	S.dialer_err = DIALER_OK;
	S.dialer_syserr = 0;

	init_server(fixture, &loop);
	const int before = probe_lowest_fd();
	T_CHECK(before >= 0);
	make_fd_pair(&dialed_fd, &upstream_fd);
	fixture->upstream_fd = upstream_fd;
	S.dialer_result_fd = dialed_fd;
	serve_payload(loop, fixture, req, &peer_fd);
	wait_ctx.s = s;
	wait_ctx.expected = 1;
	T_EXPECT(test_wait_until(
		loop, server_success_reached, &wait_ctx, TEST_WAIT_RECV_SEC));

	fixture_close_fd(&fixture->peer_fd);
	fixture_close_fd(&fixture->upstream_fd);
	/* The accepted end and the dialed socket belong to the transfer now */
	T_EXPECT_EQ(probe_lowest_fd(), before);

	fixture_destroy(fixture);
}

/* Log capture - the fd-correlation prefix has no output other than the log, so
 * the case reads back the lines production emitted. */
static struct {
	char buf[8192];
	size_t len;
} g_logcap;

static void logcap_write(void *ud, const unsigned char *buf, size_t len)
{
	(void)ud;
	const size_t space = sizeof(g_logcap.buf) - 1 - g_logcap.len;
	if (len > space) {
		len = space;
	}
	memcpy(g_logcap.buf + g_logcap.len, buf, len);
	g_logcap.len += len;
	g_logcap.buf[g_logcap.len] = '\0';
}

static void logcap_start(const int level)
{
	g_logcap.len = 0;
	g_logcap.buf[0] = '\0';
	slog_setoutput(SLOG_OUTPUT_WRITER, logcap_write, NULL);
	slog_setlevel(level);
}

/* Restore the default silence, so a case that longjmps out of an assertion
 * cannot leave the writer sink installed for the next one. */
static void logcap_stop(void)
{
	slog_setlevel(LOG_LEVEL_SILENCE);
	slog_setoutput(SLOG_OUTPUT_DISCARD);
}

/* Copy the whole captured line containing @p needle into @p out. A substring
 * search cannot tell "[fd:9] addr: closing" from "addr: closing"; the line
 * boundaries can. */
static bool logcap_line(
	const char *restrict needle, char *restrict out, const size_t maxlen)
{
	const char *const hit = strstr(g_logcap.buf, needle);
	if (hit == NULL) {
		return false;
	}
	const char *begin = hit;
	while (begin > g_logcap.buf && begin[-1] != '\n') {
		begin--;
	}
	const char *end = strchr(hit, '\n');
	if (end == NULL) {
		end = g_logcap.buf + g_logcap.len;
	}
	const size_t len = (size_t)(end - begin);
	if (len >= maxlen) {
		return false;
	}
	(void)memcpy(out, begin, len);
	out[len] = '\0';
	return true;
}

/* The handoff clears ctx->accepted_fd before logging, so the fd-correlation
 * prefix has to carry the descriptor explicitly rather than read it back. */
T_DECLARE_CASE(connect_transfer_start_log_reports_accepted_fd)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	struct server_success_wait_ctx wait_ctx = { 0 };
	int sv[2] = { -1, -1 };
	int upstream_fd = -1;
	int dialed_fd = -1;
	const char req[] =
		"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n\r\n";
	const struct sockaddr_in client_sa = { .sin_family = AF_INET };

	reset_stub_state();
	S.dialreq_new_ok = true;
	S.dialer_err = DIALER_OK;
	S.dialer_syserr = 0;
	make_fd_pair(&dialed_fd, &upstream_fd);
	fixture->upstream_fd = upstream_fd;
	S.dialer_result_fd = dialed_fd;

	init_server(fixture, &loop);
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	fixture->peer_fd = sv[1];
	T_CHECK(socket_set_cloexec(sv[0]) == 0);
	T_CHECK(socket_set_nonblock(sv[0]) == 0);
	T_CHECK(socket_set_cloexec(sv[1]) == 0);
	T_CHECK(socket_set_nonblock(sv[1]) == 0);
	const int accepted_fd = sv[0];
	S.ruleset_loop = loop;

	logcap_start(LOG_LEVEL_DEBUG);
	http_proxy_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&client_sa);
	T_CHECK(write_all(sv[1], req, strlen(req)) == 0);
	wait_ctx.s = s;
	wait_ctx.expected = 1;
	const bool committed = test_wait_until(
		loop, server_success_reached, &wait_ctx, TEST_WAIT_RECV_SEC);
	logcap_stop();
	T_EXPECT(committed);

	/* The stub client formats as 0.0.0.0:0, so the prefix is deterministic */
	char want[128];
	(void)snprintf(
		want, sizeof(want), "[fd:%d] 0.0.0.0:0: transfer start: [%d<->",
		accepted_fd, accepted_fd);
	T_EXPECT(strstr(g_logcap.buf, want) != NULL);
	(void)snprintf(
		want, sizeof(want), "[fd:%d] 0.0.0.0:0: ready, ", accepted_fd);
	T_EXPECT(strstr(g_logcap.buf, want) != NULL);
	T_EXPECT(strstr(g_logcap.buf, "[fd:-1]") == NULL);

	fixture_close_fd(&fixture->peer_fd);
	fixture_close_fd(&fixture->upstream_fd);
	fixture_destroy(fixture);
}

/* The context finalizes after the handoff moved its descriptor out, so the
 * closing line has none to name. It must print no fd field at all: [fd:-1]
 * names nothing, and the remembered number may already belong to another
 * connection. Lines emitted while the context still owns the descriptor keep
 * naming it. */
T_DECLARE_CASE(connect_close_log_omits_handed_off_fd)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	struct server_success_wait_ctx wait_ctx = { 0 };
	int sv[2] = { -1, -1 };
	int upstream_fd = -1;
	int dialed_fd = -1;
	char line[256];
	char want[128];
	const char req[] =
		"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n\r\n";
	const struct sockaddr_in client_sa = { .sin_family = AF_INET };

	reset_stub_state();
	S.dialreq_new_ok = true;
	S.dialer_err = DIALER_OK;
	S.dialer_syserr = 0;
	make_fd_pair(&dialed_fd, &upstream_fd);
	fixture->upstream_fd = upstream_fd;
	S.dialer_result_fd = dialed_fd;

	init_server(fixture, &loop);
	make_fd_pair(&sv[0], &sv[1]);
	fixture->peer_fd = sv[1];
	const int accepted_fd = sv[0];
	S.ruleset_loop = loop;

	logcap_start(LOG_LEVEL_VERBOSE);
	http_proxy_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&client_sa);
	T_CHECK(write_all(sv[1], req, strlen(req)) == 0);
	wait_ctx.s = s;
	wait_ctx.expected = 1;
	const bool committed = test_wait_until(
		loop, server_success_reached, &wait_ctx, TEST_WAIT_RECV_SEC);
	logcap_stop();
	T_EXPECT(committed);

	T_EXPECT(logcap_line("closing state=", line, sizeof(line)));
	T_EXPECT(strstr(line, "[fd:") == NULL);
	/* The same session named its descriptor while it still owned one */
	(void)snprintf(want, sizeof(want), "[fd:%d] ", accepted_fd);
	T_EXPECT(logcap_line("http: CONNECT", line, sizeof(line)));
	T_EXPECT(strstr(line, want) != NULL);

	fixture_close_fd(&fixture->peer_fd);
	fixture_close_fd(&fixture->upstream_fd);
	fixture_destroy(fixture);
}

/* The client resets before the queued response can be written: the send fails
 * and the context must be torn down from STATE_RESPONSE, releasing its
 * half-open slot and the accepted descriptor. */
T_DECLARE_CASE(response_send_failure_releases_context)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	const char req[] = "GET http://example.com/ HTTP/1.1\r\nHost: test\r\n"
			   "\r\n";

	reset_stub_state();

	init_server(fixture, &loop);
	const int before = probe_lowest_fd();
	T_CHECK(before >= 0);
	serve_payload(loop, fixture, req, &peer_fd);
	/* The request stays readable after the peer is gone, so the proxy parses
	 * it and queues a 501 that can no longer be delivered */
	fixture_close_fd(&fixture->peer_fd);
	logcap_start(LOG_LEVEL_WARNING);
	drive_loop(loop);
	logcap_stop();

	{
		char line[256];
		T_EXPECT(logcap_line("socket_send:", line, sizeof(line)));
	}
	T_EXPECT_EQ((uintmax_t)s->stats.num_request, (uintmax_t)1);
	T_EXPECT_EQ((uintmax_t)s->stats.num_halfopen, (uintmax_t)0);
	/* The accepted end was closed with the context */
	T_EXPECT_EQ(probe_lowest_fd(), before);

	fixture_destroy(fixture);
}

/* The upstream is gone before the pipelined client bytes can be replayed to it:
 * the replay fails after the CONNECT 200 went out and the dialreq was released,
 * but before the transfer starts, so the teardown runs from STATE_ESTABLISHED
 * and must release the half-open slot and both descriptors without freeing the
 * dialreq a second time. */
T_DECLARE_CASE(connect_pipelined_forward_failure_releases_context)
{
	struct ev_loop *loop = NULL;
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	int upstream_fd = -1;
	int dialed_fd = -1;
	unsigned char rsp[1024];
	const char req[] =
		"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n\r\n"
		"hello upstream";

	reset_stub_state();
	S.dialreq_new_ok = true;
	S.dialer_err = DIALER_OK;
	S.dialer_syserr = 0;

	init_server(fixture, &loop);
	const int before = probe_lowest_fd();
	T_CHECK(before >= 0);
	make_fd_pair(&dialed_fd, &upstream_fd);
	fixture->upstream_fd = upstream_fd;
	S.dialer_result_fd = dialed_fd;
	/* The replay to the dialed socket fails with EPIPE */
	fixture_close_fd(&fixture->upstream_fd);
	serve_payload(loop, fixture, req, &peer_fd);
	logcap_start(LOG_LEVEL_WARNING);
	const ssize_t n = recv_at_least(loop, peer_fd, rsp, sizeof(rsp), 30);
	logcap_stop();

	T_EXPECT(n >= 30);
	T_EXPECT(
		memmem(rsp, (size_t)n, "200 Connection established", 26) !=
		NULL);
	{
		char line[256];
		T_EXPECT(logcap_line(
			"failed to forward pipelined bytes", line,
			sizeof(line)));
	}
	/* No transfer was started from the failed replay */
	T_EXPECT_EQ(stub_xfer_count, 0);
	T_EXPECT_EQ((uintmax_t)s->stats.num_success, (uintmax_t)0);
	T_EXPECT_EQ((uintmax_t)s->stats.num_halfopen, (uintmax_t)0);
	/* Released once, before the replay; the teardown did not free it again */
	T_EXPECT_EQ(S.dialreq_free_calls, 1);
	T_EXPECT_EQ(S.dialreq_invalid_free_calls, 0);
	/* The accepted end reads EOF, and both proxy-side descriptors are gone */
	T_EXPECT_EQ(recv(peer_fd, rsp, sizeof(rsp), MSG_DONTWAIT), (ssize_t)0);
	fixture_close_fd(&fixture->peer_fd);
	T_EXPECT_EQ(probe_lowest_fd(), before);

	fixture_destroy(fixture);
}

static void
runaway_idle_cb(struct ev_loop *loop, ev_idle *watcher, const int revents)
{
	(void)loop;
	(void)watcher;
	(void)revents;
}

/* Neither an unmet predicate nor a perpetually ready callback may rely on
 * virtual time advancing to terminate a helper's wait. */
T_DECLARE_CASE(frozen_clock_progress_is_bounded)
{
	struct ev_loop *loop = ev_loop_new(0);
	struct server s = { 0 };
	struct server_success_wait_ctx wait = { .s = &s, .expected = 1 };
	ev_idle w_idle;
	T_CHECK(loop != NULL);
	vclock_freeze_now();
	const bool ready = test_wait_until(
		loop, server_success_reached, &wait, TEST_WAIT_RECV_SEC);
	ev_idle_init(&w_idle, runaway_idle_cb);
	ev_idle_start(loop, &w_idle);
	const bool quiet = drive_loop_until_quiet(loop);
	ev_idle_stop(loop, &w_idle);
	const bool stopped = drive_loop_until_quiet(loop);
	vclock_stop();
	ev_loop_destroy(loop);
	T_EXPECT(!ready);
	T_EXPECT(!quiet);
	T_EXPECT(stopped);
}

T_DECLARE_CASE(context_allocation_failure)
{
	reset_stub_state();
	struct proxy_fixture *f = fixture_new(_t_);
	struct ev_loop *loop = NULL;
	init_server(f, &loop);
	int accepted_fd;
	make_fd_pair(&accepted_fd, &f->peer_fd);
	const struct sockaddr_in sa = { .sin_family = AF_INET };
	context_alloc_fail = true;
	http_proxy_serve(
		&f->server, loop, accepted_fd, (const struct sockaddr *)&sa);
	T_EXPECT(!context_alloc_fail);
	T_EXPECT_EQ(fcntl(accepted_fd, F_GETFD), -1);
	T_EXPECT_EQ(errno, EBADF);
	T_EXPECT_EQ(f->server.stats.num_halfopen, 0);
	T_EXPECT_EQ(f->server.stats.num_request, 0);
	T_EXPECT_EQ(f->server.num_sessions, 0);
	T_EXPECT_EQ(S.dialer_do_calls, 0);
	T_EXPECT_EQ(gc_finalizeall(), 0);
	T_EXPECT_EQ(ev_run(loop, EVRUN_NOWAIT), 0);
}

T_DECLARE_CASE(context_allocation_failure_recovers)
{
	T_DECLARE_CTX(nested);
	T_RUN_CASE(nested, context_allocation_failure);
	T_EXPECT_EQ(nested.failed, 0);
	T_RUN_CASE(
		nested, ruleset_auth_required_valid_basic_decodes_credentials);
	T_EXPECT_EQ(nested.failed, 0);
	T_EXPECT_EQ(nested.passed, 2);
}

T_DECLARE_CASE(ruleset_auth_decoding_boundary)
{
	static const struct {
		size_t decoded_len;
		const char *malformed;
	} cases[] = {
		{ 511, NULL },	       { 512, NULL }, { 513, NULL },
		{ 0, "dXNlcjpwYXN!" }, { 0, "abc" },
	};
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		reset_stub_state();
		struct proxy_fixture *f = fixture_new(_t_);
		struct ev_loop *loop = NULL;
		int_fast32_t ruleset_stub = 0;
		test_conf.auth_required = true;
		G.ruleset = (struct ruleset *)&ruleset_stub;
		S.ruleset_resolve_ok = true;
		S.ruleset_state_nonnull = true;
		unsigned char decoded[513], encoded[685];
		const size_t userlen = 255;
		memset(decoded, 'u', userlen);
		decoded[userlen] = ':';
		memset(decoded + userlen + 1, 'p',
		       sizeof(decoded) - userlen - 1);
		const char *credentials = cases[i].malformed;
		if (credentials == NULL) {
			size_t len = sizeof(encoded) - 1;
			T_CHECK(base64_encode(
				encoded, &len, decoded, cases[i].decoded_len));
			encoded[len] = '\0';
			credentials = (const char *)encoded;
		}
		char req[1024];
		const int n = snprintf(
			req, sizeof(req),
			"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
			"Proxy-Authorization: Basic %s\r\n\r\n",
			credentials);
		T_CHECK(n > 0 && (size_t)n < sizeof(req));
		init_server(f, &loop);
		int peer_fd;
		serve_payload(loop, f, req, &peer_fd);
		drive_loop(loop);
		if (cases[i].decoded_len == 511) {
			T_EXPECT_EQ(S.ruleset_resolve_calls, 1);
			T_EXPECT(S.captured_creds);
			T_EXPECT_EQ(S.captured_username_len, userlen);
			T_EXPECT_MEMEQ(S.captured_username, decoded, userlen);
			const size_t passlen =
				cases[i].decoded_len - userlen - 1;
			T_EXPECT_EQ(S.captured_password_len, passlen);
			T_EXPECT_MEMEQ(
				S.captured_password, decoded + userlen + 1,
				passlen);
		} else {
			T_EXPECT(assert_response_status(loop, peer_fd, "407"));
			T_EXPECT_EQ(S.ruleset_resolve_calls, 0);
			T_EXPECT(!S.captured_creds);
		}
		fixture_close_fd(&f->peer_fd);
		fixture_destroy(f);
		T_EXPECT_EQ(f->server.stats.num_halfopen, 0);
		T_EXPECT_EQ(gc_finalizeall(), 0);
	}
}

/* -------------------------------------------------------------------------
 * bench - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * main - test runner.
 * ---------------------------------------------------------------------- */

static int failure_peer;

T_DECLARE_CASE(proxy_fixture_intentional_failure)
{
	struct proxy_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop;
	int peer_fd;
	reset_stub_state();
	test_conf.auth_required = true;
	G.ruleset = (struct ruleset *)fixture;
	S.ruleset_resolve_ok = true;
	S.ruleset_state_nonnull = true;
	init_server(fixture, &loop);
	serve_payload(
		loop, fixture,
		"CONNECT example.com:80 HTTP/1.1\r\nHost: test\r\n"
		"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n",
		&peer_fd);
	failure_peer = peer_fd;
	drive_loop(loop);
	T_CHECK(S.captured_creds);
	T_CHECK(S.ruleset_state_live);
	T_EXPECT(false);
}

T_DECLARE_CASE(proxy_failed_expectation_cleans_fixture)
{
	const unsigned before = fixture_cleanup_count;
	T_DECLARE_CTX(nested);
	T_RUN_CASE(nested, proxy_fixture_intentional_failure);
	T_EXPECT_EQ(nested.failed, 1);
	T_EXPECT_EQ(fixture_cleanup_count, before + 1);
	T_EXPECT_EQ(fcntl(failure_peer, F_GETFD), -1);
	T_EXPECT_EQ(errno, EBADF);
	T_EXPECT_EQ(gc_finalizeall(), (size_t)0);
	T_EXPECT(S.ruleset_state_ptr == NULL);
	T_EXPECT(S.ruleset_loop == NULL);
	T_EXPECT(!test_conf.auth_required);
	T_RUN_CASE(
		nested, ruleset_auth_required_valid_basic_decodes_credentials);
	T_EXPECT_EQ(nested.passed, 1);
}

static const struct testing_suite suite[] = {
	T_CASE(status_assertion_uses_leading_status_field),
	T_CASE(connect_copies_destination_and_base_proxy_chain),
	T_CASE(ruleset_request_reaches_dialer_unchanged),
	T_CASE(ruleset_auth_decoding_boundary),
	T_CASE(context_allocation_failure_recovers),
	T_CASE(proxy_failed_expectation_cleans_fixture),
	T_CASE(frozen_clock_progress_is_bounded),
	T_CASE(host_validation_before_connect_dispatch),
	T_CASE(head_error_has_no_wire_payload),
	T_CASE(split_request_is_parsed_incrementally),
	T_CASE(scheme_only_proxy_authorization_is_ignored),
	T_CASE(connect_with_te_hint_is_accepted),
	T_CASE(connect_with_invalid_target_returns_400),
	T_CASE(ruleset_malformed_connect_target_returns_400),
	T_CASE(ruleset_receives_the_parsed_authority),
	T_CASE(connect_dialreq_oom_returns_500),
	T_CASE(valid_connect_dialer_error_returns_502),
	T_CASE(valid_connect_established_with_hijack),
	T_CASE(connect_hijack_finalize_does_not_touch_overwritten_dialreq),
	T_CASE(connect_with_transfer_encoding_chunked_is_accepted),
	T_CASE(connect_success_counted_once),
	T_CASE(connect_success_releases_descriptors),
	T_CASE(connect_transfer_start_log_reports_accepted_fd),
	T_CASE(connect_close_log_omits_handed_off_fd),
	T_CASE(connect_commit_xfer_serve_failure_recovers),
	T_CASE(connect_pipelined_bytes_forwarded_to_upstream),
	T_CASE(connect_pipelined_forward_failure_releases_context),
	T_CASE(response_send_failure_releases_context),
	T_CASE(connect_ignores_malformed_authorization),
	T_CASE(ruleset_auth_required_without_basic_credentials_returns_407),
	T_CASE(ruleset_auth_required_with_invalid_basic_returns_407),
	T_CASE(ruleset_auth_required_valid_basic_decodes_credentials),
	T_CASE(ruleset_auth_basic_credential_lengths_reach_ruleset),
	T_CASE(ruleset_auth_scheme_is_case_insensitive),
	T_CASE(ruleset_auth_accepts_extra_space_before_credentials),
	T_CASE(ruleset_auth_rejects_basic_credentials_with_nul),
	T_CASE(ruleset_auth_basic_high_byte_credentials_reach_ruleset),
	T_CASE(ruleset_resolve_failure_returns_500),
	T_CASE(ruleset_resolve_failure_cancels_published_state),
	T_CASE(ruleset_finish_without_req_returns_403),
	T_CASE(ruleset_finish_with_req_and_dialer_error_returns_502),
	T_CASE(ruleset_forward_commit_establishes_tunnel),
	T_CASE(timeout_in_process_state_cancels_ruleset),
	T_CASE(timeout_before_ruleset_start_answers_504),
	T_CASE(ruleset_removed_before_processing),
	T_CASE(process_teardown_cancels_completed_ruleset_request),
	T_CASE(timeout_in_connect_state_cancels_dialer),
	T_CASE(connect_timeout_response_is_deadline_bounded),
	T_CASE(process_timeout_response_is_deadline_bounded),
	T_CASE(request_header_value_with_bare_cr_is_rejected),
	T_CASE(request_header_value_with_ctl_is_rejected),
	T_CASE(request_header_name_with_invalid_token_is_rejected),
	T_CASE(request_unsupported_http_version_returns_400),
	T_SUITE_END,
};

int main(int argc, char **argv)
{
	/* socket_send() passes no MSG_NOSIGNAL, so a send to a closed peer must
	 * fail with EPIPE rather than kill the process, as in the daemon */
	const struct sigaction ignore = { .sa_handler = SIG_IGN };
	(void)sigaction(SIGPIPE, &ignore, NULL);

	reset_stub_state();
	const int ret = testing_main(argc, argv, suite);
	T_CHECK(gc_finalizeall() == 0);
	reset_stub_state();
	return ret;
}
