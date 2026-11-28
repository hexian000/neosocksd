/* neosocksd (c) 2023-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/* Unit tests for forward.c; mocked: dialer, transfer, ruleset. */

#include "forward.h"

#include "conf.h"
#include "dialer.h"
#include "ruleset/ruleset.h"
#include "server.h"
#include "transfer.h"

#include "meta/arraysize.h"
#include "os/socket.h"
#include "utils/gc.h"
#include "utils/slog.h"
#include "utils/testing.h"

#include <ev.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#if WITH_THREADS
#include <stdatomic.h>
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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
 * mock - collaborator stubs (dialer, transfer, ruleset) and shared fixtures.
 * ---------------------------------------------------------------------- */

struct forward_fixture {
	struct server server;
	struct config config;
	max_align_t resolver_tag;
	struct dialreq *base_req;
	int fds[8];
};

static struct forward_fixture *g_fixture;

static void fixture_track_fd(const int fd)
{
	T_CHECK(g_fixture != NULL);
	for (size_t i = 0; i < ARRAY_SIZE(g_fixture->fds); i++) {
		if (g_fixture->fds[i] < 0) {
			g_fixture->fds[i] = fd;
			return;
		}
	}
	T_CHECK(false);
}

static void fixture_forget_fd(const int fd)
{
	for (size_t i = 0; i < ARRAY_SIZE(g_fixture->fds); i++) {
		if (g_fixture->fds[i] == fd) {
			g_fixture->fds[i] = -1;
			return;
		}
	}
	T_CHECK(false);
}

static void fixture_close_fd(const int fd)
{
	fixture_forget_fd(fd);
	T_CHECK(close(fd) == 0);
}

static struct config test_conf = {
	.timeout = 1.0,
};

const char *const proxy_protocol_str[PROTO_MAX] = {
	[PROTO_HTTP] = "http",
	[PROTO_SOCKS4A] = "socks4a",
	[PROTO_SOCKS5] = "socks5",
};

enum stub_dialer_mode {
	STUB_DIALER_NONE,
	STUB_DIALER_FAIL,
	STUB_DIALER_SUCCESS,
};

#if WITH_RULESET
enum stub_ruleset_mode {
	STUB_RULESET_FAIL,
	STUB_RULESET_ASYNC_OK,
	/* Completes asynchronously with no dialreq (a policy rejection) */
	STUB_RULESET_ASYNC_REJECT,
};
#endif

static struct {
	bool hold_timeout;
	struct ev_timer *held_timeout;
	bool dialreq_available;
	bool dialaddr_set_ok;
	int_least32_t dialaddr_set_calls;
	socklen_t dialaddr_set_len;
	int_least32_t dialreq_free_calls;
	const struct dialreq *dialreq_base;
	const struct dialreq *dialreq_created;

	enum stub_dialer_mode dialer_mode;
	uint_least64_t *dialer_byt_sent, *dialer_byt_recv;
	struct ev_loop *dialer_loop;
	struct dialer *dialer_ptr;
	const struct config *dialer_conf;
	struct resolver *dialer_resolver;
	struct server *dialer_server;
	enum dialer_error dialer_err;
	int dialer_syserr;
	int dialer_result_fd;
	int_least32_t dialer_do_calls;
	int_least32_t dialer_cancel_calls;
	bool dialer_used_created_request;
	struct dialaddr dialer_target;
	size_t dialer_num_proxy;
	struct proxyreq dialer_proxy[2];

	struct transfer *xfer_engine;
	struct transfer_opts xfer_opts;
	xfer_session_counter *xfer_counters[2];
	int_least32_t xfer_count;
	bool xfer_serve_fail;

#if WITH_RULESET
	enum stub_ruleset_mode ruleset_mode;
	struct ruleset *dispatched_ruleset;
	bool dispatched_with_creds;
	struct ruleset_callback *ruleset_pending_cb;
	/* The caller's ruleset_state, detached at completion as the real
	 * state_complete() does */
	struct ruleset_state **ruleset_selfptr;
	int_least32_t ruleset_resolve_calls;
	int_least32_t ruleset_route_calls;
	int_least32_t ruleset_route6_calls;
	int_least32_t ruleset_cancel_calls;
	char ruleset_request[DIALADDR_STRLEN + 1];
#endif /* WITH_RULESET */
} STUB = {
	.dialreq_available = true,
	.dialaddr_set_ok = false,
	.dialaddr_set_calls = 0,
	.dialreq_free_calls = 0,
	.dialer_mode = STUB_DIALER_NONE,
	.dialer_err = DIALER_ERR_CONNECT,
	.dialer_syserr = ECONNREFUSED,
	.dialer_result_fd = -1,
	.dialer_do_calls = 0,
	.dialer_cancel_calls = 0,
	.xfer_counters = { NULL, NULL },
	.xfer_count = 0,
	.xfer_serve_fail = false,
#if WITH_RULESET
	.ruleset_mode = STUB_RULESET_FAIL,
	.ruleset_pending_cb = NULL,
	.ruleset_selfptr = NULL,
	.ruleset_resolve_calls = 0,
	.ruleset_route_calls = 0,
	.ruleset_route6_calls = 0,
	.ruleset_cancel_calls = 0,
#endif
};

#if WITH_RULESET
static int stub_ruleset_state_tag = 0;
#endif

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

static void stub_reset(void)
{
	logcap_stop();
	STUB.hold_timeout = false;
	STUB.held_timeout = NULL;
	STUB.dialreq_available = true;
	STUB.dialaddr_set_ok = false;
	STUB.dialaddr_set_calls = 0;
	STUB.dialaddr_set_len = 0;
	STUB.dialreq_free_calls = 0;
	STUB.dialreq_base = NULL;
	STUB.dialreq_created = NULL;
	STUB.dialer_mode = STUB_DIALER_NONE;
	STUB.dialer_byt_sent = NULL;
	STUB.dialer_byt_recv = NULL;
	STUB.dialer_loop = NULL;
	STUB.dialer_ptr = NULL;
	STUB.dialer_conf = NULL;
	STUB.dialer_resolver = NULL;
	STUB.dialer_server = NULL;
	STUB.dialer_err = DIALER_ERR_CONNECT;
	STUB.dialer_syserr = ECONNREFUSED;
	STUB.dialer_result_fd = -1;
	STUB.dialer_do_calls = 0;
	STUB.dialer_cancel_calls = 0;
	STUB.dialer_used_created_request = false;
	STUB.dialer_target = (struct dialaddr){ 0 };
	STUB.dialer_num_proxy = 0;
	memset(STUB.dialer_proxy, 0, sizeof(STUB.dialer_proxy));
	for (int_fast32_t i = 0; i < STUB.xfer_count; i++) {
		STUB.xfer_counters[i] = NULL;
	}
	STUB.xfer_count = 0;
	STUB.xfer_serve_fail = false;
	STUB.xfer_engine = NULL;
	STUB.xfer_opts = (struct transfer_opts){ 0 };
#if WITH_RULESET
	STUB.ruleset_mode = STUB_RULESET_FAIL;
	STUB.dispatched_ruleset = NULL;
	STUB.dispatched_with_creds = false;
	STUB.ruleset_pending_cb = NULL;
	STUB.ruleset_selfptr = NULL;
	STUB.ruleset_resolve_calls = 0;
	STUB.ruleset_route_calls = 0;
	STUB.ruleset_route6_calls = 0;
	STUB.ruleset_cancel_calls = 0;
	STUB.ruleset_request[0] = '\0';
#endif /* WITH_RULESET */
	test_conf.timeout = 1.0;
}

static void test_server_init(struct server *restrict s)
{
	s->conf = &test_conf;
	s->resolver = NULL;
	s->xfer = transfer_create(s->loop, 1);
	s->basereq = NULL;
#if WITH_RULESET
	s->ruleset = NULL;
#endif
}

/* Only forward.c redirects ev_timer_start here. Timeout cases hold the
 * initialized production watcher until the dialer/ruleset state is observable;
 * no amount of setup or scheduler delay can expire it prematurely. */
void test_ev_timer_start(struct ev_loop *loop, ev_timer *watcher);

void test_ev_timer_start(struct ev_loop *loop, ev_timer *watcher)
{
	if (STUB.hold_timeout) {
		T_CHECK(STUB.held_timeout == NULL);
		STUB.held_timeout = watcher;
		return;
	}
	ev_timer_start(loop, watcher);
}

/* Arm the held watcher at the current loop time, then let libev dispatch
 * its production callback. Clear the borrowed pointer before teardown frees it. */
static void fire_timeout(struct ev_loop *loop)
{
	struct ev_timer *const watcher = STUB.held_timeout;
	T_CHECK(watcher != NULL);
	STUB.held_timeout = NULL;
	ev_timer_set(watcher, 0.0, 0.0);
	ev_timer_start(loop, watcher);
	ev_run(loop, EVRUN_NOWAIT);
}

#if WITH_RULESET
static void test_drive_once(struct ev_loop *loop)
{
	ev_run(loop, EVRUN_NOWAIT);
}
#endif /* WITH_RULESET */

static void make_socketpair(int *restrict left_fd, int *restrict right_fd)
{
	int sv[2] = { -1, -1 };

	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	*left_fd = sv[0];
	*right_fd = sv[1];
	fixture_track_fd(sv[0]);
	fixture_track_fd(sv[1]);
}

#if WITH_TPROXY
static int make_bound_ipv4_socket(void)
{
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_addr = { .s_addr = htonl(INADDR_LOOPBACK) },
		.sin_port = 0,
	};

	T_CHECK(fd >= 0);
	T_CHECK(bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0);
	fixture_track_fd(fd);
	return fd;
}

static int make_bound_ipv6_socket(void)
{
	const int fd = socket(AF_INET6, SOCK_STREAM, 0);
	const struct sockaddr_in6 addr = {
		.sin6_family = AF_INET6,
		.sin6_addr = IN6ADDR_LOOPBACK_INIT,
		.sin6_port = 0,
	};

	T_CHECK(fd >= 0);
	T_CHECK(bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0);
	fixture_track_fd(fd);
	return fd;
}
#endif /* WITH_TPROXY */

static void
set_ipv4_addr(struct dialaddr *restrict addr, const uint_fast16_t port)
{
	memset(addr, 0, sizeof(*addr));
	addr->type = ATYP_INET;
	addr->port = port;
	addr->in.s_addr = htonl(INADDR_LOOPBACK);
}
#if WITH_RULESET
static void
set_ipv6_addr(struct dialaddr *restrict addr, const uint_fast16_t port)
{
	memset(addr, 0, sizeof(*addr));
	addr->type = ATYP_INET6;
	addr->port = port;
	addr->in6 = in6addr_loopback;
}

static void set_domain_addr(
	struct dialaddr *restrict addr, const char *restrict name,
	const uint_fast16_t port)
{
	const size_t len = strlen(name);

	memset(addr, 0, sizeof(*addr));
	addr->type = ATYP_DOMAIN;
	addr->port = port;
	addr->domain.len = (uint_least8_t)len;
	(void)memcpy(addr->domain.name, name, len);
}
#endif /* WITH_RULESET */

const char *dialer_strerror(const enum dialer_error err)
{
	(void)err;
	return "stub";
}

struct dialreq *dialreq_new(const struct dialreq *base, const size_t num_proxy)
{
	struct dialreq *req;
	const size_t num_base = base != NULL ? base->num_proxy : 0;
	const size_t size =
		sizeof(*req) + (num_base + num_proxy) * sizeof(req->proxy[0]);

	STUB.dialreq_base = base;
	if (!STUB.dialreq_available) {
		return NULL;
	}
	req = calloc(1, size);
	if (req == NULL) {
		return NULL;
	}
	req->num_proxy = num_base;
	req->num_proxy_max = num_base + num_proxy;
	if (base != NULL) {
		req->addr = base->addr;
		/* The fixture uses credential-free proxies; copying their
		 * address and protocol preserves the base chain. */
		for (size_t i = 0; i < num_base; i++) {
			req->proxy[i] = base->proxy[i];
		}
	}
	STUB.dialreq_created = req;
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
	/* Count only the frees that release a request. dialreq_free(NULL) is a
	 * legal no-op, and counting it would make a context that merely borrowed
	 * its request (leaving ctx->dialreq NULL) reach the same count as one
	 * that owns a copy -- exactly the distinction the callers assert on. */
	if (req != NULL) {
		STUB.dialreq_free_calls++;
	}
	free(req);
}

bool dialaddr_parse(
	struct dialaddr *restrict addr, const char *restrict s,
	const size_t len)
{
	(void)addr;
	(void)s;
	(void)len;
	return false;
}

bool dialaddr_set(
	struct dialaddr *restrict addr, const struct sockaddr *restrict sa,
	const socklen_t len)
{
	STUB.dialaddr_set_len = len;
	STUB.dialaddr_set_calls++;
	if (!STUB.dialaddr_set_ok) {
		return false;
	}
	switch (sa->sa_family) {
	case AF_INET: {
		const struct sockaddr_in *const in =
			(const struct sockaddr_in *)sa;
		addr->type = ATYP_INET;
		addr->port = ntohs(in->sin_port);
		addr->in = in->sin_addr;
		return true;
	}
	case AF_INET6: {
		const struct sockaddr_in6 *const in6 =
			(const struct sockaddr_in6 *)sa;
		addr->type = ATYP_INET6;
		addr->port = ntohs(in6->sin6_port);
		addr->in6 = in6->sin6_addr;
		return true;
	}
	default:
		return false;
	}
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
	char host[INET6_ADDRSTRLEN];
	const char *name = NULL;

	switch (addr->type) {
	case ATYP_INET:
		name = inet_ntop(AF_INET, &addr->in, host, sizeof(host));
		if (name == NULL) {
			return -1;
		}
		return snprintf(s, maxlen, "%s:%u", name, (unsigned)addr->port);
	case ATYP_INET6:
		name = inet_ntop(AF_INET6, &addr->in6, host, sizeof(host));
		if (name == NULL) {
			return -1;
		}
		return snprintf(
			s, maxlen, "[%s]:%u", name, (unsigned)addr->port);
	case ATYP_DOMAIN:
		return snprintf(
			s, maxlen, "%.*s:%u", (int)addr->domain.len,
			addr->domain.name, (unsigned)addr->port);
	default:
		return -1;
	}
}

void dialer_init(
	struct dialer *restrict d, const struct dialer_cb *callback,
	uint_least64_t *byt_sent, uint_least64_t *byt_recv)
{
	STUB.dialer_byt_sent = byt_sent;
	STUB.dialer_byt_recv = byt_recv;
	d->finish_cb = *callback;
	d->err = DIALER_OK;
	d->syserr = 0;
}

void dialer_do(
	struct dialer *d, struct ev_loop *loop, const struct dialreq *req,
	const struct config *conf, struct resolver *resolver,
	struct server *server)
{
	STUB.dialer_loop = loop;
	STUB.dialer_ptr = d;
	STUB.dialer_conf = conf;
	STUB.dialer_resolver = resolver;
	STUB.dialer_server = server;
	STUB.dialer_do_calls++;
	T_CHECK(req != NULL);
	STUB.dialer_used_created_request = req == STUB.dialreq_created;
	STUB.dialer_target = req->addr;
	STUB.dialer_num_proxy = req->num_proxy;
	T_CHECK(req->num_proxy <= ARRAY_SIZE(STUB.dialer_proxy));
	for (size_t i = 0; i < req->num_proxy; i++) {
		STUB.dialer_proxy[i] = req->proxy[i];
	}

	switch (STUB.dialer_mode) {
	case STUB_DIALER_NONE:
		return;
	case STUB_DIALER_FAIL:
		d->err = STUB.dialer_err;
		d->syserr = STUB.dialer_syserr;
		d->finish_cb.func(loop, d->finish_cb.data, -1);
		return;
	case STUB_DIALER_SUCCESS:
		fixture_forget_fd(STUB.dialer_result_fd);
		d->err = DIALER_OK;
		d->syserr = 0;
		d->finish_cb.func(
			loop, d->finish_cb.data, STUB.dialer_result_fd);
		return;
	default:
		return;
	}
}

void dialer_cancel(struct dialer *restrict d, struct ev_loop *restrict loop)
{
	T_CHECK(d == STUB.dialer_ptr);
	T_CHECK(loop == STUB.dialer_loop);
	STUB.dialer_cancel_calls++;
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
	STUB.xfer_engine = xfer;
	STUB.xfer_opts = *opts;
	if (STUB.xfer_serve_fail) {
		return false;
	}
	T_CHECK(STUB.xfer_count < (int_fast32_t)ARRAY_SIZE(STUB.xfer_counters));
	STUB.xfer_counters[STUB.xfer_count++] = opts->num_sessions;
	/* The real transfer_serve takes ownership of both fds on success and
	 * closes them in release_ctx; emulate that so they do not leak */
	(void)close(acc_fd);
	(void)close(dial_fd);
	return true;
}

static void stub_fire_all_xfer_finished(struct ev_loop *loop)
{
	(void)loop;
	for (int_fast32_t i = 0; i < STUB.xfer_count; i++) {
		xfer_session_counter *const counter = STUB.xfer_counters[i];
#if WITH_THREADS
		atomic_fetch_sub_explicit(counter, 1, memory_order_relaxed);
#else
		(*counter)--;
#endif
		STUB.xfer_counters[i] = NULL;
	}
	STUB.xfer_count = 0;
}

#if WITH_RULESET
void ruleset_cancel(struct ev_loop *loop, struct ruleset_state *restrict state)
{
	(void)loop;
	(void)state;
	STUB.ruleset_selfptr = NULL;
	STUB.ruleset_pending_cb = NULL;
	STUB.ruleset_cancel_calls++;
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

static bool ruleset_stub_start(
	struct ruleset_state **state, struct ruleset_callback *callback)
{
	if (STUB.ruleset_mode != STUB_RULESET_ASYNC_OK &&
	    STUB.ruleset_mode != STUB_RULESET_ASYNC_REJECT) {
		return false;
	}
	/* The real ruleset delivers request.req only at completion (in
	 * request_finish, alongside feeding w_finish); complete_pending_ruleset
	 * mirrors that. Setting it here would leak the dialreq on a teardown that
	 * cancels before completion. */
	(void)callback;
	*state = (struct ruleset_state *)&stub_ruleset_state_tag;
	STUB.ruleset_selfptr = state;
	STUB.ruleset_pending_cb = callback;
	return true;
}

bool ruleset_dispatch(
	struct ruleset *restrict r, struct ruleset_state **state,
	const char *restrict request, const int atype,
	const struct ruleset_credentials *restrict creds,
	struct ruleset_callback *callback)
{
	STUB.dispatched_ruleset = r;
	STUB.dispatched_with_creds = creds != NULL;
	const size_t len = strlen(request);
	T_CHECK(len < sizeof(STUB.ruleset_request));
	memcpy(STUB.ruleset_request, request, len + 1);
	switch (atype) {
	case ATYP_INET:
		STUB.ruleset_route_calls++;
		break;
	case ATYP_INET6:
		STUB.ruleset_route6_calls++;
		break;
	case ATYP_DOMAIN:
		STUB.ruleset_resolve_calls++;
		break;
	default:
		return false;
	}
	return ruleset_stub_start(state, callback);
}

/* Complete the pending request as request_finish + state_complete would,
 * leaving the fed event for a later loop sweep. */
static struct ruleset_callback *deliver_pending_ruleset(struct ev_loop *loop)
{
	T_CHECK(STUB.ruleset_pending_cb != NULL);
	struct ruleset_callback *restrict cb = STUB.ruleset_pending_cb;
	/* Deliver the request (or NULL for a reject) as request_finish would,
	 * just before feeding the completion event */
	if (STUB.ruleset_mode == STUB_RULESET_ASYNC_OK) {
		cb->request.req = dialreq_new(NULL, 0);
		T_CHECK(cb->request.req != NULL);
		set_ipv4_addr(&cb->request.req->addr, 443);
	} else {
		cb->request.req = NULL;
	}
	ev_feed_event(loop, &cb->w_finish, EV_CUSTOM);
	/* A completed operation is detached, so ruleset_cancel no longer
	 * reaches it */
	*STUB.ruleset_selfptr = NULL;
	STUB.ruleset_selfptr = NULL;
	STUB.ruleset_pending_cb = NULL;
	return cb;
}

static void complete_pending_ruleset(struct ev_loop *loop)
{
	(void)deliver_pending_ruleset(loop);
	test_drive_once(loop);
}
#endif /* WITH_RULESET */

/* Finalizers borrow the server and loop, so both stay alive until all
 * forwarding contexts and mock transfers have relinquished their state. */
static void fixture_destroy(void *data)
{
	context_alloc_fail = false;
	struct forward_fixture *f = data;
	(void)gc_finalizeall();
	STUB.held_timeout = NULL;
	stub_fire_all_xfer_finished(f->server.loop);
	for (size_t i = 0; i < ARRAY_SIZE(f->fds); i++) {
		if (f->fds[i] >= 0) {
			T_CHECK(close(f->fds[i]) == 0);
		}
	}
	ev_loop_destroy(f->server.loop);
	g_fixture = NULL;
	free(f->base_req);
	free(f);
	stub_reset();
}

static struct forward_fixture *fixture_new(void)
{
	T_CHECK(g_fixture == NULL);
	stub_reset();
	struct forward_fixture *f = calloc(1, sizeof(*f));
	T_CHECK(f != NULL);
	for (size_t i = 0; i < ARRAY_SIZE(f->fds); i++) {
		f->fds[i] = -1;
	}
	f->base_req = calloc(1, sizeof(*f->base_req));
	T_CHECK(f->base_req != NULL);
	f->server.loop = ev_loop_new(0);
	T_CHECK(f->server.loop != NULL);
	test_server_init(&f->server);
	g_fixture = f;
	return f;
}

static void fixture_forward_serve(
	struct server *s, struct ev_loop *loop, const int accepted_fd,
	const struct sockaddr *accepted_sa)
{
	fixture_forget_fd(accepted_fd);
	forward_serve(s, loop, accepted_fd, accepted_sa);
}

#if WITH_TPROXY
static void fixture_tproxy_serve(
	struct server *s, struct ev_loop *loop, const int accepted_fd,
	const struct sockaddr *accepted_sa)
{
	fixture_forget_fd(accepted_fd);
	tproxy_serve(s, loop, accepted_fd, accepted_sa);
}
#endif

/* -------------------------------------------------------------------------
 * fuzz - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * regression - dialer/ruleset outcomes and connection accounting.
 * ---------------------------------------------------------------------- */

T_DECLARE_SUBCASE(expect_dialer_handoff, const struct server *s)
{
	T_EXPECT(STUB.dialer_byt_sent == &s->stats.byt_dial_send);
	T_EXPECT(STUB.dialer_byt_recv == &s->stats.byt_dial_recv);
	T_EXPECT(STUB.dialer_loop == s->loop);
	T_EXPECT(STUB.dialer_conf == s->conf);
	T_EXPECT(STUB.dialer_resolver == s->resolver);
	T_EXPECT(STUB.dialer_server == s);
}

T_DECLARE_CASE(forward_dialer_fail_updates_stats)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	f->config = test_conf;
	s->conf = &f->config;
	s->resolver = (struct resolver *)&f->resolver_tag;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	int accepted_fd = -1;
	int peer_fd = -1;

	STUB.dialer_mode = STUB_DIALER_FAIL;
	STUB.dialer_err = DIALER_ERR_CONNECT;
	STUB.dialer_syserr = ENETUNREACH;
	struct dialreq *const base_req = dialreq_new(NULL, 2);
	T_CHECK(base_req != NULL);
	T_CLEANUP(free, base_req);
	set_ipv4_addr(&base_req->addr, 80);
	base_req->num_proxy = 2;
	base_req->proxy[0].proto = PROTO_HTTP;
	set_ipv4_addr(&base_req->proxy[0].addr, 8080);
	base_req->proxy[1].proto = PROTO_SOCKS5;
	set_ipv4_addr(&base_req->proxy[1].addr, 1080);

	s->basereq = base_req;
	make_socketpair(&accepted_fd, &peer_fd);

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);

	fixture_close_fd(peer_fd);

	T_EXPECT_EQ(STUB.dialer_do_calls, 1);
	T_CALL_SUBCASE(expect_dialer_handoff, s);
	T_EXPECT(STUB.dialreq_base == base_req);
	T_EXPECT(STUB.dialer_used_created_request);
	T_EXPECT_EQ(STUB.dialer_target.type, ATYP_INET);
	T_EXPECT_EQ(STUB.dialer_target.in.s_addr, htonl(INADDR_LOOPBACK));
	T_EXPECT_EQ(STUB.dialer_target.port, 80);
	T_EXPECT_EQ(STUB.dialer_num_proxy, (size_t)2);
	T_EXPECT_EQ(STUB.dialer_proxy[0].proto, PROTO_HTTP);
	T_EXPECT_EQ(STUB.dialer_proxy[0].addr.type, ATYP_INET);
	T_EXPECT_EQ(
		STUB.dialer_proxy[0].addr.in.s_addr, htonl(INADDR_LOOPBACK));
	T_EXPECT_EQ(STUB.dialer_proxy[0].addr.port, 8080);
	T_EXPECT_EQ(STUB.dialer_proxy[1].proto, PROTO_SOCKS5);
	T_EXPECT_EQ(STUB.dialer_proxy[1].addr.type, ATYP_INET);
	T_EXPECT_EQ(
		STUB.dialer_proxy[1].addr.in.s_addr, htonl(INADDR_LOOPBACK));
	T_EXPECT_EQ(STUB.dialer_proxy[1].addr.port, 1080);
	T_EXPECT_EQ(STUB.dialer_cancel_calls, 1);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 0);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	/* The counter this path uniquely updates */
	T_EXPECT_EQ(s->stats.num_reject_upstream, (uint_least64_t)1);
	T_EXPECT_EQ(s->num_sessions, 0);
	/* The direct dial must own a copy of basereq (not borrow it, which a
	 * SIGHUP reload would free mid-dial): teardown frees exactly that copy */
	T_EXPECT_EQ(STUB.dialreq_free_calls, 1);
}

T_DECLARE_CASE(forward_timeout_cancels_pending_dialer)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int peer_fd = -1;

	STUB.hold_timeout = true;
	set_ipv4_addr(&base_req->addr, 80);

	s->basereq = base_req;
	make_socketpair(&accepted_fd, &peer_fd);

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);

	T_CHECK(STUB.dialer_do_calls == 1);
	T_CHECK(s->stats.num_halfopen == 1);
	fire_timeout(loop);

	/* No ruleset: one direct dial attempt, canceled exactly once by the
	 * timeout, which also records the timeout rejection. */
	T_EXPECT_EQ(STUB.dialer_do_calls, 1);
	T_EXPECT_EQ(STUB.dialer_cancel_calls, 1);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 0);
	T_EXPECT_EQ(s->stats.num_reject_timeout, (uint_least64_t)1);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, 0);

	fixture_close_fd(peer_fd);
}

T_DECLARE_SUBCASE(forward_session_handoff, const bool use_splice)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int accepted_peer_fd = -1;
	int dialed_fd = -1;
	int dialed_peer_fd = -1;

#if WITH_SPLICE
	f->config = test_conf;
	f->config.pipe = use_splice;
	s->conf = &f->config;
#endif
	STUB.dialer_mode = STUB_DIALER_SUCCESS;
	set_ipv4_addr(&base_req->addr, 443);

	s->basereq = base_req;
	make_socketpair(&accepted_fd, &accepted_peer_fd);
	make_socketpair(&dialed_fd, &dialed_peer_fd);
	STUB.dialer_result_fd = dialed_fd;

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);

	/* After serve: ctx is already unref'd; transfer is running. */
	T_EXPECT_EQ(STUB.xfer_count, 1);
	T_EXPECT(STUB.xfer_engine == s->xfer);
	T_EXPECT(STUB.xfer_opts.byt_up == &s->byt_up);
	T_EXPECT(STUB.xfer_opts.byt_down == &s->byt_down);
	T_EXPECT(STUB.xfer_opts.num_sessions == &s->num_sessions);
	T_EXPECT_EQ(STUB.xfer_opts.use_splice, use_splice);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 1);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, (size_t)1);

	/* Simulate transfer finishing on the xfer thread. */
	stub_fire_all_xfer_finished(loop);

	T_EXPECT_EQ(s->stats.num_success, 1);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, (size_t)0);

	fixture_close_fd(accepted_peer_fd);
	fixture_close_fd(dialed_peer_fd);
}

T_DECLARE_CASE(forward_bidir_timeout_connected_then_finished)
{
	T_CALL_SUBCASE(forward_session_handoff, false);
}

#if WITH_SPLICE
T_DECLARE_CASE(forward_session_handoff_with_splice)
{
	T_CALL_SUBCASE(forward_session_handoff, true);
}
#endif

/* The context finalizes after the handoff moved its descriptor out, so the
 * closing line has none to name. It must print no fd field at all: [fd:-1]
 * names nothing, and the remembered number may already belong to another
 * connection. Lines emitted while the context still owns the descriptor keep
 * naming it. */
T_DECLARE_CASE(forward_close_log_omits_handed_off_fd)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int accepted_peer_fd = -1;
	int dialed_fd = -1;
	int dialed_peer_fd = -1;
	char line[256];
	char want[128];

	STUB.dialer_mode = STUB_DIALER_SUCCESS;
	set_ipv4_addr(&base_req->addr, 443);

	s->basereq = base_req;
	make_socketpair(&accepted_fd, &accepted_peer_fd);
	make_socketpair(&dialed_fd, &dialed_peer_fd);
	STUB.dialer_result_fd = dialed_fd;

	logcap_start(LOG_LEVEL_VERBOSE);
	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);
	logcap_stop();
	T_EXPECT_EQ(STUB.xfer_count, 1);

	T_EXPECT(logcap_line("closing, state=", line, sizeof(line)));
	T_EXPECT(strstr(line, "[fd:") == NULL);
	/* The same session named its descriptor while it still owned one */
	(void)snprintf(want, sizeof(want), "[fd:%d] ", accepted_fd);
	T_EXPECT(logcap_line(": connect\n", line, sizeof(line)));
	T_EXPECT(strstr(line, want) != NULL);

	fixture_close_fd(accepted_peer_fd);
	fixture_close_fd(dialed_peer_fd);
}

/* forward_commit's transfer_serve()-failure recovery: undo the session
 * increment, close both fds, and drop the context. */
T_DECLARE_CASE(forward_commit_xfer_serve_failure_recovers)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int accepted_peer_fd = -1;
	int dialed_fd = -1;
	int dialed_peer_fd = -1;

	STUB.dialer_mode = STUB_DIALER_SUCCESS;
	STUB.xfer_serve_fail = true;
	set_ipv4_addr(&base_req->addr, 443);

	s->basereq = base_req;
	make_socketpair(&accepted_fd, &accepted_peer_fd);
	make_socketpair(&dialed_fd, &dialed_peer_fd);
	STUB.dialer_result_fd = dialed_fd;

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);

	/* transfer_serve failed: no active transfer, session count unwound. */
	T_EXPECT_EQ(STUB.xfer_count, 0);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 0);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, (size_t)0);

	/* accepted_fd and dialed_fd were closed by the recovery path. */
	fixture_close_fd(accepted_peer_fd);
	fixture_close_fd(dialed_peer_fd);
}

/* forward_ctx_start_direct cannot copy basereq: the connection is dropped
 * before any dial, closing the accepted fd and unwinding the half-open count. */
T_DECLARE_CASE(forward_direct_dialreq_oom_closes_accepted)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int peer_fd = -1;
	unsigned char byte;

	STUB.dialreq_available = false;
	set_ipv4_addr(&base_req->addr, 80);

	s->basereq = base_req;
	make_socketpair(&accepted_fd, &peer_fd);

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);

	T_EXPECT_EQ(STUB.dialer_do_calls, 0);
	T_EXPECT_EQ(STUB.dialreq_free_calls, 0);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 0);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, 0);
	/* The peer sees EOF: the accepted end was closed */
	T_EXPECT_EQ(recv(peer_fd, &byte, sizeof(byte), MSG_DONTWAIT), 0);

	fixture_close_fd(peer_fd);
}

#if WITH_RULESET
/* An await.forward() route hands the context an already-connected fd through
 * the ruleset_callback's forward hook while the context is still in
 * STATE_PROCESS: it commits straight to the transfer, with no dial, and the
 * detached ruleset operation is not canceled on the way out. */
T_DECLARE_CASE(forward_ruleset_forward_hook_commits)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int accepted_peer_fd = -1;
	int dialed_fd = -1;
	int dialed_peer_fd = -1;

	STUB.ruleset_mode = STUB_RULESET_ASYNC_OK;
	set_ipv4_addr(&base_req->addr, 443);

	s->basereq = base_req;
	s->ruleset = (struct ruleset *)s;
	make_socketpair(&accepted_fd, &accepted_peer_fd);
	make_socketpair(&dialed_fd, &dialed_peer_fd);

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);
	test_drive_once(loop);
	T_CHECK(STUB.ruleset_pending_cb != NULL);
	T_EXPECT_EQ(s->stats.num_halfopen, 1);

	/* await_forward_k: the routine connected the fd itself */
	struct ruleset_callback *restrict cb = STUB.ruleset_pending_cb;
	STUB.ruleset_pending_cb = NULL;
	STUB.ruleset_selfptr = NULL;
	T_CHECK(cb->forward != NULL);
	fixture_forget_fd(dialed_fd);
	cb->forward(loop, cb, dialed_fd);

	T_EXPECT_EQ(STUB.dialer_do_calls, 0);
	T_EXPECT_EQ(STUB.xfer_count, 1);
	T_EXPECT_EQ(STUB.ruleset_cancel_calls, 0);
	T_EXPECT_EQ(STUB.dialreq_free_calls, 0);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 1);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, (size_t)1);

	stub_fire_all_xfer_finished(loop);
	T_EXPECT_EQ(s->num_sessions, (size_t)0);

	fixture_close_fd(accepted_peer_fd);
	fixture_close_fd(dialed_peer_fd);
}

T_DECLARE_CASE(forward_ruleset_async_then_dialer_fail)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int peer_fd = -1;

	STUB.dialreq_available = true;
	STUB.dialer_mode = STUB_DIALER_FAIL;
	STUB.ruleset_mode = STUB_RULESET_ASYNC_OK;
	set_domain_addr(&base_req->addr, "example.org", 443);

	s->basereq = base_req;
	s->ruleset = (struct ruleset *)s;
	make_socketpair(&accepted_fd, &peer_fd);

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);
	test_drive_once(loop);

	complete_pending_ruleset(loop);
	fixture_close_fd(peer_fd);

	T_EXPECT_STREQ(STUB.ruleset_request, "example.org:443");

	T_EXPECT_EQ(STUB.ruleset_resolve_calls, 1);
	T_EXPECT(STUB.dialer_used_created_request);
	T_EXPECT_EQ(STUB.dialer_target.type, ATYP_INET);
	T_EXPECT_EQ(STUB.dialer_target.in.s_addr, htonl(INADDR_LOOPBACK));
	T_EXPECT_EQ(STUB.dialer_target.port, 443);
	T_EXPECT_EQ(STUB.ruleset_cancel_calls, 0);
	T_EXPECT_EQ(STUB.dialer_cancel_calls, 1);
	T_EXPECT_EQ(STUB.dialreq_free_calls, 1);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 0);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, 0);
}

/* IPv4 base → ruleset_route(); IPv6 base → ruleset_route6(). */
T_DECLARE_SUBCASE(forward_ruleset_route_case, const bool ipv6)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int peer_fd = -1;

	STUB.dialreq_available = true;
	STUB.dialer_mode = STUB_DIALER_FAIL;
	STUB.ruleset_mode = STUB_RULESET_ASYNC_OK;
	if (ipv6) {
		set_ipv6_addr(&base_req->addr, 443);
	} else {
		set_ipv4_addr(&base_req->addr, 443);
	}

	s->basereq = base_req;
	s->ruleset = (struct ruleset *)s;
	make_socketpair(&accepted_fd, &peer_fd);

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);
	static max_align_t replacement;
	s->ruleset = (struct ruleset *)&replacement;
	test_drive_once(loop);

	complete_pending_ruleset(loop);
	fixture_close_fd(peer_fd);

	T_EXPECT(STUB.dispatched_ruleset == (struct ruleset *)&replacement);
	T_EXPECT(!STUB.dispatched_with_creds);
	T_EXPECT_EQ(STUB.ruleset_resolve_calls, 0);
	if (ipv6) {
		T_EXPECT_EQ(STUB.ruleset_route_calls, 0);
		T_EXPECT_EQ(STUB.ruleset_route6_calls, 1);
		T_EXPECT_STREQ(STUB.ruleset_request, "[::1]:443");
	} else {
		T_EXPECT_EQ(STUB.ruleset_route_calls, 1);
		T_EXPECT_EQ(STUB.ruleset_route6_calls, 0);
		T_EXPECT_STREQ(STUB.ruleset_request, "127.0.0.1:443");
	}

	/* The ruleset-supplied request is dialed; the dialer then fails */
	T_EXPECT(STUB.dialer_used_created_request);
	T_EXPECT_EQ(STUB.dialer_target.type, ATYP_INET);
	T_EXPECT_EQ(STUB.dialer_target.in.s_addr, htonl(INADDR_LOOPBACK));
	T_EXPECT_EQ(STUB.dialer_target.port, 443);
	T_EXPECT_EQ(STUB.dialer_cancel_calls, 1);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 0);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, 0);
}

T_DECLARE_CASE(forward_ruleset_route_ipv4)
{
	T_CALL_SUBCASE(forward_ruleset_route_case, false);
}

T_DECLARE_CASE(forward_ruleset_route_ipv6)
{
	T_CALL_SUBCASE(forward_ruleset_route_case, true);
}

/* Ruleset callback with no dialreq = policy rejection. */
T_DECLARE_CASE(forward_ruleset_reject)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int peer_fd = -1;

	STUB.ruleset_mode = STUB_RULESET_ASYNC_REJECT;
	set_ipv4_addr(&base_req->addr, 80);

	s->basereq = base_req;
	s->ruleset = (struct ruleset *)s;
	make_socketpair(&accepted_fd, &peer_fd);

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);
	test_drive_once(loop);
	T_EXPECT_EQ(STUB.ruleset_route_calls, 1);

	complete_pending_ruleset(loop);

	/* rejection: no dial attempt, the connection is dropped */
	T_EXPECT_EQ(STUB.dialer_do_calls, 0);
	T_EXPECT_EQ(s->stats.num_reject_ruleset, (uint_least64_t)1);
	T_EXPECT_EQ(s->stats.num_reject_upstream, (uint_least64_t)0);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, 0);

	fixture_close_fd(peer_fd);
}

/* Synchronous ruleset-dispatch failure (STUB_RULESET_FAIL) must still count a
 * rejection, keeping num_success + num_reject_* == num_request. */
T_DECLARE_CASE(forward_ruleset_sync_dispatch_fail_counts_reject)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int peer_fd = -1;

	/* STUB_RULESET_FAIL is the default: ruleset_route returns false
	 * synchronously. */
	set_ipv4_addr(&base_req->addr, 80);

	s->basereq = base_req;
	s->ruleset = (struct ruleset *)s;
	make_socketpair(&accepted_fd, &peer_fd);

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);
	test_drive_once(loop);

	T_EXPECT_EQ(STUB.ruleset_route_calls, 1);
	T_EXPECT_EQ(STUB.dialer_do_calls, 0);
	T_EXPECT_EQ(s->stats.num_request, (uint_least64_t)1);
	T_EXPECT_EQ(s->stats.num_reject_ruleset, (uint_least64_t)1);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, 0);

	fixture_close_fd(peer_fd);
}
#endif /* WITH_RULESET */

/* SIGHUP may clear s->ruleset between forward_serve and forward_process_cb. */
#if WITH_RULESET
T_DECLARE_CASE(forward_ruleset_null_after_sighup)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int peer_fd = -1;

	/* Hold the deadline until the idle watcher has fallen back to dial. */
	STUB.hold_timeout = true;
	STUB.dialer_mode = STUB_DIALER_NONE;
	set_ipv4_addr(&base_req->addr, 80);

	s->basereq = base_req;
	s->ruleset = (struct ruleset *)s;
	make_socketpair(&accepted_fd, &peer_fd);

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);
	/* Simulate SIGHUP: clear ruleset before the idle watcher fires. */
	s->ruleset = NULL;

	/* Reach the fallback dial before firing its deadline. */
	test_drive_once(loop);
	T_CHECK(STUB.dialer_do_calls == 1);
	T_CHECK(s->stats.num_halfopen == 1);
	fire_timeout(loop);

	/* forward_process_cb fell back to direct dial; dialer_do called once. */
	T_EXPECT_EQ(STUB.dialer_do_calls, 1);
	T_EXPECT_EQ(STUB.dialer_cancel_calls, 1);
	T_EXPECT_EQ(s->stats.num_halfopen, (size_t)0);
	T_EXPECT_EQ(s->num_sessions, (size_t)0);

	fixture_close_fd(peer_fd);
}
#endif /* WITH_RULESET */

/* num_halfopen must not underflow on repeated creation/cancellation. */
T_DECLARE_CASE(forward_num_halfopen_no_underflow)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct dialreq *base_req = f->base_req;

	STUB.hold_timeout = true;
	STUB.dialer_mode = STUB_DIALER_NONE;
	set_ipv4_addr(&base_req->addr, 80);
	s->basereq = base_req;

	/* Repeated accept/timeout cycles share one num_halfopen counter, so a
	 * cross-cycle double-decrement would underflow the unsigned counter to a
	 * huge value here -- which a fresh-server-per-iteration loop could never
	 * observe. A few cycles suffice; no magic large repeat count. */
	for (int cycle = 0; cycle < 3; cycle++) {
		struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
		int accepted_fd = -1, peer_fd = -1;
		make_socketpair(&accepted_fd, &peer_fd);

		fixture_forward_serve(
			s, loop, accepted_fd,
			(const struct sockaddr *)&accepted_sa);
		T_CHECK(STUB.dialer_do_calls == cycle + 1);
		T_EXPECT_EQ(s->stats.num_halfopen, (size_t)1);

		fire_timeout(loop);

		T_EXPECT_EQ(s->stats.num_halfopen, (size_t)0);
		T_EXPECT_EQ(s->num_sessions, (size_t)0);

		fixture_close_fd(peer_fd);
	}
}

#if WITH_RULESET
/* Tearing a context down while an async ruleset dispatch is still outstanding
 * must cancel the ruleset state (forward_ctx_stop STATE_PROCESS). */
T_DECLARE_CASE(forward_ruleset_async_timeout_cancels_ruleset)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int peer_fd = -1;

	STUB.hold_timeout = true;
	STUB.dialer_mode = STUB_DIALER_NONE;
	STUB.ruleset_mode = STUB_RULESET_ASYNC_OK;
	set_ipv4_addr(&base_req->addr, 80);

	s->basereq = base_req;
	s->ruleset = (struct ruleset *)s;
	make_socketpair(&accepted_fd, &peer_fd);

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);
	test_drive_once(loop);
	T_CHECK(STUB.ruleset_pending_cb != NULL);

	/* Fire only after the async dispatch has become observable. */
	T_CHECK(STUB.ruleset_route_calls == 1);
	T_CHECK(s->stats.num_halfopen == 1);
	fire_timeout(loop);

	T_EXPECT_EQ(STUB.ruleset_cancel_calls, 1);
	T_EXPECT_EQ(STUB.dialer_do_calls, 0);
	T_EXPECT_EQ(s->stats.num_reject_timeout, (uint_least64_t)1);
	T_EXPECT_EQ(s->stats.num_halfopen, (size_t)0);
	T_EXPECT_EQ(s->num_sessions, (size_t)0);

	fixture_close_fd(peer_fd);
}

/* The opposite teardown window: the ruleset completed in this same loop sweep,
 * so w_finish is pending with a delivered dialreq that ruleset_cb has not taken
 * ownership of yet. forward_ctx_stop must drop that event, releasing the
 * request and keeping it from firing into the freed context. */
T_DECLARE_CASE(forward_ruleset_completed_teardown_cancels_request)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	struct dialreq *base_req = f->base_req;
	int accepted_fd = -1;
	int peer_fd = -1;

	STUB.dialer_mode = STUB_DIALER_NONE;
	STUB.ruleset_mode = STUB_RULESET_ASYNC_OK;
	set_ipv4_addr(&base_req->addr, 80);

	s->basereq = base_req;
	s->ruleset = (struct ruleset *)s;
	make_socketpair(&accepted_fd, &peer_fd);

	fixture_forward_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);
	test_drive_once(loop);
	T_CHECK(STUB.ruleset_pending_cb != NULL);

	/* Complete the request, but leave the event for the next loop sweep --
	 * which the teardown below preempts */
	struct ruleset_callback *restrict cb = deliver_pending_ruleset(loop);
	T_CHECK(ev_is_pending(&cb->w_finish));

	T_EXPECT_EQ(gc_finalizeall(), (size_t)1);

	/* The cleared event must not reach the freed context */
	test_drive_once(loop);
	/* The delivered request was released, and by ruleset_request_cancel
	 * alone: a completed operation is already detached from ruleset_cancel */
	T_EXPECT_EQ(STUB.dialreq_free_calls, 1);
	T_EXPECT_EQ(STUB.ruleset_cancel_calls, 0);
	T_EXPECT_EQ(STUB.dialer_do_calls, 0);
	T_EXPECT_EQ(s->stats.num_halfopen, (size_t)0);
	T_EXPECT_EQ(s->num_sessions, (size_t)0);

	fixture_close_fd(peer_fd);
}
#endif /* WITH_RULESET */

#if WITH_TPROXY && WITH_RULESET
/* Route the socket destination through the matching address-family entry. */
T_DECLARE_SUBCASE(tproxy_ruleset_route_case, const bool ipv6)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	union sockaddr_max accepted_sa = { 0 };
	int accepted_fd = -1;
	union sockaddr_max dest = { 0 };
	socklen_t destlen = sizeof(dest);
	char request[64];

	STUB.dialreq_available = true;
	STUB.dialer_mode = STUB_DIALER_FAIL;
	STUB.ruleset_mode = STUB_RULESET_ASYNC_OK;

	accepted_sa.sa.sa_family = ipv6 ? AF_INET6 : AF_INET;
	accepted_fd =
		ipv6 ? make_bound_ipv6_socket() : make_bound_ipv4_socket();
	T_CHECK(getsockname(accepted_fd, &dest.sa, &destlen) == 0);
	T_CHECK(dest.sa.sa_family == accepted_sa.sa.sa_family);
	T_CHECK(destlen == (ipv6 ? sizeof(struct sockaddr_in6) :
				   sizeof(struct sockaddr_in)));
	const unsigned port =
		ntohs(ipv6 ? dest.in6.sin6_port : dest.in.sin_port);
	T_CHECK(port != 0);
	(void)snprintf(
		request, sizeof(request), ipv6 ? "[::1]:%u" : "127.0.0.1:%u",
		port);
	s->ruleset = (struct ruleset *)s;

	fixture_tproxy_serve(s, loop, accepted_fd, &accepted_sa.sa);
	static max_align_t replacement;
	s->ruleset = (struct ruleset *)&replacement;
	test_drive_once(loop);

	complete_pending_ruleset(loop);

	T_EXPECT(STUB.dispatched_ruleset == (struct ruleset *)&replacement);
	T_EXPECT(!STUB.dispatched_with_creds);
	T_EXPECT_EQ(STUB.ruleset_resolve_calls, 0);
	T_EXPECT_EQ(STUB.ruleset_route_calls, ipv6 ? 0 : 1);
	T_EXPECT_EQ(STUB.ruleset_route6_calls, ipv6 ? 1 : 0);
	T_EXPECT_STREQ(STUB.ruleset_request, request);
	T_EXPECT_EQ(STUB.dialer_do_calls, 1);
	T_EXPECT_EQ(STUB.dialreq_free_calls, 1);
	T_EXPECT_EQ(STUB.dialer_cancel_calls, 1);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 0);
	T_EXPECT_EQ(s->stats.num_reject_upstream, (uint_least64_t)1);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, 0);
	errno = 0;
	T_EXPECT_EQ(fcntl(accepted_fd, F_GETFD), -1);
	T_EXPECT_EQ(errno, EBADF);
}

T_DECLARE_CASE(tproxy_ruleset_route_ipv4)
{
	T_CALL_SUBCASE(tproxy_ruleset_route_case, false);
}

T_DECLARE_CASE(tproxy_ruleset_route_ipv6)
{
	T_CALL_SUBCASE(tproxy_ruleset_route_case, true);
}

/* SIGHUP may clear s->ruleset between tproxy_serve and tproxy_process_cb. The
 * connection is then served as the reloaded no-ruleset configuration serves a
 * new one: dialed directly to its original destination, not rejected. */
T_DECLARE_CASE(tproxy_ruleset_null_after_sighup)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	int accepted_fd = -1;

	STUB.dialaddr_set_ok = true;
	STUB.dialer_mode = STUB_DIALER_FAIL;

	accepted_fd = make_bound_ipv4_socket();
	s->ruleset = (struct ruleset *)s;

	fixture_tproxy_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);

	/* Simulate SIGHUP clearing ruleset before idle watcher fires. */
	s->ruleset = NULL;
	ev_run(loop, EVRUN_NOWAIT);

	/* The socket destination was dialed directly, not rejected by policy */
	T_EXPECT_EQ(STUB.ruleset_route_calls, 0);
	T_EXPECT_EQ(STUB.dialaddr_set_calls, 1);
	T_EXPECT_EQ(STUB.dialer_do_calls, 1);
	T_EXPECT_EQ(STUB.dialreq_free_calls, 1);
	T_EXPECT_EQ(s->stats.num_reject_ruleset, (uint_least64_t)0);
	T_EXPECT_EQ(s->stats.num_reject_upstream, (uint_least64_t)1);
	T_EXPECT_EQ(s->stats.num_halfopen, (size_t)0);
	T_EXPECT_EQ(s->num_sessions, (size_t)0);
}

/* tproxy_process_cb's default: branch: an accepted fd whose getsockname family
 * is neither AF_INET nor AF_INET6 (here AF_UNIX) is rejected without dialing. */
T_DECLARE_CASE(tproxy_unsupported_af_rejects)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	int accepted_fd = -1;
	int peer_fd = -1;

	/* An AF_UNIX socket: getsockname reports AF_UNIX */
	make_socketpair(&accepted_fd, &peer_fd);
	s->ruleset = (struct ruleset *)s;

	fixture_tproxy_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);
	ev_run(loop, EVRUN_NOWAIT);

	T_EXPECT_EQ(STUB.dialer_do_calls, 0);
	T_EXPECT_EQ(STUB.ruleset_route_calls, 0);
	T_EXPECT_EQ(s->stats.num_halfopen, (size_t)0);
	T_EXPECT_EQ(s->num_sessions, (size_t)0);

	fixture_close_fd(peer_fd);
}

/* tproxy_getdest's failure branch: getsockname fails on a non-socket accepted
 * fd (a pipe end, ENOTSOCK), so the connection is rejected without dialing. */
T_DECLARE_CASE(tproxy_getdest_failure_rejects)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	int pipefd[2] = { -1, -1 };

	T_CHECK(pipe(pipefd) == 0);
	fixture_track_fd(pipefd[0]);
	fixture_track_fd(pipefd[1]);
	s->ruleset = (struct ruleset *)s;

	/* The read end is handed in as the accepted fd; getsockname will fail */
	fixture_tproxy_serve(
		s, loop, pipefd[0], (const struct sockaddr *)&accepted_sa);
	ev_run(loop, EVRUN_NOWAIT);

	T_EXPECT_EQ(STUB.dialer_do_calls, 0);
	T_EXPECT_EQ(s->stats.num_halfopen, (size_t)0);
	T_EXPECT_EQ(s->num_sessions, (size_t)0);

	fixture_close_fd(pipefd[1]);
}
#endif /* WITH_TPROXY && WITH_RULESET */

#if WITH_TPROXY
T_DECLARE_SUBCASE(tproxy_dialer_fail_case, const bool ipv6)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	f->config = test_conf;
	s->conf = &f->config;
	s->resolver = (struct resolver *)&f->resolver_tag;
	union sockaddr_max accepted_sa = { 0 };
	int accepted_fd = -1;
	union sockaddr_max dest = { 0 };
	socklen_t destlen = sizeof(dest);

	STUB.dialreq_available = true;
	STUB.dialaddr_set_ok = true;
	STUB.dialer_mode = STUB_DIALER_FAIL;

	accepted_sa.sa.sa_family = ipv6 ? AF_INET6 : AF_INET;
	accepted_fd =
		ipv6 ? make_bound_ipv6_socket() : make_bound_ipv4_socket();
	T_CHECK(getsockname(accepted_fd, &dest.sa, &destlen) == 0);
	T_CHECK(dest.sa.sa_family == accepted_sa.sa.sa_family);
	T_CHECK(destlen == (ipv6 ? sizeof(struct sockaddr_in6) :
				   sizeof(struct sockaddr_in)));
	const unsigned port =
		ntohs(ipv6 ? dest.in6.sin6_port : dest.in.sin_port);
	T_CHECK(port != 0);

	fixture_tproxy_serve(s, loop, accepted_fd, &accepted_sa.sa);

	T_EXPECT_EQ(STUB.dialaddr_set_calls, 1);
	T_EXPECT(STUB.dialer_used_created_request);
	T_EXPECT_EQ(STUB.dialaddr_set_len, destlen);
	T_EXPECT_EQ(STUB.dialer_do_calls, 1);
	T_CALL_SUBCASE(expect_dialer_handoff, s);
	if (ipv6) {
		T_EXPECT_EQ(STUB.dialer_target.type, ATYP_INET6);
		T_EXPECT_MEMEQ(
			&STUB.dialer_target.in6, &in6addr_loopback,
			sizeof(in6addr_loopback));
	} else {
		T_EXPECT_EQ(STUB.dialer_target.type, ATYP_INET);
		T_EXPECT_EQ(
			STUB.dialer_target.in.s_addr, dest.in.sin_addr.s_addr);
	}
	T_EXPECT_EQ(STUB.dialer_target.port, port);
	T_EXPECT_EQ(STUB.dialreq_free_calls, 1);
	T_EXPECT_EQ(STUB.dialer_cancel_calls, 1);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 0);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	/* The counter this path uniquely updates */
	T_EXPECT_EQ(s->stats.num_reject_upstream, (uint_least64_t)1);
	T_EXPECT_EQ(s->num_sessions, 0);
	errno = 0;
	T_EXPECT_EQ(fcntl(accepted_fd, F_GETFD), -1);
	T_EXPECT_EQ(errno, EBADF);
}

T_DECLARE_CASE(tproxy_dialer_fail_uses_socket_destination)
{
	T_CALL_SUBCASE(tproxy_dialer_fail_case, false);
}

T_DECLARE_CASE(tproxy_dialer_fail_uses_ipv6_socket_destination)
{
	T_CALL_SUBCASE(tproxy_dialer_fail_case, true);
}

/* No-ruleset tproxy path where tproxy_makereq() fails (dialaddr_set rejects
 * the destination): the req == NULL cleanup branch must unwind cleanly. */
T_DECLARE_CASE(tproxy_makereq_failure_cleans_up)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	int accepted_fd = -1;

	STUB.dialreq_available = true;
	STUB.dialaddr_set_ok = false;

	accepted_fd = make_bound_ipv4_socket();

	fixture_tproxy_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);

	T_EXPECT_EQ(STUB.dialaddr_set_calls, 1);
	T_EXPECT_EQ(STUB.dialer_do_calls, 0);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 0);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, 0);
}

/* No-ruleset tproxy path where tproxy_makereq() cannot allocate the request:
 * the connection is dropped before dialaddr_set or any dial, and the accepted
 * fd is closed. */
T_DECLARE_CASE(tproxy_makereq_oom_closes_accepted)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	int accepted_fd = -1;

	STUB.dialreq_available = false;
	STUB.dialaddr_set_ok = true;

	accepted_fd = make_bound_ipv4_socket();

	fixture_tproxy_serve(
		s, loop, accepted_fd, (const struct sockaddr *)&accepted_sa);

	T_EXPECT_EQ(STUB.dialaddr_set_calls, 0);
	T_EXPECT_EQ(STUB.dialer_do_calls, 0);
	T_EXPECT_EQ(STUB.dialreq_free_calls, 0);
	T_EXPECT_EQ(s->stats.num_request, 1);
	T_EXPECT_EQ(s->stats.num_success, 0);
	T_EXPECT_EQ(s->stats.num_halfopen, 0);
	T_EXPECT_EQ(s->num_sessions, 0);
	/* Nothing opened a descriptor since, so a closed fd is still EBADF */
	errno = 0;
	T_EXPECT_EQ(fcntl(accepted_fd, F_GETFD), -1);
	T_EXPECT_EQ(errno, EBADF);
}
#endif /* WITH_TPROXY */

enum fixture_failure_phase {
	FIXTURE_OWNS_SOCKETS,
	FIXTURE_DIAL_PENDING,
	FIXTURE_TRANSFER_RUNNING,
#if WITH_RULESET
	FIXTURE_RULESET_IDLE,
	FIXTURE_RULESET_PENDING,
	FIXTURE_RULESET_DELIVERED,
#endif
#if WITH_TPROXY
	FIXTURE_TPROXY_DIAL_PENDING,
#endif
	FIXTURE_FAILURE_PHASE_COUNT,
};

static enum fixture_failure_phase g_failure_phase;
static int g_failure_fds[4];

T_DECLARE_CASE(forward_fixture_fails_expectation)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	struct server *s = &f->server;
	struct ev_loop *loop = s->loop;
	const struct sockaddr_in accepted_sa = { .sin_family = AF_INET };
	set_ipv4_addr(&f->base_req->addr, 80);
	s->basereq = f->base_req;
	test_conf.timeout = 7.0;
	STUB.hold_timeout = true;
	logcap_start(LOG_LEVEL_VERBOSE);
	make_socketpair(&g_failure_fds[0], &g_failure_fds[1]);
	if (g_failure_phase == FIXTURE_OWNS_SOCKETS) {
		T_EXPECT(false);
	}
	if (g_failure_phase == FIXTURE_TRANSFER_RUNNING) {
		make_socketpair(&g_failure_fds[2], &g_failure_fds[3]);
		STUB.dialer_mode = STUB_DIALER_SUCCESS;
		STUB.dialer_result_fd = g_failure_fds[2];
	}
#if WITH_RULESET
	if (g_failure_phase >= FIXTURE_RULESET_IDLE &&
	    g_failure_phase <= FIXTURE_RULESET_DELIVERED) {
		s->ruleset = (struct ruleset *)s;
		STUB.ruleset_mode = STUB_RULESET_ASYNC_OK;
	}
#endif
#if WITH_TPROXY
	if (g_failure_phase == FIXTURE_TPROXY_DIAL_PENDING) {
		fixture_close_fd(g_failure_fds[0]);
		g_failure_fds[0] = make_bound_ipv4_socket();
		STUB.dialaddr_set_ok = true;
		fixture_tproxy_serve(
			s, loop, g_failure_fds[0],
			(const struct sockaddr *)&accepted_sa);
	} else
#endif /* WITH_TPROXY */
	{
		fixture_forward_serve(
			s, loop, g_failure_fds[0],
			(const struct sockaddr *)&accepted_sa);
	}
#if WITH_RULESET
	if (g_failure_phase == FIXTURE_RULESET_PENDING ||
	    g_failure_phase == FIXTURE_RULESET_DELIVERED) {
		test_drive_once(loop);
		T_CHECK(STUB.ruleset_pending_cb != NULL);
		if (g_failure_phase == FIXTURE_RULESET_DELIVERED) {
			const struct ruleset_callback *cb =
				deliver_pending_ruleset(loop);
			T_CHECK(ev_is_pending(&cb->w_finish));
		}
	}
#endif /* WITH_RULESET */
	T_CHECK(STUB.held_timeout != NULL);
	if (g_failure_phase == FIXTURE_TRANSFER_RUNNING) {
		T_CHECK(STUB.xfer_count == 1);
		T_CHECK(s->num_sessions == 1);
	} else {
		T_CHECK(s->stats.num_halfopen == 1);
	}
	T_EXPECT(false);
}

struct fixture_output {
	FILE *file;
	char *data;
	size_t len;
};

static void fixture_close_output(void *data)
{
	struct fixture_output *out = data;
	T_CHECK(fclose(out->file) == 0);
	free(out->data);
	free(out);
}

T_DECLARE_CASE(forward_failed_expectation_cleans_fixture)
{
	struct fixture_output *out = calloc(1, sizeof(*out));
	T_CHECK(out != NULL);
	out->file = open_memstream(&out->data, &out->len);
	T_CHECK(out->file != NULL);
	T_CLEANUP(fixture_close_output, out);
	for (int phase = 0; phase < FIXTURE_FAILURE_PHASE_COUNT; phase++) {
		g_failure_phase = (enum fixture_failure_phase)phase;
		for (size_t i = 0; i < ARRAY_SIZE(g_failure_fds); i++) {
			g_failure_fds[i] = -1;
		}
		T_DECLARE_CTX(nested);
		nested.out = out->file;
		T_RUN_CASE(nested, forward_fixture_fails_expectation);
		T_EXPECT_EQ(nested.failed, 1);
		for (size_t i = 0; i < ARRAY_SIZE(g_failure_fds); i++) {
			if (g_failure_fds[i] >= 0) {
				errno = 0;
				T_EXPECT_EQ(
					fcntl(g_failure_fds[i], F_GETFD), -1);
				T_EXPECT_EQ(errno, EBADF);
			}
		}
		T_EXPECT(g_fixture == NULL);
		T_EXPECT(STUB.held_timeout == NULL);
		T_EXPECT_EQ(STUB.xfer_count, 0);
#if WITH_RULESET
		T_EXPECT(STUB.ruleset_pending_cb == NULL);
		T_EXPECT(STUB.ruleset_selfptr == NULL);
#endif
		T_EXPECT_EQ(test_conf.timeout, 1.0);
		T_EXPECT_EQ(gc_finalizeall(), (size_t)0);
		T_RUN_CASE(nested, forward_timeout_cancels_pending_dialer);
#if WITH_RULESET
		T_RUN_CASE(nested, forward_ruleset_reject);
		T_EXPECT_EQ(nested.passed, 2);
#else
		T_EXPECT_EQ(nested.passed, 1);
#endif
		T_EXPECT_EQ(nested.failed, 1);
	}
}

T_DECLARE_CASE(context_allocation_failure)
{
	struct forward_fixture *f = fixture_new();
	T_CLEANUP(fixture_destroy, f);
	int accepted_fd, peer_fd;
	make_socketpair(&accepted_fd, &peer_fd);
	const struct sockaddr_in sa = { .sin_family = AF_INET };
	context_alloc_fail = true;
	fixture_forward_serve(
		&f->server, f->server.loop, accepted_fd,
		(const struct sockaddr *)&sa);
	T_EXPECT(!context_alloc_fail);
	T_EXPECT_EQ(fcntl(accepted_fd, F_GETFD), -1);
	T_EXPECT_EQ(errno, EBADF);
	T_EXPECT_EQ(f->server.stats.num_halfopen, 0);
	T_EXPECT_EQ(f->server.stats.num_request, 0);
	T_EXPECT_EQ(f->server.num_sessions, 0);
	T_EXPECT_EQ(STUB.dialer_do_calls, 0);
	T_EXPECT_EQ(gc_finalizeall(), 0);
	T_EXPECT_EQ(ev_run(f->server.loop, EVRUN_NOWAIT), 0);
	fixture_close_fd(peer_fd);
}

T_DECLARE_CASE(context_allocation_failure_recovers)
{
	T_DECLARE_CTX(nested);
	T_RUN_CASE(nested, context_allocation_failure);
	T_EXPECT_EQ(nested.failed, 0);
	T_RUN_CASE(nested, forward_dialer_fail_updates_stats);
	T_EXPECT_EQ(nested.failed, 0);
	T_EXPECT_EQ(nested.passed, 2);
}

/* -------------------------------------------------------------------------
 * bench - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * main - test runner.
 * ---------------------------------------------------------------------- */

static const struct testing_suite suite[] = {
	T_CASE(context_allocation_failure_recovers),
	T_CASE(forward_dialer_fail_updates_stats),
	T_CASE(forward_timeout_cancels_pending_dialer),
	T_CASE(forward_bidir_timeout_connected_then_finished),
#if WITH_SPLICE
	T_CASE(forward_session_handoff_with_splice),
#endif
	T_CASE(forward_close_log_omits_handed_off_fd),
	T_CASE(forward_commit_xfer_serve_failure_recovers),
	T_CASE(forward_direct_dialreq_oom_closes_accepted),
	T_CASE(forward_num_halfopen_no_underflow),
	T_CASE(forward_failed_expectation_cleans_fixture),
#if WITH_RULESET
	T_CASE(forward_ruleset_async_timeout_cancels_ruleset),
	T_CASE(forward_ruleset_completed_teardown_cancels_request),
	T_CASE(forward_ruleset_forward_hook_commits),
	T_CASE(forward_ruleset_async_then_dialer_fail),
	T_CASE(forward_ruleset_route_ipv4),
	T_CASE(forward_ruleset_route_ipv6),
	T_CASE(forward_ruleset_reject),
	T_CASE(forward_ruleset_sync_dispatch_fail_counts_reject),
	T_CASE(forward_ruleset_null_after_sighup),
#endif /* WITH_RULESET */
#if WITH_TPROXY
	T_CASE(tproxy_dialer_fail_uses_socket_destination),
	T_CASE(tproxy_dialer_fail_uses_ipv6_socket_destination),
	T_CASE(tproxy_makereq_failure_cleans_up),
	T_CASE(tproxy_makereq_oom_closes_accepted),
#endif
#if WITH_TPROXY && WITH_RULESET
	T_CASE(tproxy_ruleset_route_ipv4),
	T_CASE(tproxy_ruleset_route_ipv6),
	T_CASE(tproxy_ruleset_null_after_sighup),
	T_CASE(tproxy_unsupported_af_rejects),
	T_CASE(tproxy_getdest_failure_rejects),
#endif
	T_SUITE_END,
};

int main(int argc, char **argv)
{
	return testing_main(argc, argv, suite);
}
