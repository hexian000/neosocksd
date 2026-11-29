/* neosocksd (c) 2023-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/* Unit tests for api_server.c; mocked: server, ruleset, resolver, content_writer. */

#include "api_server.h"

#include "conf.h"
#include "proto/http.h"
#include "resolver.h"
#include "ruleset/ruleset.h"
#include "server.h"

#include "io/stream.h"
#include "meta/arraysize.h"
#include "os/clock.h"
#include "os/socket.h"
#include "utils/buffer.h"
#include "utils/gc.h"
#include "utils/slog.h"
#include "utils/testing.h"

#include <ev.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <netinet/in.h>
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

/* Only the request-reader construction window is faulted; stream allocation,
 * body and context frees remain observable through response teardown. */
static struct reader_fault_state {
	bool active;
	bool constructing;
	size_t fail_at;
	size_t calls;
	size_t allocated;
	size_t freed;
	void *streams[2];
	const void *body;
	void *context;
	size_t body_freed;
	size_t context_freed;
} reader_fault;

void *__real_malloc(size_t size);
void __real_free(void *ptr);

void *__wrap_malloc(const size_t size)
{
	if (reader_fault.constructing &&
	    ++reader_fault.calls == reader_fault.fail_at) {
		return NULL;
	}
	void *ptr = __real_malloc(size);
	if (reader_fault.constructing && ptr != NULL) {
		T_CHECK(reader_fault.allocated <
			ARRAY_SIZE(reader_fault.streams));
		reader_fault.streams[reader_fault.allocated++] = ptr;
	}
	return ptr;
}

void __wrap_free(void *ptr)
{
	if (reader_fault.active && ptr != NULL) {
		for (size_t i = 0; i < ARRAY_SIZE(reader_fault.streams); i++) {
			if (reader_fault.streams[i] == ptr) {
				reader_fault.streams[i] = NULL;
				reader_fault.freed++;
			}
		}
		if (reader_fault.body == ptr) {
			reader_fault.body = NULL;
			reader_fault.body_freed++;
		}
		if (reader_fault.context == ptr) {
			reader_fault.context = NULL;
			reader_fault.context_freed++;
		}
	}
	__real_free(ptr);
}

struct io_stream *test_content_reader_vbuf(
	const struct vbuffer *restrict cbuf,
	const enum content_encodings encoding)
{
	if (!reader_fault.active) {
		return content_reader_vbuf(cbuf, encoding);
	}
	T_CHECK(cbuf != NULL);
	reader_fault.body = cbuf;
	reader_fault.constructing = true;
	struct io_stream *reader = content_reader_vbuf(cbuf, encoding);
	reader_fault.constructing = false;
	return reader;
}

static bool context_alloc_fail;

void *test_context_malloc(const size_t size)
{
	if (context_alloc_fail) {
		context_alloc_fail = false;
		return NULL;
	}
	void *ptr = malloc(size);
	if (reader_fault.active) {
		T_CHECK(reader_fault.context == NULL);
		reader_fault.context = ptr;
	}
	return ptr;
}

/* -------------------------------------------------------------------------
 * Virtual clocks drive request timeouts and sample CPU load without waiting.
 * The process CPU clock advances independently of elapsed time.
 * ---------------------------------------------------------------------- */

static bool g_vclock_on = false;
static double g_vclock_sec = 0.0;
static time_t g_vcpu_sec;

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
#ifdef CLOCK_PROCESS_CPUTIME_ID
		if (clk == CLOCK_PROCESS_CPUTIME_ID) {
			*ts = (struct timespec){ .tv_sec = g_vcpu_sec };
			return 0;
		}
#endif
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

/* Freeze virtual time at the current real instant so a timer armed in real time
 * has a consistent virtual deadline the test crosses by advancing. The case
 * must keep that timeout too large for real elapsed setup time to reach, since
 * the arming happens before the freeze. */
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
	g_vcpu_sec = 0;
}

/* -------------------------------------------------------------------------
 * mock - collaborator stubs (server, ruleset, resolver) and shared fixtures.
 * ---------------------------------------------------------------------- */

/* Timeout cases arm the request timer explicitly. Ordinary socketpair
 * exchanges are bounded by event-loop turns. */
static struct config test_conf;

static struct resolver_stats resolver_stub_stats = {
	.num_query = 7,
	.num_success = 5,
};

const struct resolver_stats *resolver_stats(const struct resolver *restrict r)
{
	(void)r;
	return &resolver_stub_stats;
}

static size_t server_stats_calls;

void server_stats(
	const struct server *restrict s, struct server_stats *restrict out)
{
	server_stats_calls++;
	*out = s->stats;
	out->num_accept = 0;
	out->num_serve = 0;
	for (size_t i = 0; i < s->num_listeners; i++) {
		const struct listener_stats *restrict lst =
			&s->listeners[i].stats;
		out->num_accept += lst->num_accept;
		out->num_serve += lst->num_serve;
	}
	out->num_sessions = s->num_sessions;
	out->byt_up = s->byt_up;
	out->byt_down = s->byt_down;
}

#if WITH_RULESET
/* A string argument a ruleset stub received, copied out of the caller's
 * request buffers, which do not outlive the call. */
struct stub_arg {
	bool present;
	char str[64];
};

static void stub_arg_record(struct stub_arg *restrict a, const char *s)
{
	a->present = (s != NULL);
	a->str[0] = '\0';
	if (s != NULL) {
		(void)snprintf(a->str, sizeof(a->str), "%s", s);
	}
}

static struct {
	bool invoke_ok;
	bool update_ok;
	bool gc_ok;
	bool rpcall_ok;
	bool rpcall_null_result;
	bool rpcall_auto_finish;
	bool rpcall_publish_then_fail;
	bool rpcall_finish_then_fail;
	bool stats_ok;

	const char *errstr;
	size_t errlen;
	const char *stats_str;
	size_t stats_len;
	const char *rpcall_result;
	size_t rpcall_resultlen;

	size_t vmstats_count;
	struct ruleset_vmstats vmstats_before;
	struct ruleset_vmstats vmstats_after;

	struct ruleset_state *rpcstate;
	/* The out-pointer ruleset_rpcall wrote *state through (== &ctx->rpcstate);
	 * production state_complete nulls it when the call completes, so the stub
	 * retains it to do the same and stay faithful to the teardown paths */
	struct ruleset_state **rpcstate_out;
	struct ruleset_callback *pending_rpcall;
	size_t cancel_count;
	unsigned char body[4096];
	size_t body_len;
	size_t body_call_count;
	int body_error;
	size_t update_call_count;
	struct stub_arg update_modname;
	struct stub_arg update_chunkname;
	size_t stats_call_count;
	double stats_dt;
	struct stub_arg stats_query;
	bool metrics_ok;
	const char *metrics_str;
	size_t metrics_len;
	size_t metrics_call_count;
	const char *healthy_str;
	size_t healthy_len;
	size_t healthy_call_count;
	struct ev_loop *loop;
} RS = {
	.invoke_ok = true,
	.update_ok = true,
	.gc_ok = true,
	.rpcall_ok = true,
	.rpcall_null_result = false,
	.rpcall_auto_finish = false,
	.rpcall_publish_then_fail = false,
	.rpcall_finish_then_fail = false,
	.stats_ok = true,
	.errstr = "ruleset error",
	.errlen = sizeof("ruleset error") - 1,
	.stats_str = "ruleset stats\n",
	.stats_len = sizeof("ruleset stats\n") - 1,
	.metrics_ok = false,
	.metrics_str = "custom_metric 1\n",
	.metrics_len = sizeof("custom_metric 1\n") - 1,
	.healthy_str = NULL,
	.healthy_len = 0,
	.rpcall_result = "ok",
	.rpcall_resultlen = 2,
	.vmstats_count = 0,
	.vmstats_before = {
		.num_object = 128,
		.byt_allocated = (size_t)1024 * 1024,
		.num_events = 0,
	},
	.vmstats_after = {
		.num_object = 64,
		.byt_allocated = (size_t)512 * 1024,
		.num_events = 0,
	},
	.rpcstate = NULL,
	.pending_rpcall = NULL,
	.cancel_count = 0,
	.stats_call_count = 0,
	.loop = NULL,
};

enum writer_failure {
	WRITER_OK,
	WRITER_NEW_ERROR,
	WRITER_WRITE_ERROR,
	WRITER_CLOSE_ERROR,
};

static struct writer_stub_state {
	enum writer_failure failure;
	struct ruleset_callback *callback;
	size_t new_count;
	size_t write_count;
	size_t close_count;
	size_t active_count;
	size_t partial_len;
	enum content_encodings encoding;
	bool result_cleared;
} writer_stub;

static int test_content_write(void *stream, const void *buf, size_t *len)
{
	struct io_stream *const s = stream;
	writer_stub.write_count++;
	if (writer_stub.failure == WRITER_WRITE_ERROR) {
		*len /= 2;
		const int err = io_stream_write(s->data, buf, len);
		writer_stub.partial_len = *len;
		return err != 0 ? err : EIO;
	}
	return io_stream_write(s->data, buf, len);
}

static int test_content_close(void *stream)
{
	struct io_stream *const s = stream;
	writer_stub.close_count++;
	writer_stub.active_count--;
	const int err = io_stream_close(s->data);
	free(s);
	return writer_stub.failure == WRITER_CLOSE_ERROR ? EIO : err;
}

struct io_stream *test_content_writer(
	struct vbuffer **restrict pvbuf, const size_t bufsize,
	const enum content_encodings encoding)
{
	if (writer_stub.failure == WRITER_OK) {
		return content_writer(pvbuf, bufsize, encoding);
	}
	writer_stub.new_count++;
	writer_stub.encoding = encoding;
	writer_stub.result_cleared =
		writer_stub.callback == NULL ||
		writer_stub.callback->rpcall.result == NULL;
	if (writer_stub.failure == WRITER_NEW_ERROR) {
		return NULL;
	}
	struct io_stream *const base = content_writer(pvbuf, bufsize, encoding);
	T_CHECK(base != NULL);
	struct io_stream *const s = malloc(sizeof(*s));
	T_CHECK(s != NULL);
	static const struct io_stream_vftable vftable = {
		.write = test_content_write,
		.close = test_content_close,
	};
	*s = (struct io_stream){
		.vftable = &vftable,
		.data = base,
	};
	writer_stub.active_count++;
	return s;
}

static void reset_writer_stub(void *data)
{
	(void)data;
	writer_stub.failure = WRITER_OK;
	writer_stub.callback = NULL;
}

static int ruleset_state_tag = 0;

static void reset_ruleset_stub(void)
{
	/* Clear a virtual clock a prior timeout case may have left enabled on a
	 * T_EXPECT failure path */
	vclock_stop();
	RS.invoke_ok = true;
	RS.update_ok = true;
	RS.gc_ok = true;
	RS.rpcall_ok = true;
	RS.rpcall_null_result = false;
	RS.rpcall_auto_finish = false;
	RS.rpcall_publish_then_fail = false;
	RS.rpcall_finish_then_fail = false;
	RS.stats_ok = true;
	RS.errstr = "ruleset error";
	RS.errlen = sizeof("ruleset error") - 1;
	RS.stats_str = "ruleset stats\n";
	RS.stats_len = sizeof("ruleset stats\n") - 1;
	RS.rpcall_result = "ok";
	RS.rpcall_resultlen = 2;
	RS.vmstats_count = 0;
	RS.vmstats_before = (struct ruleset_vmstats){
		.num_object = 128,
		.byt_allocated = (size_t)1024 * 1024,
		.num_events = 0,
	};
	RS.vmstats_after = (struct ruleset_vmstats){
		.num_object = 64,
		.byt_allocated = (size_t)512 * 1024,
		.num_events = 0,
	};
	RS.rpcstate = NULL;
	RS.rpcstate_out = NULL;
	RS.pending_rpcall = NULL;
	RS.cancel_count = 0;
	RS.body_len = 0;
	RS.body_call_count = 0;
	RS.body_error = 0;
	RS.update_call_count = 0;
	RS.update_modname = (struct stub_arg){ .present = false };
	RS.update_chunkname = (struct stub_arg){ .present = false };
	RS.stats_call_count = 0;
	RS.stats_dt = 0.0;
	RS.stats_query = (struct stub_arg){ .present = false };
	RS.metrics_ok = false;
	RS.metrics_str = "custom_metric 1\n";
	RS.metrics_len = sizeof("custom_metric 1\n") - 1;
	RS.metrics_call_count = 0;
	RS.healthy_str = NULL;
	RS.healthy_len = 0;
	RS.healthy_call_count = 0;
	RS.loop = NULL;
}

/* Write the rpcall result into the callback. The real cfunc_rpcall() leaves
 * rpcall.result untouched until completion (rpcall_finish), so this runs only
 * when the call finishes -- never at ruleset_rpcall() return for a pending
 * call -- keeping the stub faithful to the pending-teardown path. */
static void set_rpcall_result(struct ruleset_callback *restrict callback)
{
	if (RS.rpcall_null_result) {
		callback->rpcall.result = NULL;
		callback->rpcall.resultlen = 0;
		return;
	}
	/* rpcall_cb() takes ownership and free()s this */
	char *const copy = malloc(RS.rpcall_resultlen);
	T_CHECK(copy != NULL);
	memcpy(copy, RS.rpcall_result, RS.rpcall_resultlen);
	callback->rpcall.result = copy;
	callback->rpcall.resultlen = RS.rpcall_resultlen;
}

static void finish_rpcall(struct ev_loop *loop)
{
	if (RS.pending_rpcall == NULL) {
		return;
	}
	set_rpcall_result(RS.pending_rpcall);
	/* Production state_complete() nulls *selfptr (== ctx->rpcstate) when the
	 * call completes, before rpcall_cb is dispatched; mirror it so teardown
	 * in the completed-but-undispatched window sees rpcstate == NULL */
	if (RS.rpcstate_out != NULL) {
		*RS.rpcstate_out = NULL;
	}
	ev_feed_event(loop, &RS.pending_rpcall->w_finish, EV_CUSTOM);
	RS.pending_rpcall = NULL;
}

const char *
ruleset_geterror(const struct ruleset *restrict r, size_t *restrict len)
{
	(void)r;
	if (len != NULL) {
		*len = RS.errlen;
	}
	return RS.errstr;
}

/* Load synchronously through the same direct-read boundary as the Lua loader.
 * The API retains ownership and closes the stream after the stub returns. */
static bool record_request_body(struct io_stream *code)
{
	RS.body_call_count++;
	RS.body_len = 0;
	for (;;) {
		const void *buf = NULL;
		size_t n = 7;
		RS.body_error = io_stream_direct_read(code, &buf, &n);
		T_CHECK(n <= sizeof(RS.body) - RS.body_len);
		if (n != 0) {
			memcpy(RS.body + RS.body_len, buf, n);
			RS.body_len += n;
		}
		if (RS.body_error != 0 || n == 0) {
			return RS.body_error == 0;
		}
	}
}

bool ruleset_invoke(struct ruleset *restrict r, struct io_stream *code)
{
	(void)r;
	return record_request_body(code) && RS.invoke_ok;
}

bool ruleset_update(
	struct ruleset *restrict r, const char *restrict modname,
	const char *restrict chunkname, struct io_stream *code)
{
	(void)r;
	const bool body_ok = record_request_body(code);
	RS.update_call_count++;
	stub_arg_record(&RS.update_modname, modname);
	stub_arg_record(&RS.update_chunkname, chunkname);
	return body_ok && RS.update_ok;
}

bool ruleset_gc(struct ruleset *restrict r)
{
	(void)r;
	return RS.gc_ok;
}

bool ruleset_rpcall(
	struct ruleset *restrict r, struct ruleset_state **state,
	struct io_stream *code, struct ruleset_callback *callback)
{
	(void)r;
	if (!record_request_body(code)) {
		return false;
	}
	if (!RS.rpcall_ok) {
		if (RS.rpcall_finish_then_fail) {
			/* rpcall_finish() completes the call -- result delivered,
			 * *state nulled and w_finish fed -- and only a later step
			 * raises, so the failure is reported over a call that has
			 * already run */
			RS.rpcstate =
				(struct ruleset_state *)&ruleset_state_tag;
			*state = RS.rpcstate;
			RS.rpcstate_out = state;
			set_rpcall_result(callback);
			*RS.rpcstate_out = NULL;
			ev_feed_event(RS.loop, &callback->w_finish, EV_CUSTOM);
			return false;
		}
		if (RS.rpcall_publish_then_fail) {
			/* cfunc_rpcall publishes *pstate before its last fallible
			 * step, so a failure can leave the state orphaned; emulate
			 * that so the consumer's cancel-on-failure path is tested */
			RS.rpcstate =
				(struct ruleset_state *)&ruleset_state_tag;
			*state = RS.rpcstate;
			RS.rpcstate_out = state;
		}
		return false;
	}
	RS.rpcstate = (struct ruleset_state *)&ruleset_state_tag;
	*state = RS.rpcstate;
	RS.rpcstate_out = state;
	if (RS.rpcall_auto_finish && RS.loop != NULL) {
		/* Completes immediately: set the result and null *state before
		 * firing w_finish, as rpcall_finish()/state_complete() would */
		set_rpcall_result(callback);
		*RS.rpcstate_out = NULL;
		ev_feed_event(RS.loop, &callback->w_finish, EV_CUSTOM);
		return true;
	}
	/* Pending: leave callback->rpcall.result untouched until finish_rpcall */
	RS.pending_rpcall = callback;
	return true;
}

void ruleset_cancel(struct ev_loop *loop, struct ruleset_state *restrict state)
{
	(void)loop;
	(void)state;
	RS.cancel_count++;
}

void ruleset_vmstats(
	const struct ruleset *restrict r, struct ruleset_vmstats *restrict s)
{
	(void)r;
	if (RS.vmstats_count == 0) {
		*s = RS.vmstats_before;
	} else {
		*s = RS.vmstats_after;
	}
	RS.vmstats_count++;
}

const char *ruleset_stats(
	struct ruleset *restrict r, double dt, const char *restrict query,
	size_t *len)
{
	(void)r;
	RS.stats_call_count++;
	RS.stats_dt = dt;
	stub_arg_record(&RS.stats_query, query);
	if (!RS.stats_ok) {
		/* Like the real one, a failure leaves *len unset: the error text
		 * and its length come from ruleset_geterror() */
		return NULL;
	}
	if (len != NULL) {
		*len = RS.stats_len;
	}
	return RS.stats_str;
}

const char *ruleset_metrics(struct ruleset *restrict r, size_t *len)
{
	(void)r;
	RS.metrics_call_count++;
	if (!RS.metrics_ok) {
		return NULL;
	}
	if (len != NULL) {
		*len = RS.metrics_len;
	}
	return RS.metrics_str;
}

const char *ruleset_healthy(struct ruleset *restrict r, size_t *len)
{
	(void)r;
	RS.healthy_call_count++;
	if (RS.healthy_str == NULL) {
		return NULL;
	}
	if (len != NULL) {
		*len = RS.healthy_len;
	}
	return RS.healthy_str;
}
#endif /* WITH_RULESET */

static bool parse_content_length(
	const unsigned char *restrict rsp, const size_t n,
	size_t *restrict out_value)
{
	static const char key[] = "Content-Length: ";
	const size_t keylen = sizeof(key) - 1;
	for (size_t i = 0; i + keylen <= n; i++) {
		if (memcmp(rsp + i, key, keylen) != 0) {
			continue;
		}
		size_t pos = i + keylen;
		size_t value = 0;
		bool has_digit = false;
		while (pos < n && '0' <= rsp[pos] && rsp[pos] <= '9') {
			value = value * 10 + (size_t)(rsp[pos] - '0');
			has_digit = true;
			pos++;
		}
		if (!has_digit) {
			return false;
		}
		*out_value = value;
		return true;
	}
	return false;
}

static bool find_body_offset(
	const unsigned char *restrict rsp, const size_t n,
	size_t *restrict out_offset)
{
	static const char sep[] = "\r\n\r\n";
	const size_t seplen = sizeof(sep) - 1;
	for (size_t i = 0; i + seplen <= n; i++) {
		if (memcmp(rsp + i, sep, seplen) == 0) {
			*out_offset = i + seplen;
			return true;
		}
	}
	return false;
}

/* Require exact HTTP framing and a clean decoder EOF, including the trailer. */
static size_t decode_response_body(
	const unsigned char *rsp, const size_t len,
	const enum content_encodings encoding, unsigned char *body,
	const size_t cap)
{
	size_t offset = 0, clen = 0;
	T_CHECK(find_body_offset(rsp, len, &offset));
	T_CHECK(parse_content_length(rsp, offset, &clen));
	T_CHECK(clen == len - offset);
	struct io_stream *reader = content_reader(rsp + offset, clen, encoding);
	T_CHECK(reader != NULL);
	size_t n = cap;
	const int err = io_stream_read(reader, body, &n);
	unsigned char extra;
	size_t tail = 1;
	const int eof_err = io_stream_read(reader, &extra, &tail);
	const int close_err = io_stream_close(reader);
	T_CHECK(err == 0);
	T_CHECK(eof_err == 0);
	T_CHECK(tail == 0);
	T_CHECK(close_err == 0);
	return n;
}

/* The peer and its handler run in this thread. Drive ready watchers until
 * the Content-Length body arrives or the peer ends a close-delimited reply.
 * A missing response returns zero. An incomplete response returns -1. */
static ssize_t recv_response(
	struct ev_loop *loop, const int fd, unsigned char *restrict buf,
	const size_t cap)
{
	size_t off = 0;
	size_t body_off = 0, clen = 0;
	bool have_length = false;
	for (unsigned int steps = 0; steps < TEST_MAX_STEPS; steps++) {
		/* A close-delimited reply can exactly fill the buffer. Peek for
		 * EOF without consuming the first byte that would overflow it. */
		unsigned char extra;
		const ssize_t n =
			off == cap ?
				recv(fd, &extra, 1, MSG_PEEK | MSG_DONTWAIT) :
				recv(fd, buf + off, cap - off, MSG_DONTWAIT);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				ev_run(loop, EVRUN_NOWAIT);
				continue;
			}
			return -1;
		}
		if (n == 0) {
			if (off == 0 || (body_off != 0 && !have_length)) {
				return (ssize_t)off;
			}
			return -1;
		}
		if (off == cap) {
			return -1;
		}
		off += (size_t)n;
		if (body_off == 0 && find_body_offset(buf, off, &body_off)) {
			have_length =
				parse_content_length(buf, body_off, &clen);
		}
		if (have_length && off - body_off >= clen) {
			return (ssize_t)off;
		}
	}
	return off == 0 ? 0 : -1;
}

static bool
test_wait_until(struct ev_loop *loop, bool (*predicate)(void *), void *data)
{
	for (unsigned int steps = 0; steps < TEST_MAX_STEPS; steps++) {
		if (predicate(data)) {
			return true;
		}
		ev_run(loop, EVRUN_NOWAIT);
	}
	return predicate(data);
}

static void
idle_progress_cb(struct ev_loop *loop, ev_idle *w, const int revents)
{
	(void)revents;
	bool *called = w->data;
	*called = true;
	ev_idle_stop(loop, w);
}

static bool idle_progress_done(void *data)
{
	return *(const bool *)data;
}

T_DECLARE_CASE(wait_allows_idle_progress)
{
	struct ev_loop *loop = ev_loop_new(0);
	bool called = false;
	ev_idle idle;
	T_CHECK(loop != NULL);
	ev_idle_init(&idle, idle_progress_cb);
	idle.data = &called;
	ev_idle_start(loop, &idle);
	const bool observed =
		test_wait_until(loop, idle_progress_done, &called);
	ev_idle_stop(loop, &idle);
	ev_loop_destroy(loop);
	T_EXPECT(observed);
}

/* The runner cleans up after returning or longjmping out of the case, so the
 * server, loop and descriptors must outlive the case's stack frame. One fixture
 * is reused by looped scenarios instead of accumulating per-iteration cleanups. */
struct api_fixture {
	struct server server;
	struct config saved_conf;
	struct ev_loop *loop;
	int accepted_fd;
	int peer_fd;
};

static void fixture_close_peer(struct api_fixture *fixture)
{
	if (fixture->peer_fd != -1) {
		T_CHECK(close(fixture->peer_fd) == 0);
		fixture->peer_fd = -1;
	}
}

static void fixture_check_closed(struct api_fixture *fixture)
{
	if (fixture->accepted_fd != -1) {
		errno = 0;
		T_CHECK(fcntl(fixture->accepted_fd, F_GETFD) == -1 &&
			errno == EBADF);
		fixture->accepted_fd = -1;
	}
}

/* Successful teardown must drain peer EOF and deferred completion work without
 * needing forced GC finalization. Failure cleanup below can force teardown. */
static void fixture_finish(struct api_fixture *fixture)
{
	struct ev_loop *loop = fixture->loop;
	fixture_close_peer(fixture);
	unsigned int steps = 0;
	while (ev_run(loop, EVRUN_NOWAIT) && steps++ < TEST_MAX_STEPS) {
	}
	T_CHECK(gc_finalizeall() == 0);
	T_CHECK(!ev_run(loop, EVRUN_NOWAIT));
	fixture_check_closed(fixture);
	ev_loop_destroy(loop);
	fixture->loop = NULL;
}

static void fixture_cleanup(void *data)
{
	context_alloc_fail = false;
	reader_fault = (struct reader_fault_state){ 0 };
	struct api_fixture *fixture = data;
	fixture_close_peer(fixture);
	if (fixture->loop != NULL) {
		/* Do not dispatch callbacks holding case-local test data after the
		 * case has unwound. Finalizers stop watchers and cancel pending RPCs. */
		(void)gc_finalizeall();
		fixture_check_closed(fixture);
		ev_loop_destroy(fixture->loop);
	}
	vclock_stop();
	test_conf = fixture->saved_conf;
#if WITH_RULESET
	RS.pending_rpcall = NULL;
	RS.rpcstate = NULL;
	RS.rpcstate_out = NULL;
	RS.loop = NULL;
#endif
	free(fixture);
}

static struct api_fixture *fixture_new(struct testing_ctx *_t_)
{
	struct api_fixture *fixture = calloc(1, sizeof(*fixture));
	T_CHECK(fixture != NULL);
	fixture->saved_conf = test_conf;
	fixture->accepted_fd = -1;
	fixture->peer_fd = -1;
	T_CLEANUP(fixture_cleanup, fixture);
	return fixture;
}

static struct ev_loop *fixture_start(struct api_fixture *fixture)
{
	T_CHECK(fixture->loop == NULL);
	fixture->loop = ev_loop_new(0);
	T_CHECK(fixture->loop != NULL);
	return fixture->loop;
}

static bool ruleset_rpcall_pending(void *data)
{
	(void)data;
	return RS.pending_rpcall != NULL;
}

static void init_server(struct server *restrict s, struct ev_loop *loop)
{
	*s = (struct server){ 0 };
	s->loop = loop;
	s->conf = &test_conf;
	s->resolver = (struct resolver *)&resolver_stub_stats;
	s->stats.started = clock_monotonic_ns() - 500000000;
	s->num_listeners = 1;
	s->listeners[0].stats.num_accept = 9;
	s->listeners[0].stats.num_serve = 8;
	s->stats.num_request = 13;
	s->stats.num_success = 11;
	s->byt_up = 4096;
	s->byt_down = 8192;
#if WITH_RULESET
	s->ruleset = NULL;
#endif
}

static void start_api(struct api_fixture *fixture, int *restrict peer_fd)
{
	int sv[2] = { -1, -1 };
	struct sockaddr_in sa = { .sin_family = AF_INET };

	T_CHECK(fixture->accepted_fd == -1);
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	fixture->accepted_fd = sv[0];
	fixture->peer_fd = sv[1];
	T_CHECK(socket_set_cloexec(sv[0]) == 0);
	T_CHECK(socket_set_nonblock(sv[0]) == 0);
	T_CHECK(socket_set_cloexec(sv[1]) == 0);
	T_CHECK(socket_set_nonblock(sv[1]) == 0);
	api_serve(
		&fixture->server, fixture->loop, sv[0],
		(const struct sockaddr *)&sa);
	*peer_fd = sv[1];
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

static bool send_request(const int peer_fd, const char *restrict req)
{
	return write_all(peer_fd, req, strlen(req)) == 0;
}

static bool find_bytes(
	const unsigned char *restrict haystack, const size_t haystack_len,
	const char *restrict needle)
{
	const size_t needle_len = strlen(needle);
	if (needle_len == 0 || haystack_len < needle_len) {
		return false;
	}
	for (size_t i = 0; i + needle_len <= haystack_len; i++) {
		if (memcmp(haystack + i, needle, needle_len) == 0) {
			return true;
		}
	}
	return false;
}

/* Offset of the first occurrence of needle in haystack, or haystack_len when
 * absent (so a "found before" comparison fails safely). */
static size_t find_bytes_offset(
	const unsigned char *restrict haystack, const size_t haystack_len,
	const char *restrict needle)
{
	const size_t needle_len = strlen(needle);
	if (needle_len == 0 || haystack_len < needle_len) {
		return haystack_len;
	}
	for (size_t i = 0; i + needle_len <= haystack_len; i++) {
		if (memcmp(haystack + i, needle, needle_len) == 0) {
			return i;
		}
	}
	return haystack_len;
}

/* Number of non-overlapping occurrences of needle in haystack. */
static size_t count_bytes(
	const unsigned char *restrict haystack, const size_t haystack_len,
	const char *restrict needle)
{
	const size_t needle_len = strlen(needle);
	if (needle_len == 0 || haystack_len < needle_len) {
		return 0;
	}
	size_t count = 0;
	for (size_t i = 0; i + needle_len <= haystack_len;) {
		if (memcmp(haystack + i, needle, needle_len) != 0) {
			i++;
			continue;
		}
		count++;
		i += needle_len;
	}
	return count;
}

/* Copy the value text of one Prometheus sample. `name` carries the leading
 * newline so it matches the sample line, not the HELP/TYPE lines above it. */
static bool read_metric_text(
	const unsigned char *restrict rsp, const size_t n,
	const char *restrict name, char *restrict buf, const size_t bufsize)
{
	const size_t off = find_bytes_offset(rsp, n, name);
	if (off >= n) {
		return false;
	}
	size_t len = 0;
	for (size_t i = off + strlen(name); i < n && rsp[i] != '\n'; i++) {
		if (len + 1 >= bufsize) {
			return false;
		}
		buf[len++] = (char)rsp[i];
	}
	buf[len] = '\0';
	return true;
}

/* Read back the value of one Prometheus sample. */
static bool parse_metric_value(
	const unsigned char *restrict rsp, const size_t n,
	const char *restrict name, double *restrict out)
{
	char buf[64];
	if (!read_metric_text(rsp, n, name, buf, sizeof(buf))) {
		return false;
	}
	char *end = NULL;
	*out = strtod(buf, &end);
	return end != buf;
}

static bool assert_status(
	const unsigned char *restrict rsp, const size_t n, const char *code)
{
	return n >= 13 && strlen(code) == 5 && memcmp(rsp, "HTTP/1.", 7) == 0 &&
	       (rsp[7] == '0' || rsp[7] == '1') &&
	       memcmp(rsp + 8, code, 5) == 0;
}

/* -------------------------------------------------------------------------
 * fuzz - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * regression - REST/RPC endpoints, keepalive and error responses.
 * ---------------------------------------------------------------------- */

T_DECLARE_CASE(status_assertion_uses_leading_status_field)
{
	static const struct {
		const char *response;
		bool matches;
	} cases[] = {
		{ "HTTP/1.1 500 Error\r\n\r\n", true },
		{ "HTTP/1.0 500 Error\r\n\r\n", true },
		{ "HTTP/1.1 200 OK\r\nX-Status: 500 \r\n\r\n", false },
		{ "HTTP/1.1 200 OK\r\n\r\n 500 ", false },
		{ "HTTP/1.1 200 OK 500 \r\n\r\n", false },
		{ "junk HTTP/1.1 500 Error\r\n\r\n", false },
		{ "HTTP/1.1 5000 Error\r\n\r\n", false },
		{ "HTTP/1.1 500Error\r\n\r\n", false },
		{ "HTTP/1.x 500 Error\r\n\r\n", false },
		{ "HTTP/1.1 500", false },
	};
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		T_EXPECT_EQ(
			assert_status(
				(const unsigned char *)cases[i].response,
				strlen(cases[i].response), " 500 "),
			cases[i].matches);
	}
}

/* Host validation must finish before endpoint dispatch or body handling. */
T_DECLARE_CASE(host_validation_before_api_dispatch)
{
	struct api_fixture *fixture = fixture_new(_t_);
	static const struct {
		const char *headers;
		const char *version;
		const char *status;
	} cases[] = {
		{ "", "HTTP/1.1", " 400 " },
		{ "Host: test\r\nhOsT: test\r\n", "HTTP/1.1", " 400 " },
		{ "Host: user@test\r\n", "HTTP/1.1", " 400 " },
		{ "Host: bad host\r\n", "HTTP/1.1", " 400 " },
		{ "Host: [broken]\r\n", "HTTP/1.1", " 400 " },
		{ "Host: test:abc\r\n", "HTTP/1.1", " 400 " },
		{ "", "HTTP/1.0", " 200 " },
		{ "Host: test\r\nHost: other\r\n", "HTTP/1.0", " 400 " },
		{ "Host: test/path\r\n", "HTTP/1.0", " 400 " },
		{ "Host: [::1]:80\r\n", "HTTP/1.1", " 200 " },
		{ "Host:\r\n", "HTTP/1.1", " 200 " },
	};
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct ev_loop *loop = fixture_start(fixture);
		struct server *api = &fixture->server;
		int peer_fd = -1;
		char req[256];
		unsigned char rsp[4096];
		T_CHECK(loop != NULL);
		init_server(api, loop);
		start_api(fixture, &peer_fd);
		const int n = snprintf(
			req, sizeof(req),
			"GET /healthy %s\r\n%sConnection: close\r\n\r\n",
			cases[i].version, cases[i].headers);
		T_CHECK(n > 0 && (size_t)n < sizeof(req));
		T_CHECK(send_request(peer_fd, req));
		const ssize_t received =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		const bool ok =
			received > 0 &&
			assert_status(rsp, (size_t)received, cases[i].status);
		const uintmax_t dispatched = api->stats.num_api_request;
		fixture_finish(fixture);
		T_EXPECT(ok);
		T_EXPECT_EQ(
			dispatched,
			strcmp(cases[i].status, " 200 ") == 0 ? 1 : 0);
	}
}

T_DECLARE_CASE(healthy_keepalive_reuse_connection)
{
	struct api_fixture *fixture = fixture_new(_t_);
	vclock_freeze_now();
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /healthy HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(
			rsp, (size_t)n, "Connection: keep-alive\r\n"));
	}

	/* Simulate a descheduled peer between keep-alive requests. */
	vclock_advance(2.0);
	T_CHECK(send_request(
		peer_fd, "GET /healthy HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
	}

	fixture_finish(fixture);
}

/* Collect responses until `want` status lines have arrived or the reads stop
 * producing. Each read drives at most TEST_MAX_STEPS loop turns. */
static size_t recv_responses(
	struct ev_loop *loop, const int peer_fd, unsigned char *restrict buf,
	const size_t cap, const size_t want)
{
	size_t total = 0;
	for (size_t i = 0; i < want; i++) {
		const ssize_t n =
			recv_response(loop, peer_fd, buf + total, cap - total);
		if (n <= 0) {
			break;
		}
		total += (size_t)n;
		if (count_bytes(buf, total, "HTTP/1.1 200") >= want) {
			break;
		}
	}
	return count_bytes(buf, total, "HTTP/1.1 200");
}

/*
 * Regression: two requests delivered in one segment. The keep-alive reset used
 * to re-init the parser over a zeroed rbuf, discarding the second request --
 * which the socket had already handed over, so nothing would ever report it
 * readable again and the connection sat idle until the timeout.
 */
T_DECLARE_CASE(pipelined_requests_both_answered)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /healthy HTTP/1.1\r\nHost: test\r\n\r\n"
			 "GET /healthy HTTP/1.1\r\nHost: test\r\n\r\n"));
	T_EXPECT_EQ(recv_responses(loop, peer_fd, rsp, sizeof(rsp), 2), 2);

	fixture_finish(fixture);
}

static struct {
	int stage;
	int accepted_fd;
	int peer_fd;
} failure_probe;

T_DECLARE_CASE(api_fixture_intentional_failure)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];
	init_server(api, loop);
#if WITH_RULESET
	reset_ruleset_stub();
	RS.loop = loop;
	if (failure_probe.stage >= 2) {
		api->ruleset = (struct ruleset *)api;
	}
#endif
	start_api(fixture, &peer_fd);
	failure_probe.accepted_fd = fixture->accepted_fd;
	failure_probe.peer_fd = peer_fd;
	if (failure_probe.stage == 1) {
		T_CHECK(send_request(
			peer_fd,
			"GET /healthy HTTP/1.1\r\nHost: test\r\n\r\n"));
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
	}
#if WITH_RULESET
	if (failure_probe.stage >= 2) {
		T_CHECK(send_request(
			peer_fd,
			"POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			"Content-Length: 1\r\nContent-Type: " MIME_RPCALL
			"\r\n\r\nx"));
		T_CHECK(test_wait_until(loop, ruleset_rpcall_pending, NULL));
		if (failure_probe.stage == 3) {
			finish_rpcall(loop);
		}
	}
#endif /* WITH_RULESET */
	vclock_freeze_now();
	test_conf.timeout = 123.0;
	T_EXPECT(false);
}

/* The intentional failure returns through the real framework cleanup. Check
 * both socket lifetimes and GC, then run an ordinary API case in that process. */
T_DECLARE_CASE(api_failed_expectation_cleans_fixture)
{
	const double timeout_before = test_conf.timeout;
	const int stages = WITH_RULESET ? 4 : 2;
	for (int i = 0; i < stages; i++) {
		failure_probe.stage = i;
		T_DECLARE_CTX(nested);
		T_RUN_CASE(nested, api_fixture_intentional_failure);
		T_EXPECT_EQ(nested.failed, 1);
		T_EXPECT_EQ(fcntl(failure_probe.accepted_fd, F_GETFD), -1);
		T_EXPECT_EQ(errno, EBADF);
		T_EXPECT_EQ(fcntl(failure_probe.peer_fd, F_GETFD), -1);
		T_EXPECT_EQ(errno, EBADF);
		T_EXPECT_EQ(gc_finalizeall(), (size_t)0);
		T_EXPECT(!g_vclock_on);
		T_EXPECT_EQ(test_conf.timeout, timeout_before);
#if WITH_RULESET
		T_EXPECT(RS.pending_rpcall == NULL);
		T_EXPECT(RS.rpcstate_out == NULL);
		T_EXPECT_EQ(RS.cancel_count, i == 2 ? (size_t)1 : (size_t)0);
#endif
		T_RUN_CASE(nested, healthy_keepalive_reuse_connection);
		T_RUN_CASE(nested, pipelined_requests_both_answered);
		T_EXPECT_EQ(nested.passed, 2);
		T_EXPECT_EQ(nested.failed, 1);
	}
}

/*
 * The same carry-over, but where the first request has a Content-Length body:
 * the consumed mark must cover the body bytes taken out of rbuf, or the leftover
 * would start inside the body and parse as garbage.
 */
T_DECLARE_CASE(pipelined_after_body_request_both_answered)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /stats?nobanner=1 HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 4\r\n\r\n"
			 "body"
			 "GET /healthy HTTP/1.1\r\nHost: test\r\n\r\n"));
	T_EXPECT_EQ(recv_responses(loop, peer_fd, rsp, sizeof(rsp), 2), 2);

	fixture_finish(fixture);
}

/*
 * Regression: an endpoint that reads no request body must drop it, or
 * http_conn_send writes those bytes out behind the response header. /healthy
 * answers Content-Length: 0, so a trailing byte is read by the client as the
 * start of the next response and desyncs the keep-alive stream.
 */
T_DECLARE_CASE(healthy_request_body_is_not_echoed)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /healthy HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 19\r\n\r\n"
			 "HTTP/1.1 500 PWNED\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		size_t body_off = 0;
		T_CHECK(find_body_offset(rsp, (size_t)n, &body_off));
		/* Content-Length: 0 makes the header block the whole response */
		T_EXPECT_EQ((size_t)n, body_off);
	}

	/* The stream is still in sync: the next read starts at a status line */
	T_CHECK(send_request(
		peer_fd, "GET /healthy HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT_EQ(
			find_bytes_offset(rsp, (size_t)n, "HTTP/1.1 200"),
			(size_t)0);
	}

	fixture_finish(fixture);
}

struct fd_closed_ctx {
	int fd;
};

/* True once the peer end reports EOF, i.e. the server closed its side. A byte
 * still queued reads as "not closed yet" and is consumed. */
static bool fd_closed_predicate(void *data)
{
	struct fd_closed_ctx *const ctx = data;
	for (;;) {
		unsigned char ch;
		const ssize_t n = recv(ctx->fd, &ch, sizeof(ch), MSG_DONTWAIT);
		if (n >= 0) {
			return n == 0;
		}
		const int err = errno;
		if (err != EINTR) {
			return false;
		}
	}
}

/*
 * Regression: a `Connection: close` request must actually tear the connection
 * down. Waiting for the peer's EOF terminates on that event and fails on the
 * timeout, where accepting "closed or nothing to read" passed either way.
 */
T_DECLARE_CASE(healthy_connection_close_header)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /healthy HTTP/1.1\r\nHost: test\r\n"
			 "Connection: close\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Connection: close\r\n"));
	}

	{
		struct fd_closed_ctx closed = { .fd = peer_fd };
		T_EXPECT(test_wait_until(loop, fd_closed_predicate, &closed));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(api_stats_do_not_pollute_proxy_stats_in_unified_server)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(s, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /healthy HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
	}

	T_EXPECT_EQ(s->stats.num_request, 13);
	T_EXPECT_EQ(s->stats.num_success, 11);
	T_EXPECT_EQ(s->stats.num_api_request, 1);
	T_EXPECT_EQ(s->stats.num_api_success, 1);

	fixture_finish(fixture);
}

T_DECLARE_CASE(metrics_negotiates_response_encoding)
{
	struct api_fixture *fixture = fixture_new(_t_);
	vclock_freeze_now();
	struct ev_loop *loop = fixture_start(fixture);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];
	static const struct {
		const char *request;
		enum content_encodings encoding;
	} cases[] = {
		{ "GET /metrics HTTP/1.1\r\nHost: test\r\n"
		  "Accept-Encoding: gzip\r\nTE: trailers\r\n\r\n",
		  CENCODING_NONE },
		{ "GET /metrics HTTP/1.1\r\nHost: test\r\n"
		  "Accept-Encoding: deflate\r\n\r\n",
		  CENCODING_DEFLATE },
	};

	init_server(s, loop);
	start_api(fixture, &peer_fd);
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		T_CHECK(send_request(peer_fd, cases[i].request));
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		size_t off = 0;
		T_EXPECT(find_body_offset(rsp, (size_t)n, &off));
		if (cases[i].encoding == CENCODING_NONE) {
			T_EXPECT(!find_bytes(rsp, off, "Content-Encoding:"));
		} else {
			T_EXPECT(find_bytes(
				rsp, off, "Content-Encoding: deflate\r\n"));
		}
		unsigned char body[8192];
		const size_t len = decode_response_body(
			rsp, (size_t)n, cases[i].encoding, body, sizeof(body));
		T_EXPECT(find_bytes(
			body, len, "\nneosocksd_requests_total 13\n"));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(metrics_keep_proxy_and_api_request_totals_separate)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];

	T_CHECK(loop != NULL);
	init_server(s, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /healthy HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
	}

	T_CHECK(send_request(
		peer_fd, "GET /metrics HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(
			rsp, (size_t)n, "neosocksd_requests_total 13\n"));
		T_EXPECT(find_bytes(
			rsp, (size_t)n, "neosocksd_api_requests_total 2\n"));
		T_EXPECT(find_bytes(
			rsp, (size_t)n,
			"# HELP neosocksd_connections_served_total Connections handed to listener handlers, including API connections and failed handshakes.\n"));
		T_EXPECT(find_bytes(
			rsp, (size_t)n,
			"# HELP neosocksd_downlink_bytes_total Total bytes relayed to clients, including SOCKS5 UDP reply headers.\n"));
		T_EXPECT(find_bytes(
			rsp, (size_t)n,
			"# HELP neosocksd_protocol_bytes_total Bytes exchanged during proxy setup and API HTTP messages, by direction and module; may include relayed payload.\n"));
#if WITH_RULESET
		/* Every protocol_bytes_total sample stays in one contiguous
		 * group: the api_client rows must precede the following
		 * api_client_requests_total family (Prometheus text-format rule) */
		const size_t off_api_client_bytes = find_bytes_offset(
			rsp, (size_t)n,
			"neosocksd_protocol_bytes_total{direction=\"tx\",module=\"api_client\"}");
		const size_t off_requests_family = find_bytes_offset(
			rsp, (size_t)n,
			"# TYPE neosocksd_api_client_requests_total");
		T_EXPECT(off_api_client_bytes < (size_t)n);
		T_EXPECT(off_requests_family < (size_t)n);
		T_EXPECT(off_api_client_bytes < off_requests_family);
#endif /* WITH_RULESET */
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(metrics_appends_ruleset_metrics_when_defined)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];

	T_CHECK(loop != NULL);
	init_server(s, loop);
#if WITH_RULESET
	reset_ruleset_stub();
	s->ruleset = (struct ruleset *)s;
	RS.metrics_ok = true;
#endif
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /metrics HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
#if WITH_RULESET
		T_EXPECT(find_bytes(rsp, (size_t)n, "custom_metric 1\n"));
		T_EXPECT_EQ(RS.metrics_call_count, (size_t)1);
#endif
	}

	fixture_finish(fixture);
}

/*
 * Regression: a Prometheus float sample must carry the whole value. "%g" prints
 * 6 significant digits, which cannot resolve a second of a long uptime, so a
 * counter consumed by rate() sat still between scrapes and then jumped.
 */
T_DECLARE_CASE(metrics_float_sample_keeps_full_precision)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];
	/* Exercise zero, exponent notation, fractional seconds requiring all
	 * round-trip digits, and a large uptime with fractional seconds. */
	static const int_least64_t uptimes_ns[] = {
		0,
		1,
		123456789,
		1000000001,
		123456789012345678,
		1234567890123456789,
	};

	T_CHECK(loop != NULL);
	init_server(s, loop);
	vclock_freeze_now();
	start_api(fixture, &peer_fd);

	for (size_t i = 0; i < ARRAY_SIZE(uptimes_ns); i++) {
		s->stats.started =
			(int_least64_t)clock_monotonic_ns() - uptimes_ns[i];
		const double expect = (double)uptimes_ns[i] * 1e-9;
		T_CHECK(send_request(
			peer_fd,
			"GET /metrics HTTP/1.1\r\nHost: test\r\n\r\n"));
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		double uptime = 0.0;
		T_CHECK(parse_metric_value(
			rsp, (size_t)n, "\nneosocksd_uptime_seconds ",
			&uptime));
		T_LOGF("uptime: %.17g, expected: %.17g", uptime, expect);
		T_EXPECT(uptime == expect);
	}

	fixture_finish(fixture);
}

/* Switch LC_NUMERIC to the first installed locale that spells the decimal point
 * with something other than '.'; NULL when the host has none, LC_NUMERIC then
 * left in the C locale. */
static const char *set_comma_locale(void)
{
	static const char *const names[] = {
		"de_DE.UTF-8", "de_DE.utf8",  "de_DE",	     "de_DE@euro",
		"fr_FR.UTF-8", "fr_FR.utf8",  "fr_FR",	     "es_ES.UTF-8",
		"it_IT.UTF-8", "nl_NL.UTF-8", "pt_BR.UTF-8", "ru_RU.UTF-8",
	};
	for (size_t i = 0; i < ARRAY_SIZE(names); i++) {
		if (setlocale(LC_NUMERIC, names[i]) == NULL) {
			continue;
		}
		if (localeconv()->decimal_point[0] != '.') {
			return names[i];
		}
	}
	(void)setlocale(LC_NUMERIC, "C");
	return NULL;
}

/*
 * Regression: the exposition format wants a '.' decimal separator, but printf
 * writes the one LC_NUMERIC names, so a host running with a comma locale served
 * "neosocksd_uptime_seconds 3,01134" and failed the whole scrape.
 */
T_DECLARE_CASE(metrics_float_sample_ignores_lc_numeric)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];
	char value[64];
	/* Far enough out that the shortest round-trip form carries fractional
	 * digits, so the sample really contains a decimal separator */
	static const int_least64_t uptime_ns = 1234567890123456789;

	T_CHECK(loop != NULL);
	const char *const numeric = set_comma_locale();
	if (numeric == NULL) {
		fixture_finish(fixture);
		T_LOG("no installed locale uses a non-'.' decimal point");
		T_SKIPNOW();
	}
	T_LOGF("LC_NUMERIC=%s decimal_point=\"%s\"", numeric,
	       localeconv()->decimal_point);

	init_server(s, loop);
	s->stats.started = (int_least64_t)clock_monotonic_ns() - uptime_ns;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /metrics HTTP/1.1\r\nHost: test\r\n\r\n"));
	const ssize_t n = recv_response(loop, peer_fd, rsp, sizeof(rsp));
	const bool ok =
		n > 0 && read_metric_text(
				 rsp, (size_t)n, "\nneosocksd_uptime_seconds ",
				 value, sizeof(value));
	/* Restore before the first assertion: a failing one aborts the case */
	(void)setlocale(LC_NUMERIC, "C");

	T_EXPECT(ok);
	T_LOGF("uptime sample: \"%s\"", value);
	T_EXPECT(strchr(value, '.') != NULL);
	/* Go ParseFloat accepts nothing outside this set */
	T_EXPECT(value[strspn(value, "0123456789.eE+-")] == '\0');
	T_EXPECT(strtod(value, NULL) > 1.0e9);

	fixture_finish(fixture);
}

T_DECLARE_CASE(stats_get_ok_with_nocache)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /stats HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(
			rsp, (size_t)n,
			"Content-Type: text/plain; charset=utf-8\r\n"));
		T_EXPECT(find_bytes(
			rsp, (size_t)n, "Cache-Control: no-store\r\n"));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Server Time"));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(stats_output_format_has_no_raw_specifiers)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /stats HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Server Time         : "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Uptime              : "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Num Sessions        : "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Num Rejected        : "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Conn Accepts        : "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Requests            : "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "API Requests        : "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Name Resolves       : "));
		T_EXPECT(find_bytes(
			rsp, (size_t)n, "Upstream Setup      : Rx "));
		T_EXPECT(find_bytes(
			rsp, (size_t)n, "Traffic             : Up "));
		T_EXPECT(!find_bytes(rsp, (size_t)n, "%ju"));
		T_EXPECT(!find_bytes(rsp, (size_t)n, "%zu"));
		T_EXPECT(!find_bytes(rsp, (size_t)n, "%s"));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(stats_cpu_load_samples)
{
	struct api_fixture *fixture = fixture_new(_t_);
	vclock_freeze_now();
	/* Keep this case's final rate window behind subsequent real time. */
	vclock_advance(-8);
	struct ev_loop *loop = fixture_start(fixture);
	init_server(&fixture->server, loop);
	int peer_fd = -1;
	start_api(fixture, &peer_fd);

	struct timespec ts;
	const bool have_cpu = clock_process(&ts);
	static const struct {
		time_t cpu;
		const char *load;
	} samples[] = {
		{ 1, NULL }, /* Establish the stateful request timestamp. */
		{ 1, NULL }, /* Establish both clock baselines. */
		{ 1, "0.000%" }, { 2, "50.000%" }, { 1, "(unknown)" },
	};
	for (size_t i = 0; i < ARRAY_SIZE(samples); i++) {
		g_vcpu_sec = samples[i].cpu;
		T_CHECK(send_request(
			peer_fd, "POST /stats HTTP/1.1\r\nHost: test\r\n"
				 "Content-Length: 0\r\n\r\n"));
		unsigned char rsp[8192];
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		if (samples[i].load != NULL) {
			char expected[64];
			(void)snprintf(
				expected, sizeof(expected),
				"Server Load         : %s (last ",
				have_cpu ? samples[i].load : "(unknown)");
			T_EXPECT(find_bytes(rsp, (size_t)n, expected));
		}
		vclock_advance(2);
		ev_now_update(loop);
	}
	fixture_finish(fixture);
}

T_DECLARE_CASE(stats_post_ok_without_nocache)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd,
		"POST /stats HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(!find_bytes(
			rsp, (size_t)n, "Cache-Control: no-store\r\n"));
	}

	fixture_finish(fixture);
}

/*
 * Regression: the rate window is a single window. A POST that omits the server
 * statistics still closes it, so the counter baselines have to move with the
 * timestamp; leaving them behind divided the whole backlog by the next
 * request's short dt and reported a burst that never happened.
 */
T_DECLARE_CASE(stats_post_without_server_advances_rate_baselines)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	/* The window statics outlive each case, so this request only takes this
	 * case's own baselines */
	server_stats_calls = 0;
	T_CHECK(send_request(
		peer_fd, "POST /stats?nobanner=1 HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 0\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT_EQ(server_stats_calls, 1);
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
	}

	/* Traffic that belongs to the window the next request closes */
	api->listeners[0].stats.num_accept += 100;
	api->listeners[0].stats.num_serve += 100;
	server_stats_calls = 0;
	T_CHECK(send_request(
		peer_fd,
		"POST /stats?nobanner=1&server=0 HTTP/1.1\r\nHost: test\r\n"
		"Content-Length: 0\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT_EQ(server_stats_calls, 1);
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(!find_bytes(rsp, (size_t)n, "Accept Rate"));
	}

	/* No counter moved since, so every rate over this window is zero */
	server_stats_calls = 0;
	T_CHECK(send_request(
		peer_fd, "POST /stats?nobanner=1 HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 0\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT_EQ(server_stats_calls, 1);
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(
			rsp, (size_t)n,
			"Accept Rate         : 0.0/s (+0.0/s)\n"));
		T_EXPECT(find_bytes(
			rsp, (size_t)n,
			"Reject Rate         : ruleset=0.0/s, timeout=0.0/s, upstream=0.0/s\n"));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(stats_bad_method_405)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "PUT /stats HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 405 "));
		/* RFC 9110 §10.2.1: a 405 must carry Allow */
		T_EXPECT(find_bytes(rsp, (size_t)n, "Allow: GET, POST\r\n"));
	}

	fixture_finish(fixture);
}

/* /metrics rejects a non-GET method with 405 + Allow (http_handle_metrics). */
T_DECLARE_CASE(metrics_bad_method_405)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *s = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(s, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "PUT /metrics HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 405 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Allow: GET\r\n"));
	}

	fixture_finish(fixture);
}

/* /healthy is read-only: a non-GET method is 405 + Allow (restapi_check). */
T_DECLARE_CASE(healthy_bad_method_405)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd,
		"POST /healthy HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 405 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Allow: GET\r\n"));
	}

	fixture_finish(fixture);
}

/* A trailing path segment on a leaf endpoint is 404 (restapi_check). */
T_DECLARE_CASE(stats_trailing_path_404)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /stats/extra HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 404 "));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(chunked_request_rejected_501)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	/* http_conn frames only Content-Length bodies, so a chunked request body
	 * is left unconsumed in rbuf. A keep-alive reset would preserve it and
	 * parse it as another request. restapi_check must reject chunked with 501
	 * and close the connection rather than dispatch a no-body endpoint over
	 * it. /stats is a require_content=false endpoint. */
	T_CHECK(send_request(
		peer_fd, "GET /stats HTTP/1.1\r\nHost: test\r\n"
			 "Transfer-Encoding: chunked\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 501 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Connection: close\r\n"));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(stats_bad_query_400)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /stats?% HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 400 "));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(stats_key_only_query_options)
{
	struct api_fixture *fixture = fixture_new(_t_);
	static const char *const requests[] = {
		"GET /stats?nobanner HTTP/1.1\r\nHost: test\r\n\r\n",
		"GET /stats?server HTTP/1.1\r\nHost: test\r\n\r\n",
		"GET /stats?runtime HTTP/1.1\r\nHost: test\r\n\r\n",
		"GET /stats?nobanner&server&runtime HTTP/1.1\r\nHost: test\r\n\r\n",
	};
	for (size_t i = 0; i < ARRAY_SIZE(requests); i++) {
		struct ev_loop *loop = fixture_start(fixture);
		struct server *api = &fixture->server;
		int peer_fd = -1;
		unsigned char rsp[8192];

		T_CHECK(loop != NULL);
		init_server(api, loop);
		start_api(fixture, &peer_fd);

		/* A key-only query component has a NULL value; it must be
		 * treated as false rather than dereferenced. */
		T_CHECK(send_request(peer_fd, requests[i]));
		{
			const ssize_t n =
				recv_response(loop, peer_fd, rsp, sizeof(rsp));
			T_EXPECT(n > 0);
			T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
			/* nobanner stayed false, so the banner is still there */
			T_EXPECT(find_bytes(rsp, (size_t)n, "neosocksd "));
		}

		fixture_finish(fixture);
	}
}

T_DECLARE_CASE(stats_deflate_response_header)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /stats HTTP/1.1\r\nHost: test\r\n"
			 "Accept-Encoding: deflate\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_CHECK(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(
			rsp, (size_t)n, "Content-Encoding: deflate\r\n"));
		unsigned char body[8192];
		const size_t len = decode_response_body(
			rsp, (size_t)n, CENCODING_DEFLATE, body, sizeof(body));
		T_EXPECT(find_bytes(body, len, "neosocksd "));
		T_EXPECT(find_bytes(body, len, "Uptime              : "));
		T_EXPECT(find_bytes(body, len, "Accept"));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(not_found_404)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /notfound HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 404 "));
	}

	fixture_finish(fixture);
}

/* api_handle()'s url_parse() failure path: invalid percent-encoding in the
 * authority makes url_parse reject the request target -> 400. */
T_DECLARE_CASE(malformed_url_400)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET http://%zz/ HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 400 "));
	}

	fixture_finish(fixture);
}

/* Exercise the endpoint consumers, with unused ring slots poisoned and then a
 * full ring whose initial large samples have been overwritten. */
T_DECLARE_CASE(stats_connect_latency_shows_percentiles)
{
	struct api_fixture *fixture = fixture_new(_t_);
	static const struct {
		bool wrapped;
		uint_least64_t lifetime;
		const char *percentiles;
		double p50, p90, p99;
	} cases[] = {
		{ false, 20, "P50=11.00ms P90=19.00ms P99=20.00ms MAX=20.00ms",
		  0.011, 0.019, 0.020 },
		{ true, 273, "P50=129.0ms P90=231.0ms P99=254.0ms MAX=256.0ms",
		  0.129, 0.231, 0.254 },
		{ true, UINT64_C(4294967297),
		  "P50=129.0ms P90=231.0ms P99=254.0ms MAX=256.0ms", 0.129,
		  0.231, 0.254 },
	};
	for (size_t c = 0; c < ARRAY_SIZE(cases); c++) {
		struct ev_loop *loop = fixture_start(fixture);
		struct server *api = &fixture->server;
		int peer_fd = -1;
		unsigned char rsp[16384];
		T_CHECK(loop != NULL);
		init_server(api, loop);
		const size_t cap = ARRAY_SIZE(api->stats.connect_ns);
		for (size_t i = 0; i < cap; i++) {
			api->stats.connect_ns[i] = 9000000000;
		}
		const size_t n = cases[c].wrapped ? cap : 20;
		const uint_least64_t count = cases[c].lifetime;
		/* Reproduce ring writes: only the last capacity samples survive.
		 * Multiplication by an odd number permutes a power-of-two ring. */
		for (size_t i = 0; i < n; i++) {
			const size_t value = cases[c].wrapped ?
						     (i * 73) % cap + 1 :
						     (i * 7) % n + 1;
			api->stats.connect_ns[(count - n + i) % cap] =
				(int_least64_t)value * 1000000;
		}
		api->stats.num_connects = count;
		start_api(fixture, &peer_fd);
		T_CHECK(send_request(
			peer_fd, "GET /stats HTTP/1.1\r\nHost: test\r\n\r\n"));
		ssize_t received =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_CHECK(received > 0);
		T_EXPECT(assert_status(rsp, (size_t)received, " 200 "));
		const bool stats_match =
			find_bytes(rsp, (size_t)received, cases[c].percentiles);
		T_CHECK(send_request(
			peer_fd,
			"GET /metrics HTTP/1.1\r\nHost: test\r\n\r\n"));
		received = recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_CHECK(received > 0);
		T_EXPECT(assert_status(rsp, (size_t)received, " 200 "));
		static const char *const names[] = {
			"\nneosocksd_connect_latency_seconds{quantile=\"0.5\"} ",
			"\nneosocksd_connect_latency_seconds{quantile=\"0.9\"} ",
			"\nneosocksd_connect_latency_seconds{quantile=\"0.99\"} ",
			"\nneosocksd_connect_latency_seconds_count ",
		};
		const double expected[] = {
			cases[c].p50,
			cases[c].p90,
			cases[c].p99,
			(double)count,
		};
		bool metrics_match = true;
		for (size_t i = 0; i < ARRAY_SIZE(names); i++) {
			double value = -1;
			T_CHECK(parse_metric_value(
				rsp, (size_t)received, names[i], &value));
			metrics_match = metrics_match &&
					fabs(value - expected[i]) < 1e-12;
		}
		fixture_finish(fixture);
		T_EXPECT(stats_match);
		T_EXPECT(metrics_match);
	}
}

T_DECLARE_CASE(head_errors_have_no_wire_payload)
{
	struct api_fixture *fixture = fixture_new(_t_);
	static const struct {
		const char *request;
		const char *status;
		const char *allow;
	} cases[] = {
		{ "HEAD /healthy HTTP/1.1\r\nHost: test\r\n\r\n", " 405 ",
		  "Allow: GET\r\n" },
		{ "HEAD /missing HTTP/1.1\r\nHost: test\r\n\r\n", " 404 ",
		  NULL },
		{ "HEAD /healthy HTTP/1.1\r\n\r\n", " 400 ", NULL },
		{ "HEAD /stats?bad=%zz HTTP/1.1\r\nHost: test\r\n\r\n", " 400 ",
		  NULL },
		{ "HEAD /healthy HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\nbody",
		  " 405 ", "Allow: GET\r\n" },
	};
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct ev_loop *loop = fixture_start(fixture);
		struct server *api = &fixture->server;
		int peer_fd = -1;
		unsigned char rsp[2048];
		T_CHECK(loop != NULL);
		init_server(api, loop);
		start_api(fixture, &peer_fd);
		T_CHECK(send_request(peer_fd, cases[i].request));
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_CHECK(n > 0);
		size_t body_offset = 0, content_length = 0;
		T_EXPECT(assert_status(rsp, (size_t)n, cases[i].status));
		T_CHECK(find_body_offset(rsp, (size_t)n, &body_offset));
		const bool no_payload = (size_t)n == body_offset;
		if (cases[i].allow != NULL) {
			T_EXPECT(find_bytes(rsp, body_offset, cases[i].allow));
		}
		const bool no_content_length = !parse_content_length(
			rsp, body_offset, &content_length);
		T_EXPECT(find_bytes(rsp, body_offset, "Connection: close\r\n"));
		unsigned char byte;
		T_EXPECT_EQ(recv(peer_fd, &byte, 1, MSG_DONTWAIT), 0);
		fixture_finish(fixture);
		T_EXPECT(no_payload);
		T_EXPECT(no_content_length);
	}
}

T_DECLARE_CASE(stats_nobanner_option_suppresses_banner)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];

	T_CHECK(loop != NULL);
	init_server(api, loop);
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd,
		"GET /stats?nobanner=1 HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Server Time"));
		T_EXPECT(!find_bytes(rsp, (size_t)n, "neosocksd "));
	}

	fixture_finish(fixture);
}

#if WITH_RULESET
T_DECLARE_CASE(stats_ruleset_event_percentile_values)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];
	int ruleset_tag = 0;
	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	RS.vmstats_before.num_events = 20;
	for (size_t i = 0; i < ARRAY_SIZE(RS.vmstats_before.event_ns); i++) {
		RS.vmstats_before.event_ns[i] = 9000000000;
	}
	for (size_t i = 0; i < 20; i++) {
		RS.vmstats_before.event_ns[i] =
			(int_least64_t)((i * 7) % 20 + 1) * 1000000;
	}
	RS.vmstats_after.num_events = UINT32_MAX;
	for (size_t i = 1; i < ARRAY_SIZE(RS.vmstats_after.event_ns); i++) {
		RS.vmstats_after.event_ns[i] = 20000000;
	}
	start_api(fixture, &peer_fd);
	/* Read the partial window, then a full window at 2^32 and 2^32+1. */
	static const char full[] =
		"Ruleset Events      : P50=20.00ms P90=20.00ms P99=20.00ms MAX=20.00ms";
	static const char *const expected[] = {
		"Ruleset Events      : P50=11.00ms P90=19.00ms P99=20.00ms MAX=20.00ms",
		full,
		full,
	};
	for (size_t i = 0; i < ARRAY_SIZE(expected); i++) {
		T_CHECK(send_request(
			peer_fd,
			"GET /stats?runtime=1 HTTP/1.1\r\nHost: test\r\n\r\n"));
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_CHECK(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, expected[i]));
		RS.vmstats_after.num_events++;
	}
	fixture_finish(fixture);
	T_EXPECT_EQ(RS.vmstats_count, (size_t)3);
}

T_DECLARE_CASE(stats_post_with_ruleset_q)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.stats_str = "q stats\n";
	RS.stats_len = sizeof("q stats\n") - 1;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd,
		"POST /stats?q=a%20b HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT_EQ(RS.stats_call_count, (size_t)1);
		/* The ruleset stats output must actually reach the body, not just
		 * be requested */
		T_EXPECT(find_bytes(rsp, (size_t)n, "q stats"));
	}
	/* The filter reaches ruleset.stats percent-decoded */
	T_EXPECT(RS.stats_query.present);
	T_EXPECT_STREQ(RS.stats_query.str, "a b");

	fixture_finish(fixture);
}

/* ruleset.stats gets the same window the server rates are taken over: the time
 * since the previous stateful request, in seconds; with no q it gets no filter. */
T_DECLARE_CASE(stats_post_ruleset_dt_is_rate_window)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	/* Measure the window on the virtual clock. The window statics outlive
	 * each case, so the first request opens this case's window. */
	vclock_freeze_now();
	T_CHECK(send_request(
		peer_fd,
		"POST /stats HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT_EQ(RS.stats_call_count, (size_t)1);
	}

	vclock_advance(0.5);
	T_CHECK(send_request(
		peer_fd,
		"POST /stats HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT_EQ(RS.stats_call_count, (size_t)2);
	}
	T_EXPECT(fabs(RS.stats_dt - 0.5) < 1e-3);
	T_EXPECT(!RS.stats_query.present);
	vclock_stop();

	fixture_finish(fixture);
}

/* A failing ruleset.stats does not fail the request: its error text takes the
 * place of the ruleset section in the 200 body. */
T_DECLARE_CASE(stats_post_ruleset_error_in_body)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[8192];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.stats_ok = false;
	RS.errstr = "stats failed";
	RS.errlen = sizeof("stats failed") - 1;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd,
		"POST /stats?nobanner=1&server=0 HTTP/1.1\r\nHost: test\r\n"
		"Content-Length: 0\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT_EQ(RS.stats_call_count, (size_t)1);

		size_t body_off = 0;
		T_CHECK(find_body_offset(rsp, (size_t)n, &body_off));
		T_EXPECT_EQ((size_t)n - body_off, RS.errlen);
		T_EXPECT(find_bytes(rsp, (size_t)n, "stats failed"));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(healthy_unhealthy_returns_503)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.healthy_str = "db down";
	RS.healthy_len = sizeof("db down") - 1;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "GET /healthy HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 503 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "db down"));
		T_EXPECT(RS.healthy_call_count > 0);
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(ruleset_disabled_returns_500)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	init_server(api, loop);
	api->ruleset = NULL;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/invoke HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n\r\n"
			 "x"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 500 "));
		T_EXPECT(find_bytes(
			rsp, (size_t)n,
			"ruleset is not enabled on the server"));
	}

	fixture_finish(fixture);
}

/* process_cb()'s fallback 404 for an unrecognized /ruleset/<action>. */
T_DECLARE_CASE(ruleset_unknown_action_404)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/bogus HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 404 "));
	}

	fixture_finish(fixture);
}

struct reader_encoding {
	const char *name;
	enum content_encodings value;
	size_t allocations;
};

T_DECLARE_SUBCASE(
	check_request_reader_construction, struct api_fixture *fixture,
	const char *action, const struct reader_encoding *encoding,
	const size_t fail)
{
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int ruleset_tag = 0, peer_fd = -1;
	reset_ruleset_stub();
	RS.loop = loop;
	RS.rpcall_auto_finish = true;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	reader_fault.active = true;
	reader_fault.fail_at = fail;
	start_api(fixture, &peer_fd);

	/* Build valid wire content before arming the constructor
	 * window, so recovery also proves decoding still works. */
	struct vbuffer *body = NULL;
	struct io_stream *writer = content_writer(&body, 64, encoding->value);
	T_CHECK(writer != NULL);
	static const char code[] = "return 1";
	size_t len = sizeof(code) - 1;
	T_CHECK(io_stream_write(writer, code, &len) == 0);
	T_CHECK(len == sizeof(code) - 1);
	T_CHECK(io_stream_close(writer) == 0);
	char header[512];
	const int hn = snprintf(
		header, sizeof(header),
		"POST /ruleset/%s HTTP/1.1\r\nHost: test\r\n"
		"Content-Type: " MIME_RPCALL "\r\n"
		"%s%s%sContent-Length: %zu\r\n\r\n",
		action, encoding->name[0] != '\0' ? "Content-Encoding: " : "",
		encoding->name, encoding->name[0] != '\0' ? "\r\n" : "",
		VBUF_LEN(body));
	T_CHECK(hn > 0 && (size_t)hn < sizeof(header));
	const int header_err = write_all(peer_fd, header, (size_t)hn);
	const int body_err =
		write_all(peer_fd, VBUF_DATA(body), VBUF_LEN(body));
	VBUF_FREE(body);
	T_CHECK(header_err == 0 && body_err == 0);
	unsigned char rsp[4096];
	const ssize_t n = recv_response(loop, peer_fd, rsp, sizeof(rsp));
	T_CHECK(n > 0);
	const char *status = fail == 0 ? "HTTP/1.1 200 " : "HTTP/1.1 500 ";
	T_EXPECT(
		(size_t)n >= strlen(status) &&
		memcmp(rsp, status, strlen(status)) == 0);
	T_EXPECT_EQ(
		reader_fault.calls, fail != 0 ? fail : encoding->allocations);
	T_EXPECT_EQ(
		reader_fault.allocated,
		fail != 0 ? fail - 1 : encoding->allocations);
	T_EXPECT_EQ(reader_fault.freed, reader_fault.allocated);
	T_EXPECT_EQ(reader_fault.body_freed, (size_t)1);
	T_EXPECT_EQ(RS.body_call_count, fail == 0 ? (size_t)1 : (size_t)0);
	T_EXPECT_EQ(RS.cancel_count, (size_t)0);
	if (fail == 0) {
		T_EXPECT_EQ(RS.body_error, 0);
		T_EXPECT_EQ(RS.body_len, sizeof(code) - 1);
		T_EXPECT(memcmp(RS.body, code, sizeof(code) - 1) == 0);
	} else {
		T_EXPECT(find_bytes(rsp, (size_t)n, "Connection: close\r\n"));
		struct fd_closed_ctx closed = { .fd = peer_fd };
		T_EXPECT(test_wait_until(loop, fd_closed_predicate, &closed));
	}
	fixture_finish(fixture);
	T_EXPECT_EQ(reader_fault.context_freed, (size_t)1);
	reader_fault = (struct reader_fault_state){ 0 };
}

T_DECLARE_CASE(ruleset_request_reader_construction_failures)
{
	struct api_fixture *fixture = fixture_new(_t_);
	static const char *const actions[] = { "invoke", "update", "rpcall" };
	static const struct reader_encoding encodings[] = {
		{ "", CENCODING_NONE, 1 },
		{ "deflate", CENCODING_DEFLATE, 2 },
		{ "gzip", CENCODING_GZIP, 2 },
	};
	for (size_t a = 0; a < ARRAY_SIZE(actions); a++) {
		for (size_t e = 0; e < ARRAY_SIZE(encodings); e++) {
			for (size_t fail = 1; fail <= encodings[e].allocations;
			     fail++) {
				T_CALL_SUBCASE(
					check_request_reader_construction,
					fixture, actions[a], &encodings[e],
					fail);
				/* Every failed connection is followed by a fresh successful
				 * request through the same handler and decoder. */
				T_CALL_SUBCASE(
					check_request_reader_construction,
					fixture, actions[a], &encodings[e],
					(size_t)0);
			}
		}
	}
}

/* Each endpoint receives the decoded bytes before the API closes its reader. */
T_DECLARE_CASE(ruleset_request_body_integrity)
{
	struct api_fixture *fixture = fixture_new(_t_);
	static const unsigned char identity[] = "return 'request body'\n";
	static const unsigned char deflate[] = {
		0x78, 0x9c, 0x2b, 0x4a, 0x2d, 0x29, 0x2d, 0xca, 0x53, 0x50,
		0x2f, 0x4a, 0x2d, 0x2c, 0x4d, 0x2d, 0x2e, 0x51, 0x48, 0xca,
		0x4f, 0xa9, 0x54, 0xe7, 0x02, 0x00, 0x61, 0x7c, 0x07, 0xf0
	};
	static const unsigned char gzip[] = {
		0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
		0x03, 0x2b, 0x4a, 0x2d, 0x29, 0x2d, 0xca, 0x53, 0x50,
		0x2f, 0x4a, 0x2d, 0x2c, 0x4d, 0x2d, 0x2e, 0x51, 0x48,
		0xca, 0x4f, 0xa9, 0x54, 0xe7, 0x02, 0x00, 0x0e, 0x77,
		0x92, 0x04, 0x16, 0x00, 0x00, 0x00
	};
	static const unsigned char empty_deflate[] = { 0x78, 0x9c, 0x03, 0x00,
						       0x00, 0x00, 0x00, 0x01 };
	static const unsigned char empty_gzip[] = {
		0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03,
		0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	static const char *const actions[] = { "invoke", "update", "rpcall" };
	static const struct {
		const char *encoding;
		const unsigned char *wire;
		size_t wire_len;
		size_t decoded_len;
	} cases[] = {
		{ "", identity, sizeof(identity) - 1, sizeof(identity) - 1 },
		{ "deflate", deflate, sizeof(deflate), sizeof(identity) - 1 },
		{ "gzip", gzip, sizeof(gzip), sizeof(identity) - 1 },
		{ "", identity, 0, 0 },
		{ "deflate", empty_deflate, sizeof(empty_deflate), 0 },
		{ "gzip", empty_gzip, sizeof(empty_gzip), 0 },
	};
	for (size_t a = 0; a < ARRAY_SIZE(actions); a++) {
		for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
			struct ev_loop *loop = fixture_start(fixture);
			struct server *api = &fixture->server;
			int peer_fd = -1;
			int ruleset_tag = 0;
			unsigned char rsp[4096];
			T_CHECK(loop != NULL);
			reset_ruleset_stub();
			RS.loop = loop;
			RS.rpcall_auto_finish = true;
			init_server(api, loop);
			api->ruleset = (struct ruleset *)&ruleset_tag;
			start_api(fixture, &peer_fd);
			char header[512];
			const int hn = snprintf(
				header, sizeof(header),
				"POST /ruleset/%s HTTP/1.1\r\nHost: test\r\n"
				"Content-Type: " MIME_RPCALL "\r\n"
				"Content-Length: %zu\r\n%s%s%s\r\n",
				actions[a], cases[i].wire_len,
				cases[i].encoding[0] != '\0' ?
					"Content-Encoding: " :
					"",
				cases[i].encoding,
				cases[i].encoding[0] != '\0' ? "\r\n" : "");
			T_CHECK(hn > 0 && (size_t)hn < sizeof(header));
			T_CHECK(write_all(peer_fd, header, (size_t)hn) == 0);
			T_CHECK(write_all(
					peer_fd, cases[i].wire,
					cases[i].wire_len) == 0);
			const ssize_t n =
				recv_response(loop, peer_fd, rsp, sizeof(rsp));
			T_CHECK(n > 0);
			T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
			T_EXPECT_EQ(RS.body_call_count, (size_t)1);
			T_EXPECT_EQ(RS.body_error, 0);
			T_EXPECT_EQ(RS.body_len, cases[i].decoded_len);
			T_EXPECT(
				memcmp(RS.body, identity,
				       cases[i].decoded_len) == 0);
			fixture_finish(fixture);
		}
	}
}

T_DECLARE_CASE(ruleset_invoke_ok_200)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.invoke_ok = true;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/invoke HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n\r\n"
			 "x"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(ruleset_invoke_empty_body_ok_200)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.invoke_ok = true;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	/* Regression: Content-Length: 0 leaves conn.cbuf unallocated (NULL);
	 * this must not crash the server. */
	T_CHECK(send_request(
		peer_fd, "POST /ruleset/invoke HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 0\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
	}

	fixture_finish(fixture);
}

/*
 * Regression: send_errmsg declared the full, unclamped error length in
 * Content-Length while BUF_APPEND silently truncated the body to whatever
 * room remained in the fixed-size wbuf (e.g. a Lua traceback exceeding
 * ~8KB). A keep-alive-tolerant client relying on Content-Length (rather
 * than EOF) to know when the response ends would read a truncated body.
 */
static void reset_warning_log(void *data)
{
	(void)data;
	slog_setlevel(LOG_LEVEL_SILENCE);
	slog_setoutput(SLOG_OUTPUT_DISCARD);
}

static void count_warning(void *data, const unsigned char *buf, size_t len)
{
	(void)buf;
	(void)len;
	(*(size_t *)data)++;
}

T_DECLARE_CASE(errmsg_content_length_matches_truncated_body)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	int ruleset_tag = 0;
	static unsigned char rsp[16384];
	/* ruleset_geterror() returns a NUL-terminated Lua string. */
	static char big_err[10001];

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	for (size_t i = 0; i < sizeof(big_err) - 1; i++) {
		big_err[i] = (char)('a' + (i % 26));
	}
	big_err[sizeof(big_err) - 1] = '\0';
	size_t warnings = 0;
	T_CLEANUP(reset_warning_log, NULL);
	slog_setoutput(SLOG_OUTPUT_WRITER, count_warning, &warnings);
	slog_setlevel(LOG_LEVEL_WARNING);
	RS.invoke_ok = false;
	RS.errstr = big_err;
	RS.errlen = sizeof(big_err) - 1;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/invoke HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n\r\n"
			 "x"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 500 "));

		size_t declared_len = 0;
		T_CHECK(parse_content_length(rsp, (size_t)n, &declared_len));
		size_t body_off = 0;
		T_CHECK(find_body_offset(rsp, (size_t)n, &body_off));
		const size_t actual_body_len = (size_t)n - body_off;

		/* Confirm the message was actually too large to fit whole,
		 * and that Content-Length always matches what was sent */
		T_EXPECT(declared_len < sizeof(big_err) - 1);
		T_EXPECT_EQ(actual_body_len, declared_len);
	}

	reset_warning_log(NULL);
	T_EXPECT_EQ(warnings, 1);
	fixture_finish(fixture);
}

T_DECLARE_CASE(ruleset_invoke_length_required_411)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd,
		"POST /ruleset/invoke HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 411 "));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(ruleset_update_ok_contains_time_cost)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.update_ok = true;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd,
		"POST /ruleset/update?module=libruleset&chunkname=%40x.lua HTTP/1.1\r\nHost: test\r\n"
		"Content-Length: 1\r\n\r\n"
		"x"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Time Cost"));
	}
	/* Each query value reaches its own parameter, percent-decoded */
	T_EXPECT_EQ(RS.update_call_count, (size_t)1);
	T_EXPECT(RS.update_modname.present);
	T_EXPECT_STREQ(RS.update_modname.str, "libruleset");
	T_EXPECT(RS.update_chunkname.present);
	T_EXPECT_STREQ(RS.update_chunkname.str, "@x.lua");

	fixture_finish(fixture);
}

/* A failed update answers 500 with the ruleset's error text; with no query the
 * ruleset is asked to update the main ruleset with no chunk name (both NULL). */
T_DECLARE_CASE(ruleset_update_fail_500)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.update_ok = false;
	RS.errstr = "update failed";
	RS.errlen = sizeof("update failed") - 1;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/update HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n\r\n"
			 "x"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 500 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "update failed"));
		T_EXPECT(!find_bytes(rsp, (size_t)n, "Time Cost"));
	}
	T_EXPECT_EQ(RS.update_call_count, (size_t)1);
	T_EXPECT(!RS.update_modname.present);
	T_EXPECT(!RS.update_chunkname.present);

	fixture_finish(fixture);
}

/* A malformed /ruleset/update query is refused before the ruleset runs. */
T_DECLARE_CASE(ruleset_update_bad_query_400)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd,
		"POST /ruleset/update?module=m&% HTTP/1.1\r\nHost: test\r\n"
		"Content-Length: 1\r\n\r\n"
		"x"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 400 "));
	}
	T_EXPECT_EQ(RS.update_call_count, (size_t)0);

	fixture_finish(fixture);
}

T_DECLARE_CASE(ruleset_update_empty_body_ok_200)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.update_ok = true;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	/* Regression: Content-Length: 0 leaves conn.cbuf unallocated (NULL);
	 * this must not crash the server. */
	T_CHECK(send_request(
		peer_fd,
		"POST /ruleset/update?module=libruleset&chunkname=%40x.lua HTTP/1.1\r\nHost: test\r\n"
		"Content-Length: 0\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(ruleset_removed_before_processing)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[2048];
	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&test_conf;
	start_api(fixture, &peer_fd);
	T_CHECK(send_request(
		peer_fd, "POST /ruleset/gc HTTP/1.1\r\nHost: test\r\n"
			 "Connection: close\r\n\r\n"));
	ev_run(loop, EVRUN_NOWAIT);
	T_CHECK(api->stats.num_api_request == 1);
	api->ruleset = NULL;
	const ssize_t n = recv_response(loop, peer_fd, rsp, sizeof(rsp));
	T_EXPECT(n > 0);
	T_EXPECT(assert_status(rsp, (size_t)n, " 500 "));
	T_EXPECT(find_bytes(
		rsp, (size_t)n, "ruleset is not enabled on the server"));
	fixture_finish(fixture);
}

T_DECLARE_SUBCASE(check_gc_report, const bool extreme)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.gc_ok = true;
	if (extreme) {
		test_conf.memlimit = INT_MAX;
		RS.vmstats_before = (struct ruleset_vmstats){ 0 };
		RS.vmstats_after = (struct ruleset_vmstats){
			.byt_allocated = SIZE_MAX,
			.num_object = SIZE_MAX,
			.num_thread_active = SIZE_MAX,
			.num_thread_peak = SIZE_MAX,
			.num_events = 1,
			.event_ns = { INT64_MAX },
		};
	}
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CLEANUP(reset_writer_stub, NULL);
	writer_stub = (struct writer_stub_state){ .failure = WRITER_NEW_ERROR };
	T_CHECK(send_request(
		peer_fd, "POST /ruleset/gc HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Difference"));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Time Cost"));
		size_t offset, clen;
		T_CHECK(find_body_offset(rsp, (size_t)n, &offset));
		T_CHECK(parse_content_length(rsp, offset, &clen));
		T_EXPECT_EQ(clen, (size_t)n - offset);
		T_EXPECT(clen < 512);
		T_EXPECT_EQ(writer_stub.new_count, (size_t)0);
	}

	test_conf.memlimit = 0;
	fixture_finish(fixture);
}

T_DECLARE_CASE(ruleset_gc_ok_contains_report)
{
	T_CALL_SUBCASE(check_gc_report, false);
	T_CALL_SUBCASE(check_gc_report, true);
}

/* A failed collection answers 500 with the ruleset's error text instead of the
 * report. */
T_DECLARE_CASE(ruleset_gc_fail_500)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.gc_ok = false;
	RS.errstr = "gc failed";
	RS.errlen = sizeof("gc failed") - 1;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/gc HTTP/1.1\r\nHost: test\r\n\r\n"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 500 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "gc failed"));
		T_EXPECT(!find_bytes(rsp, (size_t)n, "Difference"));
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(ruleset_rpcall_bad_mime_400)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n"
			 "Content-Type: text/plain\r\n\r\n"
			 "x"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 400 "));
	}

	fixture_finish(fixture);
}

/*
 * Regression: connection teardown while an rpcall is still pending (its
 * finish event never fed) must not crash or leak the buffered result --
 * api_ctx_stop() must clear ctx->rpcreturn.rpcall.result itself, since
 * rpcall_cb() will now never run to free it.
 */
static bool ruleset_canceled_once(void *data)
{
	(void)data;
	return RS.cancel_count >= 1;
}

T_DECLARE_CASE(ruleset_rpcall_pending_torn_down_by_timeout)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.loop = loop;
	RS.rpcall_ok = true;
	RS.rpcall_auto_finish = false;
	/* The rpcall must reach the pending state on real time first, so the
	 * request deadline is armed before the freeze below: keep it far out of
	 * real elapsed reach, or slow setup fires the timer on its own and the
	 * cancel this case asserts is no longer the one the advance caused */
	test_conf.timeout = 10.0;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n"
			 "Content-Type: " MIME_RPCALL "\r\n\r\n"
			 "x"));
	T_CHECK(test_wait_until(loop, ruleset_rpcall_pending, NULL));

	/* Cross the request-timeout deadline on the virtual clock while the rpcall
	 * is still pending; the next ev_run fires the timer and cancels it -- no
	 * wall-clock wait. */
	vclock_freeze_now();
	vclock_advance(test_conf.timeout + 1.0);
	T_EXPECT(test_wait_until(loop, ruleset_canceled_once, NULL));
	T_EXPECT_EQ(RS.cancel_count, (size_t)1);

	fixture_finish(fixture);
	vclock_stop();
}

/*
 * A ruleset rpcall that completes before ruleset_rpcall() returns -- result set
 * and *state nulled inside the call, w_finish already fed -- must answer
 * normally, with rpcall_cb dispatched on a ctx whose rpcstate is already NULL.
 */
T_DECLARE_CASE(ruleset_rpcall_sync_finish_ok_200)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.loop = loop;
	RS.rpcall_ok = true;
	RS.rpcall_auto_finish = true;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n"
			 "Content-Type: " MIME_RPCALL "\r\n\r\n"
			 "x"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(
			rsp, (size_t)n, "Content-Type: " MIME_RPCALL "\r\n"));
	}
	/* It finished inside the call: nothing was left pending or canceled */
	T_EXPECT(RS.pending_rpcall == NULL);
	T_EXPECT_EQ(RS.cancel_count, (size_t)0);

	fixture_finish(fixture);
}

/* Complete the pending rpcall from inside the loop's dispatch, so the finish
 * event is queued while the request timeout is already pending. */
static void
finish_rpcall_cb(struct ev_loop *loop, struct ev_timer *w, const int revents)
{
	(void)w;
	(void)revents;
	finish_rpcall(loop);
}

/*
 * Regression: teardown in the completed-but-undispatched window -- the result
 * delivered, ctx->rpcstate already NULL and w_finish still pending.
 * api_ctx_stop() has to clear the pending event and free the result there too;
 * skipping it leaves a queued event on the freed ctx (dispatched onto freed
 * memory) and leaks the result rpcall_cb() will never consume.
 */
T_DECLARE_CASE(ruleset_rpcall_finished_torn_down_before_dispatch)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	int ruleset_tag = 0;
	struct ev_timer w_finish_race;
	struct fd_closed_ctx closed_ctx = { 0 };

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.loop = loop;
	RS.rpcall_ok = true;
	RS.rpcall_auto_finish = false;
	/* Both deadlines below must stay out of real elapsed reach until the
	 * advance crosses them, or slow setup fires one on its own */
	test_conf.timeout = 10.0;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n"
			 "Content-Type: " MIME_RPCALL "\r\n\r\n"
			 "x"));
	T_CHECK(test_wait_until(loop, ruleset_rpcall_pending, NULL));

	/* Open the window inside one dispatch batch: the earlier deadline runs
	 * first, so the call completes before the request timeout tears the ctx
	 * down, and w_finish is demoted to the lowest priority so the event it
	 * feeds cannot overtake the timeout already queued at the default one. */
	ev_set_priority(&RS.pending_rpcall->w_finish, EV_MINPRI);
	ev_timer_init(
		&w_finish_race, finish_rpcall_cb, test_conf.timeout * 0.5, 0.0);
	ev_timer_start(loop, &w_finish_race);
	vclock_freeze_now();
	vclock_advance(test_conf.timeout + 1.0);
	ev_run(loop, g_vclock_on ? EVRUN_NOWAIT : EVRUN_ONCE);
	ev_timer_stop(loop, &w_finish_race);

	/* The teardown saw a completed call: no cancel, and no response -- the
	 * ctx was destroyed before rpcall_cb could run */
	T_EXPECT(RS.pending_rpcall == NULL);
	T_EXPECT_EQ(RS.cancel_count, (size_t)0);
	closed_ctx.fd = peer_fd;
	T_EXPECT(fd_closed_predicate(&closed_ctx));

	fixture_finish(fixture);
	vclock_stop();
}

T_DECLARE_CASE(ruleset_rpcall_ok_deflate_response)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[16384];
	int ruleset_tag = 0;
	static char large_result[300];

	T_CHECK(loop != NULL);
	memset(large_result, 'A', sizeof(large_result));
	reset_ruleset_stub();
	RS.loop = loop;
	RS.rpcall_ok = true;
	RS.rpcall_auto_finish = false;
	RS.rpcall_result = large_result;
	RS.rpcall_resultlen = sizeof(large_result);
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			 "Accept-Encoding: deflate\r\n"
			 "Content-Length: 1\r\n"
			 "Content-Type: " MIME_RPCALL "\r\n\r\n"
			 "x"));
	T_CHECK(test_wait_until(loop, ruleset_rpcall_pending, NULL));
	finish_rpcall(loop);
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_CHECK(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(find_bytes(
			rsp, (size_t)n, "Content-Type: " MIME_RPCALL "\r\n"));
		T_EXPECT(find_bytes(
			rsp, (size_t)n, "Content-Encoding: deflate\r\n"));
		unsigned char body[sizeof(large_result) + 1];
		const size_t len = decode_response_body(
			rsp, (size_t)n, CENCODING_DEFLATE, body, sizeof(body));
		T_EXPECT_EQ(len, sizeof(large_result));
		T_EXPECT(memcmp(body, large_result, sizeof(large_result)) == 0);
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(ruleset_rpcall_small_response_identity_negotiation)
{
	struct api_fixture *fixture = fixture_new(_t_);
	static const struct {
		const char *headers;
		bool compressed;
	} cases[] = {
		{ "Accept-Encoding: deflate, identity;q=0\r\n", true },
		{ "Accept-Encoding: identity;q=0\r\nAccept-Encoding: deflate\r\n",
		  true },
		{ "Accept-Encoding: deflate, *;q=0\r\n", true },
		{ "Accept-Encoding: deflate, *;q=0, identity\r\n", false },
		{ "Accept-Encoding: deflate\r\n", false },
		{ "Accept-Encoding: deflate;q=0, identity;q=0\r\n", false },
		{ "", false },
	};
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	int ruleset_tag = 0;
	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.loop = loop;
	RS.rpcall_auto_finish = true;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		char request[512];
		T_CHECK(snprintf(
				request, sizeof(request),
				"POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n%s"
				"Content-Length: 1\r\nContent-Type: " MIME_RPCALL
				"\r\n\r\nx",
				cases[i].headers) > 0);
		T_CHECK(send_request(peer_fd, request));
		unsigned char rsp[4096], body[16];
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_CHECK(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		T_EXPECT(
			find_bytes(
				rsp, (size_t)n,
				"Content-Encoding: deflate\r\n") ==
			cases[i].compressed);
		const enum content_encodings encoding =
			cases[i].compressed ? CENCODING_DEFLATE :
					      CENCODING_NONE;
		const size_t len = decode_response_body(
			rsp, (size_t)n, encoding, body, sizeof(body));
		T_EXPECT_EQ(len, 2);
		T_EXPECT_MEMEQ(body, "ok", 2);
	}
	fixture_finish(fixture);
}

T_DECLARE_SUBCASE(check_plain_rpcall_body, const size_t resultlen)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	unsigned char result[RPCALL_COMPRESS_THRESHOLD + 1];
	for (size_t i = 0; i < sizeof(result); i++) {
		result[i] = (unsigned char)i;
	}
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.loop = loop;
	RS.rpcall_ok = true;
	RS.rpcall_auto_finish = false;
	RS.rpcall_result = (const char *)result;
	RS.rpcall_resultlen = resultlen;
	T_CLEANUP(reset_writer_stub, NULL);
	writer_stub = (struct writer_stub_state){ .failure = WRITER_NEW_ERROR };
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	/* Regression: Content-Length: 0 leaves conn.cbuf unallocated (NULL);
	 * this must not crash the server. */
	T_CHECK(send_request(
		peer_fd, "POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 0\r\n"
			 "Content-Type: " MIME_RPCALL "\r\n\r\n"));
	T_CHECK(test_wait_until(loop, ruleset_rpcall_pending, NULL));
	finish_rpcall(loop);
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 200 "));
		size_t offset, clen;
		T_CHECK(find_body_offset(rsp, (size_t)n, &offset));
		T_CHECK(parse_content_length(rsp, offset, &clen));
		T_EXPECT_EQ(clen, resultlen);
		T_EXPECT_EQ(clen, (size_t)n - offset);
		T_EXPECT_MEMEQ(rsp + offset, result, resultlen);
		T_EXPECT_EQ(writer_stub.new_count, (size_t)0);
	}

	fixture_finish(fixture);
}

T_DECLARE_CASE(ruleset_rpcall_plain_body_boundaries)
{
	static const size_t lengths[] = {
		0,
		1,
		RPCALL_COMPRESS_THRESHOLD - 1,
		RPCALL_COMPRESS_THRESHOLD,
		RPCALL_COMPRESS_THRESHOLD + 1,
	};
	for (size_t i = 0; i < ARRAY_SIZE(lengths); i++) {
		T_CALL_SUBCASE(check_plain_rpcall_body, lengths[i]);
	}
}

T_DECLARE_CASE(ruleset_rpcall_sync_fail_500)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.rpcall_ok = false;
	RS.errstr = "rpcall failed";
	RS.errlen = sizeof("rpcall failed") - 1;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n"
			 "Content-Type: " MIME_RPCALL "\r\n\r\n"
			 "x"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 500 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "rpcall failed"));
	}

	fixture_finish(fixture);
}

T_DECLARE_SUBCASE(check_rpcall_writer_failure, const enum writer_failure failure)
{
	struct api_fixture *fixture = fixture_new(_t_);
	static const char *const accept[] = { "deflate" };
	static const enum content_encodings encodings[] = {
		CENCODING_DEFLATE,
	};
	for (size_t i = 0; i < ARRAY_SIZE(accept); i++) {
		struct ev_loop *loop = fixture_start(fixture);
		struct server *api = &fixture->server;
		int peer_fd = -1;
		int ruleset_tag = 0;
		unsigned char rsp[4096];
		char result[300];
		char request[256];
		T_CHECK(loop != NULL);
		memset(result, 'R', sizeof(result));
		reset_ruleset_stub();
		RS.loop = loop;
		RS.rpcall_result = result;
		RS.rpcall_resultlen = sizeof(result);
		init_server(api, loop);
		api->ruleset = (struct ruleset *)&ruleset_tag;
		start_api(fixture, &peer_fd);
		const int requestlen = snprintf(
			request, sizeof(request),
			"POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			"Accept-Encoding: %s\r\nContent-Length: 1\r\n"
			"Content-Type: " MIME_RPCALL "\r\n\r\nx",
			accept[i]);
		T_CHECK(requestlen > 0 && (size_t)requestlen < sizeof(request));
		T_CHECK(send_request(peer_fd, request));
		T_CHECK(test_wait_until(loop, ruleset_rpcall_pending, NULL));
		struct ruleset_callback *const callback = RS.pending_rpcall;
		finish_rpcall(loop);
		T_CHECK(callback->rpcall.result != NULL);
		T_CHECK(callback->rpcall.resultlen == sizeof(result));
		T_CHECK(*RS.rpcstate_out == NULL);
		writer_stub = (struct writer_stub_state){
			.failure = failure,
			.callback = callback,
		};
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		struct fd_closed_ctx closed = { .fd = peer_fd };
		const bool eof =
			test_wait_until(loop, fd_closed_predicate, &closed);
		reset_writer_stub(NULL);
		fixture_finish(fixture);

		T_CHECK(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 500 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "Connection: close\r\n"));
		T_EXPECT(!find_bytes(rsp, (size_t)n, "Content-Encoding:"));
		size_t offset = 0, clen = 0;
		T_CHECK(find_body_offset(rsp, (size_t)n, &offset));
		T_EXPECT(!parse_content_length(rsp, offset, &clen));
		T_EXPECT(!find_bytes(rsp, offset, "Transfer-Encoding:"));
		T_EXPECT(find_bytes(
			rsp + offset, (size_t)n - offset,
			"<H1>500 Internal Server Error</H1>"));
		T_EXPECT(find_bytes(
			rsp + offset, (size_t)n - offset, "</BODY></HTML>\n"));
		T_EXPECT(!find_bytes(rsp + offset, (size_t)n - offset, "RRRR"));
		T_EXPECT(eof);
		T_EXPECT(RS.pending_rpcall == NULL);
		T_EXPECT_EQ(RS.cancel_count, (size_t)0);
		T_EXPECT(writer_stub.result_cleared);
		T_EXPECT_EQ(writer_stub.encoding, encodings[i]);
		T_EXPECT_EQ(writer_stub.new_count, (size_t)1);
		const size_t used = failure == WRITER_NEW_ERROR ? 0 : 1;
		T_EXPECT_EQ(writer_stub.write_count, used);
		T_EXPECT_EQ(writer_stub.close_count, used);
		T_EXPECT_EQ(writer_stub.active_count, (size_t)0);
		if (failure == WRITER_WRITE_ERROR) {
			T_EXPECT_EQ(
				writer_stub.partial_len, sizeof(result) / 2);
		}
	}
}

T_DECLARE_CASE(ruleset_rpcall_writer_allocation_failure)
{
	T_CLEANUP(reset_writer_stub, NULL);
	T_CALL_SUBCASE(check_rpcall_writer_failure, WRITER_NEW_ERROR);
}

T_DECLARE_CASE(ruleset_rpcall_writer_write_failure)
{
	T_CLEANUP(reset_writer_stub, NULL);
	T_CALL_SUBCASE(check_rpcall_writer_failure, WRITER_WRITE_ERROR);
}

T_DECLARE_CASE(ruleset_rpcall_writer_close_failure)
{
	T_CLEANUP(reset_writer_stub, NULL);
	T_CALL_SUBCASE(check_rpcall_writer_failure, WRITER_CLOSE_ERROR);
}

/*
 * A completed rpcall that returns no result must yield 500 "rpcall did not
 * return" -- rpcall_cb's result == NULL branch.
 */
T_DECLARE_CASE(ruleset_rpcall_null_result_500)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.loop = loop;
	RS.rpcall_ok = true;
	RS.rpcall_auto_finish = false;
	RS.rpcall_null_result = true;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n"
			 "Content-Type: " MIME_RPCALL "\r\n\r\n"
			 "x"));
	T_CHECK(test_wait_until(loop, ruleset_rpcall_pending, NULL));
	finish_rpcall(loop);
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 500 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "rpcall did not return"));
	}

	fixture_finish(fixture);
}

/*
 * ruleset_rpcall can fail after already publishing *pstate (== ctx->rpcstate),
 * orphaning a state whose cb still targets this ctx. The failure path must
 * cancel it so a later Lua GC cannot feed w_finish on the freed/reused ctx.
 */
T_DECLARE_CASE(ruleset_rpcall_orphaned_state_cancelled)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.rpcall_ok = false;
	RS.rpcall_publish_then_fail = true;
	RS.errstr = "rpcall failed";
	RS.errlen = sizeof("rpcall failed") - 1;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n"
			 "Content-Type: " MIME_RPCALL "\r\n\r\n"
			 "x"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 500 "));
	}
	/* The orphaned state was canceled exactly once */
	T_EXPECT_EQ(RS.cancel_count, (size_t)1);

	fixture_finish(fixture);
}

/*
 * ruleset_rpcall can also fail after rpcall_finish() already completed the
 * call: the state is detached (ctx->rpcstate NULL, so ruleset_cancel reaches
 * nothing) while w_finish is fed and the result delivered. The failure path
 * answers 500 and leaves STATE_PROCESS, so it must drop that pending event and
 * its result too -- otherwise rpcall_cb runs on a ctx in STATE_RESPONSE, where
 * it aborts on its state assertion and, without one, replaces the error
 * response already composed in wbuf with the rpcall result.
 */
T_DECLARE_CASE(ruleset_rpcall_completed_then_failed_drops_finish)
{
	struct api_fixture *fixture = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(fixture);
	struct server *api = &fixture->server;
	int peer_fd = -1;
	unsigned char rsp[4096];
	int ruleset_tag = 0;

	T_CHECK(loop != NULL);
	reset_ruleset_stub();
	RS.loop = loop;
	RS.rpcall_ok = false;
	RS.rpcall_finish_then_fail = true;
	RS.errstr = "rpcall failed";
	RS.errlen = sizeof("rpcall failed") - 1;
	RS.rpcall_result = "rpcall-result-marker";
	RS.rpcall_resultlen = sizeof("rpcall-result-marker") - 1;
	init_server(api, loop);
	api->ruleset = (struct ruleset *)&ruleset_tag;
	start_api(fixture, &peer_fd);

	T_CHECK(send_request(
		peer_fd, "POST /ruleset/rpcall HTTP/1.1\r\nHost: test\r\n"
			 "Content-Length: 1\r\n"
			 "Content-Type: " MIME_RPCALL "\r\n\r\n"
			 "x"));
	{
		const ssize_t n =
			recv_response(loop, peer_fd, rsp, sizeof(rsp));
		T_EXPECT(n > 0);
		T_EXPECT(assert_status(rsp, (size_t)n, " 500 "));
		T_EXPECT(find_bytes(rsp, (size_t)n, "rpcall failed"));
		/* The client is answered once, with the failure */
		T_EXPECT(!find_bytes(rsp, (size_t)n, RS.rpcall_result));
		T_EXPECT(!find_bytes(rsp, (size_t)n, "rpcall did not return"));
	}
	/* The completed call detached its own state; nothing was left to cancel */
	T_EXPECT_EQ(RS.cancel_count, (size_t)0);
	T_EXPECT_EQ(api->stats.num_api_success, (uint_least64_t)0);

	fixture_finish(fixture);
}
#endif /* WITH_RULESET */

/* A live peer with no producer must return an incomplete read and an unmet
 * predicate even while both clocks used by libev are frozen. */
T_DECLARE_CASE(frozen_clock_waits_are_bounded)
{
	struct ev_loop *loop = ev_loop_new(0);
	int sv[2];
	unsigned char rsp[64];
	T_CHECK(loop != NULL);
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	struct fd_closed_ctx closed = { .fd = sv[0] };
	vclock_freeze_now();
	const ssize_t n = recv_response(loop, sv[0], rsp, sizeof(rsp));
	static const char incomplete[] =
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx";
	T_CHECK(send_request(sv[1], incomplete));
	const ssize_t partial = recv_response(loop, sv[0], rsp, sizeof(rsp));
	const bool ready = test_wait_until(loop, fd_closed_predicate, &closed);
	static const char complete[] =
		"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok";
	T_CHECK(send_request(sv[1], complete));
	T_CHECK(shutdown(sv[1], SHUT_WR) == 0);
	const ssize_t full =
		recv_response(loop, sv[0], rsp, sizeof(complete) - 1);
	vclock_stop();
	T_CHECK(close(sv[0]) == 0);
	T_CHECK(close(sv[1]) == 0);
	ev_loop_destroy(loop);
	T_EXPECT_EQ(n, (ssize_t)0);
	T_EXPECT_EQ(partial, (ssize_t)-1);
	T_EXPECT(!ready);
	T_EXPECT_EQ(full, (ssize_t)(sizeof(complete) - 1));
	T_EXPECT(memcmp(rsp, complete, sizeof(complete) - 1) == 0);
}

T_DECLARE_CASE(context_allocation_failure)
{
	struct api_fixture *f = fixture_new(_t_);
	struct ev_loop *loop = fixture_start(f);
	init_server(&f->server, loop);
	const struct server_stats before = f->server.stats;
	int peer_fd;
	context_alloc_fail = true;
	start_api(f, &peer_fd);
	T_EXPECT(!context_alloc_fail);
	T_EXPECT_EQ(fcntl(f->accepted_fd, F_GETFD), -1);
	T_EXPECT_EQ(errno, EBADF);
	T_EXPECT_EQ(f->server.stats.num_halfopen, before.num_halfopen);
	T_EXPECT_EQ(f->server.stats.num_api_request, before.num_api_request);
	T_EXPECT_EQ(f->server.num_sessions, 0);
	T_EXPECT_EQ(gc_finalizeall(), 0);
	T_EXPECT_EQ(ev_run(loop, EVRUN_NOWAIT), 0);
}

T_DECLARE_CASE(context_allocation_failure_recovers)
{
	T_DECLARE_CTX(nested);
	T_RUN_CASE(nested, context_allocation_failure);
	T_EXPECT_EQ(nested.failed, 0);
	T_RUN_CASE(nested, healthy_keepalive_reuse_connection);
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
	T_CASE(status_assertion_uses_leading_status_field),
	T_CASE(context_allocation_failure_recovers),
	T_CASE(wait_allows_idle_progress),
	T_CASE(frozen_clock_waits_are_bounded),
	T_CASE(host_validation_before_api_dispatch),
	T_CASE(healthy_keepalive_reuse_connection),
	T_CASE(api_failed_expectation_cleans_fixture),
	T_CASE(pipelined_requests_both_answered),
	T_CASE(pipelined_after_body_request_both_answered),
	T_CASE(healthy_request_body_is_not_echoed),
	T_CASE(healthy_connection_close_header),
	T_CASE(api_stats_do_not_pollute_proxy_stats_in_unified_server),
	T_CASE(metrics_keep_proxy_and_api_request_totals_separate),
	T_CASE(metrics_negotiates_response_encoding),
	T_CASE(metrics_appends_ruleset_metrics_when_defined),
	T_CASE(metrics_float_sample_keeps_full_precision),
	T_CASE(metrics_float_sample_ignores_lc_numeric),
	T_CASE(stats_get_ok_with_nocache),
	T_CASE(stats_output_format_has_no_raw_specifiers),
	T_CASE(stats_post_ok_without_nocache),
	T_CASE(stats_cpu_load_samples),
	T_CASE(stats_post_without_server_advances_rate_baselines),
	T_CASE(stats_bad_method_405),
	T_CASE(metrics_bad_method_405),
	T_CASE(healthy_bad_method_405),
	T_CASE(stats_trailing_path_404),
	T_CASE(stats_bad_query_400),
	T_CASE(chunked_request_rejected_501),
	T_CASE(stats_key_only_query_options),
	T_CASE(stats_deflate_response_header),
	T_CASE(not_found_404),
	T_CASE(malformed_url_400),
	T_CASE(stats_connect_latency_shows_percentiles),
	T_CASE(head_errors_have_no_wire_payload),
	T_CASE(stats_nobanner_option_suppresses_banner),
#if WITH_RULESET
	T_CASE(stats_ruleset_event_percentile_values),
	T_CASE(stats_post_with_ruleset_q),
	T_CASE(stats_post_ruleset_dt_is_rate_window),
	T_CASE(stats_post_ruleset_error_in_body),
	T_CASE(healthy_unhealthy_returns_503),
	T_CASE(ruleset_disabled_returns_500),
	T_CASE(ruleset_unknown_action_404),
	T_CASE(ruleset_request_body_integrity),
	T_CASE(ruleset_request_reader_construction_failures),
	T_CASE(ruleset_invoke_ok_200),
	T_CASE(ruleset_invoke_empty_body_ok_200),
	T_CASE(errmsg_content_length_matches_truncated_body),
	T_CASE(ruleset_invoke_length_required_411),
	T_CASE(ruleset_update_ok_contains_time_cost),
	T_CASE(ruleset_update_empty_body_ok_200),
	T_CASE(ruleset_update_fail_500),
	T_CASE(ruleset_update_bad_query_400),
	T_CASE(ruleset_gc_ok_contains_report),
	T_CASE(ruleset_removed_before_processing),
	T_CASE(ruleset_gc_fail_500),
	T_CASE(ruleset_rpcall_bad_mime_400),
	T_CASE(ruleset_rpcall_pending_torn_down_by_timeout),
	T_CASE(ruleset_rpcall_sync_finish_ok_200),
	T_CASE(ruleset_rpcall_finished_torn_down_before_dispatch),
	T_CASE(ruleset_rpcall_ok_deflate_response),
	T_CASE(ruleset_rpcall_small_response_identity_negotiation),
	T_CASE(ruleset_rpcall_plain_body_boundaries),
	T_CASE(ruleset_rpcall_sync_fail_500),
	T_CASE(ruleset_rpcall_null_result_500),
	T_CASE(ruleset_rpcall_writer_allocation_failure),
	T_CASE(ruleset_rpcall_writer_write_failure),
	T_CASE(ruleset_rpcall_writer_close_failure),
	T_CASE(ruleset_rpcall_orphaned_state_cancelled),
	T_CASE(ruleset_rpcall_completed_then_failed_drops_finish),
#endif /* WITH_RULESET */
	T_SUITE_END,
};

int main(int argc, char **argv)
{
	return testing_main(argc, argv, suite);
}
