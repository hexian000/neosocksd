/* neosocksd (c) 2023-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

#include "api_server.h"

#include "conf.h"
#include "proto/http.h"
#include "resolver.h"
#include "ruleset/ruleset.h"
#include "server.h"
#include "util.h"

#include "io/io.h"
#include "io/memory.h"
#include "io/stream.h"
#include "meta/arraysize.h"
#include "meta/class.h"
#include "meta/minmax.h"
#include "net/http.h"
#include "net/url.h"
#include "os/clock.h"
#include "os/socket.h"
#include "strings/format.h"
#include "strings/time.h"
#include "utils/buffer.h"
#include "utils/debug.h"
#include "utils/gc.h"
#include "utils/slog.h"

#include <ev.h>

#include <float.h>
#include <inttypes.h>
#include <locale.h>
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum api_state {
	STATE_INIT,
	STATE_REQUEST,
	STATE_PROCESS,
	STATE_RESPONSE,
};

struct api_ctx {
	struct gcbase gcbase;
	struct server *s;
	enum api_state state;
	int accepted_fd;
	union sockaddr_max accepted_sa;
	ev_timer w_timeout;
	ev_io w_recv, w_send;
#if WITH_RULESET
	ev_idle w_process;
	struct ruleset_callback rpcreturn;
	struct ruleset_state *rpcstate;
#endif
	struct http_conn conn;
	struct url uri;
	bool keepalive : 1;
};
ASSERT_SUPER(struct gcbase, struct api_ctx, gcbase);

#define API_CTX_LOG_F(level, ctx, format, ...)                                 \
	do {                                                                   \
		if (!LOGLEVEL(level)) {                                        \
			break;                                                 \
		}                                                              \
		char caddr[64];                                                \
		sa_format(caddr, sizeof(caddr), &(ctx)->accepted_sa.sa);       \
		LOG_F(level, "[fd:%d] %s: " format, (ctx)->accepted_fd, caddr, \
		      __VA_ARGS__);                                            \
	} while (0)
#define API_CTX_LOG(level, ctx, message)                                       \
	API_CTX_LOG_F(level, ctx, "%s", message)

#define FORMAT_BYTES(name, value)                                              \
	char name[16];                                                         \
	(void)format_iec_bytes(name, sizeof(name), (value))

#define FORMAT_SI(name, value)                                                 \
	char name[16];                                                         \
	(void)format_si_prefix(name, sizeof(name), (value))

#define FORMAT_DURATION(name, value)                                           \
	char name[16];                                                         \
	(void)format_duration(name, sizeof(name), (value))

/* Emit the response's Connection header per the negotiated keep-alive state. */
static void resphdr_conn(struct api_ctx *restrict ctx)
{
	if (ctx->keepalive) {
		RESPHDR_CONN_KEEPALIVE(ctx->conn.wbuf);
	} else {
		RESPHDR_CONN_CLOSE(ctx->conn.wbuf);
	}
}

static int comp_intleast64(const void *a, const void *b)
{
	const int_fast64_t va = *(const int_least64_t *)a;
	const int_fast64_t vb = *(const int_least64_t *)b;
	if (va < vb) {
		return -1;
	}
	if (va > vb) {
		return 1;
	}
	return 0;
}

struct percentiles {
	int_least64_t p50, p90, p99, pmax;
};

static struct percentiles calc_percentiles(
	const size_t num_stats, const uint_least64_t num_samples,
	const int_least64_t *stats)
{
	const size_t n = (size_t)MIN((uint_least64_t)num_stats, num_samples);
	int_least64_t samples[n];
	(void)memcpy(samples, stats, n * sizeof(samples[0]));
	qsort(samples, n, sizeof(int_least64_t), comp_intleast64);
	const size_t i50 = (size_t)floor((double)n * 0.50);
	const size_t i90 = (size_t)floor((double)n * 0.90);
	const size_t i99 = (size_t)floor((double)n * 0.99);
	return (struct percentiles){
		.p50 = samples[i50],
		.p90 = samples[i90],
		.p99 = samples[i99],
		.pmax = samples[n - 1],
	};
}

static double process_load(void)
{
	static struct {
		struct timespec monotime, cputime;
		bool set;
	} last = { .set = false };
	double load = -1;
	struct timespec monotime, cputime;
	if (!clock_monotonic(&monotime)) {
		return load;
	}
	if (!clock_process(&cputime)) {
		return load;
	}
	if (last.set) {
		const int_fast64_t total =
			TIMESPEC_DIFF(monotime, last.monotime);
		const int_fast64_t busy = TIMESPEC_DIFF(cputime, last.cputime);
		if (busy >= 0 && total > 0) {
			load = (double)busy / (double)total;
		}
	}
	last.monotime = monotime;
	last.cputime = cputime;
	last.set = true;
	return load;
}

/* Report the rates over the window that just ended, then resample it. A NULL w
 * resamples without reporting: every stateful request consumes the window, so
 * one that skips the report must still advance the baselines with it. */
static void server_stats_stateful(
	struct io_stream *restrict w, const struct server_stats *restrict agg,
	const double dt)
{
	/* Static counters for rate calculation between calls */
	static struct {
		uint_least64_t xfer_up, xfer_down;
		uint_least64_t num_accept;
		uint_least64_t num_reject;
		uint_least64_t num_request;
		uint_least64_t num_api_request;
		uint_least64_t num_reject_ruleset;
		uint_least64_t num_reject_timeout;
		uint_least64_t num_reject_upstream;
	} last = { 0 };

	const double load = process_load();
	const uint_fast64_t num_reject = agg->num_accept - agg->num_serve;
	if (w != NULL) {
		FORMAT_BYTES(
			xfer_rate_up,
			(double)(agg->byt_up - last.xfer_up) / dt);
		FORMAT_BYTES(
			xfer_rate_down,
			(double)(agg->byt_down - last.xfer_down) / dt);

		const double accept_rate =
			(double)(agg->num_accept - last.num_accept) / dt;
		const double reject_rate =
			(double)(num_reject - last.num_reject) / dt;
		const double request_rate =
			(double)(agg->num_request - last.num_request) / dt;
		const double api_request_rate =
			(double)(agg->num_api_request - last.num_api_request) /
			dt;
		const double reject_ruleset_rate =
			(double)(agg->num_reject_ruleset -
				 last.num_reject_ruleset) /
			dt;
		const double reject_timeout_rate =
			(double)(agg->num_reject_timeout -
				 last.num_reject_timeout) /
			dt;
		const double reject_upstream_rate =
			(double)(agg->num_reject_upstream -
				 last.num_reject_upstream) /
			dt;

		char load_str[16] = "(unknown)";
		if (load >= 0) {
			(void)snprintf(
				load_str, sizeof(load_str), "%.03f%%",
				load * 100);
		}
		FORMAT_DURATION(dt_str, make_duration(dt));

		(void)io_bufprintf(
			w,
			"Accept Rate         : %.1f/s (%+.1f/s)\n"
			"Request Rate        : %.1f/s (API%+.1f/s)\n"
			"Reject Rate         : ruleset=%.1f/s, timeout=%.1f/s, upstream=%.1f/s\n"
			"Throughput          : Up %s/s, Down %s/s\n"
			"Server Load         : %s (last %s)\n",
			accept_rate, reject_rate, request_rate,
			api_request_rate, reject_ruleset_rate,
			reject_timeout_rate, reject_upstream_rate, xfer_rate_up,
			xfer_rate_down, load_str, dt_str);
	}

	last.xfer_up = agg->byt_up;
	last.xfer_down = agg->byt_down;
	last.num_accept = agg->num_accept;
	last.num_reject = num_reject;
	last.num_request = agg->num_request;
	last.num_api_request = agg->num_api_request;
	last.num_reject_ruleset = agg->num_reject_ruleset;
	last.num_reject_timeout = agg->num_reject_timeout;
	last.num_reject_upstream = agg->num_reject_upstream;
}

#if WITH_RULESET
struct vmstats_buffer {
	BUFFER_HDR;
	unsigned char data[384];
};

static void append_vmstats(
	struct vmstats_buffer *restrict w, const struct ruleset_vmstats *vm,
	const struct config *restrict conf)
{
	FORMAT_BYTES(allocated, (double)vm->byt_allocated);
	FORMAT_SI(blocks, (double)vm->num_object);

	const int memlimit_mb = conf->memlimit;
	if (memlimit_mb > 0) {
		FORMAT_BYTES(memlimit, ((double)memlimit_mb) * 0x1p20);
		(void)BUF_APPENDF(
			*w, "%-20s: %s < %s (%s blocks)\n", "Ruleset Allocated",
			allocated, memlimit, blocks);
	} else {
		(void)BUF_APPENDF(
			*w, "%-20s: %s (%s blocks)\n", "Ruleset Allocated",
			allocated, blocks);
	}
	(void)BUF_APPENDF(
		*w, "%-20s: %zu (peak %zu)\n", "Ruleset Threads",
		vm->num_thread_active, vm->num_thread_peak);

	if (vm->num_events == 0) {
		(void)BUF_APPENDF(
			*w, "%-20s: %s\n", "Ruleset Events", "(never)");
		return;
	}

	const struct percentiles p = calc_percentiles(
		ARRAY_SIZE(vm->event_ns), vm->num_events, vm->event_ns);
	FORMAT_DURATION(p50_str, make_duration_nanos(p.p50));
	FORMAT_DURATION(p90_str, make_duration_nanos(p.p90));
	FORMAT_DURATION(p99_str, make_duration_nanos(p.p99));
	FORMAT_DURATION(pmax_str, make_duration_nanos(p.pmax));
	(void)BUF_APPENDF(
		*w, "%-20s: P50=%s P90=%s P99=%s MAX=%s\n", "Ruleset Events",
		p50_str, p90_str, p99_str, pmax_str);
}
#endif /* WITH_RULESET */

static void append_server_stats(
	struct io_stream *restrict w, const struct server *restrict s,
	const struct server_stats *restrict agg, const int_fast64_t uptime,
	const bool runtime)
{
	const struct resolver_stats *restrict resolv_stats =
		resolver_stats(s->resolver);

	const time_t server_time = time(NULL);
	char timestamp[32] = "(unknown)";
	if (server_time != (time_t)-1) {
		(void)format_rfc3339(
			timestamp, sizeof(timestamp), server_time,
			local_tzoff(server_time));
	}
	FORMAT_DURATION(str_uptime, make_duration_nanos(uptime));
	FORMAT_BYTES(xfer_up, (double)agg->byt_up);
	FORMAT_BYTES(xfer_down, (double)agg->byt_down);
	/* The setup counters are split by socket, not by phase: the "hs_"
	 * (handshake) naming they used to carry no longer describes them */
	FORMAT_BYTES(client_rx, (double)agg->byt_client_recv);
	FORMAT_BYTES(client_tx, (double)agg->byt_client_send);
	FORMAT_BYTES(upstream_rx, (double)agg->byt_dial_recv);
	FORMAT_BYTES(upstream_tx, (double)agg->byt_dial_send);
	FORMAT_BYTES(api_recv, (double)agg->api_byt_recv);
	FORMAT_BYTES(api_send, (double)agg->api_byt_send);

	(void)io_bufprintf(
		w,
		"Server Time         : %s\n"
		"Uptime              : %s\n"
		"Num Sessions        : %zu (+%zu) peak=%zu\n"
		"Num Rejected        : ruleset=%" PRIuLEAST64
		", timeout=%" PRIuLEAST64 ", upstream=%" PRIuLEAST64 "\n"
		"Conn Accepts        : %" PRIuLEAST64 " (+%" PRIuLEAST64 ")\n"
		"Name Resolves       : %" PRIuLEAST64 " (+%" PRIuLEAST64 ")\n"
		"Requests            : %" PRIuLEAST64 " (+%" PRIuLEAST64
		"), Rx %s, Tx %s\n"
		"API Requests        : %" PRIuLEAST64 " (+%" PRIuLEAST64
		"), Rx %s, Tx %s\n"
		"Upstream Setup      : Rx %s, Tx %s\n"
		"Traffic             : Up %s, Down %s\n",
		/* Server Time, Uptime */
		timestamp, str_uptime,
		/* Num Sessions */
		agg->num_sessions, agg->num_halfopen, agg->num_sessions_peak,
		/* Num Rejected */
		agg->num_reject_ruleset, agg->num_reject_timeout,
		agg->num_reject_upstream,
		/* Conn Accepts */
		agg->num_serve, agg->num_accept - agg->num_serve,
		/* Name Resolves */
		resolv_stats->num_success,
		resolv_stats->num_query - resolv_stats->num_success,
		/* Requests */
		agg->num_success, agg->num_request - agg->num_success,
		client_rx, client_tx,
		/* API Requests */
		agg->num_api_success,
		agg->num_api_request - agg->num_api_success, api_recv, api_send,
		/* Upstream Setup */
		upstream_rx, upstream_tx,
		/* Traffic */
		xfer_up, xfer_down);

#if WITH_RULESET
	{
		FORMAT_BYTES(cli_recv, (double)agg->api_client_byt_recv);
		FORMAT_BYTES(cli_send, (double)agg->api_client_byt_send);
		(void)io_bufprintf(
			w,
			"API Client          : %" PRIuLEAST64
			" reqs, Rx %s, Tx %s\n",
			agg->num_api_client_request, cli_recv, cli_send);
	}
#endif /* WITH_RULESET */

#if WITH_RULESET
	const struct ruleset *ruleset = s->ruleset;
	if (ruleset != NULL && runtime) {
		struct ruleset_vmstats vmstats;
		ruleset_vmstats(ruleset, &vmstats);
		struct vmstats_buffer text;
		BUF_INIT(text, 0);
		append_vmstats(&text, &vmstats, s->conf);
		size_t n = text.len;
		(void)io_stream_write(w, text.data, &n);
	}
#else /* WITH_RULESET */
	(void)runtime;
#endif /* WITH_RULESET */

	if (agg->num_connects > 0) {
		const struct percentiles p = calc_percentiles(
			ARRAY_SIZE(agg->connect_ns), agg->num_connects,
			agg->connect_ns);
		FORMAT_DURATION(p50_str, make_duration_nanos(p.p50));
		FORMAT_DURATION(p90_str, make_duration_nanos(p.p90));
		FORMAT_DURATION(p99_str, make_duration_nanos(p.p99));
		FORMAT_DURATION(pmax_str, make_duration_nanos(p.pmax));
		(void)io_bufprintf(
			w, "%-20s: P50=%s P90=%s P99=%s MAX=%s\n",
			"Connect Latency", p50_str, p90_str, p99_str, pmax_str);
	} else {
		(void)io_bufprintf(
			w, "%-20s: %s\n", "Connect Latency", "(never)");
	}
}

static void
send_response(struct ev_loop *loop, struct api_ctx *restrict ctx, const bool ok)
{
	ASSERT(ctx->conn.wbuf.len > 0);
	const char *method = ctx->conn.msg.req.method;
	if (method != NULL && strcmp(method, "HEAD") == 0) {
		/* HEAD ends at the header section, including error responses
		 * with an inline body or an unconsumed request in cbuf. */
		for (size_t i = 0; i + 4 <= ctx->conn.wbuf.len; i++) {
			if (memcmp(ctx->conn.wbuf.data + i, "\r\n\r\n", 4) ==
			    0) {
				ctx->conn.wbuf.len = i + 4;
				break;
			}
		}
		VBUF_FREE(ctx->conn.cbuf);
	}
	if (ok) {
		ctx->s->stats.num_api_success++;
	}
	ctx->state = STATE_RESPONSE;
	ev_io_start(loop, &ctx->w_send);
}

static void send_errpage(
	struct ev_loop *loop, struct api_ctx *restrict ctx,
	const uint_fast16_t code)
{
	ASSERT(4 <= (code / 100) && (code / 100) <= 5);
	ctx->keepalive = false;
	http_resp_errpage(&ctx->conn, code);
	send_response(loop, ctx, false);
}

/* Send a 405 carrying the Allow header RFC 9110 §10.2.1 mandates. The generic
 * error page cannot carry it, so build a short plain-text response directly. */
static void send_method_not_allowed(
	struct ev_loop *loop, struct api_ctx *restrict ctx,
	const char *restrict allow)
{
	static const char body[] = "405 Method Not Allowed\n";
	ctx->keepalive = false;
	VBUF_FREE(ctx->conn.cbuf);
	RESPHDR_BEGIN(ctx->conn.wbuf, HTTP_METHOD_NOT_ALLOWED);
	resphdr_conn(ctx);
	BUF_APPENDF(ctx->conn.wbuf, "Allow: %s\r\n", allow);
	RESPHDR_CPLAINTEXT(ctx->conn.wbuf);
	/* A rejected HEAD does not describe the successful GET representation,
	 * so its error body's length cannot be sent as HEAD metadata. */
	if (strcmp(ctx->conn.msg.req.method, "HEAD") != 0) {
		RESPHDR_CLENGTH(ctx->conn.wbuf, sizeof(body) - 1);
	}
	RESPHDR_FINISH(ctx->conn.wbuf);
	BUF_APPEND(ctx->conn.wbuf, body, sizeof(body) - 1);
	send_response(loop, ctx, false);
}

/* s is NULL for a key-only query component, which is not an affirmative
 * value. */
static bool parse_bool(const char *restrict s)
{
	if (s == NULL) {
		return false;
	}
	return strcmp(s, "1") == 0 || strcmp(s, "y") == 0 ||
	       strcmp(s, "yes") == 0 || strcmp(s, "on") == 0 ||
	       strcmp(s, "t") == 0 || strcmp(s, "true") == 0;
}

/* Select the response content encoding: deflate when the client accepts it and
 * the payload is at least the given threshold or identity was refused.
 * A zero threshold always compresses when accepted, for streamed responses
 * of unknown length. */
static enum content_encodings negotiate_encoding(
	const struct http_headers *restrict hdr, const size_t len,
	const size_t threshold)
{
	if (hdr->accept_encoding != CENCODING_DEFLATE ||
	    (len < threshold && !hdr->accept_identity_refused &&
	     (!hdr->accept_wildcard_refused ||
	      hdr->accept_identity_selected))) {
		return CENCODING_NONE;
	}
	return CENCODING_DEFLATE;
}

static void
http_handle_stats(struct ev_loop *loop, struct api_ctx *restrict ctx)
{
	struct {
		bool nobanner : 1;
		bool server : 1;
		bool runtime : 1;
	} opt = {
		.nobanner = false,
		.server = true,
		.runtime = false,
	};
#if WITH_RULESET
	const char *query = NULL;
#endif
	while (ctx->uri.query != NULL) {
		struct url_query_component comp;
		if (!url_query_component(&ctx->uri.query, &comp)) {
			send_errpage(loop, ctx, HTTP_BAD_REQUEST);
			return;
		}
		if (strcmp(comp.key, "nobanner") == 0) {
			opt.nobanner = parse_bool(comp.value);
		} else if (strcmp(comp.key, "server") == 0) {
			opt.server = parse_bool(comp.value);
		} else if (strcmp(comp.key, "runtime") == 0) {
			opt.runtime = parse_bool(comp.value);
		}
#if WITH_RULESET
		else if (strcmp(comp.key, "q") == 0) {
			query = comp.value;
		}
#endif
	}

	const struct http_message *restrict msg = &ctx->conn.msg;
	bool stateless;
	if (strcmp(msg->req.method, "GET") == 0) {
		stateless = true;
	} else if (strcmp(msg->req.method, "POST") == 0) {
		stateless = false;
	} else {
		send_method_not_allowed(loop, ctx, "GET, POST");
		return;
	}

	const enum content_encodings encoding =
		negotiate_encoding(&ctx->conn.hdr, 0, 0);
	struct io_stream *w = io_bufwriter(
		content_writer(&ctx->conn.cbuf, IO_BUFSIZE, encoding),
		IO_BUFSIZE);
	if (w == NULL) {
		send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
		return;
	}

	if (!opt.nobanner) {
		(void)io_bufprintf(
			w, "%s %s\n  %s\n\n", PROJECT_NAME, PROJECT_VER,
			PROJECT_HOMEPAGE);
	}

	const int_least64_t now = (int_least64_t)clock_monotonic_ns();
	const int_least64_t uptime = now - ctx->s->stats.started;
	/* Track time between stateful requests for rate calculations */
	static struct {
		int_least64_t tstamp;
		bool is_set : 1;
	} last = { .is_set = false };
	double dt = 0.0;
	if (!stateless) {
		dt = (double)(last.is_set ? now - last.tstamp : uptime) * 1e-9;
		last.is_set = true;
		last.tstamp = now;
	}
	if (opt.server || dt > 0) {
		struct server_stats agg;
		server_stats(ctx->s, &agg);
		if (opt.server) {
			append_server_stats(
				w, ctx->s, &agg, uptime, opt.runtime);
		}
		/* Every stateful request consumes the window shared with
		 * ruleset.stats, including requests that omit the server report. */
		if (dt > 0) {
			server_stats_stateful(opt.server ? w : NULL, &agg, dt);
		}
	}

#if WITH_RULESET
	struct ruleset *ruleset = ctx->s->ruleset;
	if (!stateless && ruleset != NULL) {
		size_t len;
		const char *s = ruleset_stats(ruleset, dt, query, &len);
		if (s == NULL) {
			s = ruleset_geterror(ruleset, &len);
		}
		size_t n = len;
		const int err = io_stream_write(w, s, &n);
		if (n < len || err != 0) {
			LOGE_F("io_stream_write: error %d, %zu/%zu", err, n,
			       len);
			(void)io_stream_close(w);
			send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
			return;
		}
	}
#endif /* WITH_RULESET */

	const int err = io_stream_close(w);
	if (err != 0) {
		LOGE_F("io_stream_close: error %d", err);
		send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
		return;
	}

	RESPHDR_BEGIN(ctx->conn.wbuf, HTTP_OK);
	resphdr_conn(ctx);
	RESPHDR_CPLAINTEXT(ctx->conn.wbuf);
	if (stateless) {
		RESPHDR_NOCACHE(ctx->conn.wbuf);
	}
	const char *encoding_str = http_content_encoding_str[encoding];
	if (encoding_str != NULL) {
		RESPHDR_CENCODING(ctx->conn.wbuf, encoding_str);
	}
	RESPHDR_CLENGTH(ctx->conn.wbuf, VBUF_LEN(ctx->conn.cbuf));
	RESPHDR_FINISH(ctx->conn.wbuf);
	send_response(loop, ctx, true);
}

static bool restapi_check(
	struct ev_loop *loop, struct api_ctx *restrict ctx, const char *method,
	const bool require_content)
{
	if (ctx->uri.path != NULL) {
		send_errpage(loop, ctx, HTTP_NOT_FOUND);
		return false;
	}
	const struct http_message *restrict msg = &ctx->conn.msg;
	if (method != NULL && strcmp(msg->req.method, method) != 0) {
		send_method_not_allowed(loop, ctx, method);
		return false;
	}
	/* http_conn frames only Content-Length bodies; a chunked request parses
	 * OK with its body left unconsumed in rbuf (see http_conn_recv). The
	 * keep-alive reset in api_ctx_reset would preserve those bytes and parse
	 * them as another request. The REST API decodes no chunked request body,
	 * so reject it outright (send_errpage also closes the connection). */
	if (ctx->conn.hdr.transfer.encoding == TENCODING_CHUNKED) {
		send_errpage(loop, ctx, HTTP_NOT_IMPLEMENTED);
		return false;
	}
	if (require_content && !ctx->conn.hdr.content.has_length) {
		send_errpage(loop, ctx, HTTP_LENGTH_REQUIRED);
		return false;
	}
	/* cbuf carries the parsed request body in and the response body out, and
	 * http_conn_send writes it after the response header: an endpoint that
	 * reads no body must drop it, or those bytes leak onto the wire. */
	if (!require_content) {
		VBUF_FREE(ctx->conn.cbuf);
	}
	return true;
}

#if WITH_RULESET
/* Upper bound for "Content-Length: <digits>\r\n" plus the blank-line
 * terminator RESPHDR_FINISH adds after it, reserved out of wbuf before the
 * body length is decided below. */
#define ERRMSG_TAIL_RESERVE                                                    \
	(CONSTSTRLEN("Content-Length: ") +                                     \
	 CONSTSTRLEN("18446744073709551615") /* Max size_t decimal digits */ + \
	 CONSTSTRLEN("\r\n") + CONSTSTRLEN("\r\n"))

static void send_errmsg(
	struct ev_loop *loop, struct api_ctx *restrict ctx,
	const uint_fast16_t code, const char *msg, const size_t len)
{
	if ((code / 100) >= 4) {
		ctx->keepalive = false;
	}
	VBUF_FREE(ctx->conn.cbuf);
	RESPHDR_BEGIN(ctx->conn.wbuf, code);
	resphdr_conn(ctx);
	RESPHDR_CPLAINTEXT(ctx->conn.wbuf);
	/* Clamp the body so the declared Content-Length always matches what
	 * actually fits in wbuf; msg (e.g. a Lua traceback) can exceed the
	 * remaining space even though the buffer itself never overflows */
	const size_t room = ctx->conn.wbuf.cap - ctx->conn.wbuf.len;
	const size_t body_len = room > ERRMSG_TAIL_RESERVE ?
					MIN(len, room - ERRMSG_TAIL_RESERVE) :
					0;
	RESPHDR_CLENGTH(ctx->conn.wbuf, body_len);
	RESPHDR_FINISH(ctx->conn.wbuf);
	BUF_APPEND(ctx->conn.wbuf, msg, body_len);
	send_response(loop, ctx, 1 <= (code / 100) && (code / 100) <= 3);
}

#define SEND_ERRSTR(loop, ctx, str)                                            \
	send_errmsg(                                                           \
		(loop), (ctx), HTTP_INTERNAL_SERVER_ERROR, ("" str),           \
		sizeof(str) - 1)

/* Close a stream on a best-effort cleanup path, logging at debug level when the
 * close reports an error that is non-actionable here. */
static void close_stream(struct io_stream *restrict s)
{
	const int err = io_stream_close(s);
	if (err != 0) {
		LOGD_F("io_stream_close: error %d", err);
	}
}

/* Build a content_reader over the request body; NULL cbuf reads as an empty
 * body. Returns NULL on OOM. */
static struct io_stream *ctx_content_reader(struct api_ctx *restrict ctx)
{
	return content_reader_vbuf(
		ctx->conn.cbuf, ctx->conn.hdr.content.encoding);
}

/* Release outstanding ruleset work. A failed start may still have published
 * its state, and a call completed during this loop iteration may have left
 * w_finish pending with a result. Neither depends on the context state, so
 * release both whenever the context stops expecting the callback. */
static void cancel_ruleset(struct ev_loop *loop, struct api_ctx *restrict ctx)
{
	if (ctx->rpcstate != NULL) {
		ruleset_cancel(loop, ctx->rpcstate);
		ctx->rpcstate = NULL;
	}
	/* ruleset_cancel() cannot reach a completed call: state_complete() has
	 * already fed w_finish and handed the result over. */
	ev_clear_pending(loop, &ctx->rpcreturn.w_finish);
	free(ctx->rpcreturn.rpcall.result);
	ctx->rpcreturn.rpcall.result = NULL;
	ctx->rpcreturn.rpcall.resultlen = 0;
}

static void handle_ruleset_rpcall(
	struct ev_loop *loop, struct api_ctx *restrict ctx,
	struct ruleset *restrict ruleset)
{
	char *mime_type = ctx->conn.hdr.content.type;
	if (!check_rpcall_mime(mime_type)) {
		LOGD("rpcall: incompatible content type");
		send_errpage(loop, ctx, HTTP_BAD_REQUEST);
		return;
	}
	struct io_stream *reader = ctx_content_reader(ctx);
	if (reader == NULL) {
		LOGOOM();
		send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
		return;
	}
	ctx->state = STATE_PROCESS;
	const bool ok = ruleset_rpcall(
		ruleset, &ctx->rpcstate, reader, &ctx->rpcreturn);
	close_stream(reader);
	/* The body chunk is loaded synchronously; only execution is async, so
	 * release the request buffer now instead of holding it (up to 4 MiB) for
	 * the whole async call, as invoke/update already do */
	VBUF_FREE(ctx->conn.cbuf);
	if (!ok) {
		/* The context stays alive to flush the error message, but leaves
		 * STATE_PROCESS and no longer expects the callback */
		cancel_ruleset(loop, ctx);
		size_t len;
		const char *err = ruleset_geterror(ruleset, &len);
		LOGW_F("ruleset rpcall: %s", err);
		send_errmsg(loop, ctx, HTTP_INTERNAL_SERVER_ERROR, err, len);
		return;
	}
}

static void handle_ruleset_invoke(
	struct ev_loop *loop, struct api_ctx *restrict ctx,
	struct ruleset *restrict ruleset)
{
	struct io_stream *reader = ctx_content_reader(ctx);
	if (reader == NULL) {
		LOGOOM();
		send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
		return;
	}
	const bool ok = ruleset_invoke(ruleset, reader);
	close_stream(reader);
	VBUF_FREE(ctx->conn.cbuf);
	if (!ok) {
		size_t len;
		const char *err = ruleset_geterror(ruleset, &len);
		LOGW_F("ruleset invoke: %s", err);
		send_errmsg(loop, ctx, HTTP_INTERNAL_SERVER_ERROR, err, len);
		return;
	}
	RESPHDR_BEGIN(ctx->conn.wbuf, HTTP_OK);
	resphdr_conn(ctx);
	RESPHDR_CLENGTH(ctx->conn.wbuf, (size_t)0);
	RESPHDR_FINISH(ctx->conn.wbuf);
	send_response(loop, ctx, true);
}

static void handle_ruleset_update(
	struct ev_loop *loop, struct api_ctx *restrict ctx,
	struct ruleset *restrict ruleset, const char *restrict module,
	const char *restrict chunkname)
{
	const int_fast64_t start = clock_monotonic_ns();
	struct io_stream *reader = ctx_content_reader(ctx);
	if (reader == NULL) {
		LOGOOM();
		send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
		return;
	}
	const bool ok = ruleset_update(ruleset, module, chunkname, reader);
	close_stream(reader);
	VBUF_FREE(ctx->conn.cbuf);
	if (!ok) {
		size_t len;
		const char *err = ruleset_geterror(ruleset, &len);
		LOGW_F("ruleset update: %s", err);
		send_errmsg(loop, ctx, HTTP_INTERNAL_SERVER_ERROR, err, len);
		return;
	}
	const int_fast64_t end = clock_monotonic_ns();
	{
		FORMAT_DURATION(timecost, make_duration_nanos(end - start));
		char body[64];
		const int bodylen = snprintf(
			body, sizeof(body), "Time Cost           : %s\n",
			timecost);
		ASSERT(bodylen > 0 && (size_t)bodylen < sizeof(body));
		RESPHDR_BEGIN(ctx->conn.wbuf, HTTP_OK);
		resphdr_conn(ctx);
		RESPHDR_CPLAINTEXT(ctx->conn.wbuf);
		RESPHDR_CLENGTH(ctx->conn.wbuf, (size_t)bodylen);
		RESPHDR_FINISH(ctx->conn.wbuf);
		BUF_APPEND(ctx->conn.wbuf, body, (size_t)bodylen);
	}
	send_response(loop, ctx, true);
}

static void handle_ruleset_gc(
	struct ev_loop *loop, struct api_ctx *restrict ctx,
	struct ruleset *restrict ruleset)
{
	struct ruleset_vmstats before;
	ruleset_vmstats(ruleset, &before);
	const int_fast64_t start = clock_monotonic_ns();
	const bool ok = ruleset_gc(ruleset);
	if (!ok) {
		size_t len;
		const char *err = ruleset_geterror(ruleset, &len);
		LOGW_F("ruleset gc: %s", err);
		send_errmsg(loop, ctx, HTTP_INTERNAL_SERVER_ERROR, err, len);
		return;
	}
	const int_fast64_t end = clock_monotonic_ns();
	struct ruleset_vmstats vmstats;
	ruleset_vmstats(ruleset, &vmstats);

	struct {
		BUFFER_HDR;
		unsigned char data[512];
	} body;
	BUF_INIT(body, 0);
	{
		FORMAT_BYTES(
			freed_bytes,
			(double)((int_fast64_t)vmstats.byt_allocated -
				 (int_fast64_t)before.byt_allocated));
		FORMAT_SI(
			freed_blocks,
			(double)((int_fast64_t)vmstats.num_object -
				 (int_fast64_t)before.num_object));
		(void)BUF_APPENDF(
			body, "%-20s: %s (%s blocks)\n", "Difference",
			freed_bytes, freed_blocks);
	}
	struct vmstats_buffer text;
	BUF_INIT(text, 0);
	append_vmstats(&text, &vmstats, ctx->s->conf);
	BUF_APPEND(body, text.data, text.len);
	{
		FORMAT_DURATION(timecost, make_duration_nanos(end - start));
		(void)BUF_APPENDF(body, "Time Cost           : %s\n", timecost);
	}
	VBUF_FREE(ctx->conn.cbuf);
	RESPHDR_BEGIN(ctx->conn.wbuf, HTTP_OK);
	resphdr_conn(ctx);
	RESPHDR_CPLAINTEXT(ctx->conn.wbuf);
	RESPHDR_CLENGTH(ctx->conn.wbuf, body.len);
	RESPHDR_FINISH(ctx->conn.wbuf);
	BUF_APPEND(ctx->conn.wbuf, body.data, body.len);
	send_response(loop, ctx, true);
}

static void
process_cb(struct ev_loop *loop, ev_idle *watcher, const int revents)
{
	CHECK_REVENTS(revents, EV_IDLE);
	ev_idle_stop(loop, watcher);
	struct api_ctx *restrict ctx = watcher->data;
	ASSERT(ctx->state == STATE_PROCESS);
	struct ruleset *ruleset = ctx->s->ruleset;
	if (ruleset == NULL) {
		SEND_ERRSTR(loop, ctx, "ruleset is not enabled on the server");
		return;
	}

	char *segment;
	if (!url_path_segment(&ctx->uri.path, &segment)) {
		send_errpage(loop, ctx, HTTP_NOT_FOUND);
		return;
	}
	if (strcmp(segment, "rpcall") == 0) {
		if (!restapi_check(loop, ctx, "POST", true)) {
			return;
		}
		handle_ruleset_rpcall(loop, ctx, ruleset);
		return;
	}
	if (strcmp(segment, "invoke") == 0) {
		if (!restapi_check(loop, ctx, "POST", true)) {
			return;
		}
		handle_ruleset_invoke(loop, ctx, ruleset);
		return;
	}
	if (strcmp(segment, "update") == 0) {
		if (!restapi_check(loop, ctx, "POST", true)) {
			return;
		}
		const char *module = NULL;
		const char *chunkname = NULL;
		while (ctx->uri.query != NULL) {
			struct url_query_component comp;
			if (!url_query_component(&ctx->uri.query, &comp)) {
				send_errpage(loop, ctx, HTTP_BAD_REQUEST);
				return;
			}
			if (strcmp(comp.key, "module") == 0) {
				module = comp.value;
			} else if (strcmp(comp.key, "chunkname") == 0) {
				chunkname = comp.value;
			}
		}
		handle_ruleset_update(loop, ctx, ruleset, module, chunkname);
		return;
	}
	if (strcmp(segment, "gc") == 0) {
		if (!restapi_check(loop, ctx, "POST", false)) {
			return;
		}
		handle_ruleset_gc(loop, ctx, ruleset);
		return;
	}

	send_errpage(loop, ctx, HTTP_NOT_FOUND);
}

static void
http_handle_ruleset(struct ev_loop *loop, struct api_ctx *restrict ctx)
{
	if (ctx->s->ruleset == NULL) {
		SEND_ERRSTR(loop, ctx, "ruleset is not enabled on the server");
		return;
	}

	ev_idle_start(loop, &ctx->w_process);
}
#endif /* WITH_RULESET */

/* Replace printf's decimal separator with '.', as the exposition format
 * requires. A ruleset can change the process-wide LC_NUMERIC through
 * os.setlocale. Since "%g" uses no grouping, only this byte needs adjustment. */
static char *normalize_decimal_point(char *restrict buf)
{
	const char *restrict point = localeconv()->decimal_point;
	const size_t len = strlen(point);
	if (len == 0 || (len == 1 && point[0] == '.')) {
		return buf;
	}
	char *const s = strstr(buf, point);
	if (s == NULL) {
		return buf;
	}
	s[0] = '.';
	memmove(&s[1], &s[len], strlen(&s[len]) + 1);
	return buf;
}

/* Render a sample value for the Prometheus text exposition format, which spells
 * the non-finite values NaN/+Inf/-Inf and parses the rest as Go ParseFloat.
 * For finite values, start at DBL_DIG significant digits and increase the
 * precision as needed to round-trip the double. */
static const char *
format_sample(char *restrict buf, const size_t bufsize, const double value)
{
	if (isnan(value)) {
		return "NaN";
	}
	if (isinf(value)) {
		return value > 0 ? "+Inf" : "-Inf";
	}
	for (int prec = DBL_DIG; prec < DBL_DECIMAL_DIG; prec++) {
		(void)snprintf(buf, bufsize, "%.*g", prec, value);
		if (strtod(buf, NULL) == value) {
			return normalize_decimal_point(buf);
		}
	}
	(void)snprintf(buf, bufsize, "%.*g", DBL_DECIMAL_DIG, value);
	return normalize_decimal_point(buf);
}

static void
http_handle_metrics(struct ev_loop *loop, struct api_ctx *restrict ctx)
{
	const struct http_message *restrict msg = &ctx->conn.msg;
	if (strcmp(msg->req.method, "GET") != 0) {
		send_method_not_allowed(loop, ctx, "GET");
		return;
	}

	const struct server *restrict s = ctx->s;
	struct server_stats agg;
	server_stats(s, &agg);
	const struct resolver_stats *restrict resolv_stats =
		resolver_stats(s->resolver);

	const double uptime =
		(double)(clock_monotonic_ns() - ctx->s->stats.started) * 1e-9;
	struct timespec cpu_ts = { 0 };
	const bool have_cpu = clock_process(&cpu_ts);

	const enum content_encodings encoding =
		negotiate_encoding(&ctx->conn.hdr, 0, 0);
	struct io_stream *w = io_bufwriter(
		content_writer(&ctx->conn.cbuf, IO_BUFSIZE, encoding),
		IO_BUFSIZE);
	if (w == NULL) {
		send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
		return;
	}

/* name: metric name suffix (prefix "neosocksd_" is added automatically);
 * type: "gauge"/"counter"/etc.;
 * help: description; fmt: printf format for the value(s); ...: value(s). */
/* Emit HELP + TYPE header only (use once before multiple metric lines) */
#define APPEND_METRIC_HDR(name, type, help)                                    \
	(void)io_bufprintf(                                                    \
		w,                                                             \
		"# HELP neosocksd_%s %s\n"                                     \
		"# TYPE neosocksd_%s %s\n",                                    \
		name, help, name, type)

/* Emit one metric line without HELP/TYPE */
#define APPEND_METRIC(name, fmt, ...)                                          \
	(void)io_bufprintf(w, "neosocksd_%s " fmt "\n", name, __VA_ARGS__)

/* Emit one labeled metric line without HELP/TYPE */
#define APPEND_METRIC_L(name, labels, fmt, ...)                                \
	(void)io_bufprintf(                                                    \
		w, "neosocksd_%s{" labels "} " fmt "\n", name, __VA_ARGS__)

	/* Rendering buffer for the floating-point samples below */
	char sample[32];

	/* Gauges */
	APPEND_METRIC_HDR(
		"sessions_active", "gauge", "Number of active proxy sessions.");
	APPEND_METRIC("sessions_active", "%zu", agg.num_sessions);
	APPEND_METRIC_HDR(
		"sessions_peak", "gauge",
		"Peak concurrent proxy sessions since start.");
	APPEND_METRIC("sessions_peak", "%zu", agg.num_sessions_peak);
	APPEND_METRIC_HDR(
		"halfopen_connections", "gauge",
		"Connections in handshake/ruleset/dial phase.");
	APPEND_METRIC("halfopen_connections", "%zu", agg.num_halfopen);
	APPEND_METRIC_HDR(
		"uptime_seconds", "gauge", "Seconds since server start.");
	APPEND_METRIC(
		"uptime_seconds", "%s",
		format_sample(sample, sizeof(sample), uptime));

	/* Counters */
	if (have_cpu) {
		APPEND_METRIC_HDR(
			"process_cpu_seconds_total", "counter",
			"Total CPU time consumed by the process.");
		APPEND_METRIC(
			"process_cpu_seconds_total", "%s",
			format_sample(
				sample, sizeof(sample),
				(double)TIMESPEC_NANO(cpu_ts) * 1e-9));
	}
	APPEND_METRIC_HDR(
		"connections_accepted_total", "counter",
		"Connections accepted by the listener.");
	APPEND_METRIC(
		"connections_accepted_total", "%" PRIuLEAST64, agg.num_accept);
	APPEND_METRIC_HDR(
		"connections_served_total", "counter",
		"Connections handed to listener handlers, including API connections and failed handshakes.");
	APPEND_METRIC(
		"connections_served_total", "%" PRIuLEAST64, agg.num_serve);
	APPEND_METRIC_HDR(
		"requests_total", "counter", "Total proxy requests processed.");
	APPEND_METRIC("requests_total", "%" PRIuLEAST64, agg.num_request);
	APPEND_METRIC_HDR(
		"requests_success_total", "counter",
		"Proxy requests completed successfully.");
	APPEND_METRIC(
		"requests_success_total", "%" PRIuLEAST64, agg.num_success);
	APPEND_METRIC_HDR(
		"rejects_ruleset_total", "counter",
		"Connections rejected by the ruleset.");
	APPEND_METRIC(
		"rejects_ruleset_total", "%" PRIuLEAST64,
		agg.num_reject_ruleset);
	APPEND_METRIC_HDR(
		"rejects_timeout_total", "counter",
		"Connections timed out before becoming active.");
	APPEND_METRIC(
		"rejects_timeout_total", "%" PRIuLEAST64,
		agg.num_reject_timeout);
	APPEND_METRIC_HDR(
		"rejects_upstream_total", "counter",
		"Connections failed during upstream dial.");
	APPEND_METRIC(
		"rejects_upstream_total", "%" PRIuLEAST64,
		agg.num_reject_upstream);
	APPEND_METRIC_HDR(
		"dns_queries_total", "counter", "DNS queries issued.");
	APPEND_METRIC(
		"dns_queries_total", "%" PRIuLEAST64, resolv_stats->num_query);
	APPEND_METRIC_HDR(
		"dns_success_total", "counter",
		"DNS queries resolved successfully.");
	APPEND_METRIC(
		"dns_success_total", "%" PRIuLEAST64,
		resolv_stats->num_success);
	APPEND_METRIC_HDR(
		"api_requests_total", "counter", "API requests received.");
	APPEND_METRIC(
		"api_requests_total", "%" PRIuLEAST64, agg.num_api_request);
	APPEND_METRIC_HDR(
		"api_requests_success_total", "counter",
		"API requests completed successfully.");
	APPEND_METRIC(
		"api_requests_success_total", "%" PRIuLEAST64,
		agg.num_api_success);
	APPEND_METRIC_HDR(
		"uplink_bytes_total", "counter",
		"Total bytes of proxied payload sent to upstream.");
	APPEND_METRIC("uplink_bytes_total", "%" PRIuLEAST64, agg.byt_up);
	APPEND_METRIC_HDR(
		"downlink_bytes_total", "counter",
		"Total bytes relayed to clients, including SOCKS5 UDP reply headers.");
	APPEND_METRIC("downlink_bytes_total", "%" PRIuLEAST64, agg.byt_down);
	/* neosocksd_protocol_bytes_total: per-module setup and API traffic */
	APPEND_METRIC_HDR(
		"protocol_bytes_total", "counter",
		"Bytes exchanged during proxy setup and API HTTP messages, by direction and module; may include relayed payload.");
	APPEND_METRIC_L(
		"protocol_bytes_total", "direction=\"%s\",module=\"%s\"",
		"%" PRIuLEAST64, "rx", "api_server", agg.api_byt_recv);
	APPEND_METRIC_L(
		"protocol_bytes_total", "direction=\"%s\",module=\"%s\"",
		"%" PRIuLEAST64, "tx", "api_server", agg.api_byt_send);
	APPEND_METRIC_L(
		"protocol_bytes_total", "direction=\"%s\",module=\"%s\"",
		"%" PRIuLEAST64, "rx", "proxy_server", agg.byt_client_recv);
	APPEND_METRIC_L(
		"protocol_bytes_total", "direction=\"%s\",module=\"%s\"",
		"%" PRIuLEAST64, "tx", "proxy_server", agg.byt_client_send);
	APPEND_METRIC_L(
		"protocol_bytes_total", "direction=\"%s\",module=\"%s\"",
		"%" PRIuLEAST64, "rx", "proxy_client", agg.byt_dial_recv);
	APPEND_METRIC_L(
		"protocol_bytes_total", "direction=\"%s\",module=\"%s\"",
		"%" PRIuLEAST64, "tx", "proxy_client", agg.byt_dial_send);
#if WITH_RULESET
	/* Keep every protocol_bytes_total sample in one contiguous group (the
	 * Prometheus text format requires it) before starting another family */
	APPEND_METRIC_L(
		"protocol_bytes_total", "direction=\"%s\",module=\"%s\"",
		"%" PRIuLEAST64, "rx", "api_client", agg.api_client_byt_recv);
	APPEND_METRIC_L(
		"protocol_bytes_total", "direction=\"%s\",module=\"%s\"",
		"%" PRIuLEAST64, "tx", "api_client", agg.api_client_byt_send);
	APPEND_METRIC_HDR(
		"api_client_requests_total", "counter",
		"API client requests issued by the ruleset.");
	APPEND_METRIC(
		"api_client_requests_total", "%" PRIuLEAST64,
		agg.num_api_client_request);
#endif /* WITH_RULESET */

	/* Connect latency summary */
	if (agg.num_connects > 0) {
		const struct percentiles p = calc_percentiles(
			ARRAY_SIZE(agg.connect_ns), agg.num_connects,
			agg.connect_ns);
		APPEND_METRIC_HDR(
			"connect_latency_seconds", "summary",
			"Connection establishment latency.");
		APPEND_METRIC_L(
			"connect_latency_seconds", "quantile=\"%s\"", "%s",
			"0.5",
			format_sample(
				sample, sizeof(sample), (double)p.p50 * 1e-9));
		APPEND_METRIC_L(
			"connect_latency_seconds", "quantile=\"%s\"", "%s",
			"0.9",
			format_sample(
				sample, sizeof(sample), (double)p.p90 * 1e-9));
		APPEND_METRIC_L(
			"connect_latency_seconds", "quantile=\"%s\"", "%s",
			"0.99",
			format_sample(
				sample, sizeof(sample), (double)p.p99 * 1e-9));
		APPEND_METRIC(
			"connect_latency_seconds_count", "%" PRIuLEAST64,
			agg.num_connects);
	}

#if WITH_RULESET
	{
		struct ruleset_vmstats vmstats = { 0 };
		const struct ruleset *restrict ruleset = s->ruleset;
		if (ruleset != NULL) {
			ruleset_vmstats(ruleset, &vmstats);
		}
		APPEND_METRIC_HDR(
			"lua_memory_bytes", "gauge",
			"Bytes allocated by the Lua VM.");
		APPEND_METRIC("lua_memory_bytes", "%zu", vmstats.byt_allocated);
		APPEND_METRIC_HDR(
			"lua_objects", "gauge",
			"Number of outstanding Lua allocator blocks.");
		APPEND_METRIC("lua_objects", "%zu", vmstats.num_object);
		APPEND_METRIC_HDR(
			"lua_threads_active", "gauge",
			"Lua coroutines currently dispatched.");
		APPEND_METRIC(
			"lua_threads_active", "%zu", vmstats.num_thread_active);
		APPEND_METRIC_HDR(
			"lua_threads_peak", "gauge",
			"Peak concurrent dispatched Lua coroutines since start.");
		APPEND_METRIC(
			"lua_threads_peak", "%zu", vmstats.num_thread_peak);
	}
	{
		struct ruleset *restrict ruleset = s->ruleset;
		if (ruleset != NULL) {
			size_t len;
			const char *m = ruleset_metrics(ruleset, &len);
			if (m != NULL) {
				size_t n = len;
				const int werr = io_stream_write(w, m, &n);
				if (n < len || werr != 0) {
					LOGE_F("io_stream_write: error %d, %zu/%zu",
					       werr, n, len);
					(void)io_stream_close(w);
					send_errpage(
						loop, ctx,
						HTTP_INTERNAL_SERVER_ERROR);
					return;
				}
			}
		}
	}
#endif /* WITH_RULESET */
#undef APPEND_METRIC_HDR
#undef APPEND_METRIC
#undef APPEND_METRIC_L

	const int err = io_stream_close(w);
	if (err != 0) {
		LOGE_F("io_stream_close: error %d", err);
		send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
		return;
	}

	RESPHDR_BEGIN(ctx->conn.wbuf, HTTP_OK);
	resphdr_conn(ctx);
	RESPHDR_NOCACHE(ctx->conn.wbuf);
	RESPHDR_CTYPE(
		ctx->conn.wbuf, "text/plain; version=0.0.4; charset=utf-8");
	const char *encoding_str = http_content_encoding_str[encoding];
	if (encoding_str != NULL) {
		RESPHDR_CENCODING(ctx->conn.wbuf, encoding_str);
	}
	RESPHDR_CLENGTH(ctx->conn.wbuf, VBUF_LEN(ctx->conn.cbuf));
	RESPHDR_FINISH(ctx->conn.wbuf);
	send_response(loop, ctx, true);
}

static void api_handle(struct ev_loop *loop, struct api_ctx *restrict ctx)
{
	const struct http_message *restrict msg = &ctx->conn.msg;
	if (LOGLEVEL(VERBOSE)) {
		FORMAT_BYTES(clen, (double)ctx->conn.hdr.content.length);
		API_CTX_LOG_F(
			VERBOSE, ctx, "api request `%s': content %s",
			msg->req.url, clen);
	}
	if (!url_parse(msg->req.url, &ctx->uri)) {
		API_CTX_LOG(WARNING, ctx, "failed parsing url");
		send_errpage(loop, ctx, HTTP_BAD_REQUEST);
		return;
	}
	char *segment;
	if (!url_path_segment(&ctx->uri.path, &segment)) {
		send_errpage(loop, ctx, HTTP_BAD_REQUEST);
		return;
	}
	if (strcmp(segment, "healthy") == 0) {
		/* A health check is read-only: restrict to GET */
		if (!restapi_check(loop, ctx, "GET", false)) {
			return;
		}
#if WITH_RULESET
		struct ruleset *ruleset = ctx->s->ruleset;
		if (ruleset != NULL) {
			size_t len;
			const char *unhealthy = ruleset_healthy(ruleset, &len);
			if (unhealthy != NULL) {
				send_errmsg(
					loop, ctx, HTTP_SERVICE_UNAVAILABLE,
					unhealthy, len);
				return;
			}
		}
#endif /* WITH_RULESET */
		RESPHDR_BEGIN(ctx->conn.wbuf, HTTP_OK);
		resphdr_conn(ctx);
		RESPHDR_CLENGTH(ctx->conn.wbuf, (size_t)0);
		RESPHDR_FINISH(ctx->conn.wbuf);
		send_response(loop, ctx, true);
		return;
	}
	if (strcmp(segment, "stats") == 0) {
		if (!restapi_check(loop, ctx, NULL, false)) {
			return;
		}
		http_handle_stats(loop, ctx);
		return;
	}
	if (strcmp(segment, "metrics") == 0) {
		if (!restapi_check(loop, ctx, NULL, false)) {
			return;
		}
		http_handle_metrics(loop, ctx);
		return;
	}
#if WITH_RULESET
	if (strcmp(segment, "ruleset") == 0) {
		http_handle_ruleset(loop, ctx);
		return;
	}
#endif
	send_errpage(loop, ctx, HTTP_NOT_FOUND);
}

static void api_ctx_stop(struct ev_loop *loop, struct api_ctx *restrict ctx)
{
	ev_timer_stop(loop, &ctx->w_timeout);
#if WITH_RULESET
	cancel_ruleset(loop, ctx);
#endif

	switch (ctx->state) {
	case STATE_INIT:
		return;
	case STATE_REQUEST:
		ev_io_stop(loop, &ctx->w_recv);
		break;
	case STATE_PROCESS:
#if WITH_RULESET
		ev_idle_stop(loop, &ctx->w_process);
#endif /* WITH_RULESET */
		break;
	case STATE_RESPONSE:
		ev_io_stop(loop, &ctx->w_send);
		break;
	}
	if (LOGLEVEL(VERYVERBOSE)) {
		/* The live session count is the atomic top-level field, not the
		 * dead embedded stats copy; read it through server_stats(). */
		struct server_stats agg;
		server_stats(ctx->s, &agg);
		API_CTX_LOG_F(
			VERYVERBOSE, ctx, "closed, %zu active",
			agg.num_sessions);
	}
}

static void api_ctx_finalize(struct gcbase *restrict obj)
{
	struct api_ctx *restrict ctx =
		DOWNCAST(struct gcbase, struct api_ctx, gcbase, obj);
	API_CTX_LOG_F(VERYVERBOSE, ctx, "closing, state=%d", ctx->state);

	api_ctx_stop(ctx->s->loop, ctx);
	if (ctx->accepted_fd != -1) {
		socket_close(ctx->accepted_fd);
		ctx->accepted_fd = -1;
	}

	VBUF_FREE(ctx->conn.cbuf);
}

static bool parse_header(void *ctx, const char *key, char *value)
{
	struct http_conn *restrict p = &((struct api_ctx *)ctx)->conn;

	/* Hop-by-hop headers */
	if (http_token_equal(key, "Connection")) {
		/* RFC 9110 §5.3: combine repeated Connection lines into one
		 * ordered token list so an earlier `close` is not lost */
		return parsehdr_connection(p, value);
	}
	if (http_token_equal(key, "TE")) {
		/* RFC 9110 §10.1.4: TE only advertises which transfer-codings the
		 * client accepts, so any value is accepted and nothing consults it
		 * (chunked is always acceptable per RFC 9112 §7.4) */
		return true;
	}

	/* Message-framing / representation headers, shared with api_client */
	switch (parsehdr_representation(p, key, value)) {
	case PARSEHDR_OK:
		return true;
	case PARSEHDR_ERROR:
		return false;
	case PARSEHDR_UNHANDLED:
		break;
	}

	/* Request headers */
	if (http_token_equal(key, "Accept-Encoding")) {
		return parsehdr_accept_encoding(p, value);
	}
	if (http_token_equal(key, "Expect")) {
		return parsehdr_expect(p, value);
	}

	LOGVV_F("unknown http header: `%s' = `%s'", key, value);
	return true;
}

static bool api_should_keepalive(const struct api_ctx *restrict ctx)
{
	const char *version = ctx->conn.msg.req.version;
	if (strncmp(version, "HTTP/1.1", 8) != 0) {
		return false;
	}
	/* Connection is a comma-separated token list (RFC 9110 §7.6.1); keep the
	 * connection alive unless it lists "close" as a token. */
	return !http_connection_lists(ctx->conn.hdr.connection, "close");
}

/* Act on a completed parse: account the request and hand it to the endpoint
 * dispatcher, or answer the parse error. */
static void api_dispatch(struct ev_loop *loop, struct api_ctx *restrict ctx)
{
	ctx->state = STATE_PROCESS;
	ev_io_stop(loop, &ctx->w_recv);

	switch (ctx->conn.state) {
	case STATE_PARSE_OK: {
		struct server_stats *restrict stats = &ctx->s->stats;
		stats->num_api_request++;
		ctx->keepalive = api_should_keepalive(ctx);
	} break;
	case STATE_PARSE_ERROR:
		send_errpage(loop, ctx, ctx->conn.http_status);
		return;
	default:
		FAILMSGF("unexpected http parser state: %d", ctx->conn.state);
	}

	api_handle(loop, ctx);
}

static void recv_cb(struct ev_loop *loop, ev_io *watcher, const int revents)
{
	CHECK_REVENTS(revents, EV_READ);
	struct api_ctx *restrict ctx = watcher->data;

	const int want = http_conn_recv(&ctx->conn);
	if (want < 0) {
		gc_unref(&ctx->gcbase);
		return;
	}
	if (want > 0) {
		return;
	}
	api_dispatch(loop, ctx);
}

/* Reset parser and state machine for reuse on the same TCP connection */
static void api_ctx_reset(struct ev_loop *loop, struct api_ctx *restrict ctx)
{
	struct http_conn *restrict p = &ctx->conn;
	ASSERT(p->next != NULL);
	/* Whatever sits past the consumed mark is the next pipelined request:
	 * the socket already delivered it and will not report it readable
	 * again, so move it to the front and keep it across the reset. */
	const size_t pos = (size_t)((unsigned char *)p->next - p->rbuf.data);
	const size_t rest = p->rbuf.len - pos;
	memmove(p->rbuf.data, p->rbuf.data + pos, rest);

	VBUF_FREE(p->cbuf);
	const struct http_parsehdr_cb on_header = {
		.func = parse_header,
		.ctx = ctx,
	};
	http_conn_init(
		p, ctx->accepted_fd, STATE_PARSE_REQUEST, on_header,
		&ctx->s->stats.api_byt_recv, &ctx->s->stats.api_byt_send);
	p->rbuf.len = rest;
	p->rbuf.data[rest] = '\0';

	ctx->uri = (struct url){ 0 };
	ctx->keepalive = false;
	ctx->state = STATE_REQUEST;
	ev_timer_again(loop, &ctx->w_timeout);
	ev_io_start(loop, &ctx->w_recv);

	if (rest == 0) {
		return;
	}
	/* The carried bytes are already here; parse them without waiting for a
	 * readable event that will never come */
	const int want = http_conn_parse(p);
	if (want < 0) {
		gc_unref(&ctx->gcbase);
		return;
	}
	if (want > 0) {
		return;
	}
	api_dispatch(loop, ctx);
}

static void send_cb(struct ev_loop *loop, ev_io *watcher, const int revents)
{
	CHECK_REVENTS(revents, EV_WRITE);
	struct api_ctx *restrict ctx = watcher->data;
	ASSERT(ctx->state == STATE_RESPONSE);

	int err = 0;
	const int ret = http_conn_send(&ctx->conn, watcher->fd, &err);
	if (ret < 0) {
		API_CTX_LOG_F(
			WARNING, ctx, "send: (%d) %s", err, strerror(err));
		gc_unref(&ctx->gcbase);
		return;
	}
	if (ret > 0) {
		return;
	}

	if (ctx->keepalive) {
		ev_io_stop(loop, watcher);
		api_ctx_reset(loop, ctx);
		return;
	}
	gc_unref(&ctx->gcbase);
}

static void
timeout_cb(struct ev_loop *loop, ev_timer *watcher, const int revents)
{
	(void)loop;
	CHECK_REVENTS(revents, EV_TIMER);
	struct api_ctx *restrict ctx = watcher->data;
	gc_unref(&ctx->gcbase);
}

#if WITH_RULESET
static void
rpcall_cb(struct ev_loop *loop, ev_watcher *watcher, const int revents)
{
	CHECK_REVENTS(revents, EV_CUSTOM);
	struct api_ctx *restrict ctx = watcher->data;
	ASSERT(ctx->state == STATE_PROCESS);
	ctx->rpcstate = NULL;
	/* rpcall_finish() hands off a malloc()'d copy via state_complete();
	 * take ownership immediately so ctx->rpcreturn.rpcall.result is never
	 * left pointing at memory this function is about to free. */
	char *const result = ctx->rpcreturn.rpcall.result;
	const size_t resultlen = ctx->rpcreturn.rpcall.resultlen;
	ctx->rpcreturn.rpcall.result = NULL;
	if (result == NULL) {
		SEND_ERRSTR(loop, ctx, "rpcall did not return");
		return;
	}
	if (LOGLEVEL(VERBOSE)) {
		FORMAT_BYTES(clen, (double)resultlen);
		API_CTX_LOG_F(VERBOSE, ctx, "api response: content %s", clen);
		LOG_TXT(VERYVERBOSE, result, resultlen, "rpcall result:");
	}
	/* Compress when accepted and either required or worthwhile. */
	const enum content_encodings encoding = negotiate_encoding(
		&ctx->conn.hdr, resultlen, RPCALL_COMPRESS_THRESHOLD);
	size_t contentlen = resultlen;
	const bool inline_body = encoding == CENCODING_NONE &&
				 resultlen < RPCALL_COMPRESS_THRESHOLD;
	if (inline_body) {
		VBUF_FREE(ctx->conn.cbuf);
	}
	if (!inline_body && encoding == CENCODING_NONE) {
		VBUF_RESERVE(ctx->conn.cbuf, resultlen);
		if (ctx->conn.cbuf != NULL) {
			VBUF_RESET(ctx->conn.cbuf);
		}
		VBUF_APPEND(ctx->conn.cbuf, result, resultlen);
		if (VBUF_HAS_OOM(ctx->conn.cbuf)) {
			free(result);
			LOGOOM();
			send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
			return;
		}
	} else if (!inline_body) {
		struct io_stream *writer =
			content_writer(&ctx->conn.cbuf, resultlen, encoding);
		if (writer == NULL) {
			free(result);
			LOGOOM();
			send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
			return;
		}
		size_t n = resultlen;
		int err = io_stream_write(writer, result, &n);
		if (err != 0 || n != resultlen) {
			free(result);
			LOGW_F("io_stream_write: error %d, %zu/%zu", err, n,
			       resultlen);
			(void)io_stream_close(writer);
			send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
			return;
		}
		err = io_stream_close(writer);
		if (err != 0) {
			free(result);
			LOGW_F("io_stream_close: error %d", err);
			send_errpage(loop, ctx, HTTP_INTERNAL_SERVER_ERROR);
			return;
		}
		contentlen = VBUF_LEN(ctx->conn.cbuf);
	}
	RESPHDR_BEGIN(ctx->conn.wbuf, HTTP_OK);
	resphdr_conn(ctx);
	RESPHDR_CTYPE(ctx->conn.wbuf, MIME_RPCALL);
	const char *encoding_str = http_content_encoding_str[encoding];
	if (encoding_str != NULL) {
		RESPHDR_CENCODING(ctx->conn.wbuf, encoding_str);
	}
	RESPHDR_CLENGTH(ctx->conn.wbuf, contentlen);
	RESPHDR_FINISH(ctx->conn.wbuf);
	if (inline_body) {
		ASSERT(resultlen <= ctx->conn.wbuf.cap - ctx->conn.wbuf.len);
		BUF_APPEND(ctx->conn.wbuf, result, resultlen);
	}
	free(result);
	send_response(loop, ctx, true);
}
#endif /* WITH_RULESET */

static struct api_ctx *api_ctx_new(struct server *restrict s, const int fd)
{
	struct api_ctx *restrict ctx = malloc(sizeof(struct api_ctx));
	if (ctx == NULL) {
		return NULL;
	}
	ctx->s = s;
	ctx->state = STATE_INIT;
	ctx->accepted_fd = fd;

	ev_timer_init(&ctx->w_timeout, timeout_cb, 0.0, s->conf->timeout);
	ctx->w_timeout.data = ctx;
	ev_io_init(&ctx->w_recv, recv_cb, fd, EV_READ);
	ctx->w_recv.data = ctx;
	ev_io_init(&ctx->w_send, send_cb, fd, EV_WRITE);
	ctx->w_send.data = ctx;
#if WITH_RULESET
	ev_idle_init(&ctx->w_process, process_cb);
	ctx->w_process.data = ctx;
	ev_init(&ctx->rpcreturn.w_finish, rpcall_cb);
	ctx->rpcreturn.w_finish.data = ctx;
	ctx->rpcreturn.forward = NULL;
	/* A pending rpcall leaves the result unset until it completes; init it
	 * so a teardown before completion frees NULL, not an indeterminate ptr */
	ctx->rpcreturn.rpcall.result = NULL;
	ctx->rpcreturn.rpcall.resultlen = 0;
	ctx->rpcstate = NULL;
#endif /* WITH_RULESET */
	const struct http_parsehdr_cb on_header = {
		.func = parse_header,
		.ctx = ctx,
	};
	http_conn_init(
		&ctx->conn, fd, STATE_PARSE_REQUEST, on_header,
		&s->stats.api_byt_recv, &s->stats.api_byt_send);
	ctx->uri = (struct url){ 0 };
	ctx->keepalive = false;
	gc_register(&ctx->gcbase, api_ctx_finalize);
	return ctx;
}

static void api_ctx_start(struct ev_loop *loop, struct api_ctx *restrict ctx)
{
	ev_io_start(loop, &ctx->w_recv);
	ev_timer_again(loop, &ctx->w_timeout);

	ctx->state = STATE_REQUEST;
}

void api_serve(
	struct server *s, struct ev_loop *loop, const int accepted_fd,
	const struct sockaddr *accepted_sa)
{
	struct api_ctx *restrict ctx = api_ctx_new(s, accepted_fd);
	if (ctx == NULL) {
		LOGOOM();
		socket_close(accepted_fd);
		return;
	}
	sa_copy(&ctx->accepted_sa.sa, accepted_sa);
	api_ctx_start(loop, ctx);
}
