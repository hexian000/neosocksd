/* neosocksd (c) 2023-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

#ifndef HTTP_CLIENT_H
#define HTTP_CLIENT_H

#include "dialer.h"
#include "proto/http.h"

#include <ev.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum http_client_state {
	STATE_CLIENT_INIT,
	STATE_CLIENT_CONNECT,
	STATE_CLIENT_REQUEST,
	STATE_CLIENT_RESPONSE,
};

struct http_client_cb {
	void (*func)(
		struct ev_loop *loop, void *data, const char *errmsg,
		size_t errlen, struct http_conn *conn);
	void *data;
};

struct http_client_ctx {
	struct ev_loop *loop;
	const struct config *conf;
	struct resolver *resolver;
	struct dialreq *dialreq;
	enum http_client_state state;
	struct http_client_cb cb;
	struct http_parsehdr_cb user_on_header;
	ev_timer w_timeout;
	ev_io w_socket;
	struct dialer dialer;
	struct http_conn conn;
};

/* Collaborators and byte counters an http_client_ctx runs against. Each
 * counter is optional: a NULL one leaves that traffic uncounted. Not
 * retained -- http_client_init() copies what it needs. */
struct http_client_opts {
	const struct config *conf;
	struct resolver *resolver;
	/* The HTTP conversation itself */
	uint_least64_t *byt_recv;
	uint_least64_t *byt_sent;
	/* The upstream dial that carries it */
	uint_least64_t *dialer_byt_recv;
	uint_least64_t *dialer_byt_sent;
};

void http_client_init(
	struct http_client_ctx *restrict ctx, struct ev_loop *loop,
	const struct http_parsehdr_cb on_header,
	const struct http_client_cb *restrict cb,
	const struct http_client_opts *restrict opts);

/* Takes ownership of req and starts it on the loop supplied at initialization.
 * On success, the response remains valid until the completion callback returns.
 * On error, request cleanup precedes the callback and conn is NULL.
 * Each ctx is one-shot. Start any follow-up request with a separate ctx. */
void http_client_do(struct http_client_ctx *ctx, struct dialreq *restrict req);

void http_client_cancel(struct http_client_ctx *ctx);

#endif /* HTTP_CLIENT_H */
