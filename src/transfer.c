/* neosocksd (c) 2023-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

#include "transfer.h"

#include "util.h"

#if WITH_SPLICE
#include "io/io.h" /* IO_BUFSIZE, used only by the splice path below */
#endif
#if WITH_THREADS
#include "meta/arraysize.h"
#include "sync/dispatcher.h"
#include "sync/task.h"
#endif
#include "os/socket.h"
#include "utils/buffer.h"
#include "utils/debug.h"
#include "utils/slog.h"

#include <ev.h>

#include <errno.h>
#if WITH_SPLICE
#include <fcntl.h>
#include <unistd.h>
#endif
#if WITH_THREADS
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <threads.h>
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* ------------------------------------------------------------------ states */

enum xfer_half_state {
	XFER_INIT,
	XFER_CONNECTED,
	XFER_LINGER,
	XFER_FINISHED,
};

static const char *const xfer_state_str[] = {
	[XFER_INIT] = "INIT",
	[XFER_CONNECTED] = "TRANSFERRING",
	[XFER_LINGER] = "LINGER",
	[XFER_FINISHED] = "FINISHED",
};

/* ---------------------------------------------------------------- xfer_half */

/* XFER_BUFSIZE (per-half recv buffer size) is defined in transfer.h so the
 * white-box test shares the single source of truth. */

/* Per-callback byte cap. Once a pump has moved this many bytes in a single
 * wakeup it yields (breaks the loop and rearms its watcher) rather than
 * draining the socket/pipe to exhaustion, so one high-throughput connection
 * pair cannot keep a worker busy -- for a duration proportional to the kernel
 * buffer/pipe size -- and starve the other sessions sharing that loop. */
#define XFER_MAXSIZE 16777216

#if WITH_THREADS
/* Depth of each worker's start-task dispatch queue. A worker can be away from
 * its dispatcher for a full pump (up to XFER_MAXSIZE per half), so this bounds
 * how many session starts may queue up in that window before dispatcher_invoke
 * reports the queue full; sized generously so an ordinary dial-completion burst
 * is absorbed rather than dropped. */
#define XFER_DISPATCH_QUEUE_SIZE 256
#endif

/* Single-direction transfer half; all fields xfer-thread-only after task_xfer_start. */
struct xfer_half {
	enum xfer_half_state state;
	int src_fd, dst_fd;
	ev_io w_socket;
	xfer_counter *byt_transferred;
	bool is_uplink : 1;
#if WITH_SPLICE
	struct splice_pipe pipe;
#endif
	size_t pos;
	struct {
		BUFFER_HDR;
		unsigned char *data;
	} buf;
	/* Back-pointer; set once at construction, then read-only */
	struct transfer_ctx *owner;
};

/* ---------------------------------------------------------------- transfer_ctx */

struct transfer_ctx {
#if WITH_THREADS
	/* Which worker owns this ctx; set once at construction, then read-only */
	struct xfer_worker *worker;
#else
	/* The engine owning this ctx; the threads build reaches it through
	 * `worker` instead, so this exists only where it is read */
	struct transfer *xfer;
#endif
	/* Intrusive doubly-linked active list (xfer thread only): plink points
	 * at whichever pointer references this node, for O(1) unlink */
	struct transfer_ctx *next;
	struct transfer_ctx **plink;
	struct xfer_half up, down;
	unsigned n_finished;
	/* Session counter to decrement when both halves finish */
	xfer_session_counter *num_sessions;
	/* Storage only for halves using copy I/O. */
	unsigned char data[];
};

/* ---------------------------------------------------------------- xfer_worker (WITH_THREADS only) */

#if WITH_THREADS
/* Per-worker state: one ev_loop, one dispatcher, one active_list. */
struct xfer_worker {
	thrd_t thread;
	bool thread_started;
	struct dispatcher *disp;
	struct ev_loop *loop;
	/* main -> worker: new task enqueued */
	ev_async w_invoke;
	ev_periodic w_timejump;
	atomic_bool stop;
	/* Worker thread only; no locking needed */
	struct transfer_ctx *active_list;
};
#endif /* WITH_THREADS */

/* ---------------------------------------------------------------- transfer (engine) */

struct transfer {
#if WITH_THREADS
	unsigned int nworkers;
	atomic_uint next_worker;
	struct xfer_worker workers[];
#else /* WITH_THREADS */
	struct ev_loop *loop;
	/* Loop thread only; no locking needed */
	struct transfer_ctx *active_list;
#endif /* WITH_THREADS */
};

/* ---------------------------------------------------------------- logging */

#define XFER_HALF_LOG_F(level, h, format, ...)                                 \
	do {                                                                   \
		if (!LOGLEVEL(level)) {                                        \
			break;                                                 \
		}                                                              \
		if ((h)->is_uplink) {                                          \
			LOG_F(level, "[fd:%d]<-[fd:%d] " format, (h)->dst_fd,  \
			      (h)->src_fd, __VA_ARGS__);                       \
		} else {                                                       \
			LOG_F(level, "[fd:%d]->[fd:%d] " format, (h)->src_fd,  \
			      (h)->dst_fd, __VA_ARGS__);                       \
		}                                                              \
	} while (0)
#define XFER_HALF_LOG(level, h, message)                                       \
	XFER_HALF_LOG_F(level, h, "%s", message)

#if WITH_SPLICE

/* Target splice-pipe capacity: enlarge the kernel pipe buffer to 256 KiB so a
 * splice pump can move more per wakeup than the default ~64 KiB. */
#define XFER_PIPE_CAP (256 * 1024)

bool pipe_new(struct splice_pipe *restrict pipe)
{
	if (pipe2(pipe->fd, O_NONBLOCK | O_CLOEXEC) != 0) {
		const int err = errno;
		LOGW_F("pipe2: (%d) %s", err, strerror(err));
		return false;
	}
	int pipe_cap = fcntl(pipe->fd[0], F_SETPIPE_SZ, XFER_PIPE_CAP);
	if (pipe_cap < 0) {
		const int err = errno;
		LOGD_F("fcntl: (%d) %s", err, strerror(err));
	}
	pipe_cap = fcntl(pipe->fd[0], F_GETPIPE_SZ, 0);
	if (pipe_cap < 0) {
		const int err = errno;
		LOGW_F("fcntl: (%d) %s", err, strerror(err));
		pipe_close(pipe);
		return false;
	}
	if (pipe_cap < IO_BUFSIZE) {
		LOGW_F("pipe: insufficient capacity %d", pipe_cap);
		pipe_close(pipe);
		return false;
	}
	pipe->cap = (size_t)pipe_cap;
	pipe->len = 0;
	return true;
}

void pipe_close(struct splice_pipe *restrict pipe)
{
	if (pipe->fd[0] != -1) {
		socket_close(pipe->fd[0]);
		pipe->fd[0] = -1;
	}
	if (pipe->fd[1] != -1) {
		socket_close(pipe->fd[1]);
		pipe->fd[1] = -1;
	}
}
#endif /* WITH_SPLICE */

/* ---------------------------------------------------------------- set_state */

/* Release both splice pipes, close both source fds, decrement the session
 * counter, and free the context. Shared by the normal-completion and
 * shutdown-cancel teardown paths. */
static void release_ctx(struct transfer_ctx *restrict t)
{
#if WITH_SPLICE
	if (t->up.pipe.fd[0] != -1) {
		pipe_close(&t->up.pipe);
	}
	if (t->down.pipe.fd[0] != -1) {
		pipe_close(&t->down.pipe);
	}
#endif
	socket_close(t->up.src_fd);
	socket_close(t->down.src_fd);
#if WITH_THREADS
	atomic_fetch_sub_explicit(t->num_sessions, 1, memory_order_relaxed);
#else
	(*t->num_sessions)--;
#endif
	free(t);
}

/* Xfer-thread only. Self-frees when both halves reach XFER_FINISHED. */
static void
set_state(struct xfer_half *restrict h, const enum xfer_half_state new_state)
{
	if (h->state == new_state) {
		return;
	}
	XFER_HALF_LOG_F(
		VERBOSE, h, "state changed: %s -> %s", xfer_state_str[h->state],
		xfer_state_str[new_state]);
	h->state = new_state;

	if (new_state != XFER_FINISHED) {
		return;
	}

	struct transfer_ctx *restrict t = h->owner;
	t->n_finished++;
	if (t->n_finished < 2) {
		return;
	}

	/* Both halves finished: unlink from the active list in O(1), then
	 * release everything. */
	*t->plink = t->next;
	if (t->next != NULL) {
		t->next->plink = t->plink;
	}
	release_ctx(t);
}

/* ---------------------------------------------------------------- xfer_half I/O */

static ssize_t xfer_recv(struct xfer_half *restrict h)
{
	const size_t cap = h->buf.cap - h->buf.len;
	if (cap == 0) {
		return 0;
	}
	unsigned char *data = h->buf.data + h->buf.len;
	size_t n = cap;
	const int err = socket_recv(h->src_fd, data, &n);
	if (err != 0) {
		if (err == EAGAIN || err == EWOULDBLOCK) {
			return 0;
		}
		XFER_HALF_LOG_F(DEBUG, h, "recv: (%d) %s", err, strerror(err));
		return -1;
	}
	if (n == 0) {
		XFER_HALF_LOG(VERYVERBOSE, h, "recv: EOF");
		return -1;
	}
	h->buf.len += n;
	return (ssize_t)n;
}

static ssize_t xfer_send(struct xfer_half *restrict h)
{
	size_t len = h->buf.len - h->pos;
	if (len == 0) {
		return 0;
	}
	const unsigned char *data = h->buf.data + h->pos;
	const int err = socket_send(h->dst_fd, data, &len);
	if (err != 0) {
		if (err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS ||
		    err == ENOMEM) {
			return 0;
		}
		XFER_HALF_LOG_F(DEBUG, h, "send: (%d) %s", err, strerror(err));
		return -1;
	}
	if (len == 0) {
		return 0;
	}
	h->pos += len;
	if (h->pos == h->buf.len) {
		h->pos = h->buf.len = 0;
	}
	return (ssize_t)len;
}

static void send_eof(struct xfer_half *restrict h)
{
	if (shutdown(h->dst_fd, SHUT_WR) != 0) {
		const int err = errno;
		XFER_HALF_LOG_F(
			WARNING, h, "shutdown: (%d) %s", err, strerror(err));
		return;
	}
	XFER_HALF_LOG(VERYVERBOSE, h, "shutdown: send operations disabled");
}

static void update_watcher(
	struct xfer_half *restrict h, struct ev_loop *restrict loop,
	const int events)
{
	ASSERT(events == EV_READ || events == EV_WRITE);
	ev_io *restrict w = &h->w_socket;
	const int cur = w->events & (EV_READ | EV_WRITE);
	if (cur == events) {
		return;
	}
	const int fd = (events & EV_WRITE) ? h->dst_fd : h->src_fd;
	ev_io_stop(loop, w);
	ev_io_set(w, fd, events);
	ev_io_start(loop, w);
}

static void update_stats(
	const struct xfer_half *restrict h, const size_t nbsend,
	const size_t buffered)
{
	xfer_count(h->byt_transferred, nbsend);
	if (buffered > 0) {
		XFER_HALF_LOG_F(
			VERYVERBOSE, h,
			"%zu bytes transmitted (%zu bytes buffered)", nbsend,
			buffered);
		return;
	}
	XFER_HALF_LOG_F(VERYVERBOSE, h, "%zu bytes transmitted", nbsend);
}

static void
transfer_cb(struct ev_loop *restrict loop, ev_io *watcher, const int revents)
{
	CHECK_REVENTS(revents, EV_READ | EV_WRITE);

	struct xfer_half *restrict h = watcher->data;
	enum xfer_half_state state = h->state;
	size_t nbsend = 0;
	while (state <= XFER_LINGER) {
		ssize_t nrecv = 0;
		if (state <= XFER_CONNECTED) {
			nrecv = xfer_recv(h);
			if (nrecv < 0) {
				state = XFER_LINGER;
			}
		}
		ssize_t nsend = xfer_send(h);
		if (nsend < 0) {
			state = XFER_FINISHED;
		} else {
			nbsend += (size_t)nsend;
		}
		if ((h->pos < h->buf.len) || (nrecv <= 0 && nsend <= 0) ||
		    nbsend >= XFER_MAXSIZE) {
			break;
		}
	}
	if (nbsend > 0) {
		/* The still-buffered amount is what was received but not yet
		 * sent, not the whole buffer */
		update_stats(h, nbsend, h->buf.len - h->pos);
	}

	const bool has_data = (h->pos < h->buf.len);
	switch (state) {
	case XFER_INIT:
		state = XFER_CONNECTED;
		/* fallthrough */
	case XFER_CONNECTED:
		if (has_data) {
			update_watcher(h, loop, EV_WRITE);
		} else {
			update_watcher(h, loop, EV_READ);
		}
		break;
	case XFER_LINGER:
		if (has_data) {
			update_watcher(h, loop, EV_WRITE);
			break;
		}
		send_eof(h);
		state = XFER_FINISHED;
		/* fallthrough */
	case XFER_FINISHED:
		ev_io_stop(loop, &h->w_socket);
		break;
	default:
		FAILMSGF("unexpected state: %d", state);
	}
	set_state(h, state);
}

#if WITH_SPLICE

static ssize_t splice_drain(struct xfer_half *restrict h, const int fd)
{
	struct splice_pipe *restrict pipe = &h->pipe;
	ASSERT(pipe->len <= pipe->cap);
	const size_t cap = pipe->cap - pipe->len;
	if (cap == 0) {
		return 0;
	}
	ssize_t nrecv;
	do {
		nrecv = splice(
			fd, NULL, pipe->fd[1], NULL, cap, SPLICE_F_NONBLOCK);
	} while (nrecv < 0 && errno == EINTR);
	if (nrecv < 0) {
		const int err = errno;
		if (err == EAGAIN || err == EWOULDBLOCK) {
			return 0;
		}
		XFER_HALF_LOG_F(
			DEBUG, h, "pipe: recv (%d) %s", err, strerror(err));
		return -1;
	}
	if (nrecv == 0) {
		XFER_HALF_LOG(VERYVERBOSE, h, "pipe: recv EOF");
		return -1;
	}
	pipe->len += (size_t)nrecv;
	return nrecv;
}

static ssize_t splice_pump(struct xfer_half *restrict h, const int fd)
{
	struct splice_pipe *restrict pipe = &h->pipe;
	const size_t len = pipe->len;
	if (len == 0) {
		return 0;
	}
	ssize_t nsend;
	do {
		nsend = splice(
			pipe->fd[0], NULL, fd, NULL, len, SPLICE_F_NONBLOCK);
	} while (nsend < 0 && errno == EINTR);
	if (nsend < 0) {
		const int err = errno;
		if (err == EAGAIN || err == EWOULDBLOCK) {
			return 0;
		}
		XFER_HALF_LOG_F(
			DEBUG, h, "pipe: send (%d) %s", err, strerror(err));
		return -1;
	}
	pipe->len -= (size_t)nsend;
	return nsend;
}

static void
pipe_cb(struct ev_loop *restrict loop, ev_io *watcher, const int revents)
{
	CHECK_REVENTS(revents, EV_READ | EV_WRITE);

	struct xfer_half *restrict h = watcher->data;
	enum xfer_half_state state = h->state;
	size_t nbsend = 0;
	while (state <= XFER_LINGER) {
		ssize_t nrecv = 0;
		if (state <= XFER_CONNECTED) {
			nrecv = splice_drain(h, h->src_fd);
			if (nrecv < 0) {
				state = XFER_LINGER;
			}
		}
		ssize_t nsend = splice_pump(h, h->dst_fd);
		if (nsend < 0) {
			state = XFER_FINISHED;
		} else {
			nbsend += (size_t)nsend;
		}
		if (h->pipe.len > 0 || (nrecv <= 0 && nsend <= 0) ||
		    nbsend >= XFER_MAXSIZE) {
			break;
		}
	}
	if (nbsend > 0) {
		update_stats(h, nbsend, h->pipe.len);
	}

	const bool has_data = (h->pipe.len > 0);
	switch (state) {
	case XFER_INIT:
		state = XFER_CONNECTED;
		/* fallthrough */
	case XFER_CONNECTED:
		if (has_data) {
			update_watcher(h, loop, EV_WRITE);
		} else {
			update_watcher(h, loop, EV_READ);
		}
		break;
	case XFER_LINGER:
		if (has_data) {
			update_watcher(h, loop, EV_WRITE);
			break;
		}
		send_eof(h);
		state = XFER_FINISHED;
		/* fallthrough */
	case XFER_FINISHED:
		ev_io_stop(loop, &h->w_socket);
		break;
	default:
		FAILMSGF("unexpected state: %d", state);
	}
	set_state(h, state);
}

#endif /* WITH_SPLICE */

/* ---------------------------------------------------------------- task_xfer_start / task_xfer_stop */

static void task_xfer_start(void *data)
{
	struct transfer_ctx *restrict t = data;
#if WITH_THREADS
	struct xfer_worker *restrict worker = t->worker;
	struct ev_loop *restrict loop = worker->loop;
	struct transfer_ctx **restrict head = &worker->active_list;
#else /* WITH_THREADS */
	struct transfer *restrict xfer = t->xfer;
	struct ev_loop *restrict loop = xfer->loop;
	struct transfer_ctx **restrict head = &xfer->active_list;
#endif /* WITH_THREADS */
	/* Prepend to the active list before starting I/O watchers. */
	t->next = *head;
	if (t->next != NULL) {
		t->next->plink = &t->next;
	}
	t->plink = head;
	*head = t;

	ev_io_start(loop, &t->up.w_socket);
	ev_io_start(loop, &t->down.w_socket);
}

/* Cancel one in-flight transfer during engine shutdown. */
static void
task_xfer_stop(struct ev_loop *restrict loop, struct transfer_ctx *restrict t)
{
	ev_io_stop(loop, &t->up.w_socket);
	ev_io_stop(loop, &t->down.w_socket);
	release_ctx(t);
}

/* ---------------------------------------------------------------- engine callbacks */

#if WITH_THREADS

static void
w_invoke_cb(struct ev_loop *restrict loop, ev_async *watcher, const int revents)
{
	(void)revents;
	struct xfer_worker *restrict worker = watcher->data;
	dispatcher_tick(worker->disp);
	if (atomic_load_explicit(&worker->stop, memory_order_acquire)) {
		ev_break(loop, EVBREAK_ONE);
	}
}

/* ---------------------------------------------------------------- xfer thread */

static int xfer_thread_func(void *arg)
{
	struct xfer_worker *restrict worker = arg;
	struct ev_loop *restrict loop = worker->loop;
	ev_run(loop, 0);
	/* A start task enqueued after this loop's last dispatcher_tick is still
	 * in the ring: run it here, on the still-valid worker loop, so the sweep
	 * below cancels it instead of dispatcher_destroy discarding it. */
	dispatcher_tick(worker->disp);
	/* Cancel any transfers that are still in flight at shutdown. */
	for (struct transfer_ctx *t = worker->active_list; t != NULL;) {
		struct transfer_ctx *next = t->next;
		task_xfer_stop(loop, t);
		t = next;
	}
	worker->active_list = NULL;
	return 0;
}

/* The synchronously generated signals. POSIX leaves SIGFPE/SIGILL/SIGSEGV/
 * SIGBUS undefined when one is generated while blocked, and Linux resolves that
 * by force-unblocking the signal and resetting its disposition to SIG_DFL,
 * which would silently defeat any installed crash handler. */
static const int fault_signals[] = { SIGILL, SIGTRAP, SIGABRT, SIGBUS,
				     SIGFPE, SIGSEGV, SIGSYS };

/* Put the calling thread on the mask a worker must run with -- every
 * asynchronous signal blocked, the fault signals deliverable -- and hand the
 * previous one back for restore_sigmask(). A worker inherits the creating
 * thread's mask, so applying it around thrd_create both leaves no window in
 * which a worker could run a signal handler and keeps the worker's mask
 * independent of whatever the caller was masking. */
static void set_worker_sigmask(sigset_t *restrict oldset)
{
	sigset_t set;
	CHECK(sigfillset(&set) == 0);
	for (size_t i = 0; i < ARRAY_SIZE(fault_signals); i++) {
		CHECK(sigdelset(&set, fault_signals[i]) == 0);
	}
	const int err = pthread_sigmask(SIG_SETMASK, &set, oldset);
	CHECKMSGF(err == 0, "pthread_sigmask: (%d) %s", err, strerror(err));
}

static void restore_sigmask(const sigset_t *restrict oldset)
{
	const int err = pthread_sigmask(SIG_SETMASK, oldset, NULL);
	CHECKMSGF(err == 0, "pthread_sigmask: (%d) %s", err, strerror(err));
}

/* Build and start the worker threads over a zero-initialized workers[]. On
 * failure the partially built workers are left for transfer_join() to release. */
static bool
start_workers(struct transfer *restrict xfer, const unsigned int nworkers)
{
	for (unsigned int i = 0; i < nworkers; i++) {
		struct xfer_worker *restrict w = &xfer->workers[i];
		w->thread_started = false;
		atomic_init(&w->stop, false);
		w->active_list = NULL;
		w->disp = NULL;
		w->loop = NULL;

		w->disp = dispatcher_create(XFER_DISPATCH_QUEUE_SIZE);
		if (w->disp == NULL) {
			return false;
		}

		w->loop = ev_loop_new(0);
		if (w->loop == NULL) {
			return false;
		}

		ev_async_init(&w->w_invoke, w_invoke_cb);
		ev_set_priority(&w->w_invoke, EV_MAXPRI);
		w->w_invoke.data = w;
		ev_async_start(w->loop, &w->w_invoke);
		loop_watch_timejump(w->loop, &w->w_timejump);

		if (thrd_create(&w->thread, xfer_thread_func, w) !=
		    thrd_success) {
			ev_async_stop(w->loop, &w->w_invoke);
			ev_loop_destroy(w->loop);
			w->loop = NULL;
			return false;
		}
		w->thread_started = true;
	}
	return true;
}

#endif /* WITH_THREADS */

/* ---------------------------------------------------------------- public API */

struct transfer *
transfer_create(struct ev_loop *restrict loop, const unsigned int nworkers)
{
#if WITH_THREADS
	/* The worker array must not wrap a 32-bit size_t */
	const size_t worksize = (size_t)nworkers * sizeof(struct xfer_worker);
	if (worksize / sizeof(struct xfer_worker) != (size_t)nworkers ||
	    worksize > SIZE_MAX - sizeof(struct transfer)) {
		return NULL;
	}
#endif
	struct transfer *restrict xfer =
#if WITH_THREADS
		malloc(sizeof(struct transfer) + worksize);
#else
		malloc(sizeof(struct transfer));
#endif
	if (xfer == NULL) {
		return NULL;
	}

#if WITH_THREADS
	/* transfer.h documents nworkers >= 1; a zero would make transfer_serve's
	 * `... % xfer->nworkers` a division by zero */
	ASSERT(nworkers >= 1);
	(void)loop; /* Workers run their own loops; the caller's is not used */
	xfer->nworkers = nworkers;
	atomic_init(&xfer->next_worker, 0u);
	memset(xfer->workers, 0, worksize);

	sigset_t oldset;
	set_worker_sigmask(&oldset);
	const bool started = start_workers(xfer, nworkers);
	restore_sigmask(&oldset);
	if (!started) {
		transfer_join(xfer);
		return NULL;
	}
#else /* WITH_THREADS */
	(void)nworkers;
	xfer->loop = loop;
	xfer->active_list = NULL;
#endif /* WITH_THREADS */
	return xfer;
}

void transfer_join(struct transfer *restrict xfer)
{
	if (xfer == NULL) {
		return;
	}
#if WITH_THREADS
	for (unsigned int i = 0; i < xfer->nworkers; i++) {
		struct xfer_worker *restrict w = &xfer->workers[i];
		if (w->loop != NULL) {
			if (w->thread_started) {
				atomic_store_explicit(
					&w->stop, true, memory_order_release);
				ev_async_send(w->loop, &w->w_invoke);
				const int err = thrd_join(w->thread, NULL);
				ASSERT(err == thrd_success);
				(void)err;
				/* xfer_thread_func canceled all in-flight
				 * transfers for this worker. */
			}
			ev_async_stop(w->loop, &w->w_invoke);
			ev_loop_destroy(w->loop);
		}
		if (w->disp != NULL) {
			dispatcher_destroy(w->disp);
		}
	}
#else /* WITH_THREADS */
	/* Cancel any in-flight transfers. */
	for (struct transfer_ctx *t = xfer->active_list; t != NULL;) {
		struct transfer_ctx *next = t->next;
		task_xfer_stop(xfer->loop, t);
		t = next;
	}
	xfer->active_list = NULL;
#endif /* WITH_THREADS */
	free(xfer);
}

static void xfer_half_init(
	struct xfer_half *restrict h, struct transfer_ctx *restrict owner,
	const int src_fd, const int dst_fd,
	xfer_counter *restrict byt_transferred, const bool is_uplink,
	unsigned char *buffer)
{
	h->state = XFER_INIT;
	h->src_fd = src_fd;
	h->dst_fd = dst_fd;
	ev_io_init(&h->w_socket, transfer_cb, src_fd, EV_READ);
	h->w_socket.data = h;
	h->byt_transferred = byt_transferred;
	h->is_uplink = is_uplink;
	h->owner = owner;
	h->pos = 0;
	h->buf.cap = XFER_BUFSIZE;
	h->buf.len = 0;
	h->buf.data = buffer;
}

bool transfer_serve(
	struct transfer *restrict xfer, const int acc_fd, const int dial_fd,
	const struct transfer_opts *restrict opts)
{
	/* Select pipes before sizing the allocation, preserving copy fallback
	 * and leaving socket ownership with the caller if allocation fails. */
	size_t up_size = XFER_BUFSIZE, down_size = XFER_BUFSIZE;
#if WITH_SPLICE
	struct splice_pipe up_pipe = { .fd = { -1, -1 } };
	struct splice_pipe down_pipe = { .fd = { -1, -1 } };
	if (opts->use_splice) {
		if (pipe_new(&up_pipe)) {
			up_size = 0;
		}
		if (pipe_new(&down_pipe)) {
			down_size = 0;
		}
	}
#endif /* WITH_SPLICE */
	struct transfer_ctx *restrict t =
		malloc(sizeof(struct transfer_ctx) + up_size + down_size);
	if (t == NULL) {
		LOGOOM();
#if WITH_SPLICE
		pipe_close(&up_pipe);
		pipe_close(&down_pipe);
#endif
		return false;
	}
#if !WITH_THREADS
	t->xfer = xfer;
#endif
	t->next = NULL;
	t->n_finished = 0;
	t->num_sessions = opts->num_sessions;

#if WITH_THREADS
	const unsigned int idx =
		atomic_fetch_add_explicit(
			&xfer->next_worker, 1u, memory_order_relaxed) %
		xfer->nworkers;
	t->worker = &xfer->workers[idx];
#endif

	xfer_half_init(
		&t->up, t, acc_fd, dial_fd, opts->byt_up, true,
		up_size != 0 ? t->data : NULL);
	xfer_half_init(
		&t->down, t, dial_fd, acc_fd, opts->byt_down, false,
		down_size != 0 ? t->data + up_size : NULL);
#if WITH_SPLICE
	t->up.pipe = up_pipe;
	t->down.pipe = down_pipe;
	if (up_size == 0) {
		ev_set_cb(&t->up.w_socket, pipe_cb);
	}
	if (down_size == 0) {
		ev_set_cb(&t->down.w_socket, pipe_cb);
	}
#endif /* WITH_SPLICE */

#if WITH_THREADS
	struct xfer_worker *restrict worker = t->worker;
	if (!dispatcher_invoke(
		    worker->disp, (struct task){
					  .func = task_xfer_start,
					  .data = t,
				  })) {
		/* The worker's dispatch queue is momentarily full (transient
		 * backpressure under a dial-completion burst), not out of memory
		 * -- log it as such rather than letting the caller misreport OOM. */
		LOGW("transfer: worker dispatch queue full, dropping connection");
#if WITH_SPLICE
		pipe_close(&t->up.pipe);
		pipe_close(&t->down.pipe);
#endif
		free(t);
		return false;
	}
	ev_async_send(worker->loop, &worker->w_invoke);
#else /* WITH_THREADS */
	task_xfer_start(t);
#endif /* WITH_THREADS */
	return true;
}
