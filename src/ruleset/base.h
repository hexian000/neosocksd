/* neosocksd (c) 2023-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

#ifndef RULESET_BASE_H
#define RULESET_BASE_H

#include "ruleset.h"

#include <ev.h>
#include <lauxlib.h>
#include <lua.h>

#include <assert.h>
#include <stdbool.h>
#include <stddef.h>

static_assert(LUA_VERSION_NUM >= 503, "ruleset requires Lua >= 5.3");

/* luaL_intop performs wrap-around integer arithmetic; it is only provided by
 * lauxlib.h since Lua 5.4, so define a fallback for Lua 5.3 compatibility. */
#ifndef luaL_intop
#define luaL_intop(op, v1, v2)                                                 \
	((lua_Integer)((lua_Unsigned)(v1)op(lua_Unsigned)(v2)))
#endif

struct config;
struct dialreq;
struct resolver;
struct server;
struct io_stream;

/** @brief Main ruleset structure */
struct ruleset {
	struct ev_loop *loop;
	struct ruleset_vmstats vmstats;
#if WITH_ALLOC_CACHE
	struct mmcache *vmcache;
#endif
	struct config *conf;
	struct resolver *resolver;
	struct server *server;
	const struct dialreq *basereq;
	lua_State *L;
	ev_timer w_ticker;
	ev_idle w_idle;
};

/** @brief Registry indices for Lua registry tables */
enum ruleset_ridx {
	/* Last error */
	RIDX_LASTERROR = LUA_RIDX_LAST + 1,
	/* t[lightuserdata] = thread */
	RIDX_AWAIT_CONTEXT,
	/* t[thread] = true */
	RIDX_IDLE_THREAD,
	/* t[thread pointer] = request state pointer, for await.forward() */
	RIDX_FORWARD_CONTEXT,
	/* t[thread pointer] = lifecycle userdata; weak values */
	RIDX_THREAD_CONTEXT,
};

#define ERR_MEMORY "out of memory"
#define ERR_BAD_REGISTRY "Lua registry is corrupted"
#define ERR_INVALID_ADDR "invalid address"
#define ERR_NOT_ASYNC_ROUTINE "not in asynchronous routine"

/** @brief Feature check: Lua to-be-closed variables (Lua 5.4+) */
#define HAVE_LUA_TOCLOSE (LUA_VERSION_NUM >= 504)
/** @brief Feature check: Lua warning system (Lua 5.4+) */
#define HAVE_LUA_WARNING (LUA_VERSION_NUM >= 504)

/**
 * @brief Get ruleset instance from Lua state
 * @param L Lua state
 * @return Ruleset instance
 */
struct ruleset *aux_getruleset(lua_State *restrict L);

/**
 * @brief Create a new weak table
 * @param L Lua state
 * @param mode Weak reference mode ("k", "v", or "kv")
 */
void aux_newweaktable(lua_State *restrict L, const char *mode);

/**
 * @brief Mark value as to-be-closed (Lua 5.4+)
 * @param L Lua state
 * @param idx Stack index
 * @param tname Type name for error messages
 * @param close Close function
 * @note @p close must be idempotent: it is installed as both @c __close and
 * @c __gc, and on the pre-5.4 fallback @c aux_close runs it manually while the
 * @c __gc copy still fires at collection, so it may be invoked more than once
 * for the same object.
 */
void aux_toclose(
	lua_State *restrict L, int idx, const char *tname, lua_CFunction close);

/**
 * @brief Complete handling of a to-be-closed value
 *
 * On Lua 5.4+, this is a no-op: Lua closes the marked stack slot when it
 * leaves scope. On older Lua versions, calls __close immediately and replaces
 * the value with nil.
 *
 * @param L Lua state
 * @param idx Stack index
 */
void aux_close(lua_State *restrict L, int idx);

/**
 * @brief Get registry table by index
 *
 * Stack effect: [-0, +1, v]
 *
 * @param L Lua state
 * @param ridx Registry index
 */
void aux_getregtable(lua_State *restrict L, int ridx);

/**
 * @brief Install a fresh sandbox `_ENV` (a new table indexing `_G`) as upvalue
 * 1 of the chunk on the top of the stack.
 *
 * Stack effect: [-0, +0, e] (the chunk stays on top).
 *
 * @param L Lua state
 */
void aux_setsandboxenv(lua_State *restrict L);

/**
 * @brief Get or create thread for async operations
 *
 * Stack effect: [-0, +1, v]
 *
 * @param L Lua state
 * @return Thread state
 */
lua_State *aux_getthread(lua_State *restrict L);

/**
 * @brief lua_load() a chunk from a struct io_stream.
 *
 * Wraps lua_load() with a reader that, unlike a bare lua_Reader, propagates a
 * mid-stream read error (which would otherwise look like a clean EOF and
 * compile a truncated chunk). On such an error the compiled chunk is dropped
 * and an error message is left on the stack.
 *
 * @param L Lua state
 * @param stream Source stream
 * @param chunkname Chunk name for diagnostics
 * @return A lua_load()-style status: LUA_OK on success (compiled chunk on the
 * stack), or nonzero on a compile or read error (message on the stack).
 */
int aux_load(
	lua_State *restrict L, struct io_stream *restrict stream,
	const char *restrict chunkname);

/**
 * @brief Format address for display
 *
 * Stack effect: [-0, +(0|1), v]. Reads the sockaddr pointer on top without
 * removing it; a NULL pointer pushes nothing. An unsupported address family
 * or formatting failure raises a Lua error.
 *
 * @param L Lua state
 * @return 1 after pushing an address string, or 0 for a NULL sockaddr
 */
int aux_format_addr(lua_State *restrict L);

/**
 * @brief Convert Lua values to dial request
 *
 * Stack effect: [-n, +(0|1), m]
 *
 * @details Consumes the n values on the stack top: the address followed by
 * proxyN ... proxy1. On success pushes the built dialreq as a lightuserdata;
 * a nil address skips proxy validation and the value-count limit, pushing a
 * NULL one, which never means a direct connection:
 * callers reject the request (or raise an invalid-address error) on it. A
 * direct connection is an address with no proxies, which still yields a
 * non-NULL dialreq. On failure pushes nothing. Raises only on a memory error
 * while converting a number argument with lua_tolstring, so a caller that must
 * not unwind calls it under a pcall.
 *
 * @param L Lua state
 * @param n Number of arguments to convert
 * @return true on success (including a nil address); otherwise false on an
 * invalid address or proxy, more than 255 values, or failure to allocate the
 * dialreq
 */
bool aux_todialreq(lua_State *restrict L, int n);

/**
 * @brief Generate Lua stack traceback
 *
 * Stack effect: [-0, +(1|2), m]
 *
 * @details Heads the traceback with aux_errmsg's rendering of the error object
 * at the stack top, which for a non-string object stays beneath the traceback;
 * callers use only the top result.
 *
 * @param L Lua state
 * @return Number of results (1)
 */
int aux_traceback(lua_State *restrict L);

/**
 * @brief Render the error object at @p idx as a log message.
 *
 * Stack effect: [-0, +(0|1), -]
 *
 * @details luaL_tolstring dispatches __tostring, which ruleset Lua owns and may
 * raise from, return a non-string from, or exhaust memory in. Rendering an
 * error object on an unprotected error path would then lose the log line
 * entirely, so run the dispatch protected and fall back to a metamethod-free
 * description of the object.
 *
 * String input leaves the stack unchanged; keep that original string on the
 * stack while using the message. Successful protected rendering pushes one
 * string; keep that result on the stack while using the message. If rendering
 * cannot produce a string, the stack is unchanged and the message is a static
 * literal. Do not unconditionally pop a result.
 *
 * @param L Lua state
 * @param idx Stack index of the error object
 * @return The message, never NULL, with lifetime as described above
 */
const char *aux_errmsg(lua_State *restrict L, int idx);

/**
 * @brief Resume Lua coroutine
 *
 * Stack effect: [-?, +?, -], as for lua_resume(). Starting consumes the body
 * function and its arguments; resuming a yielded coroutine consumes its
 * resume arguments. On yield or success the coroutine stack exposes the
 * yielded or returned values; on error an error object is left on top.
 * This wrapper returns only the status, not the number of results.
 *
 * @param L Thread to resume
 * @param from Calling thread
 * @param narg Number of arguments
 * @return Lua result code
 */
int aux_resume(lua_State *restrict L, lua_State *restrict from, int narg);

/**
 * @brief Set (or clear, when @p state is NULL) coroutine @p co's request state
 * @param L Any thread sharing the ruleset registry
 * @param co Coroutine running the request handler
 * @param state Request state pointer, or NULL to clear
 */
void aux_setforward(lua_State *L, lua_State *co, void *state);

/**
 * @brief Get the request state of the running coroutine @p L, or NULL
 */
void *aux_getforward(lua_State *restrict L);

/**
 * @brief Start asynchronous operation
 *
 * Stack effect on @p from: [-(narg+1), +0, v]
 * (a catastrophic resume failure leaves the error object on the coroutine, not
 * on @p from; the lua_checkstack failure path raises via luaL_error(from, ...))
 *
 * @param L Lua state
 * @param from Calling thread
 * @param narg Number of arguments
 * @param finishidx Finish callback index
 * @return Lua result code
 */
int aux_async(
	lua_State *restrict L, lua_State *restrict from, int narg,
	int finishidx);

/**
 * @brief Protected call into a Lua C function (synchronous operations)
 * @param r Ruleset instance
 * @param func C function to call
 * @param nargs Number of arguments
 * @param nresults Number of expected results
 * @param ... Variable arguments to pass
 * @return true on success, false on error
 */
bool ruleset_pcall(
	struct ruleset *restrict r, lua_CFunction func, int nargs, int nresults,
	...);

/**
 * @brief Resume a suspended async Lua coroutine after I/O completion
 * @param r Ruleset instance
 * @param ctx Operation context
 * @param narg Number of arguments
 * @param ... Variable arguments to pass
 */
void ruleset_resume(struct ruleset *restrict r, void *ctx, int narg, ...);

#endif /* RULESET_BASE_H */
