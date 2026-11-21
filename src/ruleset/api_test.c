/* neosocksd (c) 2023-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/*
 * api_test - white-box unit tests for ruleset/api.c.
 *
 * Linked translation units (see CMakeLists.txt):
 *   ruleset/api.c    module under test
 *   ruleset/base.c   ruleset Lua substrate
 *   conf.c           configuration field metadata and export
 *   proto/codec.c    leaf
 * The dialer/resolver/api_client/server symbols bound by api.c are replaced
 * by the mocks in the mock section below.
 */

#include "api.h"

#include "api_client.h"
#include "base.h"
#include "conf.h"
#include "dialer.h"
#include "resolver.h"
#include "ruleset.h"
#include "server.h"

#include "meta/arraysize.h"
#include "utils/testing.h"

#include <ev.h>
#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>

#include <arpa/inet.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* -------------------------------------------------------------------------
 * mock - collaborator stubs (dialer, resolver, api_client, server) and
 * shared fixtures.
 * ---------------------------------------------------------------------- */

static struct {
	bool invoke_called;
	struct ev_loop *invoke_loop;
	struct server_stats *invoke_stats;
	struct dialreq *req;
	char payload[256];
	size_t payload_len;
	const struct config *conf;
	struct resolver *resolver;
	unsigned server_stats_calls;
	const struct server *stats_server;
	unsigned resolver_stats_calls;
	const struct resolver *stats_resolver;
	struct server_stats stats;
	struct resolver_stats resolver_stats;
} G = {
	.invoke_called = false,
	.req = NULL,
	.payload = { 0 },
	.payload_len = 0,
	.conf = NULL,
	.resolver = NULL,
	.stats = { 0 },
	.resolver_stats = {
		.num_query = 7,
		.num_success = 5,
	},
};

static void reset_globals(void)
{
	if (G.req != NULL) {
		dialreq_free(G.req);
		G.req = NULL;
	}
	G.invoke_called = false;
	G.invoke_loop = NULL;
	G.invoke_stats = NULL;
	G.payload[0] = '\0';
	G.payload_len = 0;
	G.conf = NULL;
	G.resolver = NULL;
	G.server_stats_calls = 0;
	G.stats_server = NULL;
	G.resolver_stats_calls = 0;
	G.stats_resolver = NULL;
	G.stats = (struct server_stats){ 0 };
	G.resolver_stats = (struct resolver_stats){
		.num_query = 7,
		.num_success = 5,
	};
}

static void
dummy_timer_cb(struct ev_loop *loop, ev_timer *watcher, const int revents)
{
	(void)loop;
	(void)watcher;
	(void)revents;
}

static void
dummy_idle_cb(struct ev_loop *loop, ev_idle *watcher, const int revents)
{
	(void)loop;
	(void)watcher;
	(void)revents;
}

static bool parse_hostport(
	struct dialaddr *restrict addr, const char *restrict s,
	const size_t len)
{
	char buf[256];
	char *host = buf;
	char *port = NULL;

	if (len >= sizeof(buf)) {
		return false;
	}
	memcpy(buf, s, len);
	buf[len] = '\0';
	if (buf[0] == '[') {
		char *end = strchr(buf, ']');
		if (end == NULL || end[1] != ':') {
			return false;
		}
		*end = '\0';
		host = buf + 1;
		port = end + 2;
	} else {
		port = strrchr(buf, ':');
		if (port == NULL) {
			return false;
		}
		*port++ = '\0';
	}
	addr->port = (uint_least16_t)strtoul(port, NULL, 10);
	if (inet_pton(AF_INET, host, &addr->in) == 1) {
		addr->type = ATYP_INET;
		return true;
	}
	if (inet_pton(AF_INET6, host, &addr->in6) == 1) {
		addr->type = ATYP_INET6;
		return true;
	}
	addr->type = ATYP_DOMAIN;
	addr->domain.len = (uint_least8_t)strlen(host);
	memcpy(addr->domain.name, host, addr->domain.len);
	return true;
}

/*
 * api.c and base.c are included as sources.  The stubs below satisfy their
 * external dependencies that are outside the scope of these tests.  Cases
 * built on new_lua() (module open, parse_ipv4, parse_ipv6, splithostport,
 * traceback) run with no ruleset, so aux_getruleset returns NULL there; the
 * rest (config, stats, setinterval, invoke, async, resolve, now) go through
 * new_ruleset_lua(), which installs a real struct ruleset as the Lua
 * allocator userdata.
 */

/* ---- dialer stubs (required by base.c's aux_todialreq) ---- */

const char *const proxy_protocol_str[PROTO_MAX] = {
	[PROTO_HTTP] = "http",
	[PROTO_SOCKS4A] = "socks4a",
	[PROTO_SOCKS5] = "socks5",
};

struct dialreq *
dialreq_new(const struct dialreq *restrict base, const size_t num_proxy)
{
	const size_t base_num_proxy = (base != NULL) ? base->num_proxy : 0;
	struct dialreq *const req =
		calloc(1, sizeof(*req) + (base_num_proxy + num_proxy) *
						 sizeof(req->proxy[0]));

	if (req == NULL) {
		return NULL;
	}
	req->num_proxy = base_num_proxy;
	if (base != NULL) {
		req->addr = base->addr;
		memcpy(req->proxy, base->proxy,
		       base_num_proxy * sizeof(req->proxy[0]));
	}
	return req;
}

bool dialreq_addproxy(
	struct dialreq *restrict req, const char *restrict proxy_uri,
	const size_t urilen)
{
	char buf[256];
	char *scheme;
	char *hostport;
	struct proxyreq *proxy;

	if (req == NULL || urilen >= sizeof(buf)) {
		return false;
	}
	memcpy(buf, proxy_uri, urilen);
	buf[urilen] = '\0';
	scheme = buf;
	hostport = strstr(buf, "://");
	if (hostport == NULL) {
		return false;
	}
	*hostport = '\0';
	hostport += 3;
	proxy = &req->proxy[req->num_proxy++];
	if (strcmp(scheme, "http") == 0) {
		proxy->proto = PROTO_HTTP;
	} else if (strcmp(scheme, "socks4a") == 0) {
		proxy->proto = PROTO_SOCKS4A;
	} else if (strcmp(scheme, "socks5") == 0) {
		proxy->proto = PROTO_SOCKS5;
	} else {
		return false;
	}
	return parse_hostport(&proxy->addr, hostport, strlen(hostport));
}

void dialreq_free(struct dialreq *req)
{
	free(req);
}

bool dialaddr_parse(
	struct dialaddr *restrict addr, const char *restrict s,
	const size_t len)
{
	return parse_hostport(addr, s, len);
}

/* ---- resolver stub (required by api.c's api_stats) ---- */

const struct resolver_stats *resolver_stats(const struct resolver *restrict r)
{
	G.resolver_stats_calls++;
	G.stats_resolver = r;
	return &G.resolver_stats;
}

/* ---- server stub (required by api.c's api_stats) ---- */

void server_stats(
	const struct server *restrict s, struct server_stats *restrict out)
{
	G.server_stats_calls++;
	G.stats_server = s;
	*out = G.stats;
}

/* ---- api_client stub (required by api.c's api_invoke) ---- */

void api_client_invoke(
	struct ev_loop *restrict loop, struct dialreq *restrict req,
	const void *restrict payload, const size_t len,
	const struct api_client_opts *restrict opts)
{
	G.invoke_loop = loop;
	G.invoke_stats = opts->stats;
	G.invoke_called = true;
	G.req = req;
	G.payload_len =
		len < sizeof(G.payload) - 1 ? len : sizeof(G.payload) - 1;
	memcpy(G.payload, payload, G.payload_len);
	G.payload[G.payload_len] = '\0';
	G.conf = opts->conf;
	G.resolver = opts->resolver;
}

/* Deferred VM finalizers retain allocator userdata, so ruleset fixtures below
 * use static storage and reset it on every invocation. */

/* ---- Lua helpers ---- */

static unsigned loop_destroy_count;

static void destroy_loop(void *data)
{
	loop_destroy_count++;
	ev_loop_destroy(data);
}

static struct ev_loop *new_loop(struct testing_ctx *_t_)
{
	struct ev_loop *loop = ev_loop_new(0);
	T_CHECK(loop != NULL);
	T_CLEANUP(destroy_loop, loop);
	return loop;
}

static unsigned lua_close_count;

static void close_lua(void *data)
{
	lua_close(data);
	lua_close_count++;
	reset_globals();
}

static lua_State *new_lua(struct testing_ctx *_t_)
{
	lua_State *restrict L = luaL_newstate();
	if (L == NULL) {
		return NULL;
	}
	T_CLEANUP(close_lua, L);
	luaL_openlibs(L);
	(void)luaopen_neosocksd(L);
	lua_setglobal(L, "neosocksd");
	return L;
}

static lua_State *new_ruleset_lua(
	struct testing_ctx *_t_, struct ruleset *restrict r,
	struct config *restrict conf, struct ev_loop *loop)
{
	lua_State *restrict L = luaL_newstate();
	lua_Alloc alloc;

	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);
	alloc = lua_getallocf(L, NULL);
	lua_setallocf(L, alloc, r);
	luaL_openlibs(L);
	lua_newtable(L);
	lua_rawseti(L, LUA_REGISTRYINDEX, RIDX_AWAIT_CONTEXT);
	aux_newweaktable(L, "k");
	lua_rawseti(L, LUA_REGISTRYINDEX, RIDX_IDLE_THREAD);
	aux_newweaktable(L, "v");
	lua_rawseti(L, LUA_REGISTRYINDEX, RIDX_THREAD_CONTEXT);
	r->loop = loop;
	r->conf = conf;
	r->resolver = (struct resolver *)0x1234;
	r->server = NULL;
	r->basereq = NULL;
	r->L = L;
	r->vmstats = (struct ruleset_vmstats){
		.num_object = 33,
		.byt_allocated = 4096,
	};
	ev_timer_init(&r->w_ticker, dummy_timer_cb, 1.0, 1.0);
	ev_idle_init(&r->w_idle, dummy_idle_cb);
	(void)luaopen_neosocksd(L);
	lua_setglobal(L, "neosocksd");
	return L;
}

static bool run_chunk(lua_State *restrict L, const char *restrict chunk)
{
	if (luaL_loadstring(L, chunk) != LUA_OK) {
		return false;
	}
	return lua_pcall(L, 0, LUA_MULTRET, 0) == LUA_OK;
}

/* ---- tests ---- */

/* -------------------------------------------------------------------------
 * fuzz - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * regression - neosocksd Lua API binding cases.
 * ---------------------------------------------------------------------- */

T_DECLARE_CASE(api_module_opens)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	lua_getglobal(L, "neosocksd");
	T_EXPECT(lua_istable(L, -1));

	const char *const fns[] = {
		"async",	 "config",     "invoke",    "now",
		"parse_ipv4",	 "parse_ipv6", "resolve",   "setinterval",
		"splithostport", "stats",      "traceback",
	};
	for (size_t i = 0; i < ARRAY_SIZE(fns); i++) {
		lua_getfield(L, -1, fns[i]);
		T_EXPECT(lua_isfunction(L, -1));
		lua_pop(L, 1);
	}
}

/*
 * api.c links the real sa_resolve, so a numeric address resolves locally
 * through getaddrinfo with no network and is deterministic. Every other
 * neosocksd.* function has a case here; resolve was covered only by the
 * daemon-level tests/test_rpc.lua, leaving a hole in api.c's white-box
 * coverage.
 */
T_DECLARE_CASE(api_resolve_valid)
{
	static struct config conf;
	conf = (struct config){
		.resolve_pf = PF_UNSPEC,
	};
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	struct ev_loop *const loop = new_loop(_t_);
	/* api_resolve reads r->conf->resolve_pf, so it needs a live ruleset */
	lua_State *restrict L = new_ruleset_lua(_t_, &r, &conf, loop);
	T_CHECK(L != NULL);

	T_EXPECT(run_chunk(L, "return neosocksd.resolve('127.0.0.1')"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT_STREQ(lua_tostring(L, 1), "127.0.0.1");
}

T_DECLARE_CASE(api_resolve_uses_configured_family)
{
	static struct config conf;
	conf = (struct config){ 0 };
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	struct ev_loop *const loop = new_loop(_t_);
	lua_State *restrict L = new_ruleset_lua(_t_, &r, &conf, loop);
	const struct {
		int family;
		const char *accepted;
		const char *rejected;
		const char *address;
	} cases[] = {
		{ PF_INET, "return neosocksd.resolve('127.0.0.1')",
		  "return neosocksd.resolve('::1')", "127.0.0.1" },
		{ PF_INET6, "return neosocksd.resolve('::1')",
		  "return neosocksd.resolve('127.0.0.1')", "::1" },
	};

	/* Numeric hosts exercise the real resolver without external DNS. */
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		conf.resolve_pf = cases[i].family;
		T_CHECK(run_chunk(L, cases[i].accepted));
		T_EXPECT_EQ(lua_gettop(L), 1);
		T_EXPECT_STREQ(lua_tostring(L, 1), cases[i].address);
		lua_settop(L, 0);
		T_CHECK(run_chunk(L, cases[i].rejected));
		T_EXPECT_EQ(lua_gettop(L), 0);
	}
}

T_DECLARE_CASE(api_resolve_invalid)
{
	static struct config conf;
	conf = (struct config){
		.resolve_pf = PF_UNSPEC,
	};
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	struct ev_loop *const loop = new_loop(_t_);
	lua_State *restrict L = new_ruleset_lua(_t_, &r, &conf, loop);
	T_CHECK(L != NULL);

	/* sa_resolve fails -> the failure branch returns zero values */
	T_EXPECT(
		run_chunk(L, "return neosocksd.resolve('!!not a hostname!!')"));
	T_EXPECT_EQ(lua_gettop(L), 0);
}

T_DECLARE_CASE(api_resolve_rejects_embedded_nul)
{
	static struct config conf;
	conf = (struct config){
		.resolve_pf = PF_UNSPEC,
	};
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	struct ev_loop *const loop = new_loop(_t_);
	lua_State *restrict L = new_ruleset_lua(_t_, &r, &conf, loop);
	T_CHECK(L != NULL);

	const int rc_load = luaL_loadstring(
		L, "local ok, err = pcall(neosocksd.resolve, "
		   "'127.0.0.1'..string.char(0)..'.attacker') "
		   "return ok, err");
	T_EXPECT_EQ(rc_load, LUA_OK);
	const int rc_call = lua_pcall(L, 0, LUA_MULTRET, 0);
	T_EXPECT_EQ(rc_call, LUA_OK);
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_toboolean(L, 1) == 0);
	const char *const err = lua_tostring(L, 2);
	T_CHECK(err != NULL);
	T_EXPECT(strstr(err, "NUL") != NULL);
}

T_DECLARE_CASE(api_parse_ipv4_valid)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	T_EXPECT(run_chunk(L, "return neosocksd.parse_ipv4('127.0.0.1')"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT_EQ(lua_tointeger(L, 1), (lua_Integer)0x7f000001);
}

T_DECLARE_CASE(api_parse_ipv4_invalid)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	/* Each of these should return zero values */
	T_EXPECT(run_chunk(
		L, "local a = neosocksd.parse_ipv4('999.0.0.1') "
		   "local b = neosocksd.parse_ipv4('abc') "
		   "local c = neosocksd.parse_ipv4(nil) "
		   "return a, b, c"));
	T_EXPECT_EQ(lua_gettop(L), 3);
	T_EXPECT(lua_isnil(L, 1));
	T_EXPECT(lua_isnil(L, 2));
	T_EXPECT(lua_isnil(L, 3));
}

T_DECLARE_CASE(api_parse_ipv4_rejects_embedded_nul)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	const int rc_load = luaL_loadstring(
		L, "local ok, err = pcall(neosocksd.parse_ipv4, "
		   "'127.0.0.1'..string.char(0)..'.attacker') "
		   "return ok, err");
	T_EXPECT_EQ(rc_load, LUA_OK);
	const int rc_call = lua_pcall(L, 0, LUA_MULTRET, 0);
	T_EXPECT_EQ(rc_call, LUA_OK);
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_toboolean(L, 1) == 0);
	const char *const err = lua_tostring(L, 2);
	T_CHECK(err != NULL);
	T_EXPECT(strstr(err, "NUL") != NULL);
}

T_DECLARE_CASE(api_parse_ipv6_valid)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	/* "::1" -> all-zeros high half, 1 in low half */
	T_EXPECT(run_chunk(L, "return neosocksd.parse_ipv6('::1')"));
#if LUA_32BITS
	T_EXPECT_EQ(lua_gettop(L), 4);
	T_EXPECT_EQ(lua_tointeger(L, 1), (lua_Integer)0);
	T_EXPECT_EQ(lua_tointeger(L, 2), (lua_Integer)0);
	T_EXPECT_EQ(lua_tointeger(L, 3), (lua_Integer)0);
	T_EXPECT_EQ(lua_tointeger(L, 4), (lua_Integer)1);
#else /* LUA_32BITS */
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT_EQ(lua_tointeger(L, 1), (lua_Integer)0);
	T_EXPECT_EQ(lua_tointeger(L, 2), (lua_Integer)1);
#endif /* LUA_32BITS */
}

T_DECLARE_CASE(api_parse_ipv6_invalid)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	T_EXPECT(run_chunk(
		L, "local a = neosocksd.parse_ipv6('::g') "
		   "local b = neosocksd.parse_ipv6(nil) "
		   "return a, b"));
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_isnil(L, 1));
	T_EXPECT(lua_isnil(L, 2));
}

T_DECLARE_CASE(api_parse_ipv6_rejects_embedded_nul)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	const int rc_load = luaL_loadstring(
		L, "local ok, err = pcall(neosocksd.parse_ipv6, "
		   "'::1'..string.char(0)..'.attacker') "
		   "return ok, err");
	T_EXPECT_EQ(rc_load, LUA_OK);
	const int rc_call = lua_pcall(L, 0, LUA_MULTRET, 0);
	T_EXPECT_EQ(rc_call, LUA_OK);
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_toboolean(L, 1) == 0);
	const char *const err = lua_tostring(L, 2);
	T_CHECK(err != NULL);
	T_EXPECT(strstr(err, "NUL") != NULL);
}

T_DECLARE_CASE(api_splithostport_simple)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	T_EXPECT(run_chunk(
		L, "return neosocksd.splithostport('example.com:80')"));
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT_STREQ(lua_tostring(L, 1), "example.com");
	T_EXPECT_STREQ(lua_tostring(L, 2), "80");
}

T_DECLARE_CASE(api_splithostport_ipv6)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	T_EXPECT(run_chunk(L, "return neosocksd.splithostport('[::1]:443')"));
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT_STREQ(lua_tostring(L, 1), "::1");
	T_EXPECT_STREQ(lua_tostring(L, 2), "443");
}

T_DECLARE_CASE(api_splithostport_invalid)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	/* Missing port – must raise a Lua error caught by pcall */
	const int rc_load = luaL_loadstring(
		L, "local ok, err = pcall(neosocksd.splithostport, 'noport') "
		   "return ok, err");
	T_EXPECT_EQ(rc_load, LUA_OK);
	const int rc_call = lua_pcall(L, 0, LUA_MULTRET, 0);
	T_EXPECT_EQ(rc_call, LUA_OK);
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_toboolean(L, 1) == 0);
	T_EXPECT(lua_type(L, 2) == LUA_TSTRING);
}

T_DECLARE_CASE(api_splithostport_rejects_embedded_nul)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	const int rc_load = luaL_loadstring(
		L, "local ok, err = pcall(neosocksd.splithostport, "
		   "'example.com:80'..string.char(0)..'junk') "
		   "return ok, err");
	T_EXPECT_EQ(rc_load, LUA_OK);
	const int rc_call = lua_pcall(L, 0, LUA_MULTRET, 0);
	T_EXPECT_EQ(rc_call, LUA_OK);
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_toboolean(L, 1) == 0);
	const char *const err = lua_tostring(L, 2);
	T_CHECK(err != NULL);
	T_EXPECT(strstr(err, "NUL") != NULL);
}

/*
 * On the request path the address handed to neosocksd.splithostport() is the
 * one the peer wrote -- a SOCKS5 DOMAINNAME is an arbitrary byte string (RFC
 * 1928, 5) with the port appended. The daemon renders an uncaught ruleset error
 * into one log line, so splicing that address into the raised message let a
 * newline in it end the line and leave the rest to the peer (CWE-117).
 */
T_DECLARE_CASE(api_splithostport_invalid_message_omits_the_address)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	const int rc_load = luaL_loadstring(
		L, "local ok, err = pcall(neosocksd.splithostport, "
		   "'a:b\\nE forged\\r\\1:80') "
		   "return ok, err");
	T_EXPECT_EQ(rc_load, LUA_OK);
	const int rc_call = lua_pcall(L, 0, LUA_MULTRET, 0);
	T_EXPECT_EQ(rc_call, LUA_OK);
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_toboolean(L, 1) == 0);
	const char *restrict err = lua_tostring(L, 2);
	T_CHECK(err != NULL);
	T_EXPECT(strstr(err, "invalid address") != NULL);
	T_EXPECT(strstr(err, "forged") == NULL);
	T_EXPECT(strchr(err, '\n') == NULL);
	T_EXPECT(strchr(err, '\r') == NULL);
}

T_DECLARE_CASE(api_splithostport_too_long)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	/* An address longer than FQDN_MAX_LENGTH + ":65535" must raise. */
	const int rc_load = luaL_loadstring(
		L, "local s = string.rep('a', 512)..':80' "
		   "local ok, err = pcall(neosocksd.splithostport, s) "
		   "return ok, err");
	T_EXPECT_EQ(rc_load, LUA_OK);
	const int rc_call = lua_pcall(L, 0, LUA_MULTRET, 0);
	T_EXPECT_EQ(rc_call, LUA_OK);
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_toboolean(L, 1) == 0);
	T_EXPECT(lua_type(L, 2) == LUA_TSTRING);
	/* The exact count, not just "too long": this branch fires precisely
	 * when len is large, so the reported value must not be narrowed. The
	 * message also proves lua_pushfstring accepted the specifier -- it
	 * implements its own limited formatter and raises "invalid option" on
	 * printf-isms like %zu. */
	T_EXPECT_STREQ(lua_tostring(L, 2), "address too long: 515 bytes");
}

T_DECLARE_CASE(api_traceback_string)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	T_EXPECT(run_chunk(L, "return neosocksd.traceback('boom')"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	const char *restrict s = lua_tostring(L, -1);
	T_CHECK(s != NULL);
	T_EXPECT(strstr(s, "boom") != NULL);
}

T_DECLARE_CASE(api_config_reflects_ruleset_conf)
{
	static struct config conf;
	conf = (struct config){
		.listen = "127.0.0.1:1080",
		.forward = "127.0.0.1:8080",
		.ruleset = "rules.lua",
		.user_name = "proxy-user",
		.daemonize = true,
		.timeout = 12.5,
		.traceback = true,
		.memlimit = 64,
		.auth_required = true,
		.tcp_nodelay = true,
		.tcp_keepalive = true,
#if WITH_THREADS
		.workers = 3,
#endif
	};
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	struct ev_loop *const loop = new_loop(_t_);
	lua_State *restrict L = new_ruleset_lua(_t_, &r, &conf, loop);

	reset_globals();
	T_EXPECT(run_chunk(
		L,
		"local c = neosocksd.config() "
		"return c.listen, c.forward, c.timeout, c.traceback, c.memlimit, c.auth_required"));
	T_EXPECT_STREQ(lua_tostring(L, 1), "127.0.0.1:1080");
	T_EXPECT_STREQ(lua_tostring(L, 2), "127.0.0.1:8080");
	T_EXPECT_EQ(lua_tonumber(L, 3), 12.5);
	T_EXPECT(lua_toboolean(L, 4) != 0);
	T_EXPECT_EQ(lua_tointeger(L, 5), 64);
	T_EXPECT(lua_toboolean(L, 6) != 0);

	lua_settop(L, 0);
	T_EXPECT(run_chunk(
		L,
		"local c=neosocksd.config() return c.ruleset, c.user_name, c.daemonize"));
	T_EXPECT_STREQ(lua_tostring(L, 1), "rules.lua");
	T_EXPECT_STREQ(lua_tostring(L, 2), "proxy-user");
	T_EXPECT(lua_toboolean(L, 3) != 0);

#if WITH_THREADS
	/* The worker count is reflected like every other config field */
	T_EXPECT(run_chunk(L, "return neosocksd.config().workers"));
	T_EXPECT_EQ(lua_tointeger(L, -1), 3);
#endif
}

#if WITH_TCP_KEEPALIVE_PARAMS
/*
 * The keepalive timing is settable from a Lua config, so the ruleset must be
 * able to read it back like every other tunable.
 */
T_DECLARE_CASE(api_config_exports_tcp_keepalive_params)
{
	static struct config conf;
	conf = (struct config){
		.listen = "127.0.0.1:1080",
		.timeout = 1.0,
		.tcp_nodelay = true,
		.tcp_keepalive = true,
		.tcp_keepidle = 300,
		.tcp_keepintvl = 15,
		.tcp_keepcnt = 5,
	};
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	struct ev_loop *const loop = new_loop(_t_);
	lua_State *restrict L = new_ruleset_lua(_t_, &r, &conf, loop);

	reset_globals();
	T_EXPECT(run_chunk(
		L, "local c = neosocksd.config() "
		   "return c.tcp_keepidle, c.tcp_keepintvl, c.tcp_keepcnt"));
	T_EXPECT_EQ(lua_tointeger(L, 1), 300);
	T_EXPECT_EQ(lua_tointeger(L, 2), 15);
	T_EXPECT_EQ(lua_tointeger(L, 3), 5);
	lua_settop(L, 0);

	/* The system default reads back as 0, not as an absent field */
	conf.tcp_keepidle = 0;
	conf.tcp_keepintvl = 0;
	conf.tcp_keepcnt = 0;
	T_EXPECT(run_chunk(
		L,
		"local c = neosocksd.config() "
		"return c.tcp_keepidle == 0, c.tcp_keepintvl == 0, c.tcp_keepcnt == 0"));
	T_EXPECT(lua_toboolean(L, 1) != 0);
	T_EXPECT(lua_toboolean(L, 2) != 0);
	T_EXPECT(lua_toboolean(L, 3) != 0);
}
#endif /* WITH_TCP_KEEPALIVE_PARAMS */

/*
 * neosocksd.now() hands back the event loop timestamp as a float. The subtype
 * is observable in Lua 5.3+ (math.type, integer division, "%d" formatting), so
 * the linter stub in neosocksd.lua must declare a float too.
 */
T_DECLARE_CASE(api_now_is_float)
{
	static struct config conf;
	conf = (struct config){
		.listen = "127.0.0.1:1080",
		.timeout = 1.0,
	};
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	struct ev_loop *const loop = new_loop(_t_);
	lua_State *restrict L = new_ruleset_lua(_t_, &r, &conf, loop);

	reset_globals();
	ev_now_update(loop);

	T_EXPECT(run_chunk(L, "return neosocksd.now()"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_type(L, 1) == LUA_TNUMBER);
	T_EXPECT(!lua_isinteger(L, 1));
	T_EXPECT(lua_tonumber(L, 1) > 0.0);
	lua_settop(L, 0);

	T_EXPECT(run_chunk(L, "return math.type(neosocksd.now())"));
	T_EXPECT_STREQ(lua_tostring(L, 1), "float");
}

T_DECLARE_CASE(api_stats_now_and_setinterval_use_ruleset_state)
{
	const lua_Integer byt_up = LUA_MAXINTEGER / 2 - 11;
	const lua_Integer byt_down = LUA_MAXINTEGER - 22;
	static struct config conf;
	conf = (struct config){
		.listen = "127.0.0.1:1080",
		.timeout = 1.0,
		.tcp_nodelay = true,
		.tcp_keepalive = true,
	};
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	struct server server = {
		.resolver = (struct resolver *)0x5678,
	};
	struct ev_loop *const loop = new_loop(_t_);
	lua_State *restrict L = new_ruleset_lua(_t_, &r, &conf, loop);

	reset_globals();
	r.server = &server;
	G.stats = (struct server_stats){
		.num_sessions = 3,
		.byt_up = (uint_least64_t)byt_up,
		.byt_down = (uint_least64_t)byt_down,
		.started = 1,
	};
	ev_now_update(loop);

	T_EXPECT(run_chunk(
		L,
		"local s = neosocksd.stats() "
		"return s.num_sessions, s.num_dns_query, s.num_dns_success, s.bytes_allocated, s.num_object, neosocksd.now(), s.uptime, s.byt_up, s.byt_down"));
	T_EXPECT_EQ(G.server_stats_calls, 1);
	T_EXPECT(G.stats_server == &server);
	T_EXPECT_EQ(G.resolver_stats_calls, 1);
	T_EXPECT(G.stats_resolver == server.resolver);
	T_EXPECT_EQ(lua_tointeger(L, 1), 3);
	T_EXPECT_EQ(lua_tointeger(L, 2), 7);
	T_EXPECT_EQ(lua_tointeger(L, 3), 5);
	T_EXPECT_EQ(lua_tointeger(L, 4), 4096);
	T_EXPECT_EQ(lua_tointeger(L, 5), 33);
	T_EXPECT(lua_tonumber(L, 6) > 0.0);
	/* Server started (started > 0): uptime is a real elapsed duration */
	T_EXPECT(lua_tonumber(L, 7) > 0.0);
	T_EXPECT(lua_isinteger(L, 8));
	T_EXPECT_EQ(lua_tointeger(L, 8), byt_up);
	T_EXPECT(lua_isinteger(L, 9));
	T_EXPECT_EQ(lua_tointeger(L, 9), byt_down);
	lua_settop(L, 0);

	/* An attached server can have no DNS resolver even when the ruleset does. */
	reset_globals();
	server.resolver = NULL;
	G.stats.num_sessions = 4;
	T_EXPECT(run_chunk(
		L,
		"local s = neosocksd.stats() "
		"return s.num_sessions, s.num_dns_query, s.num_dns_success"));
	T_EXPECT_EQ(G.server_stats_calls, 1);
	T_EXPECT(G.stats_server == &server);
	T_EXPECT_EQ(G.resolver_stats_calls, 0);
	T_EXPECT_EQ(lua_tointeger(L, 1), 4);
	T_EXPECT_EQ(lua_tointeger(L, 2), 0);
	T_EXPECT_EQ(lua_tointeger(L, 3), 0);
	lua_settop(L, 0);
	reset_globals();

	/* No server attached: uptime falls back to 0 instead of a raw
	 * monotonic clock reading */
	r.server = NULL;
	T_EXPECT(run_chunk(
		L,
		"local s = neosocksd.stats() return s.uptime, s.byt_up, s.byt_down, s.num_dns_query, s.num_dns_success"));
	T_EXPECT_EQ(G.server_stats_calls, 0);
	T_EXPECT_EQ(G.resolver_stats_calls, 0);
	T_EXPECT(lua_tonumber(L, 1) == 0.0);
	T_EXPECT(lua_isinteger(L, 2));
	T_EXPECT_EQ(lua_tointeger(L, 2), 0);
	T_EXPECT(lua_isinteger(L, 3));
	T_EXPECT_EQ(lua_tointeger(L, 3), 0);
	T_EXPECT_EQ(lua_tointeger(L, 4), 0);
	T_EXPECT_EQ(lua_tointeger(L, 5), 0);
	lua_settop(L, 0);
	r.server = &server;

	T_EXPECT(run_chunk(L, "return neosocksd.setinterval(-1)"));
	T_EXPECT(ev_is_active(&r.w_idle));
	T_EXPECT_EQ(r.w_ticker.repeat, 0.0);
	T_EXPECT(run_chunk(L, "return neosocksd.setinterval(0.25)"));
	T_EXPECT(ev_is_active(&r.w_ticker));
	T_EXPECT_EQ(r.w_ticker.repeat, 0.25);

	/* The disable branch (!isnormal: 0/NaN/inf) must stop both watchers and
	 * start neither -- reached here from an active w_ticker */
	T_EXPECT(run_chunk(L, "return neosocksd.setinterval(0)"));
	T_EXPECT(!ev_is_active(&r.w_ticker));
	T_EXPECT(!ev_is_active(&r.w_idle));
	/* And from an active w_idle, via a NaN interval */
	T_EXPECT(run_chunk(L, "return neosocksd.setinterval(-1)"));
	T_EXPECT(ev_is_active(&r.w_idle));
	T_EXPECT(run_chunk(L, "return neosocksd.setinterval(0/0)"));
	T_EXPECT(!ev_is_active(&r.w_ticker));
	T_EXPECT(!ev_is_active(&r.w_idle));
}

T_DECLARE_CASE(api_invoke_and_async_real_paths)
{
	static struct config conf;
	conf = (struct config){
		.listen = "127.0.0.1:1080",
		.timeout = 1.0,
		.tcp_nodelay = true,
		.tcp_keepalive = true,
	};
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	struct ev_loop *const loop = new_loop(_t_);
	lua_State *restrict L = new_ruleset_lua(_t_, &r, &conf, loop);

	reset_globals();
	T_EXPECT(run_chunk(
		L,
		"neosocksd.invoke('return 1', '127.0.0.1:80') "
		"local co, err = neosocksd.async(function(ok, value) _G.async_ok = ok; _G.async_value = value end, function() return 7 end) "
		"return co ~= nil, type(co) == 'thread', err == nil, _G.async_ok, _G.async_value"));
	T_EXPECT(G.invoke_called);
	T_CHECK(G.req != NULL);
	T_EXPECT_STREQ(G.payload, "return 1");
	T_EXPECT_EQ(G.req->addr.type, ATYP_INET);
	T_EXPECT_EQ(G.req->addr.port, UINT16_C(80));
	T_EXPECT(G.invoke_loop == loop);
	T_EXPECT(G.invoke_stats == NULL);
	T_EXPECT_EQ(G.conf, &conf);
	T_EXPECT_EQ(G.resolver, r.resolver);
	T_EXPECT(lua_toboolean(L, 1) != 0);
	/* async() must return the coroutine itself, not the leftover finish fn */
	T_EXPECT(lua_toboolean(L, 2) != 0);
	T_EXPECT(lua_toboolean(L, 3) != 0);
	T_EXPECT(lua_toboolean(L, 4) != 0);
	T_EXPECT_EQ(lua_tointeger(L, 5), 7);
	lua_settop(L, 0);

	static struct server server;
	r.server = &server;
	reset_globals();
	T_EXPECT(run_chunk(L, "neosocksd.invoke('return 2', '127.0.0.1:81')"));
	T_EXPECT(G.invoke_called);
	T_EXPECT(G.invoke_loop == loop);
	T_EXPECT(G.invoke_stats == &server.stats);
	T_EXPECT(G.conf == &conf);
	T_EXPECT(G.resolver == r.resolver);
	r.server = NULL;

	/* invoke with an unparseable target raises ERR_INVALID_ADDR */
	T_EXPECT(run_chunk(
		L, "local ok, err = pcall(neosocksd.invoke, 'return 1', "
		   "'this is not an address') "
		   "return ok, type(err)"));
	T_EXPECT(lua_toboolean(L, 1) == 0);
	T_EXPECT_STREQ(lua_tostring(L, 2), "string");
	lua_settop(L, 0);

	/* invoke with a nil target also raises ERR_INVALID_ADDR */
	T_EXPECT(run_chunk(
		L, "local ok = pcall(neosocksd.invoke, 'return 1', nil) "
		   "return ok"));
	T_EXPECT(lua_toboolean(L, 1) == 0);
	lua_settop(L, 0);

	/* invoke with no address argument at all raises ERR_INVALID_ADDR
	 * instead of aborting via ASSERT(n > 0) in aux_todialreq */
	T_EXPECT(run_chunk(
		L, "local ok = pcall(neosocksd.invoke, 'return 1') "
		   "return ok"));
	T_EXPECT(lua_toboolean(L, 1) == 0);
	lua_settop(L, 0);

	reset_globals();
}

T_DECLARE_SUBCASE(
	check_async_finish_error, const bool traceback, const bool worker_fails)
{
	static struct config conf;
	conf = (struct config){ .traceback = traceback };
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	struct ev_loop *loop = new_loop(_t_);
	lua_State *L = new_ruleset_lua(_t_, &r, &conf, loop);
	lua_pushboolean(L, worker_fails);
	lua_setglobal(L, "worker_fails");
	T_CHECK(run_chunk(
		L,
		"worker_calls, finish_calls = 0, 0 "
		"finish_error = setmetatable({}, {__tostring = function() return 'finish failure' end}) "
		"local co, err = neosocksd.async("
		"  function(ok, value) "
		"    finish_calls = finish_calls + 1; finish_ok, finish_value = ok, value "
		"    error(finish_error, 0) "
		"  end, "
		"  function() "
		"    worker_calls = worker_calls + 1 "
		"    if worker_fails then error('worker failure', 0) end "
		"    return 7 "
		"  end) "
		"failed_co = co "
		"return co, err, worker_calls, finish_calls, finish_ok, finish_value"));
	T_EXPECT(lua_isthread(L, 1));
	T_EXPECT(lua_isnil(L, 2));
	T_EXPECT_EQ(lua_tointeger(L, 3), 1);
	T_EXPECT_EQ(lua_tointeger(L, 4), 1);
	T_EXPECT_EQ(lua_toboolean(L, 5) != 0, !worker_fails);
	if (worker_fails) {
		const char *err = lua_tostring(L, 6);
		T_CHECK(err != NULL);
		T_EXPECT(strstr(err, "worker failure") != NULL);
	} else {
		T_EXPECT_EQ(lua_tointeger(L, 6), 7);
	}
	T_CHECK(lua_isthread(L, 1));
	T_EXPECT_EQ(lua_status(lua_tothread(L, 1)), LUA_YIELD);
	T_EXPECT_EQ(r.vmstats.num_thread_active, (size_t)0);
	lua_rawgeti(L, LUA_REGISTRYINDEX, RIDX_LASTERROR);
	if (traceback) {
		const char *err = lua_tostring(L, -1);
		T_CHECK(err != NULL);
		T_EXPECT(strstr(err, "finish failure") != NULL);
		T_EXPECT(strstr(err, "stack traceback:") != NULL);
		T_EXPECT(strstr(err, "worker failure") == NULL);
	} else {
		lua_getglobal(L, "finish_error");
		T_EXPECT(lua_rawequal(L, -1, -2));
	}
	lua_settop(L, 0);
	T_CHECK(run_chunk(
		L,
		"local co, err = neosocksd.async("
		"  function(ok, value) "
		"    finish_calls = finish_calls + 1; finish_ok, finish_value = ok, value "
		"  end, "
		"  function() worker_calls = worker_calls + 1; return 11 end) "
		"return co == failed_co, err, worker_calls, finish_calls, finish_ok, finish_value"));
	T_EXPECT(lua_toboolean(L, 1));
	T_EXPECT(lua_isnil(L, 2));
	T_EXPECT_EQ(lua_tointeger(L, 3), 2);
	T_EXPECT_EQ(lua_tointeger(L, 4), 2);
	T_EXPECT(lua_toboolean(L, 5));
	T_EXPECT_EQ(lua_tointeger(L, 6), 11);
	T_EXPECT_EQ(r.vmstats.num_thread_active, (size_t)0);
	T_EXPECT_EQ(r.vmstats.num_thread_peak, (size_t)1);
	lua_settop(L, 0);
	lua_pushnil(L);
	lua_setglobal(L, "failed_co");
	lua_gc(L, LUA_GCCOLLECT, 0);
	lua_gc(L, LUA_GCCOLLECT, 0);
	T_EXPECT_EQ(r.vmstats.num_thread_active, (size_t)0);
}

T_DECLARE_CASE(api_async_finish_errors_preserve_error_and_reuse_thread)
{
	T_CALL_SUBCASE(check_async_finish_error, false, false);
	T_CALL_SUBCASE(check_async_finish_error, false, true);
	T_CALL_SUBCASE(check_async_finish_error, true, false);
	T_CALL_SUBCASE(check_async_finish_error, true, true);
}

#if LUA_VERSION_NUM >= 504
T_DECLARE_CASE(api_async_replaces_caller_closed_idle_threads)
{
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	static struct config conf;
	conf = (struct config){ 0 };
	struct ev_loop *const loop = new_loop(_t_);
	T_CHECK(loop != NULL);
	lua_State *const L = new_ruleset_lua(_t_, &r, &conf, loop);
	const bool ok = run_chunk(
		L,
		"local held, called, finished = {}, 0, 0 "
		"for i = 1, 3 do "
		"  local old = neosocksd.async(function() end, function() end) "
		"  assert(type(old) == 'thread') "
		"  assert(coroutine.close(old)) "
		"  held[i] = old "
		"  local co, err = neosocksd.async("
		"    function(ok, value) assert(ok and value == i); finished = finished + 1 end,"
		"    function() called = called + 1; return i end) "
		"  assert(type(co) == 'thread' and co ~= old and err == nil) "
		"  assert(coroutine.status(co) == 'suspended') "
		"end "
		"return called == 3 and finished == 3");
	const bool completed = ok && lua_toboolean(L, 1);
	if (!ok) {
		T_LOGF("async: %s", lua_tostring(L, -1));
	}
	const size_t active = r.vmstats.num_thread_active;
	lua_settop(L, 0);
	lua_gc(L, LUA_GCCOLLECT, 0);
	lua_gc(L, LUA_GCCOLLECT, 0);
	const size_t collected_active = r.vmstats.num_thread_active;
	const size_t peak = r.vmstats.num_thread_peak;

	T_EXPECT(completed);
	T_EXPECT_EQ(active, (size_t)0);
	T_EXPECT_EQ(collected_active, (size_t)0);
	T_EXPECT_EQ(peak, (size_t)1);
}
#endif /* LUA_VERSION_NUM >= 504 */

/* Plain yield has no await context to own the coroutine. Its guard must
 * balance orphan collection while retaining genuinely reachable routines. */
T_DECLARE_CASE(api_async_orphan_collection_balances_thread_count)
{
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	static struct config conf;
	conf = (struct config){ 0 };
	struct ev_loop *const loop = new_loop(_t_);
	T_CHECK(loop != NULL);
	lua_State *const L = new_ruleset_lua(_t_, &r, &conf, loop);
	for (int i = 0; i < 3; i++) {
		/* Collect an idle thread first: the finalizable guard can
		 * transiently resurrect it after its weak lookup was cleared. */
		T_CHECK(run_chunk(
			L, "neosocksd.async(function() end, function() end)"));
		lua_settop(L, 0);
		lua_gc(L, LUA_GCCOLLECT, 0);
		T_EXPECT_EQ(r.vmstats.num_thread_active, (size_t)0);
		T_CHECK(run_chunk(
			L,
			"neosocksd.async(function() end, function() coroutine.yield() end)"));
		T_EXPECT_EQ(r.vmstats.num_thread_active, (size_t)1);
		lua_settop(L, 0);
		lua_gc(L, LUA_GCCOLLECT, 0);
		T_EXPECT_EQ(r.vmstats.num_thread_active, (size_t)0);
		T_EXPECT_EQ(r.vmstats.num_thread_peak, (size_t)1);
	}
	T_CHECK(run_chunk(
		L,
		"held = neosocksd.async(function() end, function() coroutine.yield() end)"));
	lua_settop(L, 0);
	lua_gc(L, LUA_GCCOLLECT, 0);
	T_EXPECT_EQ(r.vmstats.num_thread_active, (size_t)1);
	lua_pushnil(L);
	lua_setglobal(L, "held");
	lua_gc(L, LUA_GCCOLLECT, 0);
	T_EXPECT_EQ(r.vmstats.num_thread_active, (size_t)0);
}

/* #190: when the async coroutine dies catastrophically (here forced by
 * corrupting RIDX_IDLE_THREAD so aux_async's re-caching raises), neosocksd.async
 * returns (nil, err) with err a string, rather than raising. */
T_DECLARE_CASE(api_async_catastrophic_returns_nil_and_error)
{
	static struct config conf;
	conf = (struct config){ .timeout = 1.0 };
	static struct ruleset r;
	r = (struct ruleset){ 0 };
	struct ev_loop *const loop = new_loop(_t_);
	lua_State *restrict L = new_ruleset_lua(_t_, &r, &conf, loop);

	/* Expose the idle-thread registry index so the finish callback can
	 * corrupt it after aux_getthread has already read it but before
	 * thread_call_k re-caches the thread -- forcing the re-cache to raise,
	 * which is aux_async's catastrophic status. Corrupting it upfront would
	 * instead raise inside aux_getthread. */
	lua_pushinteger(L, RIDX_IDLE_THREAD);
	lua_setglobal(L, "_IDLE_IDX");

	reset_globals();
	T_EXPECT(run_chunk(
		L, "local co, err = neosocksd.async("
		   "  function() debug.getregistry()[_IDLE_IDX] = false end,"
		   "  function() return 7 end) "
		   "return co == nil, type(err)"));
	T_EXPECT(lua_toboolean(L, 1) != 0); /* co == nil */
	T_EXPECT_STREQ(lua_tostring(L, 2), "string"); /* err is a string */
	lua_settop(L, 0);
}

/* -------------------------------------------------------------------------
 * bench - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * main - test runner.
 * ---------------------------------------------------------------------- */

static struct ruleset failure_ruleset;
static struct config failure_conf;

T_DECLARE_CASE(api_fixture_intentional_failure)
{
	failure_ruleset = (struct ruleset){ 0 };
	failure_conf = (struct config){ 0 };
	struct ev_loop *loop = new_loop(_t_);
	lua_State *L =
		new_ruleset_lua(_t_, &failure_ruleset, &failure_conf, loop);
	T_CHECK(run_chunk(
		L,
		"held = neosocksd.async(function() end, function() coroutine.yield() end)"));
	T_CHECK(failure_ruleset.vmstats.num_thread_active == 1);
	T_EXPECT(false);
}

T_DECLARE_CASE(api_failed_expectation_closes_lua)
{
	const unsigned before = lua_close_count;
	const unsigned loops_before = loop_destroy_count;
	T_DECLARE_CTX(nested);
	T_RUN_CASE(nested, api_fixture_intentional_failure);
	T_EXPECT_EQ(nested.failed, 1);
	T_EXPECT_EQ(lua_close_count, before + 1);
	T_EXPECT_EQ(loop_destroy_count, loops_before + 1);
	T_EXPECT_EQ(failure_ruleset.vmstats.num_thread_active, (size_t)0);
	T_RUN_CASE(nested, api_async_orphan_collection_balances_thread_count);
	T_EXPECT_EQ(nested.passed, 1);
}

static const struct testing_suite suite[] = {
	T_CASE(api_failed_expectation_closes_lua),
	T_CASE(api_module_opens),
	T_CASE(api_resolve_valid),
	T_CASE(api_resolve_uses_configured_family),
	T_CASE(api_resolve_invalid),
	T_CASE(api_resolve_rejects_embedded_nul),
	T_CASE(api_parse_ipv4_valid),
	T_CASE(api_parse_ipv4_invalid),
	T_CASE(api_parse_ipv4_rejects_embedded_nul),
	T_CASE(api_parse_ipv6_valid),
	T_CASE(api_parse_ipv6_invalid),
	T_CASE(api_parse_ipv6_rejects_embedded_nul),
	T_CASE(api_splithostport_simple),
	T_CASE(api_splithostport_ipv6),
	T_CASE(api_splithostport_invalid),
	T_CASE(api_splithostport_rejects_embedded_nul),
	T_CASE(api_splithostport_invalid_message_omits_the_address),
	T_CASE(api_splithostport_too_long),
	T_CASE(api_traceback_string),
	T_CASE(api_config_reflects_ruleset_conf),
#if WITH_TCP_KEEPALIVE_PARAMS
	T_CASE(api_config_exports_tcp_keepalive_params),
#endif
	T_CASE(api_now_is_float),
	T_CASE(api_stats_now_and_setinterval_use_ruleset_state),
	T_CASE(api_invoke_and_async_real_paths),
	T_CASE(api_async_finish_errors_preserve_error_and_reuse_thread),
#if LUA_VERSION_NUM >= 504
	T_CASE(api_async_replaces_caller_closed_idle_threads),
#endif
	T_CASE(api_async_orphan_collection_balances_thread_count),
	T_CASE(api_async_catastrophic_returns_nil_and_error),
	T_SUITE_END,
};

int main(int argc, char **argv)
{
	return testing_main(argc, argv, suite);
}
