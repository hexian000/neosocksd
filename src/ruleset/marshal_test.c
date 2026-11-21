/* neosocksd (c) 2023-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/*
 * marshal_test - white-box unit tests for ruleset/marshal.c.
 *
 * Linked translation units (see CMakeLists.txt):
 *   ruleset/marshal.c  module under test
 *   ruleset/base.c     ruleset Lua substrate
 *   proto/codec.c      leaf
 *   util.c             leaf
 *   dialer.c, resolver.c  linked for symbols bound by the Lua base library
 *   version.c          leaf
 * No stateful collaborator to mock; the mock section holds Lua fixtures.
 */

#include "marshal.h"

#include "utils/testing.h"

#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * mock - shared Lua test fixtures (marshal.c has no collaborator to mock).
 * ---------------------------------------------------------------------- */

static lua_State *new_lua(void)
{
	lua_State *restrict L = luaL_newstate();
	if (L == NULL) {
		return NULL;
	}
	luaL_openlibs(L);
	(void)luaopen_marshal(L);
	lua_setglobal(L, "marshal");
	return L;
}

static unsigned g_lua_close_calls;
static bool g_fail_chunk;

static void close_lua(void *const ptr)
{
	lua_close(ptr);
	g_lua_close_calls++;
}

static bool run_chunk(lua_State *restrict L, const char *restrict chunk)
{
	if (g_fail_chunk) {
		g_fail_chunk = false;
		return false;
	}
	const int status_load = luaL_loadstring(L, chunk);
	if (status_load != LUA_OK) {
		return false;
	}
	const int status_call = lua_pcall(L, 0, LUA_MULTRET, 0);
	return status_call == LUA_OK;
}

/* The test build redirects marshal()'s vbuffer allocations here, including
 * growth in buffer.c. Lua and the codec streams use their normal allocators. */
static unsigned g_realloc_calls;
static unsigned
	g_realloc_fail_from; /* 0 = disabled; else fail call number >= N */

void *test_buffer_realloc(void *ptr, size_t size)
{
	if (size == 0) {
		free(ptr);
		return NULL;
	}
	g_realloc_calls++;
	if (g_realloc_fail_from != 0 &&
	    g_realloc_calls >= g_realloc_fail_from) {
		return NULL;
	}
	return realloc(ptr, size);
}

static unsigned g_lua_table_allocations;
static bool g_fail_lua_tables;

/* Observe table allocation failures independently of the vbuffer seam. */
static void *isolated_alloc(void *ud, void *ptr, size_t osize, size_t nsize)
{
	(void)ud;
	if (ptr == NULL && osize == LUA_TTABLE) {
		g_lua_table_allocations++;
		if (g_fail_lua_tables) {
			return NULL;
		}
	}
	if (nsize == 0) {
		free(ptr);
		return NULL;
	}
	void *const np = malloc(nsize);
	if (np == NULL) {
		return NULL;
	}
	if (ptr != NULL) {
		memcpy(np, ptr, osize < nsize ? osize : nsize);
		free(ptr);
	}
	return np;
}

static lua_State *new_lua_isolated(void)
{
	lua_State *restrict L =
#if LUA_VERSION_NUM >= 505
		lua_newstate(isolated_alloc, NULL, luaL_makeseed(NULL));
#else
		lua_newstate(isolated_alloc, NULL);
#endif
	if (L == NULL) {
		return NULL;
	}
	luaL_openlibs(L);
	(void)luaopen_marshal(L);
	lua_setglobal(L, "marshal");
	return L;
}

/* -------------------------------------------------------------------------
 * fuzz - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * regression - value (de)serialization round-trip cases.
 * ---------------------------------------------------------------------- */

static void *allocator_probe;

static void cleanup_allocator_probe(void *data)
{
	(void)data;
	free(allocator_probe);
	allocator_probe = NULL;
	g_realloc_fail_from = 0;
}

T_DECLARE_CASE(buffer_allocator_preserves_contents_and_failure_ownership)
{
	T_CLEANUP(cleanup_allocator_probe, NULL);
	static const char sample[] = "allocation contents survive growth";
	allocator_probe = test_buffer_realloc(NULL, sizeof(sample));
	T_CHECK(allocator_probe != NULL);
	memcpy(allocator_probe, sample, sizeof(sample));

	void *next = test_buffer_realloc(allocator_probe, 1024);
	T_CHECK(next != NULL);
	allocator_probe = next;
	T_EXPECT_MEMEQ(allocator_probe, sample, sizeof(sample));

	g_realloc_fail_from = g_realloc_calls + 1;
	T_EXPECT(test_buffer_realloc(allocator_probe, 2048) == NULL);
	T_EXPECT_MEMEQ(allocator_probe, sample, sizeof(sample));
	/* The seam must leave ordinary library allocations unaffected. */
	next = realloc(allocator_probe, 2048);
	T_CHECK(next != NULL);
	allocator_probe = next;
	T_EXPECT_MEMEQ(allocator_probe, sample, sizeof(sample));
	g_realloc_fail_from = 0;

	next = test_buffer_realloc(allocator_probe, 8);
	T_CHECK(next != NULL);
	allocator_probe = next;
	T_EXPECT_MEMEQ(allocator_probe, sample, 8);
	g_realloc_fail_from = g_realloc_calls + 1;
	next = test_buffer_realloc(allocator_probe, 0);
	allocator_probe = NULL;
	T_EXPECT(next == NULL);
}

T_DECLARE_CASE(marshal_module_opens)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	lua_getglobal(L, "marshal");
	T_EXPECT(lua_isfunction(L, -1));
}

T_DECLARE_CASE(marshal_nil_and_bool)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	T_EXPECT(run_chunk(
		L, "return marshal(nil), marshal(true), marshal(false)"));
	T_EXPECT_EQ(lua_gettop(L), 3);
	T_EXPECT_STREQ(lua_tostring(L, 1), "nil");
	T_EXPECT_STREQ(lua_tostring(L, 2), "true");
	T_EXPECT_STREQ(lua_tostring(L, 3), "false");
}

T_DECLARE_CASE(marshal_failed_assertion_closes_lua)
{
	const unsigned before = g_lua_close_calls;
	g_fail_chunk = true;
	T_DECLARE_CTX(nested);
	T_RUN_CASE(nested, marshal_nil_and_bool);
	const unsigned after_failure = g_lua_close_calls;
	const bool failure_consumed = !g_fail_chunk;
	g_fail_chunk = false;
	T_RUN_CASE(nested, marshal_nil_and_bool);

	T_EXPECT_EQ(nested.failed, 1);
	T_EXPECT_EQ(nested.passed, 1);
	T_EXPECT(failure_consumed);
	T_EXPECT_EQ(after_failure - before, 1u);
	T_EXPECT_EQ(g_lua_close_calls - before, 2u);
}

T_DECLARE_CASE(marshal_empty_tuple)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	T_EXPECT(run_chunk(L, "return marshal()"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT_EQ(lua_type(L, 1), LUA_TSTRING);
	T_EXPECT_STREQ(lua_tostring(L, 1), "");
	lua_settop(L, 0);

	T_EXPECT(run_chunk(
		L, "local result = table.pack(load('return '..marshal())()) "
		   "return result.n"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT_EQ(lua_tointeger(L, 1), 0);
}

T_DECLARE_CASE(marshal_nil_tuple_roundtrip)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	T_EXPECT(run_chunk(
		L, "local tuples = { "
		   "  table.pack(nil, 42, nil), table.pack(nil, nil), "
		   "  table.pack(nil, 42), table.pack(42, nil), "
		   "  table.pack(42, nil, false), "
		   "} "
		   "for _, tuple in ipairs(tuples) do "
		   "  local s = marshal(table.unpack(tuple, 1, tuple.n)) "
		   "  local result = table.pack(assert(load('return '..s))()) "
		   "  if result.n ~= tuple.n then return false end "
		   "  for i = 1, tuple.n do "
		   "    if result[i] ~= tuple[i] then return false end "
		   "  end "
		   "end "
		   "return true"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
}

T_DECLARE_CASE(marshal_scalar_tuple_allocates_no_table)
{
	lua_State *restrict L = new_lua_isolated();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* Initialize the buffer metatable before observing marshal's tables. */
	T_CHECK(run_chunk(L, "marshal(0)"));
	T_CHECK(luaL_loadstring(L, "return marshal(nil, true, 42, 'text')") ==
		LUA_OK);
	g_lua_table_allocations = 0;
	const int status = lua_pcall(L, 0, 1, 0);
	const unsigned tables = g_lua_table_allocations;

	T_EXPECT_EQ(status, LUA_OK);
	T_EXPECT_EQ(tables, 0u);
	T_EXPECT_STREQ(lua_tostring(L, -1), "nil,true,42,\"text\"");
}

T_DECLARE_CASE(marshal_table_traversals_share_one_visited_table)
{
	lua_State *restrict L = new_lua_isolated();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	T_CHECK(run_chunk(
		L, "marshal(0); shared = {7}; root = {shared, shared}"));
	T_CHECK(luaL_loadstring(L, "return marshal(nil, root, shared)") ==
		LUA_OK);
	g_lua_table_allocations = 0;
	const int status = lua_pcall(L, 0, 1, 0);
	const unsigned tables = g_lua_table_allocations;

	T_EXPECT_EQ(status, LUA_OK);
	T_EXPECT_EQ(tables, 1u);
	T_EXPECT_STREQ(lua_tostring(L, -1), "nil,{{7,},{7,},},{7,}");
	lua_settop(L, 0);
	T_EXPECT(run_chunk(
		L, "local a = {} local b = {a} a[1] = b "
		   "local ok, err = pcall(marshal, 1, a) "
		   "return not ok and err:find('circular', 1, true) ~= nil"));
	T_EXPECT(lua_toboolean(L, -1) != 0);
}

T_DECLARE_CASE(marshal_visited_table_oom_releases_buffer)
{
	lua_State *restrict L = new_lua_isolated();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	T_CHECK(run_chunk(L, "marshal(0); value = {1}"));
	T_CHECK(luaL_loadstring(L, "return marshal(42, value)") == LUA_OK);
	g_lua_table_allocations = 0;
	g_fail_lua_tables = true;
	const int status = lua_pcall(L, 0, 1, 0);
	g_fail_lua_tables = false;
	const unsigned tables = g_lua_table_allocations;

	T_EXPECT_EQ(status, LUA_ERRMEM);
	T_EXPECT(tables > 0);
	lua_settop(L, 0);
	lua_gc(L, LUA_GCCOLLECT, 0);
	T_EXPECT(run_chunk(L, "return marshal(42, value)"));
	T_EXPECT_STREQ(lua_tostring(L, -1), "42,{1,}");
}

T_DECLARE_CASE(marshal_integer_and_roundtrip)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	T_EXPECT(run_chunk(
		L, "local s1 = marshal(0) "
		   "local s2 = marshal(42) "
		   "local s3 = marshal(-1) "
		   "local f1 = assert(load('return '..s1)) "
		   "local f2 = assert(load('return '..s2)) "
		   "local f3 = assert(load('return '..s3)) "
		   "return f1(), f2(), f3()"));
	T_EXPECT_EQ(lua_gettop(L), 3);
	T_EXPECT_EQ(lua_tointeger(L, 1), 0);
	T_EXPECT_EQ(lua_tointeger(L, 2), 42);
	T_EXPECT_EQ(lua_tointeger(L, 3), -1);
}

T_DECLARE_CASE(marshal_number_specials)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	T_EXPECT(run_chunk(
		L, "local mnan = marshal(0/0) "
		   "local minf = marshal(1/0) "
		   "local mninf = marshal(-1/0) "
		   "return mnan, minf, mninf"));
	T_EXPECT_EQ(lua_gettop(L), 3);
	T_EXPECT_STREQ(lua_tostring(L, 1), "0/0");
	T_EXPECT_STREQ(lua_tostring(L, 2), "1/0");
	T_EXPECT_STREQ(lua_tostring(L, 3), "-1/0");
}

T_DECLARE_CASE(marshal_float_roundtrip)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* Float zero serializes to "0"; finite floats use hex-float notation.
	 * Each must round-trip exactly through load(). The 0.0 case also forces
	 * a float (1/2 + ... ) so it is not reduced to an integer. */
	T_EXPECT(run_chunk(
		L, "local vals = {0.0, 1.5, -2.25, 0.1, 1e300, 4.0} "
		   "for _, v in ipairs(vals) do "
		   "  local m = marshal(v) "
		   "  local f = assert(load('return '..m)) "
		   "  if f() ~= v then return false, v, m end "
		   "end "
		   "return true"));
	T_EXPECT(lua_gettop(L) >= 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
}

T_DECLARE_CASE(marshal_large_integer_hex)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* These magnitudes exceed marshal_number's decimal cutoff on a 64-bit
	 * lua_Integer, so each is serialized as hex for compactness; assert the
	 * form there (not just the round-trip) so a regression that dropped the
	 * optimization back to decimal is caught. On a LUA_32BITS build the hex
	 * literals wrap and the decimal literal becomes a float, leaving most of
	 * these under the cutoff and serialized as decimal, so the form check is
	 * gated to the 64-bit width — math.mininteger, the one value that stays
	 * hex after narrowing, is covered by marshal_mininteger_uses_hex. The
	 * round-trip through load() must hold at both widths. The chunk is a
	 * variable, not an inline macro argument, so the #if is not embedded in
	 * the T_EXPECT macro's arguments (which would be undefined behavior). */
	const char *const chunk =
		"local vals = {1000000000000, 0x123456789abc, "
		"-0x7fffffffffffffff, math.maxinteger, math.mininteger} "
		"for _, v in ipairs(vals) do "
		"  local m = marshal(v) "
#if !LUA_32BITS
		"  if not m:find('0x', 1, true) then return false, v, m end "
#endif /* !LUA_32BITS */
		"  local f = assert(load('return '..m)) "
		"  if f() ~= v then return false, v, m end "
		"end "
		"return true";
	T_EXPECT(run_chunk(L, chunk));
	T_EXPECT(lua_gettop(L) >= 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
}

T_DECLARE_CASE(marshal_mininteger_uses_hex)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* math.mininteger has no positive counterpart, so marshal() drops the
	 * sign and lets the value ride on the unsigned bit pattern, which
	 * load() wraps back around. That only works in hex, at every
	 * lua_Integer width: the decimal form would read back as a positive
	 * float. Asserting the form (not just the round-trip) is what makes
	 * this hold on a 32-bit lua_Integer build, where the bit pattern is
	 * small enough to fall under marshal_number's decimal threshold. */
	T_EXPECT(run_chunk(
		L, "local m = marshal(math.mininteger) "
		   "if not m:find('0x', 1, true) then return false, m end "
		   "local v = assert(load('return '..m))() "
		   "if v ~= math.mininteger then return false, m end "
		   "if math.type(v) ~= 'integer' then return false, m end "
		   "return true"));
	T_EXPECT(lua_gettop(L) >= 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
}

T_DECLARE_CASE(marshal_float_zero)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* A genuine float zero (not the integer 0) marshals to "0". */
	T_EXPECT(run_chunk(L, "return marshal(0.0)"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT_STREQ(lua_tostring(L, 1), "0");
	lua_settop(L, 0);

	/* Regression: -0.0 must keep its sign (round-trips to negative zero,
	 * i.e. 1 / v == -inf), not collapse to +0/integer 0 like +0.0. */
	T_EXPECT(run_chunk(
		L, "local v = assert(load('return '..marshal(-0.0)))() "
		   "return 1 / v == -math.huge"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
}

/* marshal_number()'s hex-float tail is reached by every nonzero finite float:
 * fpclassify() returns zero, NaN and infinity earlier, so frexp() always yields
 * a nonzero [0.5, 1) fraction there and the [1, 2) exponent adjustment is
 * unconditional. Pin the whole float domain against a regression in that tail:
 * signed zeros, subnormals, the normal extremes, integral floats,
 * 17-significant-digit values and the non-finite forms. Values are compared,
 * not spelled, so a narrower lua_Number (which folds the extremes to zero or
 * infinity) still holds. */
T_DECLARE_CASE(marshal_float_domain_roundtrip)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	T_EXPECT(run_chunk(
		L, "local huge = math.huge "
		   "local vals = { "
		   "  0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 2.0, 4.0, 1.5, -2.25, "
		   "  0.1, 0.2, 0.1 + 0.2, 1 / 3, math.pi, 1.2345678901234567, "
		   "  2 ^ -1022, 2 ^ -1023, 2 ^ -1074, "
		   "  2.2250738585072014e-308, 1.7976931348623157e308, "
		   "  1e-300, 1e300, 2 ^ 53, -(2 ^ 53), 1e15, 1e16, "
		   "  huge, -huge, 0 / 0, "
		   "} "
		   "for i = 1, #vals do "
		   "  local v = vals[i] "
		   "  local m = marshal(v) "
		   "  local f = load('return ' .. m) "
		   "  if not f then return false, i, m end "
		   "  local r = f() "
		   "  if v ~= v then "
		   "    if r == r then return false, i, m end "
		   "  elseif v == 0 then "
		   "    if r ~= 0 or (1 / v < 0) ~= (1 / r < 0) then "
		   "      return false, i, m "
		   "    end "
		   "  elseif r ~= v or math.type(r) ~= 'float' then "
		   "    return false, i, m "
		   "  end "
		   "end "
		   "return true"));
	T_EXPECT(lua_gettop(L) >= 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
	lua_settop(L, 0);

	/* The emitted binary exponent is one less than frexp()'s, for the
	 * [1, 2) mantissa. Spell out a few exact forms so a regression that
	 * skipped the adjustment -- which the round-trip above catches only as a
	 * value mismatch -- is pinned at the byte level. These values are exact
	 * at every lua_Number width. */
	T_EXPECT(run_chunk(
		L, "local vals = {1.0, 0.5, 4.0, 2.0, -2.25} "
		   "local want = {'0x1p+0', '0x1p-1', '0x1p+2', '0x1p+1', "
		   "  '-0x1.2p+1'} "
		   "for i = 1, #vals do "
		   "  local m = marshal(vals[i]) "
		   "  if m ~= want[i] then return false, i, m end "
		   "end "
		   "return true"));
	T_EXPECT(lua_gettop(L) >= 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
}

T_DECLARE_CASE(marshal_string_roundtrip)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	T_EXPECT(run_chunk(
		L, "local s = 'A\\nB\\001\\\\\"' "
		   "local m = marshal(s) "
		   "local f = assert(load('return '..m)) "
		   "return f() == s"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
	lua_settop(L, 0);

	/* Multi-byte safe runs batched around escapes must round-trip and a
	 * plain string with no escapes is emitted verbatim between quotes */
	T_EXPECT(run_chunk(
		L, "local s = 'hello \"world\"\\n\\tfoo bar' "
		   "local f = assert(load('return '..marshal(s))) "
		   "return f() == s, marshal('plain text')"));
	T_EXPECT(lua_toboolean(L, 1) != 0);
	T_EXPECT_STREQ(lua_tostring(L, 2), "\"plain text\"");
}

T_DECLARE_CASE(marshal_string_escape_before_digit)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* Lua reads up to three decimal digits after a backslash, so a byte
	 * escaped right before a literal digit must use all three */
	T_EXPECT(run_chunk(L, "return marshal('\\1' .. '2')"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT_STREQ(lua_tostring(L, 1), "\"\\0012\"");
	lua_settop(L, 0);

	/* Every byte value, each followed by a digit, covers the escape width
	 * for all escaped classes and the pass-through of the rest */
	T_EXPECT(run_chunk(
		L, "local t = {} "
		   "for i = 0, 255 do t[#t + 1] = string.char(i) .. '7' end "
		   "local s = table.concat(t) "
		   "local f = assert(load('return ' .. marshal(s))) "
		   "return f() == s"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
}

T_DECLARE_CASE(marshal_table_roundtrip)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	T_EXPECT(run_chunk(
		L,
		"local t = {1, 'a', true, key = 'val'} "
		"local m = marshal(t) "
		"local f = assert(load('return '..m)) "
		"local r = f() "
		"return r[1] == 1 and r[2] == 'a' and r[3] == true and r.key == 'val'"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
}

T_DECLARE_CASE(marshal_unsupported_type)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	T_EXPECT(run_chunk(
		L, "local ok, err = pcall(marshal, function() end) "
		   "return ok, type(err)"));
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_toboolean(L, 1) == 0);
	T_EXPECT_STREQ(lua_tostring(L, 2), "string");
}

T_DECLARE_CASE(marshal_circular_table_rejected)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* A table referencing itself must raise rather than recurse forever. */
	T_EXPECT(run_chunk(
		L, "local t = {} t.self = t "
		   "local ok, err = pcall(marshal, t) "
		   "return ok, tostring(err)"));
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_toboolean(L, 1) == 0);
	T_EXPECT(strstr(lua_tostring(L, 2), "circular") != NULL);
}

T_DECLARE_CASE(marshal_shared_table_not_rejected)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* Regression: a table referenced twice from two different places (a
	 * DAG, not a cycle) must not be rejected as circular -- an ordinary
	 * shape for shared config/record sub-tables, not an adversarial one. */
	T_EXPECT(run_chunk(
		L, "local shared = {1, 2, 3} "
		   "local m = marshal({a = shared, b = shared}) "
		   "local r = assert(load('return '..m))() "
		   "return r.a[1] == 1 and r.a[3] == 3 "
		   "and r.b[1] == 1 and r.b[3] == 3"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
}

T_DECLARE_CASE(marshal_shared_table_across_top_level_arguments)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* Same table passed as two separate top-level arguments to marshal(). */
	T_EXPECT(run_chunk(
		L,
		"local shared = {1, 2, 3} "
		"local m = marshal(shared, shared) "
		"local a, b = load('return '..m)() "
		"return a[1] == 1 and a[3] == 3 and b[1] == 1 and b[3] == 3"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
}

T_DECLARE_CASE(marshal_table_with_metatable_warns)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* A metatable is not marshaled but the plain table still round-trips;
	 * this also exercises the metatable warning path. */
	T_EXPECT(run_chunk(
		L,
		"local t = setmetatable({1, 2}, {__index = function() end}) "
		"local m = marshal(t) "
		"local r = assert(load('return '..m))() "
		"return r[1] == 1 and r[2] == 2 and getmetatable(r) == nil"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_toboolean(L, 1) != 0);
}

/* -------------------------------------------------------------------------
 * bench - marshal (encode to Lua source) + decode round-trip of a mixed
 * table, the shape used by RPC/gossip payloads. Runs only when a name filter
 * selects it (e.g. --run bench); a plain ctest run skips it.
 * ---------------------------------------------------------------------- */

T_DECLARE_BENCH(bench_marshal_roundtrip)
{
	lua_State *restrict L = new_lua();
	T_CHECK(L != NULL);
	static const char setup[] =
		"local t = {1, 2, 3, 'hello', true, 3.14, "
		"name = 'neosocksd', nested = {a = 1, b = 'x', c = {4, 5, 6}}} "
		"return function() "
		"  return assert(load('return '..marshal(t)))() "
		"end";
	T_CHECK(luaL_loadstring(L, setup) == LUA_OK);
	T_CHECK(lua_pcall(L, 0, 1, 0) == LUA_OK);
	const int fref = luaL_ref(L, LUA_REGISTRYINDEX);

	for (uint_fast64_t iter = 0; iter < _b_->N; ++iter) {
		lua_rawgeti(L, LUA_REGISTRYINDEX, fref);
		T_CHECK(lua_pcall(L, 0, 1, 0) == LUA_OK);
		lua_pop(L, 1);
	}

	luaL_unref(L, LUA_REGISTRYINDEX, fref);
	lua_close(L);
}

/* marshal() reports ERR_MEMORY when the initial buffer allocation fails. */
T_DECLARE_CASE(marshal_reports_oom_on_buffer_alloc)
{
	lua_State *restrict L = new_lua_isolated();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* Precompile so the armed window contains only the marshal() call */
	T_CHECK(luaL_loadstring(L, "return marshal('x')") == LUA_OK);
	g_realloc_calls = 0;
	g_realloc_fail_from = 1; /* Fail VBUF_NEW, the first vbuffer realloc */
	const int status = lua_pcall(L, 0, LUA_MULTRET, 0);
	g_realloc_fail_from = 0;

	T_EXPECT_EQ(status, LUA_ERRRUN);
	T_EXPECT(strstr(lua_tostring(L, -1), "out of memory") != NULL);
}

/* marshal() reports ERR_MEMORY when growing the buffer fails mid-value. */
T_DECLARE_CASE(marshal_reports_oom_on_buffer_grow)
{
	lua_State *restrict L = new_lua_isolated();
	T_CHECK(L != NULL);
	T_CLEANUP(close_lua, L);

	/* A value larger than the 1KiB initial buffer forces a grow */
	T_CHECK(run_chunk(L, "big = string.rep('x', 4096)"));
	T_CHECK(luaL_loadstring(L, "return marshal(big)") == LUA_OK);
	g_realloc_calls = 0;
	g_realloc_fail_from =
		2; /* VBUF_NEW succeeds; the grow (and after) fail */
	const int status = lua_pcall(L, 0, LUA_MULTRET, 0);
	g_realloc_fail_from = 0;

	T_EXPECT_EQ(status, LUA_ERRRUN);
	T_EXPECT(strstr(lua_tostring(L, -1), "out of memory") != NULL);
}

/* -------------------------------------------------------------------------
 * main - test runner.
 * ---------------------------------------------------------------------- */

static const struct testing_suite suite[] = {
	T_CASE(buffer_allocator_preserves_contents_and_failure_ownership),
	T_CASE(marshal_module_opens),
	T_CASE(marshal_nil_and_bool),
	T_CASE(marshal_failed_assertion_closes_lua),
	T_CASE(marshal_empty_tuple),
	T_CASE(marshal_nil_tuple_roundtrip),
	T_CASE(marshal_scalar_tuple_allocates_no_table),
	T_CASE(marshal_table_traversals_share_one_visited_table),
	T_CASE(marshal_visited_table_oom_releases_buffer),
	T_CASE(marshal_integer_and_roundtrip),
	T_CASE(marshal_number_specials),
	T_CASE(marshal_float_roundtrip),
	T_CASE(marshal_large_integer_hex),
	T_CASE(marshal_mininteger_uses_hex),
	T_CASE(marshal_float_zero),
	T_CASE(marshal_float_domain_roundtrip),
	T_CASE(marshal_string_roundtrip),
	T_CASE(marshal_string_escape_before_digit),
	T_CASE(marshal_table_roundtrip),
	T_CASE(marshal_unsupported_type),
	T_CASE(marshal_circular_table_rejected),
	T_CASE(marshal_shared_table_not_rejected),
	T_CASE(marshal_shared_table_across_top_level_arguments),
	T_CASE(marshal_table_with_metatable_warns),
	T_CASE(marshal_reports_oom_on_buffer_alloc),
	T_CASE(marshal_reports_oom_on_buffer_grow),
	T_BENCH(bench_marshal_roundtrip),
	T_SUITE_END,
};

int main(int argc, char **argv)
{
	return testing_main(argc, argv, suite);
}
