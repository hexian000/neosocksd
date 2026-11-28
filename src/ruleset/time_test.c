/* neosocksd (c) 2023-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/*
 * time_test - white-box unit tests for ruleset/time.c.
 *
 * Linked translation units (see CMakeLists.txt):
 *   ruleset/time.c   module under test
 * Leaf libraries: Lua. time.c's only collaborator is os/clock.h, whose readings
 * are static inlines over clock_gettime(); the mock section replaces that call.
 */

#include "time.h"

#include "utils/testing.h"

#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>

#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>

/* -------------------------------------------------------------------------
 * mock - shared Lua test fixtures and a clock_gettime() test stub.
 * ---------------------------------------------------------------------- */

static bool g_fail_cpu_clocks;

#if HAVE_CLOCK_GETTIME
#ifdef CLOCK_MONOTONIC
static unsigned g_monotonic_calls;
static unsigned g_fail_monotonic_call; /* 0 = disabled */
static const struct timespec *g_monotonic_readings; /* Two readings, or NULL */

/* Fail the n-th monotonic reading taken from now on, 0 to disarm.
 * time.measure() takes two, one before the measured call and one after. */
static void fail_monotonic_at(const unsigned n)
{
	g_monotonic_calls = 0;
	g_fail_monotonic_call = n;
}
#endif /* CLOCK_MONOTONIC */

int test_clock_gettime(clockid_t clk_id, struct timespec *tp)
{
#ifdef CLOCK_MONOTONIC
	if (clk_id == CLOCK_MONOTONIC) {
		g_monotonic_calls++;
		if (g_monotonic_calls == g_fail_monotonic_call) {
			errno = EINVAL;
			return -1;
		}
		if (g_monotonic_readings != NULL && g_monotonic_calls <= 2) {
			*tp = g_monotonic_readings[g_monotonic_calls - 1];
			return 0;
		}
	}
#endif /* CLOCK_MONOTONIC */
	switch (clk_id) {
#ifdef CLOCK_PROCESS_CPUTIME_ID
	case CLOCK_PROCESS_CPUTIME_ID:
		*tp = (struct timespec){ 2, 250000000 };
		break;
#endif
#ifdef CLOCK_THREAD_CPUTIME_ID
	case CLOCK_THREAD_CPUTIME_ID:
		*tp = (struct timespec){ 1, 500000000 };
		break;
#endif
	default:
		return clock_gettime(clk_id, tp);
	}
	if (g_fail_cpu_clocks) {
		errno = EINVAL;
		return -1;
	}
	return 0;
}
#endif /* HAVE_CLOCK_GETTIME */

static unsigned lua_close_count;

static void close_lua(void *data)
{
	lua_close(data);
	lua_close_count++;
}

static lua_State *new_lua(struct testing_ctx *_t_)
{
	lua_State *restrict L = luaL_newstate();
	if (L == NULL) {
		return NULL;
	}
	T_CLEANUP(close_lua, L);
	luaL_openlibs(L);
	(void)luaopen_time(L);
	lua_setglobal(L, "time");
	return L;
}

static bool run_chunk(lua_State *restrict L, const char *restrict chunk)
{
	const int status_load = luaL_loadstring(L, chunk);
	if (status_load != LUA_OK) {
		return false;
	}
	const int status_call = lua_pcall(L, 0, LUA_MULTRET, 0);
	return status_call == LUA_OK;
}

/* -------------------------------------------------------------------------
 * fuzz - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * regression - time formatting/parsing cases.
 * ---------------------------------------------------------------------- */

T_DECLARE_CASE(time_module_opens)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	lua_getglobal(L, "time");
	T_EXPECT(lua_istable(L, -1));
	lua_getfield(L, -1, "monotonic");
	T_EXPECT(lua_isfunction(L, -1));
	lua_getfield(L, -2, "process");
	T_EXPECT(lua_isfunction(L, -1));
	lua_getfield(L, -3, "thread");
	T_EXPECT(lua_isfunction(L, -1));
	lua_getfield(L, -4, "unix");
	T_EXPECT(lua_isfunction(L, -1));
	lua_getfield(L, -5, "measure");
	T_EXPECT(lua_isfunction(L, -1));
}

T_DECLARE_CASE(time_monotonic_positive)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	T_EXPECT(run_chunk(L, "return time.monotonic()"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_isnumber(L, 1));
	T_EXPECT(lua_tonumber(L, 1) > 0.0);
}

T_DECLARE_CASE(time_unix_sanity)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	T_EXPECT(run_chunk(L, "return time.unix()"));
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_isnumber(L, 1));
	T_EXPECT(lua_tonumber(L, 1) > 1000000000.0);
}

T_DECLARE_CASE(time_process_and_thread)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	const char *const chunk = "return time.process(), time.thread()";
	T_EXPECT(run_chunk(L, chunk));
	T_EXPECT_EQ(lua_gettop(L), 2);
	g_fail_cpu_clocks = true;
	const bool ok = run_chunk(L, chunk);
	g_fail_cpu_clocks = false;
	T_EXPECT(ok);
	T_EXPECT_EQ(lua_gettop(L), 4);
	for (int i = 1; i <= 4; i++) {
		T_EXPECT_EQ(lua_type(L, i), LUA_TNUMBER);
		T_EXPECT(!lua_isinteger(L, i));
	}
#if HAVE_CLOCK_GETTIME && defined(CLOCK_PROCESS_CPUTIME_ID)
	T_EXPECT(lua_tonumber(L, 1) == 2.25);
#else
	T_EXPECT(lua_tonumber(L, 1) == -1.0);
#endif
#if HAVE_CLOCK_GETTIME && defined(CLOCK_THREAD_CPUTIME_ID)
	T_EXPECT(lua_tonumber(L, 2) == 1.5);
#else
	T_EXPECT(lua_tonumber(L, 2) == -1.0);
#endif
	T_EXPECT(lua_tonumber(L, 3) == -1.0);
	T_EXPECT(lua_tonumber(L, 4) == -1.0);
}

T_DECLARE_CASE(time_measure_basic)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	T_EXPECT(run_chunk(L, "return time.measure(function() return 42 end)"));
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_isnumber(L, 1));
	T_EXPECT(lua_tonumber(L, 1) >= -1.0);
	T_EXPECT_EQ(lua_tointeger(L, 2), 42);
}

T_DECLARE_CASE(time_measure_passes_results)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	T_EXPECT(run_chunk(
		L,
		"return time.measure(function(a, b) return a + b, a * b end, 6, 7)"));
	T_EXPECT_EQ(lua_gettop(L), 3);
	T_EXPECT(lua_isnumber(L, 1));
	T_EXPECT(lua_tonumber(L, 1) >= -1.0);
	T_EXPECT_EQ(lua_tointeger(L, 2), 13);
	T_EXPECT_EQ(lua_tointeger(L, 3), 42);
}

T_DECLARE_CASE(time_measure_many_results)
{
	lua_State *L = new_lua(_t_);
	T_CHECK(L != NULL);
	T_CHECK(run_chunk(
		L,
		"local values = {}; for i = 1, 4096 do values[i] = i end "
		"return time.measure(function() return table.unpack(values) end)"));
	T_EXPECT_EQ(lua_gettop(L), 4097);
	T_EXPECT(lua_isnumber(L, 1));
	for (int i = 1; i <= 4096; i++) {
		T_EXPECT_EQ(lua_tointeger(L, i + 1), i);
	}
}

T_DECLARE_CASE(time_measure_rejects_missing_function)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	/* No function argument: must raise rather than call a bogus slot */
	T_EXPECT(run_chunk(
		L, "local ok, err = pcall(time.measure) "
		   "return ok, err"));
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_toboolean(L, 1) == 0);
	const char *const err = lua_tostring(L, 2);
	T_CHECK(err != NULL);
	T_EXPECT(strstr(err, "function expected") != NULL);
}

T_DECLARE_CASE(time_measure_propagates_error)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	/* An error raised inside the measured function must surface unchanged,
	 * not be swallowed into a -1 cost */
	T_EXPECT(run_chunk(
		L, "local ok, err = pcall(time.measure, "
		   "function() error(\"boom\") end) "
		   "return ok, err"));
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_toboolean(L, 1) == 0);
	const char *const err = lua_tostring(L, 2);
	T_CHECK(err != NULL);
	T_EXPECT(strstr(err, "boom") != NULL);
}

#if HAVE_CLOCK_GETTIME && defined(CLOCK_MONOTONIC)
T_DECLARE_CASE(time_monotonic_seconds_from_clock_readings)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	const struct {
		struct timespec reading;
		double seconds;
	} cases[] = {
		{ { 10, 250000000 }, 10.25 },	   { { 0, 0 }, 0.0 },
		{ { 0, 250000000 }, 0.25 },	   { { 0, 1 }, 1e-9 },
		{ { 0, 999999999 }, 0.999999999 }, { { 1, 0 }, 1.0 },
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		lua_settop(L, 0);
		const struct timespec readings[2] = { cases[i].reading,
						      cases[i].reading };
		g_monotonic_calls = 0;
		g_monotonic_readings = readings;
		const bool ok = run_chunk(L, "return time.monotonic()");
		const unsigned nreadings = g_monotonic_calls;
		g_monotonic_readings = NULL;
		T_EXPECT(ok);
		T_EXPECT_EQ(nreadings, 1u);
		T_EXPECT_EQ(lua_gettop(L), 1);
		T_EXPECT(lua_isnumber(L, 1));
		T_EXPECT(lua_isinteger(L, 1) == 0);
		const lua_Number seconds = (lua_Number)cases[i].seconds;
		T_EXPECT(fabs(lua_tonumber(L, 1) - seconds) < 1e-12);
	}
}

T_DECLARE_CASE(time_measure_elapsed_from_clock_readings)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	const struct {
		struct timespec readings[2];
		double elapsed;
	} cases[] = {
		{ { { 10, 100000000 }, { 10, 225000000 } }, 0.125 },
		/* The nanosecond field decreases across the seconds boundary. */
		{ { { 10, 875000000 }, { 12, 125000000 } }, 1.25 },
		{ { { 10, 123456789 }, { 10, 123456789 } }, 0.0 },
		{ { { 10, 999999999 }, { 11, 0 } }, 1e-9 },
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		lua_settop(L, 0);
		g_monotonic_calls = 0;
		g_monotonic_readings = cases[i].readings;
		const bool ok = run_chunk(
			L, "return time.measure(function(a, b) "
			   "return a + b, nil, a * b end, 6, 7)");
		const unsigned nreadings = g_monotonic_calls;
		g_monotonic_readings = NULL;
		T_EXPECT(ok);
		T_EXPECT_EQ(nreadings, 2u);
		T_EXPECT_EQ(lua_gettop(L), 4);
		T_EXPECT(lua_isnumber(L, 1));
		T_EXPECT(lua_isinteger(L, 1) == 0);
		T_EXPECT(fabs(lua_tonumber(L, 1) - cases[i].elapsed) < 1e-12);
		T_EXPECT_EQ(lua_tointeger(L, 2), 13);
		T_EXPECT(lua_isnil(L, 3));
		T_EXPECT_EQ(lua_tointeger(L, 4), 42);
	}
}

/*
 * Either monotonic reading failing makes time.measure() hand back its cost
 * placeholder unreplaced. That placeholder must carry the same float subtype
 * the success path returns, which math.type() and marshal() both discriminate.
 */
T_DECLARE_CASE(time_measure_start_clock_failure_cost_is_float)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	fail_monotonic_at(1);
	const bool ok =
		run_chunk(L, "return time.measure(function() return 42 end)");
	const unsigned nreadings = g_monotonic_calls;
	fail_monotonic_at(0);
	T_EXPECT(ok);
	T_EXPECT_EQ(nreadings, 2u);
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_isnumber(L, 1));
	T_EXPECT(lua_isinteger(L, 1) == 0);
	T_EXPECT(lua_tonumber(L, 1) == -1.0);
	T_EXPECT_EQ(lua_tointeger(L, 2), 42);
}

T_DECLARE_CASE(time_measure_end_clock_failure_cost_is_float)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	fail_monotonic_at(2);
	const bool ok =
		run_chunk(L, "return time.measure(function() return 42 end)");
	const unsigned nreadings = g_monotonic_calls;
	fail_monotonic_at(0);
	T_EXPECT(ok);
	T_EXPECT_EQ(nreadings, 2u);
	T_EXPECT_EQ(lua_gettop(L), 2);
	T_EXPECT(lua_isnumber(L, 1));
	T_EXPECT(lua_isinteger(L, 1) == 0);
	T_EXPECT(lua_tonumber(L, 1) == -1.0);
	T_EXPECT_EQ(lua_tointeger(L, 2), 42);
}

/*
 * push_clock() (behind time.monotonic/process/thread/unix) hands back its
 * clock-failure placeholder as a float, the same subtype the success path
 * returns and the subtype math.type()/marshal() discriminate.
 */
T_DECLARE_CASE(time_monotonic_clock_failure_is_float)
{
	lua_State *restrict L = new_lua(_t_);
	T_CHECK(L != NULL);

	fail_monotonic_at(1);
	const bool ok = run_chunk(L, "return time.monotonic()");
	const unsigned nreadings = g_monotonic_calls;
	fail_monotonic_at(0);
	T_EXPECT(ok);
	T_EXPECT_EQ(nreadings, 1u);
	T_EXPECT_EQ(lua_gettop(L), 1);
	T_EXPECT(lua_isnumber(L, 1));
	T_EXPECT(lua_isinteger(L, 1) == 0);
	T_EXPECT(lua_tonumber(L, 1) == -1.0);
}
#endif /* HAVE_CLOCK_GETTIME && defined(CLOCK_MONOTONIC) */

/* -------------------------------------------------------------------------
 * bench - none.
 * ---------------------------------------------------------------------- */

/* -------------------------------------------------------------------------
 * main - test runner.
 * ---------------------------------------------------------------------- */

T_DECLARE_CASE(time_fixture_intentional_failure)
{
	lua_State *L = new_lua(_t_);
	T_CHECK(L != NULL);
	T_CHECK(run_chunk(L, "return true"));
	T_EXPECT(false);
}

T_DECLARE_CASE(time_failed_expectation_closes_lua)
{
	const unsigned before = lua_close_count;
	T_DECLARE_CTX(nested);
	T_RUN_CASE(nested, time_fixture_intentional_failure);
	T_EXPECT_EQ(nested.failed, 1);
	T_EXPECT_EQ(lua_close_count, before + 1);
	T_RUN_CASE(nested, time_module_opens);
	T_EXPECT_EQ(nested.passed, 1);
	T_EXPECT_EQ(lua_close_count, before + 2);
}

static const struct testing_suite suite[] = {
	T_CASE(time_failed_expectation_closes_lua),
	T_CASE(time_module_opens),
	T_CASE(time_monotonic_positive),
	T_CASE(time_unix_sanity),
	T_CASE(time_process_and_thread),
	T_CASE(time_measure_basic),
	T_CASE(time_measure_passes_results),
	T_CASE(time_measure_many_results),
	T_CASE(time_measure_rejects_missing_function),
	T_CASE(time_measure_propagates_error),
#if HAVE_CLOCK_GETTIME && defined(CLOCK_MONOTONIC)
	T_CASE(time_monotonic_seconds_from_clock_readings),
	T_CASE(time_measure_elapsed_from_clock_readings),
	T_CASE(time_measure_start_clock_failure_cost_is_float),
	T_CASE(time_measure_end_clock_failure_cost_is_float),
	T_CASE(time_monotonic_clock_failure_is_float),
#endif /* HAVE_CLOCK_GETTIME && defined(CLOCK_MONOTONIC) */
	T_SUITE_END,
};

int main(int argc, char **argv)
{
	return testing_main(argc, argv, suite);
}
