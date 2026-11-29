add_executable(neosocksd
    util.c util.h
    conf.c conf.h
    dialer.c dialer.h
    resolver.c resolver.h
    transfer.c transfer.h
    http_client.c http_client.h
    forward.c forward.h
    socks.c socks.h
    http_proxy.c http_proxy.h
    api_server.c api_server.h
    api_client.c api_client.h
    server.c server.h
    main.c
)
add_subdirectory(proto)
target_include_directories(neosocksd PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(neosocksd PRIVATE csnippets miniz)

if(FORCE_POSIX)
    target_compile_definitions(neosocksd PRIVATE _POSIX_C_SOURCE=200809L)
else()
    target_compile_definitions(neosocksd PRIVATE _GNU_SOURCE)
endif()

include(CheckSymbolExists)
check_symbol_exists(pipe2 "unistd.h" HAVE_PIPE2)
check_symbol_exists(splice "fcntl.h" HAVE_SPLICE)
check_symbol_exists(IP_TRANSPARENT "netinet/in.h" HAVE_IP_TRANSPARENT)
check_symbol_exists(SO_BINDTODEVICE "sys/socket.h" HAVE_SO_BINDTODEVICE)
check_symbol_exists(SO_REUSEPORT "sys/socket.h" HAVE_SO_REUSEPORT)
check_symbol_exists(TCP_FASTOPEN "netinet/tcp.h" HAVE_TCP_FASTOPEN)
check_symbol_exists(TCP_FASTOPEN_CONNECT "netinet/tcp.h" HAVE_TCP_FASTOPEN_CONNECT)
check_symbol_exists(TCP_KEEPIDLE "netinet/tcp.h" HAVE_TCP_KEEPIDLE)
check_symbol_exists(TCP_KEEPINTVL "netinet/tcp.h" HAVE_TCP_KEEPINTVL)
check_symbol_exists(TCP_KEEPCNT "netinet/tcp.h" HAVE_TCP_KEEPCNT)
check_symbol_exists(close_range "unistd.h" HAVE_CLOSE_RANGE)
check_symbol_exists(REG_STARTEND "regex.h" HAVE_REG_STARTEND)
check_symbol_exists(_PATH_BSHELL "paths.h" HAVE_PATH_BSHELL)

if(NOT FORCE_POSIX)
    if(HAVE_REG_STARTEND)
        set(WITH_REG_STARTEND TRUE)
    endif()
    if(HAVE_PIPE2 AND HAVE_SPLICE)
        set(WITH_SPLICE TRUE)
    endif()
    if(HAVE_IP_TRANSPARENT)
        set(WITH_TPROXY TRUE)
    endif()
    if(HAVE_SO_BINDTODEVICE)
        set(WITH_NETDEVICE TRUE)
    endif()
    if(HAVE_SO_REUSEPORT)
        set(WITH_REUSEPORT TRUE)
    endif()
    if(HAVE_TCP_FASTOPEN)
        set(WITH_TCP_FASTOPEN TRUE)
    endif()
    if(HAVE_TCP_FASTOPEN_CONNECT)
        set(WITH_TCP_FASTOPEN_CONNECT TRUE)
    endif()
    if(HAVE_TCP_KEEPIDLE AND HAVE_TCP_KEEPINTVL AND HAVE_TCP_KEEPCNT)
        set(WITH_TCP_KEEPALIVE_PARAMS TRUE)
    endif()
    if(HAVE_CLOSE_RANGE)
        set(WITH_CLOSE_RANGE TRUE)
    endif()
endif()

# <paths.h> is neither ISO C nor POSIX.1, so this one is not gated on
# FORCE_POSIX: where the header exists it names the system shell, and where it
# does not the code falls back to "/bin/sh".
if(HAVE_PATH_BSHELL)
    set(WITH_PATHS_H TRUE)
endif()

target_compile_options(neosocksd PRIVATE "-include${CMAKE_CURRENT_BINARY_DIR}/config.h")
# Be strict with original sources
target_compile_options(neosocksd PRIVATE -pedantic -Wall -Wextra -Werror)

# Find libev
find_path(LIBEV_INCLUDE_DIR NAMES ev.h)
if(BUILD_STATIC OR LINK_STATIC_LIBS)
    find_library(LIBEV_LIBRARY NAMES libev.a)
else()
    find_library(LIBEV_LIBRARY NAMES ev)
endif()
if(EXISTS "${LIBEV_INCLUDE_DIR}/ev.h")
    file(READ "${LIBEV_INCLUDE_DIR}/ev.h" LIBEV_VERSION_STR)
    string(REGEX MATCH "#define EV_VERSION_MAJOR[ \t]+([0-9]+)" _ ${LIBEV_VERSION_STR})
    set(EV_VERSION_MAJOR ${CMAKE_MATCH_1})
    string(REGEX MATCH "#define EV_VERSION_MINOR[ \t]+([0-9]+)" _ ${LIBEV_VERSION_STR})
    set(EV_VERSION_MINOR ${CMAKE_MATCH_1})
    set(LIBEV_VERSION "${EV_VERSION_MAJOR}.${EV_VERSION_MINOR}")
endif()
if((NOT "${LIBEV_VERSION}" VERSION_GREATER_EQUAL "4.31") OR (NOT EXISTS ${LIBEV_LIBRARY}))
    message(FATAL_ERROR "libev (>= 4.31) not found")
endif()
message(STATUS "libev ${LIBEV_VERSION}: ${LIBEV_LIBRARY}")
target_include_directories(neosocksd SYSTEM PRIVATE ${LIBEV_INCLUDE_DIR})
target_link_libraries(neosocksd PRIVATE ${LIBEV_LIBRARY})

# Find c-ares
find_path(LIBCARES_INCLUDE_DIR NAMES ares.h)
if(BUILD_STATIC OR LINK_STATIC_LIBS)
    find_library(LIBCARES_LIBRARY NAMES libcares_static.a libcares.a)
else()
    find_library(LIBCARES_LIBRARY NAMES cares)
endif()
if(EXISTS "${LIBCARES_INCLUDE_DIR}/ares_version.h")
    file(READ "${LIBCARES_INCLUDE_DIR}/ares_version.h" LIBCARES_VERSION_STR)
    string(REGEX MATCH "#define ARES_VERSION_STR[ \t]+\"([^\n]*)\"" _ ${LIBCARES_VERSION_STR})
    set(LIBCARES_VERSION ${CMAKE_MATCH_1})
endif()
if((NOT "${LIBCARES_VERSION}" VERSION_GREATER_EQUAL "1.16.0") OR (NOT EXISTS ${LIBCARES_LIBRARY}))
    message(WARNING "c-ares (>= 1.16.0) not found, asynchronous name resolution is unavailable")
else()
    message(STATUS "c-ares ${LIBCARES_VERSION}: ${LIBCARES_LIBRARY}")
    set(WITH_CARES TRUE)
endif()

if(WITH_CARES)
    target_include_directories(neosocksd SYSTEM PRIVATE ${LIBCARES_INCLUDE_DIR})
    target_link_libraries(neosocksd PRIVATE ${LIBCARES_LIBRARY})
endif()

# Find lua
find_path(LUA_INCLUDE_DIR
    NAMES luaconf.h lua.h lualib.h lauxlib.h
    PATH_SUFFIXES
    lua55 lua5.5 lua-5.5
    lua54 lua5.4 lua-5.4
    lua53 lua5.3 lua-5.3
    lua
)
find_library(LUA_LIBRARY
    NAMES
    liblua55.a liblua5.5.a liblua-5.5.a
    liblua54.a liblua5.4.a liblua-5.4.a
    liblua53.a liblua5.3.a liblua-5.3.a
    liblua.a
    # Search each directory for every name before moving to the next, so the
    # prefix order decides which installation is used, as it does for the
    # header above. The default is name-major -- every directory is searched
    # for liblua5.4.a before liblua.a is tried anywhere -- which pairs a
    # distribution's archive with a /usr/local header wherever both are
    # installed.
    NAMES_PER_DIR
    PATH_SUFFIXES
    lua55 lua5.5 lua-5.5
    lua54 lua5.4 lua-5.4
    lua53 lua5.3 lua-5.3
    lua
)
if((NOT EXISTS ${LUA_LIBRARY}) AND (NOT BUILD_STATIC))
    find_library(LUA_LIBRARY
        NAMES
        lua55 lua5.5 lua-5.5
        lua54 lua5.4 lua-5.4
        lua53 lua5.3 lua-5.3
        lua
        # as above: prefix order, not name order, chooses the installation
        NAMES_PER_DIR
        PATH_SUFFIXES
        lua55 lua5.5 lua-5.5
        lua54 lua5.4 lua-5.4
        lua53 lua5.3 lua-5.3
        lua
    )
endif()
if((EXISTS "${LUA_INCLUDE_DIR}/lua.h") AND (EXISTS ${LUA_LIBRARY}))
    set(WITH_LUA TRUE)
endif()

if(WITH_LUA)
    message(STATUS "Lua: ${LUA_LIBRARY}")
    target_include_directories(neosocksd SYSTEM PRIVATE ${LUA_INCLUDE_DIR})
    target_link_libraries(neosocksd PRIVATE ${LUA_LIBRARY} ${CMAKE_DL_LIBS})
endif()

if(ENABLE_RULESET)
    if(NOT WITH_LUA)
        message(FATAL_ERROR "Lua not found, ruleset is not available")
    endif()
    set(WITH_RULESET TRUE)
endif()

if(ENABLE_ALLOC_CACHE)
    set(WITH_ALLOC_CACHE TRUE)
endif()

if(WITH_THREADS)
    target_link_libraries(neosocksd PRIVATE Threads::Threads)
endif()

if(LIBM)
    target_link_libraries(neosocksd PRIVATE m)
endif()

if(LIBATOMIC)
    target_link_libraries(neosocksd PRIVATE ${LIBATOMIC})
endif()

# =============================================================================
# add_unit_test: register a test executable with standard compile settings.
#
# Arguments:
#   SRCS            source file list
#   MOCK_SRCS       modules compiled with test-only mock substitutions
#   MOCK_DEFINITIONS preprocessor substitutions for MOCK_SRCS
#   CONFIG_H        path to generated config.h
#                   (default: ${CMAKE_CURRENT_BINARY_DIR}/config.h)
#   NO_LIBEV        flag: do not link libev
#   WITH_LUA        flag: link Lua when WITH_LUA is set
#   WITH_RULESET    flag: link Lua when WITH_RULESET is set
#   WITH_THREADS    flag: link Threads::Threads when WITH_THREADS is set
#   WITH_CARES      flag: link c-ares when WITH_CARES is set
# =============================================================================
function(add_unit_test TEST_NAME)
    cmake_parse_arguments(
        UT
        "NO_LIBEV;WITH_LUA;WITH_RULESET;WITH_THREADS;WITH_CARES"
        "CONFIG_H"
        "SRCS;MOCK_SRCS;MOCK_DEFINITIONS"
        ${ARGN}
    )
    if(NOT UT_CONFIG_H)
        set(UT_CONFIG_H "${CMAKE_CURRENT_BINARY_DIR}/config.h")
    endif()
    add_executable(${TEST_NAME} ${UT_SRCS})
    set(UT_TARGETS ${TEST_NAME})
    if(UT_MOCK_SRCS)
        # Compile the module under test separately so its ordinary calls can
        # be redirected to test functions without linker interposition. This
        # keeps the seam visible to the compiler and valid under LTO.
        add_library(${TEST_NAME}_mock_impl OBJECT ${UT_MOCK_SRCS})
        target_compile_definitions(${TEST_NAME}_mock_impl PRIVATE
            ${UT_MOCK_DEFINITIONS})
        target_sources(${TEST_NAME} PRIVATE $<TARGET_OBJECTS:${TEST_NAME}_mock_impl>)
        list(APPEND UT_TARGETS ${TEST_NAME}_mock_impl)
    endif()
    foreach(UT_TARGET IN LISTS UT_TARGETS)
        target_include_directories(${UT_TARGET} PRIVATE ${PROJECT_SOURCE_DIR}/src)
        target_compile_options(${UT_TARGET} PRIVATE "-include${UT_CONFIG_H}")
        target_compile_options(${UT_TARGET} PRIVATE -pedantic -Wall -Wextra -Werror)
        target_link_libraries(${UT_TARGET} PRIVATE csnippets miniz)
        if(NOT UT_NO_LIBEV)
            target_link_libraries(${UT_TARGET} PRIVATE ${LIBEV_LIBRARY})
        endif()
        if(UT_WITH_LUA AND WITH_LUA)
            target_include_directories(${UT_TARGET} SYSTEM PRIVATE ${LUA_INCLUDE_DIR})
            target_link_libraries(${UT_TARGET} PRIVATE ${LUA_LIBRARY} ${CMAKE_DL_LIBS})
        endif()
        if(UT_WITH_RULESET AND WITH_RULESET)
            target_include_directories(${UT_TARGET} SYSTEM PRIVATE ${LUA_INCLUDE_DIR})
            target_link_libraries(${UT_TARGET} PRIVATE ${LUA_LIBRARY} ${CMAKE_DL_LIBS})
        endif()
        if(UT_WITH_THREADS AND WITH_THREADS)
            target_link_libraries(${UT_TARGET} PRIVATE Threads::Threads)
        endif()
        if(UT_WITH_CARES AND WITH_CARES)
            target_include_directories(${UT_TARGET} SYSTEM PRIVATE ${LIBCARES_INCLUDE_DIR})
            target_link_libraries(${UT_TARGET} PRIVATE ${LIBCARES_LIBRARY})
        endif()
        if(LIBM)
            target_link_libraries(${UT_TARGET} PRIVATE m)
        endif()
        if(LIBATOMIC)
            target_link_libraries(${UT_TARGET} PRIVATE ${LIBATOMIC})
        endif()
        if(FORCE_POSIX)
            target_compile_definitions(${UT_TARGET} PRIVATE _POSIX_C_SOURCE=200809L)
        else()
            target_compile_definitions(${UT_TARGET} PRIVATE _GNU_SOURCE)
        endif()
    endforeach()
    add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME})
endfunction()

if(ENABLE_RULESET)
    add_subdirectory(ruleset)
endif()

if(CMAKE_BUILD_TYPE STREQUAL "Debug" OR CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
    set(WITH_CRASH_HANDLER TRUE)
endif()

if(ENABLE_MIMALLOC)
    find_package(mimalloc)
    if(EXISTS "${MIMALLOC_OBJECT_DIR}/mimalloc.o")
        message(STATUS "mimalloc ${mimalloc_VERSION}: ${MIMALLOC_OBJECT_DIR}/mimalloc.o")
        target_link_libraries(neosocksd PRIVATE "${MIMALLOC_OBJECT_DIR}/mimalloc.o")
    else()
        message(WARNING "mimalloc not found")
    endif()
endif()

install(TARGETS neosocksd DESTINATION bin)

configure_file(config.h.in config.h ESCAPE_QUOTES)
configure_file(version.c.in version.c ESCAPE_QUOTES)

target_sources(neosocksd
    PRIVATE
    "${CMAKE_CURRENT_BINARY_DIR}/config.h"
    "${CMAKE_CURRENT_BINARY_DIR}/version.c"
)

# =============================================================================
# tests
# =============================================================================

if(WITH_RULESET)
    add_unit_test(socks_test
        SRCS socks_test.c
        MOCK_SRCS socks.c
        MOCK_DEFINITIONS
            socket_set_cloexec=test_socket_set_cloexec
            socket_set_nonblock=test_socket_set_nonblock
            sa_equals=test_sa_equals
            sa_format=test_socks_sa_format
            send=test_socks_send
            malloc=test_context_malloc)
    # A compiler alias renames glibc's GNU transparent-union declaration,
    # which GCC rejects at call sites under -pedantic. Wrap only this test
    # executable; its fixture injections call __real_sendto directly.
    target_link_options(socks_test PRIVATE "-Wl,--wrap=sendto")
    add_unit_test(http_proxy_test
        SRCS http_proxy_test.c proto/http.c proto/codec.c
        MOCK_SRCS http_proxy.c
        MOCK_DEFINITIONS malloc=test_context_malloc)
    add_unit_test(api_server_test
        SRCS api_server_test.c proto/http.c proto/codec.c
             "${CMAKE_CURRENT_BINARY_DIR}/version.c"
        MOCK_SRCS api_server.c
        MOCK_DEFINITIONS content_writer=test_content_writer
            malloc=test_context_malloc
            content_reader_vbuf=test_content_reader_vbuf)
    # Reach the real vendored memory reader and codec constructor allocations.
    target_link_options(api_server_test PRIVATE "-Wl,--wrap=malloc,--wrap=free")
    add_unit_test(api_client_test
        SRCS api_client_test.c
        MOCK_SRCS api_client.c
        MOCK_DEFINITIONS malloc=test_context_malloc
            realloc=test_buffer_realloc
            content_writer=test_request_content_writer)
    # Redirect collaborator vbuffers without applying api_client's other mocks.
    add_library(api_client_test_buffer_impl OBJECT
        http_client.c proto/http.c proto/codec.c
        "${PROJECT_SOURCE_DIR}/contrib/csnippets/utils/buffer.c")
    target_include_directories(api_client_test_buffer_impl PRIVATE
        $<TARGET_PROPERTY:api_client_test,INCLUDE_DIRECTORIES>)
    target_compile_options(api_client_test_buffer_impl PRIVATE
        $<TARGET_PROPERTY:api_client_test,COMPILE_OPTIONS>)
    target_compile_definitions(api_client_test_buffer_impl PRIVATE
        $<TARGET_PROPERTY:api_client_test,COMPILE_DEFINITIONS>
        realloc=test_buffer_realloc)
    target_link_libraries(api_client_test_buffer_impl PRIVATE csnippets miniz)
    target_sources(api_client_test PRIVATE $<TARGET_OBJECTS:api_client_test_buffer_impl>)
    # Keep native stream allocation injection separate from the vbuffer seam.
    target_link_options(api_client_test PRIVATE "-Wl,--wrap=malloc,--wrap=free")
    target_compile_options(api_client_test PRIVATE -fno-builtin-malloc)
    target_compile_options(api_client_test_mock_impl PRIVATE -fno-builtin-malloc)
endif()

add_unit_test(forward_test
    SRCS forward_test.c
    MOCK_SRCS forward.c
    MOCK_DEFINITIONS ev_timer_start=test_ev_timer_start
        malloc=test_context_malloc)
set_tests_properties(forward_test PROPERTIES TIMEOUT 10)
add_unit_test(conf_test
    SRCS conf_test.c proto/codec.c "${CMAKE_CURRENT_BINARY_DIR}/version.c"
    MOCK_SRCS conf.c
    MOCK_DEFINITIONS strlen=test_conf_strlen malloc=test_conf_malloc
        luaL_newstate=test_conf_newstate lua_close=test_conf_close
        io_stream_close=test_conf_stream_close
    WITH_LUA)
file(MAKE_DIRECTORY "${PROJECT_BINARY_DIR}/tmp")
target_compile_definitions(conf_test PRIVATE
    TEST_TMPDIR="${PROJECT_BINARY_DIR}/tmp")
add_unit_test(transfer_test
    SRCS transfer_test.c
    MOCK_SRCS transfer.c
    MOCK_DEFINITIONS
        malloc=test_transfer_malloc
        free=test_transfer_free
        dispatcher_create=test_dispatcher_create
        dispatcher_destroy=test_dispatcher_destroy
        ev_loop_new=test_ev_loop_new
        ev_loop_destroy=test_ev_loop_destroy
        thrd_create=test_thrd_create
        thrd_join=test_thrd_join
        dispatcher_invoke=test_dispatcher_invoke
        dispatcher_tick=test_dispatcher_tick
        ev_break=test_ev_break
        pipe2=test_pipe2
        splice=test_splice
        recv=test_recv
        send=test_send
        ev_io_start=test_ev_io_start
    WITH_THREADS)
# glibc's fortified recv redirects to the literal recv symbol, bypassing the
# test_recv substitution. Keep every receive visible to this test's probe.
target_compile_options(transfer_test_mock_impl PRIVATE -U_FORTIFY_SOURCE)
add_unit_test(server_test
    SRCS server_test.c conf.c proto/codec.c "${CMAKE_CURRENT_BINARY_DIR}/version.c"
    MOCK_SRCS server.c
    MOCK_DEFINITIONS
        accept=test_accept
        socket_set_cloexec=test_socket_set_cloexec
        socket_set_nonblock=test_socket_set_nonblock
    WITH_LUA)
set_tests_properties(server_test PROPERTIES TIMEOUT 10)
# glibc exposes accept() with a transparent-union argument under _GNU_SOURCE.
# Keep the declaration in its portable struct-pointer form for this alias.
target_compile_options(server_test_mock_impl PRIVATE -U_GNU_SOURCE)
add_unit_test(http_test
    SRCS proto/http_test.c proto/codec.c
    MOCK_SRCS proto/http.c
    MOCK_DEFINITIONS http_date=test_http_date)
add_unit_test(codec_test
    SRCS proto/codec_test.c
    MOCK_SRCS proto/codec.c
    MOCK_DEFINITIONS mz_crc32=test_mz_crc32)
# Reach the real io_bufreader allocation as well as codec allocations without
# recompiling the vendored memory module with test substitutions.
target_link_options(codec_test PRIVATE "-Wl,--wrap=malloc" "-Wl,--wrap=free")
# Drive the decompression-bomb cap at a small size instead of the 2 GiB
# production default, so the abort is reachable without producing gigabytes.
# Kept above the largest legitimate round-trip case (100000 bytes) so only the
# bomb case trips it.
target_compile_definitions(codec_test PRIVATE CODEC_MAX_INFLATE=1048576
    TEST_TMPDIR="${PROJECT_BINARY_DIR}/tmp")
target_compile_definitions(codec_test_mock_impl PRIVATE CODEC_MAX_INFLATE=1048576)
# main_test: black-box / integration tests against the real modules, plus the
# project fuzz suite. This is the only test executable that links several real
# modules together instead of mocking collaborators.
add_unit_test(main_test
    SRCS main_test.c dialer.c util.c resolver.c
         server.c server.h socks.c socks.h http_proxy.c http_proxy.h
         transfer.c transfer.h proto/http.c proto/http.h proto/codec.c proto/codec.h
         "${CMAKE_CURRENT_BINARY_DIR}/version.c"
    WITH_RULESET WITH_THREADS WITH_CARES)
# dialer_test: isolated white-box tests for dialer.c; collaborators are mocked
# or driven through raw loopback peers, so only leaf modules are linked.
add_unit_test(dialer_test
    SRCS dialer_test.c util.c
         "${CMAKE_CURRENT_BINARY_DIR}/version.c"
    MOCK_SRCS dialer.c resolver.c
    MOCK_DEFINITIONS
        connect=test_connect
        malloc=test_malloc
        socket_set_cloexec=test_socket_set_cloexec
        socket_set_nonblock=test_socket_set_nonblock
    WITH_RULESET WITH_THREADS WITH_CARES)
# glibc exposes connect() with a transparent-union argument under _GNU_SOURCE.
# Keep the declaration in its portable struct-pointer form for this alias.
target_compile_options(dialer_test_mock_impl PRIVATE -U_GNU_SOURCE)
add_unit_test(resolver_test
    SRCS resolver_test.c
    MOCK_SRCS resolver.c
    MOCK_DEFINITIONS
        malloc=test_resolver_malloc
        sa_format=test_resolver_sa_format
        free=test_resolver_free
        ares_init_options=test_ares_init_options
        ares_destroy=test_ares_destroy
        ares_set_servers_ports_csv=test_ares_set_servers_ports_csv
        ares_dup=test_ares_dup
        ares_timeout=test_ares_timeout
        ev_timer_again=test_ev_timer_again
    WITH_CARES)
add_unit_test(util_test
    SRCS util_test.c "${CMAKE_CURRENT_BINARY_DIR}/version.c"
    MOCK_SRCS util.c
    MOCK_DEFINITIONS setsockopt=test_util_setsockopt
    WITH_RULESET WITH_CARES)
add_unit_test(http_client_test
    SRCS http_client_test.c http_client.c proto/http.c proto/codec.c)

if(WITH_LUA)
    add_unit_test(regex_test
        SRCS ruleset/regex_test.c
        MOCK_SRCS ruleset/regex.c
        MOCK_DEFINITIONS regexec=test_regexec
        NO_LIBEV WITH_LUA)
    add_unit_test(time_test
        SRCS ruleset/time_test.c
        MOCK_SRCS ruleset/time.c
        MOCK_DEFINITIONS clock_gettime=test_clock_gettime
        NO_LIBEV WITH_LUA)
endif()

if(WITH_RULESET)
    add_unit_test(base_test
        SRCS ruleset/base_test.c proto/codec.c
             util.c dialer.c resolver.c
             "${CMAKE_CURRENT_BINARY_DIR}/version.c"
        MOCK_SRCS ruleset/base.c
        MOCK_DEFINITIONS clock_gettime=test_clock_gettime
            lua_resume=test_base_resume lua_setfield=test_base_setfield
            lua_checkstack=test_base_checkstack
        WITH_LUA WITH_CARES)
    add_unit_test(marshal_test
        SRCS ruleset/marshal_test.c ruleset/base.c
             proto/codec.c util.c dialer.c resolver.c
             "${CMAKE_CURRENT_BINARY_DIR}/version.c"
        MOCK_SRCS ruleset/marshal.c
            "${PROJECT_SOURCE_DIR}/contrib/csnippets/utils/buffer.c"
        MOCK_DEFINITIONS realloc=test_buffer_realloc
        WITH_LUA WITH_CARES)
    add_unit_test(zlib_test
        SRCS ruleset/zlib_test.c ruleset/base.c
             proto/codec.c util.c dialer.c resolver.c
             "${CMAKE_CURRENT_BINARY_DIR}/version.c"
        MOCK_SRCS ruleset/zlib.c
            "${PROJECT_SOURCE_DIR}/contrib/csnippets/utils/buffer.c"
        MOCK_DEFINITIONS realloc=test_buffer_realloc
            io_memreader=test_zlib_memreader
            io_heapwriter=test_zlib_heapwriter
            io_stream_write=test_zlib_stream_write
            io_stream_close=test_zlib_stream_close
            free=test_zlib_free
            codec_zlib_writer=test_zlib_writer
            codec_zlib_reader=test_zlib_reader
            codec_gzip_writer=test_gzip_writer
            codec_gzip_reader=test_gzip_reader
        WITH_LUA WITH_CARES)
endif()

# neosocksd binary early-exit integration tests.
# These cover main.c code paths that cannot be reached from unit tests.
# Each scenario exits before the event loop, so the tests complete quickly.
#
# Each one requires the exact EXIT_FAILURE status and the diagnostic of the
# path it covers, so a daemon that fails earlier or for another reason does
# not pass. A sanitizer report also ends in exit status 1, so any report on
# the output fails the test as well.
function(add_early_exit_test name expect)
    add_test(NAME ${name} COMMAND sh -c [==[
expect=$1
shift
out=$("$@" 2>&1)
status=$?
printf '%s\n' "$out"
[ "$status" = 1 ] || { echo "expected exit status 1, got $status"; exit 1; }
case $out in
*"$expect"*) ;;
*) echo "missing the expected diagnostic: $expect"; exit 1 ;;
esac
]==] ${name} "${expect}" "$<TARGET_FILE:neosocksd>" ${ARGN})
    set_tests_properties(${name} PROPERTIES
        FAIL_REGULAR_EXPRESSION "Sanitizer|runtime error" TIMEOUT 5)
endfunction()

# --help: covers print_usage() in conf.c and the early-exit path in main().
add_early_exit_test(neosocksd_help "usage: " --help)

# No listen address: conf_parseargs succeeds but conf_check fails.
add_early_exit_test(neosocksd_no_listen "configuration check failed")

# Unknown argument: conf_parseargs returns false immediately.
add_early_exit_test(neosocksd_bad_arg "unknown argument: `--zz-invalid-arg'"
    --zz-invalid-arg)

# --auth-required with no ruleset: nothing would check the credentials, so
# main() must refuse to start rather than run an open proxy.
if(WITH_RULESET)
    add_early_exit_test(neosocksd_auth_without_ruleset
        "authentication requires a ruleset" -l 127.0.0.1:0 --auth-required)
endif()

# --dump-config writes the configured listener to stdout on success.
if(WITH_LUA)
    add_test(NAME neosocksd_dump_config COMMAND sh -c [==[
out=$("$@") || exit $?
printf '%s\n' "$out" | grep -Eq '^[[:space:]]*listen = "127\.0\.0\.1:1080",$' ||
    { echo "configured listener missing from stdout"; exit 1; }
]==] neosocksd_dump_config "$<TARGET_FILE:neosocksd>" -l 127.0.0.1:1080 --dump-config)
    set_tests_properties(neosocksd_dump_config PROPERTIES TIMEOUT 5)
endif()

# Full bootstrap: start a server on ephemeral ports, let the event loop run,
# then SIGTERM it. Covers app_run() setup, the main event loop, the SIGTERM
# handler and the graceful shutdown / cleanup path in main.c.
#
# The signal is only safe once main() has reached server_start(): until the
# SIGTERM watcher is registered the signal keeps its default disposition and
# kills the daemon, which then exits 143 and fails the test. Waiting a fixed
# duration for that both delays every run and breaks on a machine loaded
# enough to miss the deadline, so this waits for the event instead. The daemon
# runs at --loglevel 6 with its output on a pipe, and the reader blocks until
# the line main() logs right after server_start() returns, signals on it, then
# requires a clean exit. Reading the daemon's own output also ends the wait
# when it dies during startup -- the pipe carries its exit status and then
# reaches EOF -- so a daemon that never starts fails the test rather than
# hanging it; one that starts but never becomes ready is bounded by the
# TIMEOUT property below. The inner shell prints the pid it is about to
# become, so the reader has it before any daemon output can arrive.
add_test(NAME neosocksd_run_and_terminate COMMAND sh -c [==[
{
    sh -c 'echo "@pid $$"; exec "$@"' neosocksd_run_and_terminate \
        '$<TARGET_FILE:neosocksd>' -l 127.0.0.1:0 --http 127.0.0.1:0 \
        --api 127.0.0.1:0 --loglevel 6 2>&1 &
    wait $!
    echo "@status $?"
} | {
    IFS= read -r line || { echo "the daemon produced no output"; exit 1; }
    case $line in
    "@pid "*) pid=${line#@pid } ;;
    *) echo "unexpected first line: $line"; exit 1 ;;
    esac
    ready=0
    status=
    while IFS= read -r line; do
        case $line in
        "@status "*)
            status=${line#@status }
            continue
            ;;
        esac
        printf '%s\n' "$line"
        case $line in
        *"starting the main event loop"*)
            ready=1
            kill -TERM "$pid"
            ;;
        esac
    done
    [ "$ready" = 1 ] || { echo "the daemon exited before it was ready"; exit 1; }
    [ "$status" = 0 ] || { echo "the daemon exited with status ${status:-unknown}"; exit 1; }
}
]==])
set_tests_properties(neosocksd_run_and_terminate PROPERTIES TIMEOUT 20)

if(WITH_RULESET)
    # Boot config: covers the ruleset/boot bootstrap path in main.c and runs
    # the in-tree Lua integration suite, which self-terminates via os.exit(0).
    # The suite binds listeners it later dials back by address, so it cannot
    # let the kernel pick their ports. NEOSOCKSD_TEST_ID hands it a number no
    # other live process shares -- the shell's PID, which exec makes the
    # daemon's -- and it derives a loopback address of its own from that, so
    # a concurrent run of the same suite from another build tree does not
    # collide with this one.
    add_test(NAME neosocksd_boot_config
        COMMAND sh -c "export NEOSOCKSD_TEST_ID=$$; exec '$<TARGET_FILE:neosocksd>' -c tests/boot.lua")
    set_tests_properties(neosocksd_boot_config PROPERTIES
        WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}" TIMEOUT 60)
endif()
