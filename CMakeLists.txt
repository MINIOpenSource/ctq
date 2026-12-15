cmake_minimum_required(VERSION 3.16)

# Resolve version from -DCTQ_VERSION=..., git tag, or fallback to 0.0.0-dev
set(CTQ_VERSION "" CACHE STRING "Override CTQuery version (e.g. 0.1.1 or v0.1.1)")
if(NOT CTQ_VERSION)
    find_package(Git QUIET)
    if(GIT_FOUND)
        execute_process(
            COMMAND "${GIT_EXECUTABLE}" describe --tags --exact-match
            WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
            OUTPUT_VARIABLE _ctq_git_exact_tag
            RESULT_VARIABLE _ctq_git_exact_res
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
        if(_ctq_git_exact_res EQUAL 0 AND _ctq_git_exact_tag)
            set(CTQ_VERSION "${_ctq_git_exact_tag}")
        else()
            execute_process(
                COMMAND "${GIT_EXECUTABLE}" describe --tags --always --dirty
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                OUTPUT_VARIABLE _ctq_git_desc
                RESULT_VARIABLE _ctq_git_desc_res
                OUTPUT_STRIP_TRAILING_WHITESPACE
                ERROR_QUIET
            )
            if(_ctq_git_desc_res EQUAL 0 AND _ctq_git_desc)
                set(CTQ_VERSION "${_ctq_git_desc}")
            endif()
        endif()
    endif()
endif()
if(NOT CTQ_VERSION)
    set(CTQ_VERSION "0.0.0-dev")
endif()
string(REGEX REPLACE "^[vV]" "" CTQ_VERSION_STR "${CTQ_VERSION}")

if(CTQ_VERSION_STR MATCHES "^([0-9]+)\\.([0-9]+)\\.([0-9]+)")
    set(CTQ_VERSION_MAJOR "${CMAKE_MATCH_1}")
    set(CTQ_VERSION_MINOR "${CMAKE_MATCH_2}")
    set(CTQ_VERSION_PATCH "${CMAKE_MATCH_3}")
else()
    set(CTQ_VERSION_MAJOR 0)
    set(CTQ_VERSION_MINOR 0)
    set(CTQ_VERSION_PATCH 0)
endif()

project(ctq VERSION "${CTQ_VERSION_MAJOR}.${CTQ_VERSION_MINOR}.${CTQ_VERSION_PATCH}" LANGUAGES C CXX)
message(STATUS "CTQuery version: ${CTQ_VERSION_STR}")

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

file(GLOB_RECURSE VENDOR_ZSTD_C "${CMAKE_CURRENT_SOURCE_DIR}/vendor/zstd_dec/*.c")
file(GLOB VENDOR_MINIZ_C "${CMAKE_CURRENT_SOURCE_DIR}/vendor/miniz/*.c")
file(GLOB VENDOR_NGHTTP2_C "${CMAKE_CURRENT_SOURCE_DIR}/vendor/nghttp2/*.c")
file(GLOB VENDOR_MBEDTLS_C "${CMAKE_CURRENT_SOURCE_DIR}/vendor/mbedtls/library/*.c")
file(GLOB VENDOR_SQLITE_C "${CMAKE_CURRENT_SOURCE_DIR}/vendor/sqlite3/*.c")

set(CTQ_VENDOR_SRCS ${VENDOR_ZSTD_C} ${VENDOR_MINIZ_C} ${VENDOR_NGHTTP2_C} ${VENDOR_MBEDTLS_C} ${VENDOR_SQLITE_C})
set(CTQ_LIB_SRCS
    src/registry.cpp
    src/common.cpp
    src/cache_db.cpp
    src/net_h2.cpp
    src/parquet.cpp
    src/engine.cpp
)
set(CTQ_CLI_SRCS
    src/mcp_manage.cpp
    src/tui.cpp
    src/serve_mcp.cpp
    src/main.cpp
)

set(CTQ_INC_DIRS
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}/vendor/mbedtls/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/vendor/mbedtls/library"
    "${CMAKE_CURRENT_SOURCE_DIR}/vendor/nghttp2/includes"
    "${CMAKE_CURRENT_SOURCE_DIR}/vendor/nghttp2"
    "${CMAKE_CURRENT_SOURCE_DIR}/vendor/zstd_dec"
    "${CMAKE_CURRENT_SOURCE_DIR}/vendor/zstd_dec/common"
    "${CMAKE_CURRENT_SOURCE_DIR}/vendor/miniz"
    "${CMAKE_CURRENT_SOURCE_DIR}/vendor/sqlite3"
)

set(CTQ_COMMON_DEFS
    CTQ_VERSION_MAJOR=${CTQ_VERSION_MAJOR}
    CTQ_VERSION_MINOR=${CTQ_VERSION_MINOR}
    CTQ_VERSION_PATCH=${CTQ_VERSION_PATCH}
    "CTQ_VERSION_STR=\"${CTQ_VERSION_STR}\""
    "MBEDTLS_CONFIG_FILE=\"${CMAKE_CURRENT_SOURCE_DIR}/vendor/mbedtls/ctq_mbedtls_config.h\""
    BUILDING_NGHTTP2
    NGHTTP2_STATICLIB
    ZSTD_LEGACY_SUPPORT=0
    ZSTD_DISABLE_ASM=1
    HUF_FORCE_DECOMPRESS_X1=1
    ZSTD_FORCE_DECOMPRESS_SEQUENCES_SHORT=1
    MINIZ_NO_STDIO
    MINIZ_NO_TIME
    MINIZ_NO_DEFLATE_APIS
    MINIZ_NO_ARCHIVE_APIS
    MINIZ_NO_ZLIB_COMPATIBLE_NAMES
    SQLITE_THREADSAFE=1
    SQLITE_OMIT_LOAD_EXTENSION=1
    SQLITE_OMIT_DEPRECATED=1
    SQLITE_OMIT_PROGRESS_CALLBACK=1
    SQLITE_OMIT_TCL_VARIABLE=1
    SQLITE_DEFAULT_MEMSTATUS=0
    SQLITE_DQS=0
    SQLITE_LIKE_DOESNT_MATCH_BLOBS=1
    SQLITE_TEMP_STORE=2
)
if(NOT WIN32)
    list(APPEND CTQ_COMMON_DEFS HAVE_ARPA_INET_H HAVE_NETINET_IN_H)
endif()

add_library(ctq_static STATIC ${CTQ_LIB_SRCS} ${CTQ_VENDOR_SRCS})
set_target_properties(ctq_static PROPERTIES OUTPUT_NAME ctq POSITION_INDEPENDENT_CODE ON)
target_include_directories(ctq_static PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include" PRIVATE ${CTQ_INC_DIRS})
target_compile_definitions(ctq_static PRIVATE ${CTQ_COMMON_DEFS})

add_library(ctq_shared SHARED ${CTQ_LIB_SRCS} ${CTQ_VENDOR_SRCS})
set_target_properties(ctq_shared PROPERTIES OUTPUT_NAME ctq POSITION_INDEPENDENT_CODE ON)
target_include_directories(ctq_shared PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include" PRIVATE ${CTQ_INC_DIRS})
target_compile_definitions(ctq_shared PRIVATE ${CTQ_COMMON_DEFS} CTQ_BUILD_SHARED)

add_executable(ctq ${CTQ_CLI_SRCS})
target_include_directories(ctq PRIVATE ${CTQ_INC_DIRS})
target_compile_definitions(ctq PRIVATE ${CTQ_COMMON_DEFS})
target_link_libraries(ctq PRIVATE ctq_static)

if(WIN32)
    target_link_libraries(ctq_static PUBLIC ws2_32 bcrypt advapi32)
    target_link_libraries(ctq_shared PRIVATE ws2_32 bcrypt advapi32)
    if(MINGW)
        target_link_options(ctq PRIVATE -static-libgcc -static-libstdc++ -Wl,-Bstatic -lwinpthread -Wl,-Bdynamic)
        target_link_options(ctq_shared PRIVATE -static-libgcc -static-libstdc++ -Wl,-Bstatic -lwinpthread -Wl,-Bdynamic)
    endif()
else()
    find_package(Threads REQUIRED)
    target_link_libraries(ctq_static PUBLIC Threads::Threads)
    target_link_libraries(ctq_shared PRIVATE Threads::Threads)
endif()
