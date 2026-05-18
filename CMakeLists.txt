cmake_minimum_required(VERSION 3.16)
project(tcp_from_scratch CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

option(TFS_BUILD_TESTS "Build unit tests" ON)
option(TFS_ENABLE_ASAN "Build with AddressSanitizer (Debug only)" OFF)

add_compile_options(
    -Wall -Wextra -Wpedantic -Wshadow
    -fno-omit-frame-pointer
)
if(CMAKE_BUILD_TYPE STREQUAL "Debug" AND TFS_ENABLE_ASAN)
    add_compile_options(-fsanitize=address -fsanitize=undefined -g)
    add_link_options(-fsanitize=address -fsanitize=undefined)
endif()

include_directories(include)

# Core library — protocol parsers + TCP state machine
add_library(tfs_core
    src/net.cpp
    src/ethernet.cpp
    src/ipv4.cpp
    src/icmp.cpp
    src/tcp.cpp
)
target_include_directories(tfs_core PUBLIC include)

# TAP I/O wrapper — Linux-only
add_library(tfs_tap src/tap.cpp)
target_include_directories(tfs_tap PUBLIC include)

# Echo server binary
add_executable(tcp-echo cmd/tcp-echo/main.cpp)
target_link_libraries(tcp-echo PRIVATE tfs_core tfs_tap)

# Tests
if(TFS_BUILD_TESTS)
    include(FetchContent)
    FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.tar.gz
    )
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)

    enable_testing()
    add_executable(tfs_tests
        tests/test_checksum.cpp
        tests/test_parsers.cpp
        tests/test_tcp.cpp
    )
    target_link_libraries(tfs_tests PRIVATE tfs_core gtest gtest_main)

    include(GoogleTest)
    gtest_discover_tests(tfs_tests)
endif()
