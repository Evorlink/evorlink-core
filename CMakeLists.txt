cmake_minimum_required(VERSION 3.27)
project(
    evorlink-core
    VERSION 0.1.0
    DESCRIPTION "An experimental VPN core built with modern C++23, focused on networking, protocol design, and performance engineering."
    LANGUAGES C CXX
)

# Set C++ standard to C++23.
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Disable C++ extensions.
set(CMAKE_CXX_EXTENSIONS OFF)

# This project does not use C++ modules currently.
# Disable automatic module dependency scanning on CMake 3.28 and newer.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

# Enable export of compile commands for clang-tidy and other tools.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Options
option(EVORLINK_CORE_TESTS "Build evorlink-core tests" OFF)
option(EVORLINK_CORE_BENCHMARKS "Build evorlink-core benchmarks" OFF)
option(EVORLINK_CORE_EXAMPLES "Build evorlink-core examples" OFF)
option(EVORLINK_CORE_APPS "Build evorlink-core apps" OFF)

find_package(asio CONFIG REQUIRED)

# Build libs
add_subdirectory(libs)

# Build tests
if(EVORLINK_CORE_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# Build benchmarks
if(EVORLINK_CORE_BENCHMARKS)
    add_subdirectory(benchmarks)
endif()

# Build examples
if(EVORLINK_CORE_EXAMPLES)
    add_subdirectory(examples)
endif()

# Build apps
if(EVORLINK_CORE_APPS)
    add_subdirectory(apps)
endif()
