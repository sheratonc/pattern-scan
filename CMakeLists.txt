cmake_minimum_required(VERSION 3.15)
project(pattern_scan CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(pattern_scan INTERFACE)
target_include_directories(pattern_scan INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

# Examples, tests and the benchmark are only built when this is the top-level
# project, not when it is consumed with add_subdirectory().
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    add_executable(demo examples/demo.cpp)
    add_executable(test_pattern_scan tests/test_pattern_scan.cpp)
    add_executable(bench bench/bench.cpp)

    foreach(target demo test_pattern_scan bench)
        target_link_libraries(${target} PRIVATE pattern_scan)
        if(MSVC)
            target_compile_options(${target} PRIVATE /W4 /permissive-)
        else()
            target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
        endif()
    endforeach()

    enable_testing()
    add_test(NAME unit COMMAND test_pattern_scan)
    add_test(NAME demo COMMAND demo)
    set_tests_properties(demo PROPERTIES PASS_REGULAR_EXPRESSION "match at offset 0x2")
endif()
