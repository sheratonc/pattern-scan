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
    add_executable(patscan tools/patscan.cpp)

    foreach(target demo test_pattern_scan bench patscan)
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

    # patscan CLI: golden output and exit status on tests/sample.bin.
    function(patscan_test name expected_rc args)
        add_test(NAME patscan-${name}
                 COMMAND ${CMAKE_COMMAND} -DTOOL=$<TARGET_FILE:patscan> "-DARGS=${args}"
                         -DWORKDIR=${CMAKE_CURRENT_SOURCE_DIR}/tests
                         -DEXPECTED=${CMAKE_CURRENT_SOURCE_DIR}/tests/expected/patscan-${name}.txt
                         -DEXPECTED_RC=${expected_rc}
                         -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_golden.cmake)
    endfunction()
    patscan_test(first 0 "48 8B ?? E8 ?? ?? ?? ?? 85 C0|sample.bin")
    patscan_test(all 0 "--all|48 8B ?? E8 ?? ?? ?? ?? 85 C0|sample.bin")
    patscan_test(context 0 "--all|-C|4|E8 ?? ?? ?? ?? 85 C0|sample.bin")
    patscan_test(color 0 "--color=always|48 8B ?? E8|sample.bin")
    patscan_test(no-match 1 "DE AD BE EF|sample.bin")
    patscan_test(bad-pattern 2 "48 ZZ|sample.bin")
    patscan_test(missing-file 2 "48 8B|does-not-exist.bin")
endif()
