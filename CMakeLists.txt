cmake_minimum_required(VERSION 3.15)
project(pattern_scan CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(pattern_scan INTERFACE)
target_include_directories(pattern_scan INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

add_executable(demo examples/demo.cpp)
target_link_libraries(demo PRIVATE pattern_scan)

if(MSVC)
    target_compile_options(demo PRIVATE /W4 /permissive-)
else()
    target_compile_options(demo PRIVATE -Wall -Wextra -Wpedantic)
endif()
