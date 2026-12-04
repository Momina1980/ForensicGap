
cmake_minimum_required(VERSION 3.20)

project(ForensicGap VERSION 1.7.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(ZLIB REQUIRED)

add_executable(ForensicGap_Test
    src/main.cpp
    src/logger.cpp
    src/core_activity.cpp
    src/registry_activity.cpp
    src/advanced_activity.cpp
    src/process_activity.cpp
    src/integrity_activity.cpp
)

target_include_directories(
    ForensicGap_Test PRIVATE include
)

target_link_libraries(
    ForensicGap_Test PRIVATE
    advapi32
    bcrypt
    ZLIB::ZLIB
)
