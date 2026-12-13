cmake_minimum_required(VERSION 3.18)
project(perapp_spoof CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(perapp_spoof SHARED
    src/module.cpp
    src/hooks.cpp
    src/elf_hook.cpp
    src/resolver.cpp)

target_include_directories(perapp_spoof PRIVATE include src)
target_compile_options(perapp_spoof PRIVATE -O2 -Wall -Wextra -fno-rtti -fno-exceptions)
target_link_libraries(perapp_spoof PRIVATE log dl)
target_link_options(perapp_spoof PRIVATE -Wl,--build-id=none -Wl,--gc-sections -Wl,-s)
