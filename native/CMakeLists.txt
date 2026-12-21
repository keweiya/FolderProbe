cmake_minimum_required(VERSION 3.18)
project(folderprobe C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(folderprobe SHARED
    folder_probe.cpp
    xz/xz_crc32.c
    xz/xz_crc64.c
    xz/xz_dec_lzma2.c
    xz/xz_dec_stream.c)

target_compile_options(folderprobe PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_compile_options(folderprobe PRIVATE -fvisibility=hidden)
target_link_libraries(folderprobe log)
