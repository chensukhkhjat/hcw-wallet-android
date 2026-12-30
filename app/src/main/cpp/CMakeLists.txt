cmake_minimum_required(VERSION 3.18.1)
project("hcw_native")

set(CMAKE_CXX_STANDARD 17)
find_package(openssl REQUIRED CONFIG)

add_library(
        hcw_native
        SHARED
        hcw_mobile.cpp
        jni_bridge.cpp
)

target_link_libraries(
        hcw_native
        openssl::ssl
        openssl::crypto
        log
)
