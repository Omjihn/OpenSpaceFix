cmake_minimum_required(VERSION 3.20)
project(OpenSpaceFixNative VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(OSF_WITH_GNS "Link standalone GameNetworkingSockets from native/third_party" OFF)
option(OSF_WITH_GBE "Integrate gbe_fork interfaces from native/third_party" OFF)

add_subdirectory(native)
