cmake_minimum_required(VERSION 3.28)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
project(netfilter)

if(MSVC)
    add_compile_options(/WX)
else()
    add_compile_options(-Werror)
endif()

find_package(Catch2 3 REQUIRED)
if (Catch2_FOUND)
    include(Catch) # for tests
    enable_testing()
    message(STATUS "Catch2 found, test enabled")
endif()

include(cmake/project_funcs.cmake)

include_directories(${CMAKE_CURRENT_SOURCE_DIR})

add_subdirectory(netfilter)
add_subdirectory(windivert)
add_subdirectory(popl)
