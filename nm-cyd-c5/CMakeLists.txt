cmake_minimum_required(VERSION 3.16)

set(EXTRA_COMPONENT_DIRS ${CMAKE_SOURCE_DIR}/../components)
list(APPEND EXTRA_COMPONENT_DIRS ${CMAKE_SOURCE_DIR}/../waveshare-c5/components/sc_plat)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)

project(sniffcheck_cyd)
