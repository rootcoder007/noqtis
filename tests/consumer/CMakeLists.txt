# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Builds use.c against an installed noqtis found with find_package:
#   cmake -S tests/consumer -B b -DCMAKE_PREFIX_PATH=<prefix>
cmake_minimum_required(VERSION 3.20)
project(nqconsumer LANGUAGES C)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
# the version asked for: this tree's, or (NQWANT) that of the package under test
set(NQWANT 0.3 CACHE STRING "version of noqtis that find_package asks for")
find_package(noqtis ${NQWANT} CONFIG REQUIRED)
add_executable(use use.c)
target_link_libraries(use PRIVATE noqtis::noqtis)
