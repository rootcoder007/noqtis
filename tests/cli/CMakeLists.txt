# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Black-box tests of the noqtis tool: tcli runs it as a user would and
# checks exit codes, outputs and files. Plain C, so it runs on Windows too.
add_executable(tcli tcli.c)
target_compile_options(tcli PRIVATE ${NQWARN})
add_dependencies(tcli nqcli tsad)
# the software token `noqtis token` is tested against (tests/p11/tok.c)
if(NQTOK)
  target_compile_definitions(tcli PRIVATE NQTOKPATH="$<TARGET_FILE:nqtok>")
  add_dependencies(tcli nqtok)
endif()
# tsad: a local RFC 3161 TSA over HTTP, so seal --tsa needs no network
add_executable(tsad tsad.c)
target_compile_options(tsad PRIVATE ${NQWARN})
if(WIN32)
  target_link_libraries(tsad PRIVATE ws2_32)
endif()
add_test(NAME tcli COMMAND tcli $<TARGET_FILE:nqcli> $<TARGET_FILE:tsad>
         ${PROJECT_SOURCE_DIR}/tests
         WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
# the shell completions parse and offer every command and option the
# manual pages list
if(NOT WIN32)
  add_test(NAME comp COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/comp.sh
           ${PROJECT_SOURCE_DIR})
endif()
# tcli starts the tool some nine hundred times (two minutes in an
# unoptimised build on Windows); with NQCLIV it names each command on
# standard error, so the log of a run that reached the limit says where
# it was;
# a sanitizer report must not pass for the "invalid" exit status 1;
# NQCLIT: the tool with its test hooks (tests/nqd), for the checks that
# need them
set(NQCLIT "")
if(NOT WIN32)
  set(NQCLIT ";NQCLIT=$<TARGET_FILE:nqclit>")
endif()
set_tests_properties(tcli PROPERTIES
  ENVIRONMENT
  "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1;NQCLIV=1${NQCLIT}"
  TIMEOUT 1800)
# outputs cut by a signal, and standard output that cannot be written
# (tests/cli/out.sh, POSIX sh)
if(NOT WIN32)
  add_test(NAME tout COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/out.sh
           $<TARGET_FILE:nqcli> ${PROJECT_SOURCE_DIR}/tests)
  set_tests_properties(tout PROPERTIES
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1"
    TIMEOUT 300)
endif()
# version --check, whose question may not be answered (tests/cli/upd.sh,
# POSIX sh)
if(NOT WIN32)
  add_test(NAME tupd COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/upd.sh
           $<TARGET_FILE:nqcli>)
  set_tests_properties(tupd PROPERTIES
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1"
    TIMEOUT 120)
endif()
# tbl: interop with rmoriebricklayer, live, both ways (tests/interop/
# run.sh); skipped (exit 77) without Rscript and the R package
if(NOT WIN32)
  add_test(NAME tbl COMMAND sh ${PROJECT_SOURCE_DIR}/tests/interop/run.sh
           $<TARGET_FILE:nqcli> ${PROJECT_SOURCE_DIR}/tests)
  set_tests_properties(tbl PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 900)
endif()
