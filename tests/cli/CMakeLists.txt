# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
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
# noqtis gpg, gpgv and apt sign as git, apt and rpm call them
# (tests/cli/gpg.sh, POSIX sh); the same against apt and dnf themselves
# is tests/interop/pqrepo.sh, which needs podman and a network
if(NOT WIN32)
  add_test(NAME tgpg COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/gpg.sh
           $<TARGET_FILE:nqcli>)
  set_tests_properties(tgpg PROPERTIES
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1"
    TIMEOUT 600)
endif()
# the same against apt (Ubuntu 24.04, Debian 12, 13, sid) and dnf and
# rpm (Fedora) in podman containers, with a network: minutes, so only
# when asked for (-DNQPQREPO=ON); it exits 77 (skipped) without podman
option(NQPQREPO "Test noqtis apt and rpm against apt and dnf in podman" OFF)
if(NQPQREPO AND NOT WIN32)
  add_test(NAME tpqrepo COMMAND sh ${PROJECT_SOURCE_DIR}/tests/skip.sh tpqrepo sh
           ${PROJECT_SOURCE_DIR}/tests/interop/pqrepo.sh
           $<TARGET_FILE:nqcli>)
  set_tests_properties(tpqrepo PROPERTIES SKIP_RETURN_CODE 77
                       TIMEOUT 3600)
endif()
# the profiles: keys, box, enc, sign, seal and what they refuse
# (tests/cli/prof.sh, POSIX sh); a max signature takes some 20 s
if(NOT WIN32)
  add_test(NAME tprof COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/prof.sh
           $<TARGET_FILE:nqcli>)
  set_tests_properties(tprof PROPERTIES
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1"
    TIMEOUT 900)
endif()
# noqtis vault and recovery: round trips, factors (a key file, the
# software token's key), recovery, rekey and tampering, two writers
# (tests/cli/vault.sh, POSIX sh). On Windows too, through the sh of Git
# for Windows or MSYS2 (LockFileEx, the vault state under USERPROFILE);
# the tool with its test hooks (a rekey stopped half-way) where it is
# built
find_program(NQSH sh)
if(NQSH)
  set(NQVTOK "-")
  if(NQTOK)
    set(NQVTOK $<TARGET_FILE:nqtok>)
  endif()
  set(NQVHK "")
  if(NOT WIN32)
    set(NQVHK $<TARGET_FILE:nqclit>)
  endif()
  add_test(NAME tvault COMMAND ${NQSH} ${CMAKE_CURRENT_SOURCE_DIR}/vault.sh
           $<TARGET_FILE:nqcli> ${NQVTOK} ${NQVHK})
  set_tests_properties(tvault PROPERTIES
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1"
    TIMEOUT 900)
endif()
# the FIDO2 factor against an authenticator (tests/cli/fido.sh): exits
# 77 (skipped) unless NQFIDODEV and NQFIDOPIN name one; the fido2 job of
# the CI runs it against a virtual authenticator on uhid
if(NOT WIN32)
  set(NQFPLUG "")
  if(NQLUKSON)
    set(NQFPLUG $<TARGET_FILE:nqluks>)
  endif()
  add_test(NAME tfido COMMAND sh ${PROJECT_SOURCE_DIR}/tests/skip.sh tfido
           sh ${CMAKE_CURRENT_SOURCE_DIR}/fido.sh
           $<TARGET_FILE:nqcli> ${NQFPLUG})
  set_tests_properties(tfido PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 600)
endif()
# noqtis luks and the token plugin end to end on LUKS2 volumes in files
# (tests/cli/luks.sh): root, cryptsetup and the device mapper, so it
# exits 77 (skipped) elsewhere; tests/cli/luks.ctr runs it in a
# privileged container
if(NQLUKSON)
  add_test(NAME tluks COMMAND sh ${PROJECT_SOURCE_DIR}/tests/skip.sh tluks
           sh ${CMAKE_CURRENT_SOURCE_DIR}/luks.sh
           $<TARGET_FILE:nqcli> $<TARGET_FILE:nqluks>)
  set_tests_properties(tluks PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 900)
endif()
# the tool driven by a program: help --json, --json and NOQTIS_ERRORS
# (tests/cli/json.sh, POSIX sh)
if(NOT WIN32)
  add_test(NAME tjsoncli COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/json.sh
           $<TARGET_FILE:nqcli>)
  set_tests_properties(tjsoncli PROPERTIES
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1"
    TIMEOUT 120)
endif()
# noqtis speed: every kind of algorithm, its options and refusals, the
# default set, and failing operations through the tool with its test
# hooks (tests/cli/speed.sh, POSIX sh); the default set times every
# algorithm once, a max-profile signature among them
if(NOT WIN32)
  add_test(NAME tspeed COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/speed.sh
           $<TARGET_FILE:nqcli> $<TARGET_FILE:nqclit>)
  set_tests_properties(tspeed PROPERTIES
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1"
    TIMEOUT 1800)
endif()
# version --check, whose question may not be answered, and both it and
# update against a release that tsad serves, through the tool with its
# test hooks (tests/cli/upd.sh, POSIX sh)
if(NOT WIN32)
  add_test(NAME tupd COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/upd.sh
           $<TARGET_FILE:nqcli> $<TARGET_FILE:nqclit> $<TARGET_FILE:tsad>)
  set_tests_properties(tupd PROPERTIES
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1"
    TIMEOUT 300)
endif()
# the packages' removal scripts and the files of apt hook install
# (tests/cli/rmscr.sh, POSIX sh): the conf goes only with the link
if(NOT WIN32)
  add_test(NAME trmscr COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/rmscr.sh
           ${PROJECT_SOURCE_DIR})
  set_tests_properties(trmscr PROPERTIES TIMEOUT 60)
endif()
# apt hook install as root refused where another user could write
# (tests/cli/hook.sh, POSIX sh), through the tool with its test hooks;
# skipped (exit 77) without /usr/bin/gpgv
if(NOT WIN32 AND NOT EMSCRIPTEN)
  add_test(NAME thook COMMAND sh ${PROJECT_SOURCE_DIR}/tests/skip.sh thook
           sh ${CMAKE_CURRENT_SOURCE_DIR}/hook.sh
           $<TARGET_FILE:nqclit>)
  set_tests_properties(thook PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
endif()
# tbl: interop with rmoriebricklayer, live, both ways (tests/interop/
# run.sh); skipped (exit 77) without Rscript and the R package
if(NOT WIN32)
  add_test(NAME tbl COMMAND sh ${PROJECT_SOURCE_DIR}/tests/skip.sh tbl
           sh ${PROJECT_SOURCE_DIR}/tests/interop/run.sh
           $<TARGET_FILE:nqcli> ${PROJECT_SOURCE_DIR}/tests)
  set_tests_properties(tbl PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 900)
endif()
# noqtis chat end to end: a local relay and three users
# (tests/cli/chat.sh, POSIX sh; exit 77, skipped, where the tool has no
# chat); and its relay and helpers from the inside (tchatr: cli/chat.c
# compiled into the test). Not on Windows, where chat is not built.
if(NOT WIN32)
  add_test(NAME tchat COMMAND sh ${PROJECT_SOURCE_DIR}/tests/skip.sh tchat
           sh ${CMAKE_CURRENT_SOURCE_DIR}/chat.sh
           $<TARGET_FILE:nqcli>)
  set_tests_properties(tchat PROPERTIES
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1"
    SKIP_RETURN_CODE 77
    TIMEOUT 1800)
  add_executable(tchatr tchatr.c)
  target_compile_options(tchatr PRIVATE ${NQWARN})
  target_link_libraries(tchatr PRIVATE nqd noqtis)
  add_test(NAME tchatr COMMAND tchatr)
  set_tests_properties(tchatr PROPERTIES
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1"
    TIMEOUT 300)
endif()
# the guards (docs/guards.md), minutes each, so only when asked for
# (-DNQGUARDS=ON; the guards workflow does): filesystem races and hostile
# paths against every command that writes files (tests/race, label race;
# NQRACE_SECS seconds a race), and noqtis gpgv and gpg beside GnuPG and
# sqv on the same command lines (tests/compat, label compat; exit 77,
# skipped, without gpg and gpgv)
option(NQGUARDS "Run the race and gpg compatibility guards" OFF)
if(NQGUARDS AND NOT WIN32)
  add_test(NAME trace COMMAND sh ${PROJECT_SOURCE_DIR}/tests/race/run.sh
           $<TARGET_FILE:nqcli>)
  add_test(NAME tcompat COMMAND sh ${PROJECT_SOURCE_DIR}/tests/skip.sh tcompat
           sh ${PROJECT_SOURCE_DIR}/tests/compat/run.sh
           $<TARGET_FILE:nqcli>)
  set_tests_properties(trace PROPERTIES LABELS race TIMEOUT 3600
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1")
  set_tests_properties(tcompat PROPERTIES LABELS compat TIMEOUT 900
    SKIP_RETURN_CODE 77
    ENVIRONMENT
    "ASAN_OPTIONS=exitcode=86;UBSAN_OPTIONS=exitcode=86:print_stacktrace=1")
endif()
