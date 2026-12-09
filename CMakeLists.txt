# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
cmake_minimum_required(VERSION 3.20)
project(noqtis VERSION 0.3.0 LANGUAGES C)

# compile_commands.json in the build tree, for clangd and other editors
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# C11 unless the builder asks for a later standard (-DCMAKE_C_STANDARD=23:
# then nqwipe uses memset_explicit where the C library has it)
if(NOT DEFINED CMAKE_C_STANDARD)
  set(CMAKE_C_STANDARD 11)
endif()
# WASI: wasm-ld gives a program 64 KiB of stack, less than ML-DSA (masked)
# and HQC use; programs linked here get 8 MiB, as the npm build does
if(CMAKE_SYSTEM_NAME STREQUAL "WASI")
  add_link_options(-Wl,-z,stack-size=8388608)
endif()
set(CMAKE_C_STANDARD_REQUIRED ON)

# No fused multiply-add: a compiler that contracts a*b+c into one instruction
# (clang by default, on arm64 and with -mfma) rounds once where the others round
# twice, and the statistics in a data record came out a few last digits apart
# between an optimised arm64 build and the rest.
if(CMAKE_C_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
  if(CMAKE_C_COMPILER_ID MATCHES "Clang")
    # clang-cl takes the option only through /clang:
    add_compile_options(/clang:-ffp-contract=off)
  endif()
elseif(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(-ffp-contract=off)
endif()

# 32-bit x86: do floating point in SSE2, not the x87 stack. x87 keeps 80-bit
# intermediates, so the statistics a data record holds came out a few last
# digits away from every other platform's, and a record made elsewhere did
# not recompute to the same numbers here.
if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64|i[3-6]86|x86)$"
   AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT EMSCRIPTEN AND NOT CMAKE_SYSTEM_NAME MATCHES "WASI")
  add_compile_options(-msse2 -mfpmath=sse)
endif()
set(CMAKE_C_EXTENSIONS OFF)

option(NQWERROR "Treat warnings as errors" ON)
option(NQSAN "Build with AddressSanitizer and UBSan" OFF)
# line and branch coverage of the library by its own tests (gcc --coverage;
# tests/cov.sh runs them and reports per folder): a measuring build only
option(NQCOV "Build with gcov coverage counters" OFF)
option(NQTESTS "Build the tests" ON)
option(NQSHARED "Build a shared library instead of a static one" OFF)
option(NQCLI "Build the noqtis command-line tool" ON)
option(NQCT "Build the dudect and TVLA harnesses in ct/" OFF)
option(NQTVLA "Compile the TVLA leakage hooks (a test build, never a release)" OFF)
# the differential test against rmoriebricklayer (tests/diff): needs
# Rscript and the R package when it runs, never to build
option(NQDIFF "Build the differential test against rmoriebricklayer" OFF)
# the TLS client (src/tls: TLS 1.3, and TLS 1.2 as a fallback) and the
# HTTPS client (src/web, nqhreq) in the public API, the tool's https://
# URLs and `noqtis get`. Off: nqtl* and nqhreq return NQENOSUP, nothing
# links sockets or threads, and the tests reach the client through its
# internal API
option(NQTLS "Build the TLS and HTTPS client" ON)
# The algorithms alone, for firmware, bootloaders and kernels: no files,
# no network, no operating system random source (nqsetrng) and no
# default allocator (nqsetal); the library then needs at most memcpy,
# memmove, memset and strcmp of the C library, at -O0 to -O3 and -Os
# (ci.yml kernopt; a compiler may emit fewer, and Apple's clang adds
# bzero for a macOS kext). Implies no CLI, no tests and no TLS.
option(NQFREE "Build the freestanding, algorithms-only library" OFF)
# with NQFREE: keep stack protection (-fstack-protector-strong), for a
# target that provides __stack_chk_fail (and __stack_chk_guard where the
# CPU keeps the canary in memory), as the Linux kernel and many RTOSes do
option(NQFREESSP "Freestanding build with stack protection" OFF)
# NQKERN: the freestanding build for an operating system's kernel (Linux,
# Windows, the BSDs): the working memory of every algorithm comes from the
# allocator the caller gives with nqsetal (kmalloc, ExAllocatePool2), none
# of it from the stack, and no function's frame exceeds NQKERNFRAME bytes,
# which the compiler checks (kernel stacks are 8 to 16 KiB)
option(NQKERN "Freestanding build for kernels: small stack frames" OFF)
set(NQKERNFRAME 1024 CACHE STRING "NQKERN: the largest stack frame allowed, in bytes")
if(NQKERN)
  set(NQFREE ON CACHE BOOL "" FORCE)
endif()
# nqd, the data layer (nqd/, include/nqd.h): data records, CSV schemas,
# drift; a separate library on the public API, outside the core
option(NQDATA "Build the data layer nqd" ON)
if(NQFREE)
  set(NQDATA OFF CACHE BOOL "" FORCE)
  set(NQCLI OFF CACHE BOOL "" FORCE)
  set(NQTESTS OFF CACHE BOOL "" FORCE)
  set(NQTLS OFF CACHE BOOL "" FORCE)
  set(NQMAN OFF CACHE BOOL "" FORCE)
endif()

# C23's memset_explicit for nqwipe, when the build is C23 or later and
# the C library declares it (glibc 2.43, for one)
if(CMAKE_C_STANDARD GREATER_EQUAL 23)
  include(CheckCSourceCompiles)
  check_c_source_compiles("#include <string.h>
int main(void) {
  char b[1] = {1};
  memset_explicit(b, 0, sizeof b);
  return b[0];
}" NQHAVEMSX)
  if(NQHAVEMSX)
    add_compile_definitions(NQHAVEMSX)
  endif()
endif()

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

if(WIN32)
  # fopen() and sscanf() are ISO C; MSVC's "use the _s variant" deprecation
  # would otherwise fail the build under /WX
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
endif()

if(MSVC)
  set(NQWARN /W4)
  if(NQWERROR)
    list(APPEND NQWARN /WX)
  endif()
else()
  set(NQWARN -Wall -Wextra -Wpedantic -Wconversion -Wshadow
      -Wstrict-prototypes -Wcast-qual -Wvla -Wmissing-prototypes)
  if(NQWERROR)
    list(APPEND NQWARN -Werror)
  endif()
endif()

if(NQTLS)
  add_compile_definitions(NQTLSON)
endif()
if(NQFREE)
  add_compile_definitions(NQFREE)
  if(NQKERN)
    add_compile_definitions(NQKERN)
    # an error even without NQWERROR; clang takes the -Werror form bare.
    # (MSVC has no such flag)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
      add_compile_options(-Wframe-larger-than=${NQKERNFRAME}
        $<IF:$<C_COMPILER_ID:GNU>,-Werror=frame-larger-than=${NQKERNFRAME},-Werror=frame-larger-than>)
    endif()
  endif()
  # no libc hardening the target may not have: compilers that turn on
  # stack protection or _FORTIFY_SOURCE by default (Ubuntu, Debian) would
  # make the library call __stack_chk_fail and __memcpy_chk. _FORTIFY_SOURCE
  # stays off (its __*_chk functions are the C library's); NQFREESSP keeps
  # stack protection for a target that has its own __stack_chk_fail.
  if(NOT MSVC)
    add_compile_options(-U_FORTIFY_SOURCE)
    if(NQFREESSP)
      add_compile_options(-fstack-protector-strong)
    else()
      add_compile_options(-fno-stack-protector)
    endif()
  endif()
endif()

if(NQSAN AND NOT MSVC)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer
                      -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()
if(NQCOV AND NOT MSVC)
  add_compile_options(--coverage -O0)
  # a run a signal ends writes its counters first (cli/io.c, die)
  add_compile_definitions(NQCOV)
  add_link_options(--coverage)
endif()

# every module is a folder under src/; its .c files make up the library.
# They compile once, as objects with every symbol hidden except those
# noqtis.h marks NQAPI; the installed library and the test library are
# both made from these objects.
# src/tls compiles twice: for the library, and with NQTEST (its test
# hooks, src/tls/tls.h) for the test library alone.
file(GLOB NQSRC CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/src/*/*.c)
# src/web (the HTTPS client, nqhreq) goes with src/tls: the same two
# builds, and nothing of it in the freestanding library
file(GLOB NQTLSRC CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/src/tls/*.c
     ${PROJECT_SOURCE_DIR}/src/web/*.c)
list(REMOVE_ITEM NQSRC ${NQTLSRC})
if(NQFREE)
  # the algorithm modules and the API over them; not cap/ (files and
  # capsules), der/ or cls/ (certificates), the JSON reader or tls/
  set(NQSRC "")
  foreach(m core hash drbg mldsa slh mlkem hqc frodo xdh ed msk api)
    file(GLOB s CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/src/${m}/*.c)
    list(APPEND NQSRC ${s})
  endforeach()
  list(REMOVE_ITEM NQSRC ${PROJECT_SOURCE_DIR}/src/core/json.c)
  # the AES block cipher alone, for eFrodoKEM-AES (not the modes of aead/)
  list(APPEND NQSRC ${PROJECT_SOURCE_DIR}/src/aead/aes.c)
  set(NQTLSRC "")
endif()
function(nqobjlib name)
  add_library(${name} OBJECT ${ARGN})
  target_include_directories(${name}
    PUBLIC ${PROJECT_SOURCE_DIR}/include
    PRIVATE ${PROJECT_SOURCE_DIR}/src)
  target_compile_options(${name} PRIVATE ${NQWARN})
  target_compile_definitions(${name} PRIVATE NQBUILD)
  if(NQTVLA)
    target_compile_definitions(${name} PRIVATE NQTVLA)
  endif()
  set_target_properties(${name} PROPERTIES
    C_VISIBILITY_PRESET hidden
    POSITION_INDEPENDENT_CODE ${NQSHARED})
  if(NQSHARED AND WIN32)
    target_compile_definitions(${name} PRIVATE NQDLL)
  endif()
endfunction()
nqobjlib(nqobj ${NQSRC})
# the FIDO2 factor of the unlock module (src/unlk, nqukfido): libfido2
# when pkg-config finds it, else nqukfido answers NQENOSUP. OFF keeps
# it out even where it is installed.
option(NQFIDO "FIDO2 hmac-secret factor through libfido2, when found" ON)
set(NQFIDOLIB "")
if(NQFIDO AND NOT NQFREE)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(FIDO2 QUIET IMPORTED_TARGET libfido2)
  endif()
  if(FIDO2_FOUND)
    target_compile_definitions(nqobj PRIVATE NQFIDO)
    target_include_directories(nqobj PRIVATE ${FIDO2_INCLUDE_DIRS})
    set(NQFIDOLIB PkgConfig::FIDO2)
    message(STATUS "noqtis: FIDO2 factor through libfido2 ${FIDO2_VERSION}")
  endif()
endif()
set(NQOBJS $<TARGET_OBJECTS:nqobj>)
if(NQTLSRC)
  nqobjlib(nqtl ${NQTLSRC})
  list(APPEND NQOBJS $<TARGET_OBJECTS:nqtl>)
endif()

if(NQSHARED)
  add_library(noqtis SHARED ${NQOBJS})
  # the soname is the major version alone, 0 through every 0.x release:
  # none of them breaks the ABI of an earlier one (packaging/abi.sh)
  set_target_properties(noqtis PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR})
  # OpenBSD's linker finds only libfoo.so.<major>.<minor>: two numbers,
  # and no libfoo.so.<major> link
  if(CMAKE_SYSTEM_NAME STREQUAL "OpenBSD")
    set_target_properties(noqtis PROPERTIES
      VERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}
      SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR})
  endif()
  # ELF: symbol versions from src/noqtis.map (macOS and Windows have none)
  include(CheckLinkerFlag)
  set(NQMAP ${PROJECT_SOURCE_DIR}/src/noqtis.map)
  check_linker_flag(C "-Wl,--version-script=${NQMAP}" NQHAVEMAP)
  if(NQHAVEMAP AND NOT APPLE AND NOT WIN32)
    target_link_options(noqtis PRIVATE "-Wl,--version-script=${NQMAP}")
    set_property(TARGET noqtis APPEND PROPERTY LINK_DEPENDS ${NQMAP})
  endif()
  if(WIN32)
    # noqtis-0.dll beside the noqtis.lib import library
    set_target_properties(noqtis PROPERTIES PREFIX ""
      RUNTIME_OUTPUT_NAME noqtis-${PROJECT_VERSION_MAJOR})
    target_compile_definitions(noqtis INTERFACE NQDLL)
  endif()
else()
  add_library(noqtis STATIC ${NQOBJS})
endif()
add_library(noqtis::noqtis ALIAS noqtis)
target_include_directories(noqtis PUBLIC
  $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
if(WIN32)
  target_link_libraries(noqtis PRIVATE bcrypt)
endif()
# with NQTLS the HTTPS client's sockets (src/web/net.c) and, on Windows,
# the ROOT certificate store; on macOS the trust settings (src/tls/sys.c)
set(NQNETLIBS "")
if(NQTLS AND NOT NQFREE)
  if(WIN32)
    set(NQNETLIBS ws2_32 crypt32)
  elseif(CMAKE_SYSTEM_NAME STREQUAL "SunOS")
    set(NQNETLIBS socket nsl)
  elseif(CMAKE_SYSTEM_NAME STREQUAL "Haiku")
    set(NQNETLIBS network)
  elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    # the trust settings of the Keychain (src/tls/sys.c)
    set(NQNETLIBS "-framework Security" "-framework CoreFoundation")
  endif()
endif()
# and, outside Windows, POSIX threads: the name lookup runs on a thread
# of its own so that the request's deadline bounds it (src/web/net.c),
# and Argon2id's lanes run side by side (src/hash/a2.c, NQA2THR; on
# Windows with its own threads). The freestanding build and WebAssembly
# run the lanes one after another, to the same bytes.
set(NQTHR OFF)
if(NOT NQFREE AND NOT WIN32 AND NOT EMSCRIPTEN
   AND NOT CMAKE_SYSTEM_NAME STREQUAL "WASI")
  set(THREADS_PREFER_PTHREAD_FLAG ON)
  find_package(Threads REQUIRED)
  set(NQTHR ON)
  list(APPEND NQNETLIBS Threads::Threads)
endif()
if(NQTHR OR (WIN32 AND NOT NQFREE))
  target_compile_definitions(nqobj PRIVATE NQA2THR)
endif()
if(NQNETLIBS)
  target_link_libraries(noqtis PRIVATE ${NQNETLIBS})
endif()
if(NQFIDOLIB)
  target_link_libraries(noqtis PRIVATE ${NQFIDOLIB})
endif()
if(NOT NQFREE AND CMAKE_DL_LIBS)
  # src/p11 loads PKCS #11 modules: dlopen, in libdl before glibc 2.34
  target_link_libraries(noqtis PRIVATE ${CMAKE_DL_LIBS})
endif()

# LUKS2 (noqtis luks, and cryptsetup's token plugin
# libcryptsetup-token-noqtis.so, luks/): where libcryptsetup and its
# header are found, on Linux. The plugin is made from the library's
# sources again, as position-independent code, and exports only the six
# functions of cryptsetup's token ABI (luks/tok.map).
option(NQLUKS "noqtis luks and the cryptsetup token plugin, when found" ON)
set(NQLUKSON OFF)
if(NQLUKS AND NOT NQFREE AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(CRYPTSETUP QUIET IMPORTED_TARGET libcryptsetup>=2.4)
  endif()
  if(CRYPTSETUP_FOUND)
    set(NQLUKSON ON)
    set(NQLUKSDIR "${CMAKE_INSTALL_FULL_LIBDIR}/cryptsetup" CACHE PATH
        "where cryptsetup looks for token plugins")
    add_library(nqluks MODULE ${PROJECT_SOURCE_DIR}/luks/tok.c
                ${PROJECT_SOURCE_DIR}/luks/tj.c ${NQSRC})
    target_include_directories(nqluks PRIVATE ${PROJECT_SOURCE_DIR}/include
                               ${PROJECT_SOURCE_DIR}/src
                               ${PROJECT_SOURCE_DIR}/luks)
    target_compile_options(nqluks PRIVATE ${NQWARN})
    target_compile_definitions(nqluks PRIVATE NQBUILD)
    target_link_libraries(nqluks PRIVATE PkgConfig::CRYPTSETUP
                          ${CMAKE_DL_LIBS} Threads::Threads)
    target_compile_definitions(nqluks PRIVATE NQA2THR)
    if(NQFIDOLIB)
      target_compile_definitions(nqluks PRIVATE NQFIDO)
      target_link_libraries(nqluks PRIVATE ${NQFIDOLIB})
    endif()
    target_link_options(nqluks PRIVATE
      "-Wl,--version-script=${PROJECT_SOURCE_DIR}/luks/tok.map")
    set_target_properties(nqluks PROPERTIES PREFIX ""
      OUTPUT_NAME libcryptsetup-token-noqtis C_VISIBILITY_PRESET hidden
      LINK_DEPENDS ${PROJECT_SOURCE_DIR}/luks/tok.map)
    install(TARGETS nqluks LIBRARY DESTINATION ${NQLUKSDIR})
    message(STATUS "noqtis: LUKS2 token plugin (libcryptsetup ${CRYPTSETUP_VERSION})")
  endif()
endif()

# the data layer (nqd/), on the public API only; the tool needs it
if(NQDATA)
  add_subdirectory(nqd)
elseif(NQCLI)
  message(FATAL_ERROR "noqtis: the tool needs the data layer (NQDATA=ON)")
endif()

# the command-line tool (cli/), on the public API only
if(NQCLI)
  add_subdirectory(cli)
endif()

if(NQTESTS)
  enable_testing()
  # the tests call internal functions, which a shared library hides, so
  # they link a static library made from the same objects, with src/tls
  # built with its test hooks (NQTEST)
  nqobjlib(nqtlt ${NQTLSRC})
  target_compile_definitions(nqtlt PRIVATE NQTEST)
  add_library(nqint STATIC $<TARGET_OBJECTS:nqobj> $<TARGET_OBJECTS:nqtlt>)
  target_include_directories(nqint PUBLIC ${PROJECT_SOURCE_DIR}/include)
  if(WIN32)
    target_link_libraries(nqint PUBLIC bcrypt)
  endif()
  if(NQNETLIBS)
    target_link_libraries(nqint PUBLIC ${NQNETLIBS})
  endif()
  if(NQFIDOLIB)
    target_link_libraries(nqint PUBLIC ${NQFIDOLIB})
  endif()
  if(NOT NQFREE AND CMAKE_DL_LIBS)
    target_link_libraries(nqint PUBLIC ${CMAKE_DL_LIBS})
  endif()
  # the software token the PKCS #11 tests load: a module, where the
  # system loads shared libraries and the tests run on the build machine
  set(NQTOK OFF)
  if(NOT NQFREE AND NOT IOS AND NOT ANDROID AND NOT EMSCRIPTEN
     AND NOT CMAKE_SYSTEM_NAME STREQUAL "WASI" AND NOT CMAKE_CROSSCOMPILING)
    set(NQTOK ON)
    # with the library's sources of its own, as position-independent code
    add_library(nqtok MODULE ${PROJECT_SOURCE_DIR}/tests/p11/tok.c ${NQSRC})
    target_include_directories(nqtok PRIVATE ${PROJECT_SOURCE_DIR}/include
                               ${PROJECT_SOURCE_DIR}/src)
    if(WIN32)
      target_link_libraries(nqtok PRIVATE bcrypt)
    endif()
    target_link_libraries(nqtok PRIVATE ${CMAKE_DL_LIBS})
    target_compile_definitions(nqtok PRIVATE NQBUILD)
    set_target_properties(nqtok PROPERTIES PREFIX "" C_VISIBILITY_PRESET hidden)
  endif()
  # one executable per tests/t*.c
  file(GLOB NQTSRC CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/tests/t*.c)
  foreach(t ${NQTSRC})
    get_filename_component(name ${t} NAME_WE)
    add_executable(${name} ${t})
    target_link_libraries(${name} PRIVATE nqint)
    target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR}/src
                               ${PROJECT_SOURCE_DIR}/tests)
    target_compile_options(${name} PRIVATE ${NQWARN})
    target_compile_definitions(${name} PRIVATE NQTEST)
    if(NQTOK AND (name STREQUAL "tp11" OR name STREQUAL "tunlk"))
      target_compile_definitions(${name} PRIVATE
                                 NQTOKPATH="$<TARGET_FILE:nqtok>")
      add_dependencies(${name} nqtok)
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "WASI")
      # the tests time loops with clock(), which wasi-libc emulates
      target_compile_definitions(${name} PRIVATE _WASI_EMULATED_PROCESS_CLOCKS)
      target_link_libraries(${name} PRIVATE wasi-emulated-process-clocks)
    endif()
    if(IOS)
      # simctl spawn starts a program in /: tests/cwd.c is main, moves
      # to $NQCWD and calls the test's own main, renamed nqmain
      target_sources(${name} PRIVATE ${PROJECT_SOURCE_DIR}/tests/cwd.c)
      set_source_files_properties(${t} PROPERTIES
        COMPILE_DEFINITIONS main=nqmain
        COMPILE_OPTIONS -Wno-missing-prototypes)
      file(STRINGS ${t} nqmv REGEX "^int main\\(void\\)")
      if(nqmv)
        target_compile_definitions(${name} PRIVATE NQMAINV)
      endif()
    endif()
    add_test(NAME ${name} COMMAND ${name}
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/tests)
    # 77: the test's vectors are not in this source (ttls in Debian's
    # +dfsg repack), a skip and not a failure
    set_tests_properties(${name} PROPERTIES SKIP_RETURN_CODE 77)
  endforeach()
  # the conformance test: records converted from NIST's ACVP vector sets
  # by tools/acvp2txt.py, answered through the public API, with the
  # length checks FIPS 203, 204 and 205 state beside each one. The file
  # in the tree is a slice of the corpus tools/vectors.sh fetches, so
  # that every build runs some of it without a network; the conformance
  # job runs all of it. tests/conformance/README.md says what is there
  # and why.
  add_executable(tconf ${PROJECT_SOURCE_DIR}/tests/conformance/tconf.c)
  target_link_libraries(tconf PRIVATE nqint)
  target_include_directories(tconf PRIVATE ${PROJECT_SOURCE_DIR}/src
                             ${PROJECT_SOURCE_DIR}/tests)
  target_compile_options(tconf PRIVATE ${NQWARN})
  set(NQCONFV ${PROJECT_SOURCE_DIR}/tests/conformance/mlkem-external.txt)
  add_test(NAME tconf COMMAND tconf ${NQCONFV})
  # the same file with one expected byte changed must fail: a test that
  # reads its vectors but does not compare them would not
  add_test(NAME tconf-flip COMMAND tconf flip ${NQCONFV})
  set_tests_properties(tconf-flip PROPERTIES WILL_FAIL TRUE)

  # the known-answer suites of everything with a vector path again on the
  # portable C (NOQTIS_NOSIMD, src/core/cpu.h), so that the two cannot
  # drift apart unseen; tsimd compares them directly
  foreach(t thash tkt tmlkem tmlkemct tmldsa tmldsact tfrodo thqc tslh
            ted ted448 txdh tx448 tkc thk thyb)
    add_test(NAME ${t}-nosimd COMMAND ${t}
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/tests)
    set_tests_properties(${t}-nosimd PROPERTIES ENVIRONMENT NOQTIS_NOSIMD=1)
  endforeach()
  add_test(NAME tconf-nosimd COMMAND tconf ${NQCONFV})
  set_tests_properties(tconf-nosimd PROPERTIES ENVIRONMENT NOQTIS_NOSIMD=1)
  # and the switch itself: forced off, the library must choose the C
  add_test(NAME tsimd-nosimd COMMAND tsimd
           WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/tests)
  set_tests_properties(tsimd-nosimd PROPERTIES
                       ENVIRONMENT "NOQTIS_NOSIMD=1;NQSIMDWANT=none")

  # the fault tests: the library's sources again, with the fault hooks
  # that NQTEST compiles in (src/core/int.h); the library and the other
  # tests never have them
  add_executable(tflt ${PROJECT_SOURCE_DIR}/tests/flt/tflt.c ${NQSRC})
  target_include_directories(tflt PRIVATE ${PROJECT_SOURCE_DIR}/include
                             ${PROJECT_SOURCE_DIR}/src
                             ${PROJECT_SOURCE_DIR}/tests)
  target_compile_options(tflt PRIVATE ${NQWARN})
  target_compile_definitions(tflt PRIVATE NQTEST NQBUILD)
  if(WIN32)
    target_link_libraries(tflt PRIVATE bcrypt)
  endif()
  if(CMAKE_DL_LIBS)
    target_link_libraries(tflt PRIVATE ${CMAKE_DL_LIBS})
  endif()
  add_test(NAME tflt COMMAND tflt
           WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/tests)
  # the version 2 key container of the SLH-DSA "s" sets, seconds per
  # signature
  add_test(NAME tflts COMMAND tflt slow
           WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/tests)
  set_tests_properties(tflts PROPERTIES TIMEOUT 3600)
  # tthr starts threads (POSIX; it skips itself elsewhere)
  find_package(Threads)
  if(Threads_FOUND)
    target_link_libraries(tthr PRIVATE Threads::Threads)
  endif()
  # tstk runs each public operation on a 128 KiB thread stack (POSIX; it
  # skips itself elsewhere)
  add_executable(tstk ${PROJECT_SOURCE_DIR}/tests/stk/tstk.c)
  target_link_libraries(tstk PRIVATE nqint)
  target_include_directories(tstk PRIVATE ${PROJECT_SOURCE_DIR}/src
                             ${PROJECT_SOURCE_DIR}/tests)
  target_compile_options(tstk PRIVATE ${NQWARN})
  # NQTEST: the TLS sessions it replays set the test hooks of nqint
  # NQTDIR: the vectors; on Android the tests run in their copy on the
  # device (tests/adb.sh), in the working directory
  if(ANDROID)
    target_compile_definitions(tstk PRIVATE NQTEST NQTDIR=".")
  else()
    target_compile_definitions(tstk PRIVATE NQTEST
                               NQTDIR="${PROJECT_SOURCE_DIR}/tests")
  endif()
  if(Threads_FOUND)
    target_link_libraries(tstk PRIVATE Threads::Threads)
  endif()
  if(CMAKE_CROSSCOMPILING)
    # ctest puts CMAKE_CROSSCOMPILING_EMULATOR before a target only: run
    # by sh, the program would start on the build machine
    add_test(NAME tstk COMMAND tstk
             WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/tests)
  else()
    add_test(NAME tstk COMMAND sh ${PROJECT_SOURCE_DIR}/tests/stk/run.sh
             $<TARGET_FILE:tstk>)
  endif()
  # tslh signs every 4th "s" sigGen vector of SLH-DSA, seconds each: 1,736 s
  # on a 4-core arm64 machine under light load, about twice that with
  # sanitizers, past ctest's default of 1,500 s
  set_tests_properties(tslh PROPERTIES TIMEOUT 7200)
  # the consumer program against the library as built (shared or static),
  # through the public header only
  add_executable(nquse tests/consumer/use.c)
  target_link_libraries(nquse PRIVATE noqtis)
  target_compile_options(nquse PRIVATE ${NQWARN})
  add_test(NAME nquse COMMAND nquse)
  # the cross-check against OpenSSL 3.5 or later (tests/ossl), where it
  # is found: the same keys, signatures, ciphertexts and digests
  # off by default on Windows, where a found OpenSSL may be built for
  # another architecture (the x64 one on the ARM64 runners)
  if(WIN32)
    set(NQOSSLDEF OFF)
  else()
    set(NQOSSLDEF ON)
  endif()
  option(NQOSSL "cross-check against OpenSSL 3.5 when it is found" ${NQOSSLDEF})
  if(NQOSSL)
    find_package(OpenSSL 3.5 QUIET COMPONENTS Crypto)
    if(OpenSSL_FOUND)
      add_executable(xossl tests/ossl/xossl.c)
      target_link_libraries(xossl PRIVATE nqint OpenSSL::Crypto)
      target_include_directories(xossl PRIVATE ${PROJECT_SOURCE_DIR}/src
                                 ${PROJECT_SOURCE_DIR}/tests)
      target_compile_options(xossl PRIVATE ${NQWARN})
      add_test(NAME xossl COMMAND xossl)
      add_test(NAME xossl-nosimd COMMAND xossl)
      set_tests_properties(xossl-nosimd PROPERTIES
                           ENVIRONMENT NOQTIS_NOSIMD=1)
      message(STATUS "noqtis: cross-check against OpenSSL ${OPENSSL_VERSION}")
    endif()
  endif()
  # the differential test against rmoriebricklayer (tests/diff/run.sh):
  # dv on the public API, the R side through Rscript; skipped (77)
  # without Rscript and the package
  if(NQDIFF AND NOT WIN32)
    add_executable(dv tests/diff/dv.c)
    target_link_libraries(dv PRIVATE noqtis)
    target_compile_options(dv PRIVATE ${NQWARN})
    add_test(NAME tdiff COMMAND sh ${PROJECT_SOURCE_DIR}/tests/skip.sh tdiff
             sh ${PROJECT_SOURCE_DIR}/tests/diff/run.sh
             $<TARGET_FILE:dv>)
    set_tests_properties(tdiff PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 7200)
  endif()
  # the ACVP harnesses, each run on the vector sets in tests/vectors/acvp
  add_subdirectory(acvp)
  # the TLS client against OpenSSL's s_server on the loopback
  # (tests/tls/srv.sh): OpenSSL is the peer only, never linked; skipped
  # (77) without OpenSSL 3.5 or later; not on Android or iOS, where the
  # shell scripts would run on the host and the client on the device
  if(NOT WIN32 AND NOT EMSCRIPTEN AND NOT CMAKE_SYSTEM_NAME STREQUAL "WASI"
     AND NOT ANDROID AND NOT IOS)
    add_executable(tlcli tests/tls/tlcli.c)
    target_link_libraries(tlcli PRIVATE nqint)
    target_include_directories(tlcli PRIVATE ${PROJECT_SOURCE_DIR}/src)
    target_compile_options(tlcli PRIVATE ${NQWARN})
    target_compile_definitions(tlcli PRIVATE NQTEST)
    # the library's HTTPS client (nqhreq), on the public API
    add_executable(hget tests/tls/hget.c)
    target_link_libraries(hget PRIVATE noqtis)
    target_compile_options(hget PRIVATE ${NQWARN})
    # a small HTTP proxy on the loopback, for the proxy cases
    add_executable(pxy tests/tls/pxy.c)
    target_compile_options(pxy PRIVATE ${NQWARN})
    # the tool's HTTP client (cli/net.c, included by tlget.c)
    set(NQTLGET "")
    if(NQCLI)
      add_executable(tlget tests/tls/tlget.c cli/io.c)
      target_link_libraries(tlget PRIVATE noqtis)
      set(THREADS_PREFER_PTHREAD_FLAG ON)
      find_package(Threads REQUIRED)
      target_link_libraries(tlget PRIVATE Threads::Threads)
      target_include_directories(tlget PRIVATE ${PROJECT_SOURCE_DIR}/cli)
      target_compile_options(tlget PRIVATE ${NQWARN})
      if(NQTLS)
        set(NQTLGET $<TARGET_FILE:tlget> on $<TARGET_FILE:nqcli>)
      else()
        set(NQTLGET $<TARGET_FILE:tlget> off)
      endif()
      # public HTTPS servers, only with NQNET=1 in the environment
      add_test(NAME tlnet COMMAND sh ${PROJECT_SOURCE_DIR}/tests/skip.sh tlnet
               sh ${PROJECT_SOURCE_DIR}/tests/tls/net.sh
               $<TARGET_FILE:tlcli> $<TARGET_FILE:tlget> $<TARGET_FILE:hget>)
      set_tests_properties(tlnet PROPERTIES SKIP_RETURN_CODE 77)
    endif()
    find_program(NQOSSLBIN openssl)
    if(NQOSSLBIN)
      add_test(NAME tlsrv COMMAND sh ${PROJECT_SOURCE_DIR}/tests/skip.sh tlsrv
               sh ${PROJECT_SOURCE_DIR}/tests/tls/srv.sh
               $<TARGET_FILE:tlcli> ${NQTLGET})
      set_tests_properties(tlsrv PROPERTIES SKIP_RETURN_CODE 77
                           ENVIRONMENT "OPENSSL=${NQOSSLBIN};NQPXY=$<TARGET_FILE:pxy>;NQHGET=$<TARGET_FILE:hget>")
    endif()
  endif()
  # tcli runs the tool as a child process, which emscripten cannot do
  if(NQCLI AND NOT EMSCRIPTEN)
    add_subdirectory(tests/cli)
  endif()
  # the data layer's tests (tests/nqd)
  if(NQDATA)
    add_subdirectory(tests/nqd)
  endif()
endif()

# the side-channel harnesses (ct/), on the static library
if(NQCT)
  add_subdirectory(ct)
endif()

# ---- install ----------------------------------------------------------

install(TARGETS noqtis EXPORT noqtisTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES include/noqtis.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

# noqtis.pc finds ${prefix} from its own place (pcfiledir) when the install
# dirs are relative, so `cmake --install --prefix` and a moved tree work
set(NQPCPRE "${CMAKE_INSTALL_PREFIX}")
if(NOT IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
  file(RELATIVE_PATH NQPCUP "/nq/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "/nq")
  string(REGEX REPLACE "/$" "" NQPCUP "${NQPCUP}")
  set(NQPCPRE "\${pcfiledir}/${NQPCUP}")
endif()
set(NQPCLIB "\${prefix}/${CMAKE_INSTALL_LIBDIR}")
set(NQPCINC "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
  set(NQPCLIB "${CMAKE_INSTALL_LIBDIR}")
endif()
if(IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
  set(NQPCINC "${CMAKE_INSTALL_INCLUDEDIR}")
endif()
set(NQPCDEF "")
set(NQPCPRIV "")
if(WIN32)
  set(NQPCPRIV "-lbcrypt -ladvapi32")
  if(NQSHARED)
    set(NQPCDEF " -DNQDLL")
  endif()
endif()
if(NOT WIN32 AND NOT NQFREE AND CMAKE_DL_LIBS)
  set(NQPCPRIV "-l${CMAKE_DL_LIBS}")
endif()
if(NQFIDOLIB)
  set(NQPCPRIV "${NQPCPRIV} -lfido2")
endif()
# a static libnoqtis names PkgConfig::FIDO2 in its exported link
# interface: noqtisConfig.cmake makes that target again
set(NQFIDOCFG OFF)
if(NQFIDOLIB AND NOT NQSHARED)
  set(NQFIDOCFG ON)
endif()
foreach(l ${NQNETLIBS})
  if(l STREQUAL "Threads::Threads")
    if(CMAKE_THREAD_LIBS_INIT)
      set(NQPCPRIV "${NQPCPRIV} ${CMAKE_THREAD_LIBS_INIT}")
    endif()
  elseif(l MATCHES "^-framework ")
    set(NQPCPRIV "${NQPCPRIV} ${l}")
  else()
    set(NQPCPRIV "${NQPCPRIV} -l${l}")
  endif()
endforeach()
configure_file(cmake/noqtis.pc.in noqtis.pc @ONLY)
install(FILES ${PROJECT_BINARY_DIR}/noqtis.pc
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

# find_package(noqtis CONFIG) gives noqtis::noqtis
set(NQCMDIR ${CMAKE_INSTALL_LIBDIR}/cmake/noqtis)
install(EXPORT noqtisTargets NAMESPACE noqtis:: DESTINATION ${NQCMDIR})
configure_package_config_file(cmake/noqtisConfig.cmake.in
  ${PROJECT_BINARY_DIR}/noqtisConfig.cmake INSTALL_DESTINATION ${NQCMDIR})
write_basic_package_version_file(${PROJECT_BINARY_DIR}/noqtisConfigVersion.cmake
  COMPATIBILITY SameMinorVersion)
install(FILES ${PROJECT_BINARY_DIR}/noqtisConfig.cmake
  ${PROJECT_BINARY_DIR}/noqtisConfigVersion.cmake DESTINATION ${NQCMDIR})

# the manual pages (man/), installed by docs/CMakeLists.txt
option(NQMAN "Install the manual pages" ON)
if(NQMAN)
  add_subdirectory(docs)
endif()
