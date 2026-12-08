#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The peer benchmark: noqtis beside the other libraries that implement
# its algorithms, on one machine, with the same inputs. Builds noqtis
# (Release) and each driver in dev/bench/<peer>/ against the peers
# installed under PEERS (dev/bench/peers.sh puts them there), runs every
# driver RUNS times pinned to CPUS, and writes, in OUT:
#   raw.jsonl    every line every run printed
#   results.json the median of the runs per library, algorithm and operation
#   table.md     one table per kind (KEM, signature, key agreement, hash):
#                rows algorithm/operation, columns libraries, the fastest
#                in bold, and noqtis against the fastest
#   machine.txt  CPU, kernel, compilers and the load before and after
# A driver whose peer is not installed is skipped and named.
#   PEERS=<dir> [OUT=<dir>] [SECS=1] [RUNS=3] [CPUS=6,7] [ALGS="..."]
#     dev/bench/run.sh [<driver>...]
# Drivers: noqtis openssl-sys openssl liboqs wolfssl libressl boringssl
# aws-lc mlkem-native mldsa-native pqclean botan cryptopp mbedtls
# libsodium monocypher tweetnacl nettle libgcrypt bearssl libtomcrypt
# symcrypt hacl rust go java (default: all). POSIX sh.
set -u
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
: "${PEERS:?set PEERS to the directory dev/bench/peers.sh installed into}"
OUT=${OUT:-$PWD/bench-out}
SECS=${SECS:-1}
RUNS=${RUNS:-3}
CPUS=${CPUS:-6,7}
CC=${CC:-cc}
CXX=${CXX:-c++}
JOBS=${JOBS:-2}
export BENCH_SECS=$SECS BENCH_ALGS=${ALGS:-}
mkdir -p "$OUT/bin" || exit 2
bin=$OUT/bin
log=$OUT/build.log
: >"$log"
pin=
command -v taskset >/dev/null 2>&1 && pin="taskset -c $CPUS"

# peer <name>: the newest $PEERS/<name>-<version>, or nothing
peer() {
  ls -d "$PEERS/$1"-[0-9]* 2>/dev/null | sort -V | tail -n 1
}

# runs: the commands to time, one per line (VAR=value words allowed)
runs=$OUT/runs
: >"$runs"
add() {
  echo "$*" >>"$runs"
}
skip() {
  echo "skip $1: $2" | tee -a "$log" >&2
}

b_noqtis() {
  nqb=$OUT/nq
  rev=$(git -C "$top" rev-parse --short HEAD 2>/dev/null || echo "")
  cmake -S "$top" -B "$nqb" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DNQTESTS=OFF -DNQCLI=OFF -DNQDATA=OFF -DNQTLS=OFF >>"$log" 2>&1 &&
    nice ninja -j"$JOBS" -C "$nqb" noqtis >>"$log" 2>&1 &&
    $CC -O2 -std=c11 -I"$top/include" -DNQREV="\"$rev\"" \
      "$here/noqtis/nq.c" "$nqb/libnoqtis.a" -lpthread -o "$bin/noqtis" \
      >>"$log" 2>&1 && add "$bin/noqtis"
}

b_openssl_sys() {
  $CC -O2 -std=c11 "$here/openssl/ossl.c" -lcrypto -o "$bin/ossl-sys" \
    >>"$log" 2>&1 || return 1
  v=$("$bin/ossl-sys" 2>/dev/null | head -n 1 |
    sed 's/.*"version":"\([^"]*\)".*/\1/')
  add "BENCH_LIB=OpenSSL-sys-$v $bin/ossl-sys"
}

b_openssl() {
  d=$(peer openssl) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" "$here/openssl/ossl.c" \
    "$d/lib/libcrypto.a" -lpthread -ldl -o "$bin/ossl" >>"$log" 2>&1 &&
    add "$bin/ossl"
}

b_liboqs() {
  d=$(peer liboqs) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" "$here/liboqs/oqs.c" \
    "$(ls "$d"/lib*/liboqs.a | head -n 1)" -lcrypto -lpthread \
    -o "$bin/oqs" >>"$log" 2>&1 && add "$bin/oqs"
}

b_wolfssl() {
  d=$(peer wolfssl) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" "$here/wolfssl/wolf.c" "$d/lib/libwolfssl.a" \
    -lm -lpthread -o "$bin/wolf" >>"$log" 2>&1 && add "$bin/wolf"
}

# ossl.c against a library that keeps OpenSSL's EVP names
b_libressl() {
  d=$(peer libressl) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" "$here/libressl/lssl.c" \
    "$d/lib/libcrypto.a" -lpthread -o "$bin/lssl" >>"$log" 2>&1 &&
    add "$bin/lssl"
}

b_boringssl() {
  d=$(peer boringssl) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" -DBSSLVER="\"${d##*-}\"" \
    "$here/boringssl/bssl.c" "$d/lib/libcrypto.a" -lpthread -lstdc++ \
    -o "$bin/bssl" >>"$log" 2>&1 && add "$bin/bssl"
}

b_aws_lc() {
  d=$(peer aws-lc) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" "$here/aws-lc/awslc.c" \
    "$(ls "$d"/lib*/libcrypto.a | head -n 1)" -lpthread \
    -o "$bin/awslc" >>"$log" 2>&1 && add "$bin/awslc"
}

# mlkem-native and mldsa-native: their monolithic multilevel example
# with the AVX2 backends, compiled as that example's Makefile does
b_mlkem_native() {
  s=$(peer mlkem-native) && [ -n "$s" ] || return 3
  e=$s/examples/monolithic_build_multilevel_native
  f="-O3 -std=c11 -D_GNU_SOURCE -DMLK_FORCE_X86_64 -mavx2 -mbmi2"
  $CC $f -c -DMLK_CONFIG_MULTILEVEL_WITH_SHARED -I"$e" -I"$e/mlkem_native" \
    "$e/mlkem_native/mlkem_native_asm.S" -o "$bin/mlkn-asm.o" >>"$log" 2>&1 &&
    $CC $f -DMLKNVER="\"${s##*-}\"" -I"$e" -I"$e/mlkem_native" \
      "$here/pqcp/mlkn.c" "$here/pqcp/rng.c" "$bin/mlkn-asm.o" \
      -o "$bin/mlkn" >>"$log" 2>&1 && add "$bin/mlkn"
}

b_mldsa_native() {
  s=$(peer mldsa-native) && [ -n "$s" ] || return 3
  e=$s/examples/monolithic_build_multilevel_native
  f="-O3 -std=c11 -D_GNU_SOURCE -DMLD_FORCE_X86_64 -mavx2 -mbmi2"
  $CC $f -c -DMLD_CONFIG_MULTILEVEL_WITH_SHARED -I"$e" -I"$e/mldsa_native" \
    "$e/mldsa_native/mldsa_native_asm.S" -o "$bin/mldn-asm.o" >>"$log" 2>&1 &&
    $CC $f -DMLDNVER="\"${s##*-}\"" -I"$e" -I"$e/mldsa_native" \
      "$here/pqcp/mldn.c" "$here/pqcp/rng.c" "$bin/mldn-asm.o" \
      -o "$bin/mldn" >>"$log" 2>&1 && add "$bin/mldn"
}

b_pqclean() {
  s=$(peer pqclean) && [ -n "$s" ] || return 3
  sh "$here/pqclean/build.sh" "$s" "$bin/pqclean" "$CC" >>"$log" 2>&1 &&
    add "$bin/pqclean"
}

b_botan() {
  d=$(peer botan) && [ -n "$d" ] || return 3
  $CXX -O2 -std=c++20 -I"$d/include/botan-3" "$here/botan/botan.cpp" \
    "$d/lib/libbotan-3.a" -lpthread -o "$bin/botan" >>"$log" 2>&1 &&
    add "$bin/botan"
}

b_cryptopp() {
  d=$(peer cryptopp) && [ -n "$d" ] || return 3
  $CXX -O2 -std=c++17 -I"$d/include" "$here/cryptopp/cpp.cpp" \
    "$d/lib/libcryptopp.a" -lpthread -o "$bin/cryptopp" >>"$log" 2>&1 &&
    add "$bin/cryptopp"
}

b_mbedtls() {
  d=$(peer mbedtls) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" "$here/mbedtls/mbed.c" \
    "$(ls "$d"/lib*/libtfpsacrypto.a | head -n 1)" -o "$bin/mbed" \
    >>"$log" 2>&1 && add "$bin/mbed"
}

b_libsodium() {
  d=$(peer libsodium) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" "$here/libsodium/sodium.c" \
    "$d/lib/libsodium.a" -lpthread -o "$bin/sodium" >>"$log" 2>&1 &&
    add "$bin/sodium"
}

b_monocypher() {
  d=$(peer monocypher) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" -DMONOVER="\"${d##*-}\"" \
    "$here/monocypher/mono.c" "$d/lib/libmonocypher.a" -o "$bin/mono" \
    >>"$log" 2>&1 && add "$bin/mono"
}

b_tweetnacl() {
  s=$(peer tweetnacl) && [ -n "$s" ] || return 3
  $CC -O2 -std=c11 -D_GNU_SOURCE -I"$s" -DTNVER="\"${s##*-}\"" \
    "$here/tweetnacl/tnacl.c" "$s/tweetnacl.c" -o "$bin/tnacl" \
    >>"$log" 2>&1 && add "$bin/tnacl"
}

b_nettle() {
  d=$(peer nettle) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" "$here/nettle/nettle.c" \
    "$d/lib/libhogweed.a" "$d/lib/libnettle.a" -lgmp -o "$bin/nettle" \
    >>"$log" 2>&1 && add "$bin/nettle"
}

b_libgcrypt() {
  d=$(peer libgcrypt) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" "$here/libgcrypt/gcry.c" \
    "$d/lib/libgcrypt.a" "$d/lib/libgpg-error.a" -o "$bin/gcry" \
    >>"$log" 2>&1 && add "$bin/gcry"
}

b_bearssl() {
  d=$(peer bearssl) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" -DBEARVER="\"${d##*-}\"" \
    "$here/bearssl/bear.c" "$d/lib/libbearssl.a" -o "$bin/bear" \
    >>"$log" 2>&1 && add "$bin/bear"
}

b_libtomcrypt() {
  d=$(peer libtomcrypt) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" "$here/libtomcrypt/tom.c" \
    "$d/lib/libtomcrypt.a" -o "$bin/tom" >>"$log" 2>&1 && add "$bin/tom"
}

b_symcrypt() {
  d=$(peer symcrypt) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/inc" "$here/symcrypt/sym.c" -L"$d/lib" \
    -Wl,-rpath,"$d/lib" -lsymcrypt -o "$bin/sym" >>"$log" 2>&1 &&
    add "$bin/sym"
}

b_hacl() {
  d=$(peer hacl) && [ -n "$d" ] || return 3
  $CC -O2 -std=c11 -I"$d/include" -I"$d/karamel/include" \
    -I"$d/karamel/krmllib/dist/minimal" -DHACLVER="\"${d##*-}\"" \
    "$here/hacl/hacl.c" "$d"/lib/*.a -o "$bin/hacl" >>"$log" 2>&1 &&
    add "$bin/hacl"
}

# Rust, Go and Java: toolchains and caches under PEERS (rustup, cargo,
# go-<version>, gopath, jdk-<version>, bc-<version>)
b_rust() {
  [ -x "$PEERS/cargo/bin/cargo" ] || return 3
  (cd "$here/rust" && RUSTUP_HOME=$PEERS/rustup CARGO_HOME=$PEERS/cargo \
    CARGO_TARGET_DIR=$OUT/rust CARGO_BUILD_JOBS=$JOBS \
    nice "$PEERS/cargo/bin/cargo" build --release --locked) >>"$log" 2>&1 &&
    for l in rustcrypto ring aws-lc-rs libcrux fips; do
      add "$OUT/rust/release/nqbench $l"
    done
}

b_go() {
  g=$(peer go) && [ -n "$g" ] || return 3
  (cd "$here/go" && PATH=$g/bin:$PATH GOPATH=$PEERS/gopath \
    GOCACHE=$PEERS/gocache GOMODCACHE=$PEERS/gopath/pkg/mod \
    GOTOOLCHAIN=local GOFLAGS=-modcacherw nice go build -o "$bin/gobench" .) \
    >>"$log" 2>&1 && add "$bin/gobench go" && add "$bin/gobench circl"
}

b_java() {
  j=$(peer jdk) && [ -n "$j" ] || return 3
  bc=$(ls "$(peer bc)"/bcprov-*.jar 2>/dev/null | head -n 1)
  [ -n "$bc" ] || return 3
  mkdir -p "$bin/java" &&
    "$j/bin/javac" -d "$bin/java" -cp "$bc" "$here/java/Bench.java" \
      >>"$log" 2>&1 &&
    add "$j/bin/java -XX:+UseSerialGC -cp $bin/java:$bc Bench"
}

all="noqtis openssl-sys openssl liboqs wolfssl libressl boringssl aws-lc
mlkem-native mldsa-native pqclean botan cryptopp mbedtls libsodium
monocypher tweetnacl nettle libgcrypt bearssl libtomcrypt symcrypt hacl
rust go java"
[ $# -gt 0 ] && all=$*
for d in $all; do
  f=b_$(echo "$d" | tr '-' '_')
  echo "build $d" >>"$log"
  $f
  case $? in
  0) echo "built $d" >&2 ;;
  3) skip "$d" "not installed under $PEERS" ;;
  *) skip "$d" "build failed (see $log)" ;;
  esac
done

{
  echo "date: $(date -u +%Y-%m-%dT%H:%MZ)"
  echo "cpu: $(sed -n 's/^model name.*: //p' /proc/cpuinfo 2>/dev/null |
    head -n 1)"
  g=/sys/devices/system/cpu/cpu${CPUS%%,*}/cpufreq/scaling_governor
  echo "governor: $(cat "$g" 2>/dev/null)"
  echo "kernel: $(uname -sr)"
  echo "cc: $($CC --version | head -n 1)"
  echo "c++: $($CXX --version | head -n 1)"
  echo "pinned: ${pin:-no}"
  echo "secs: $SECS runs: $RUNS"
  echo "load before: $(cat /proc/loadavg 2>/dev/null)"
} >"$OUT/machine.txt"

# the runs interleaved (every driver once, then again), so that a change
# in the machine's load falls on all of them alike
raw=$OUT/raw.jsonl
: >"$raw"
r=1
while [ "$r" -le "$RUNS" ]; do
  while IFS= read -r c; do
    echo "run $r: $c" >&2
    # shellcheck disable=SC2086 # the command is words
    $pin env $c 2>>"$OUT/run.err" | sed "s/}\$/,\"run\":$r}/" >>"$raw"
  done <"$runs"
  r=$((r + 1))
done
echo "load after: $(cat /proc/loadavg 2>/dev/null)" >>"$OUT/machine.txt"

sh "$here/merge.sh" "$raw" "$OUT"
