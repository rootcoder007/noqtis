#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# Build cryptofuzz with the noqtis module and run it against OpenSSL.
#
#   tests/cryptofuzz/run.sh [-t <seconds>] [-j <jobs>] [-b <directory>] [-n]
#
# -n builds everything and stops, for a job that wants the build and the
# run in separate steps.
#
# What this compares, and what it cannot: cryptofuzz's operation set is
# the pre-quantum primitives. It has no key-encapsulation, key-generation
# or signature operation, so ML-KEM, ML-DSA and SLH-DSA are outside what a
# module can be asked for -- the differential test for those is
# tests/ossl/xossl.c, which compares keys, ciphertexts and signatures byte
# for byte. Inside the operation set, noqtis and OpenSSL both answer
# Digest (SHA-2, SHA-3, BLAKE2b), HMAC on the same, and PBKDF2 on that
# HMAC; those three are what modules/noqtis implements and what this
# script fuzzes.
#
# Nothing it needs ships in the tree except the module and the patch that
# registers it. cryptofuzz, Boost's headers and an OpenSSL static library
# -- the module links its objects, so a shared libcrypto will not do --
# are fetched into the vector store at run time, each pinned by commit or
# digest. The store is $NQVECTORS, else /run/media/rootcoder/WD_BLACK/
# noqtis-vectors where the disk is mounted, else ./noqtis-vectors.
set -eu

cfcommit=6f1e4970288ecaf8d2fa34643fb4b19fa0adc626
boosturl=https://archives.boost.io/release/1.88.0/source/boost_1_88_0.tar.gz
boostsha=3621533e820dcab1e8012afd583c0c73cf0f77694952b81352bf38c1488f9cb4
osslurl=https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz
osslsha=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a

# the digests both sides answer; SHAKE is left out because OpenSSL's
# EVP_DigestFinal_ex reports no length for an extendable-output function
# and the OpenSSL module then returns an empty digest
digests=SHA224,SHA256,SHA384,SHA512,SHA512-224,SHA512-256,SHA3-224,SHA3-256,SHA3-384,SHA3-512,BLAKE2B512

secs=600
jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
build=
corpus=
norun=0

while getopts t:j:b:n opt; do
  case $opt in
  t) secs=$OPTARG ;;
  j) jobs=$OPTARG ;;
  b) build=$OPTARG ;;
  n) norun=1 ;;
  *) echo "run.sh: -$OPTARG: no such option" >&2; exit 2 ;;
  esac
done
shift $((OPTIND - 1))
[ $# -le 1 ] || { echo "usage: run.sh [-t secs] [-j jobs] [-b dir] [corpus]" >&2; exit 2; }
if [ $# -eq 1 ]; then corpus=$1; fi

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
if [ -n "${NQVECTORS:-}" ]; then
  store=$NQVECTORS
elif [ -d /run/media/rootcoder/WD_BLACK ]; then
  store=/run/media/rootcoder/WD_BLACK/noqtis-vectors
else
  store=$root/noqtis-vectors
fi
[ -n "$build" ] || build=$store/build/cryptofuzz
corpus=${corpus:-$store/corpus/cryptofuzz-noqtis}

die() {
  echo "run.sh: $*" >&2
  exit 1
}

# cryptofuzz's third_party/cpu_features asks cmake for 3.1, which cmake 4
# refuses without this; it is read by any cmake the build below starts
export CMAKE_POLICY_VERSION_MINIMUM="${CMAKE_POLICY_VERSION_MINIMUM:-3.5}"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# fetch <url> <sha256> <destination>
fetch() {
  url=$1; want=$2; to=$3
  if [ -f "$to" ] && [ "$(sha256 "$to")" = "$want" ]; then
    return 0
  fi
  mkdir -p "$(dirname "$to")"
  echo "run.sh: fetching $url" >&2
  curl -fsSL --retry 3 --retry-delay 5 -m 900 -o "$to.part" "$url" ||
    { rm -f "$to.part"; die "$url: cannot be fetched"; }
  got=$(sha256 "$to.part")
  [ "$got" = "$want" ] || { rm -f "$to.part"; die "$url: $got, not the $want pinned"; }
  mv "$to.part" "$to"
}

# ---- the three sources ----

mkdir -p "$store/src"

cf=$store/cryptofuzz
if [ ! -d "$cf/.git" ]; then
  git clone --depth 1 https://github.com/MozillaSecurity/cryptofuzz.git "$cf"
fi
git -C "$cf" rev-parse -q --verify HEAD >/dev/null ||
  die "$cf: not a git checkout"
[ "$(git -C "$cf" rev-parse HEAD)" = "$cfcommit" ] ||
  die "$cf: not at $cfcommit (git -C $cf checkout $cfcommit)"

if git -C "$cf" apply --check "$root/tests/cryptofuzz/cryptofuzz-entry.patch" 2>/dev/null; then
  git -C "$cf" apply "$root/tests/cryptofuzz/cryptofuzz-entry.patch"
elif ! grep -q CRYPTOFUZZ_NOQTIS "$cf/entry.cpp"; then
  die "$cf: entry.cpp is not registered and the patch does not apply"
fi

boost=$store/src/boost_1_88_0
if [ ! -d "$boost/boost" ]; then
  fetch "$boosturl" "$boostsha" "$store/src/boost_1_88_0.tar.gz"
  tar -C "$store/src" -xf "$store/src/boost_1_88_0.tar.gz"
fi

ossl=$store/src/openssl-3.5.9
if [ ! -f "$ossl/libcrypto.a" ]; then
  fetch "$osslurl" "$osslsha" "$store/src/openssl-3.5.9.tar.gz"
  if [ ! -d "$ossl" ]; then
    tar -C "$store/src" -xf "$store/src/openssl-3.5.9.tar.gz"
  fi
  # md2 and rc5 as well: cryptofuzz's OpenSSL module names EVP_md2 and the
  # RC5 ciphers, and a library without them does not compile against it
  ( cd "$ossl" && ./Configure no-shared no-tests no-docs enable-md2 enable-rc5 \
      >/dev/null && make -j"$jobs" build_libs )
fi
[ -f "$ossl/libcrypto.a" ] || die "$ossl: no libcrypto.a"

# ---- the library under test ----

rm -rf "$cf/modules/noqtis"
cp -R "$root/tests/cryptofuzz/noqtis" "$cf/modules/noqtis"

cmake -S "$root" -B "$build/noqtis" -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DNQCLI=OFF -DNQTLS=OFF >/dev/null
cmake --build "$build/noqtis" -j"$jobs" --target noqtis >/dev/null
nqlib=$build/noqtis/libnoqtis.a
[ -f "$nqlib" ] || die "$nqlib: the library was not built"

# ---- the modules ----

# the repository tables are generated and not in the tree; every module
# includes them, so they are made before anything is compiled
( cd "$cf" && ./gen_repository.py >/dev/null )

# fuzzer-no-link at compile time is what instruments the objects for
# coverage: without it libFuzzer is a random input generator and says so
# OpenSSL's headers too: entry.cpp includes modules/openssl/module.h, so
# the front end needs them as much as that module does
cxxflags="-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address,undefined -I $boost -I $ossl/include"

( cd "$cf/modules/openssl" && rm -f module.o bn_ops.o module.a &&
  env CXX=clang++ CXXFLAGS="$cxxflags" \
    OPENSSL_INCLUDE_PATH="$ossl/include" \
    OPENSSL_LIBCRYPTO_A_PATH="$ossl/libcrypto.a" make -j"$jobs" )

( cd "$cf/modules/noqtis" && rm -f module.o module.a &&
  env CXX=clang++ CXXFLAGS="$cxxflags" \
    NOQTIS_INCLUDE_PATH="$root/include" \
    NOQTIS_LIB_PATH="$nqlib" make -j"$jobs" )

# ---- cryptofuzz itself ----

( cd "$cf" && env CXX=clang++ \
    CXXFLAGS="$cxxflags -DCRYPTOFUZZ_NOQTIS" \
    LIBFUZZER_LINK="-fsanitize=fuzzer" \
    LINK_FLAGS="-fsanitize=fuzzer,address,undefined" \
    make -j"$jobs" cryptofuzz )

# ---- run ----

[ "$norun" = 0 ] || { echo "run.sh: built, not run"; exit 0; }

mkdir -p "$corpus"
echo "run.sh: $secs seconds, $jobs jobs, corpus $corpus" >&2
# the failing input is written beside the corpus, where the job that
# uploads it looks, rather than in whatever directory the run started in
exec "$cf/cryptofuzz" -max_total_time="$secs" -timeout=60 -rss_limit_mb=4096 \
  -artifact_prefix="$corpus/" -print_final_stats=1 --min-modules=2 \
  --force-module=noqtis --digests="$digests" "$corpus"
