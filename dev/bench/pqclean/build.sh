#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Builds the PQClean driver: each scheme's AVX2 implementation where
# PQClean has one (its clean C otherwise) with that implementation's own
# Makefile and flags, a header naming them (pqlist.h), and pqclean.c
# over them. Its SPHINCS+ is round 3, not FIPS 205, and its HQC the
# 2023 round-4 version, so SPHINCS+ is left out and HQC is marked so.
#   dev/bench/pqclean/build.sh <PQClean tree> <output binary> <cc>
set -eu
s=$1
out=$2
cc=$3
here=$(cd "$(dirname "$0")" && pwd)
w=$out.d
mkdir -p "$w"
: >"$w/pqlist.h"
libs=
for e in kem:ml-kem-512:MLKEM512:ML-KEM-512 kem:ml-kem-768:MLKEM768:ML-KEM-768 \
  kem:ml-kem-1024:MLKEM1024:ML-KEM-1024 kem:hqc-128:HQC128:HQC-128 \
  kem:hqc-192:HQC192:HQC-192 kem:hqc-256:HQC256:HQC-256 \
  sign:ml-dsa-44:MLDSA44:ML-DSA-44 sign:ml-dsa-65:MLDSA65:ML-DSA-65 \
  sign:ml-dsa-87:MLDSA87:ML-DSA-87; do
  k=${e%%:*}; r=${e#*:}; d=${r%%:*}; r=${r#*:}; p=${r%%:*}; nm=${r#*:}
  i=clean
  [ -d "$s/crypto_$k/$d/avx2" ] && i=avx2
  I=$(echo "$i" | tr a-z A-Z)
  (cd "$s/crypto_$k/$d/$i" && make -s CC="$cc" >/dev/null)
  libs="$libs $s/crypto_$k/$d/$i/lib$d""_$i.a"
  echo "#include \"$s/crypto_$k/$d/$i/api.h\"" >>"$w/pqlist.h"
  echo "$(echo "$k" | tr a-z A-Z)(\"$nm\", PQCLEAN_${p}_${I}_)" >>"$w/pqlist.h.2"
done
cat "$w/pqlist.h.2" >>"$w/pqlist.h"
rm -f "$w/pqlist.h.2"
ver=$(git -C "$s" rev-parse --short HEAD 2>/dev/null || echo "?")
$cc -O2 -std=c11 -I"$w" -I"$s/common" -DPQVER="\"$ver\"" \
  "$here/pqclean.c" $libs "$s/common/fips202.c" "$s/common/randombytes.c" \
  -o "$out"
