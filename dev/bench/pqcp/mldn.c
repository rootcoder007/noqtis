/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* mldsa-native in the peer benchmark: its multilevel monolithic build
 * with the native (AVX2) backends, as its example
 * monolithic_build_multilevel_native compiles it. */
#include "mldsa_native_all.c"

#define MLD_CONFIG_CONSTANTS_ONLY
#include <mldsa_native.h>

#include "../bench.h"

static uint8_t msg[BMSG];

#define DSA(nm, l)                                                        \
  if (bwant(nm)) {                                                        \
    static uint8_t pk[MLDSA##l##_PUBLICKEYBYTES],                         \
        sk[MLDSA##l##_SECRETKEYBYTES], sg[MLDSA##l##_BYTES];              \
    BT(nm, "keygen", mldsa##l##_keypair(pk, sk) == 0);                    \
    BT(nm, "sign", mldsa##l##_signature(sg, msg, BMSG, NULL, 0, sk) == 0); \
    BT(nm, "verify",                                                      \
       mldsa##l##_verify(sg, msg, BMSG, NULL, 0, pk) == 0);               \
  }

int main(void) {
  binit("mldsa-native", MLDNVER);
  memset(msg, 0x5a, sizeof msg);
  DSA("ML-DSA-44", 44)
  DSA("ML-DSA-65", 65)
  DSA("ML-DSA-87", 87)
  return bfails != 0;
}
