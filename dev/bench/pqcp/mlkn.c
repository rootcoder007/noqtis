/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* mlkem-native in the peer benchmark: its multilevel monolithic build
 * with the native (AVX2) backends, as its example
 * monolithic_build_multilevel_native compiles it (run.sh passes that
 * directory's flags). */
#include "mlkem_native_all.c"

#define MLK_CONFIG_CONSTANTS_ONLY
#include <mlkem_native.h>

#include "../bench.h"

#define KEM(nm, l)                                                        \
  if (bwant(nm)) {                                                        \
    static uint8_t pk[MLKEM##l##_PUBLICKEYBYTES],                         \
        sk[MLKEM##l##_SECRETKEYBYTES], ct[MLKEM##l##_CIPHERTEXTBYTES];    \
    uint8_t ss[32], s2[32];                                               \
    BT(nm, "keygen", mlkem##l##_keypair(pk, sk) == 0);                    \
    BT(nm, "encaps", mlkem##l##_enc(ct, ss, pk) == 0);                    \
    BT(nm, "decaps", mlkem##l##_dec(s2, ct, sk) == 0);                    \
    if (memcmp(ss, s2, 32) != 0)                                          \
      bfail(nm, "decaps gives the encapsulated secret");                  \
  }

int main(void) {
  binit("mlkem-native", MLKNVER);
  KEM("ML-KEM-512", 512)
  KEM("ML-KEM-768", 768)
  KEM("ML-KEM-1024", 1024)
  return bfails != 0;
}
