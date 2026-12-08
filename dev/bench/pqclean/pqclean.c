/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* PQClean in the peer benchmark: the schemes build.sh compiled and
 * named in pqlist.h (KEM(name, prefix) and SIGN(name, prefix) lines). */
#include "../bench.h"

#include <stdint.h>

static uint8_t msg[BMSG];

#define CAT(a, b) a##b
#define KEM(nm, P)                                                        \
  if (bwant(nm)) {                                                        \
    static uint8_t pk[CAT(P, CRYPTO_PUBLICKEYBYTES)],                     \
        sk[CAT(P, CRYPTO_SECRETKEYBYTES)],                                \
        ct[CAT(P, CRYPTO_CIPHERTEXTBYTES)];                               \
    uint8_t ss[CAT(P, CRYPTO_BYTES)], s2[CAT(P, CRYPTO_BYTES)];           \
    BT(nm, "keygen", CAT(P, crypto_kem_keypair)(pk, sk) == 0);            \
    BT(nm, "encaps", CAT(P, crypto_kem_enc)(ct, ss, pk) == 0);            \
    BT(nm, "decaps", CAT(P, crypto_kem_dec)(s2, ct, sk) == 0);            \
    if (memcmp(ss, s2, sizeof ss) != 0)                                   \
      bfail(nm, "decaps gives the encapsulated secret");                  \
  }
#define SIGN(nm, P)                                                       \
  if (bwant(nm)) {                                                        \
    static uint8_t pk[CAT(P, CRYPTO_PUBLICKEYBYTES)],                     \
        sk[CAT(P, CRYPTO_SECRETKEYBYTES)], sg[CAT(P, CRYPTO_BYTES)];      \
    size_t n = 0;                                                         \
    BT(nm, "keygen", CAT(P, crypto_sign_keypair)(pk, sk) == 0);           \
    BT(nm, "sign", CAT(P, crypto_sign_signature)(sg, &n, msg, BMSG, sk) == 0); \
    BT(nm, "verify", CAT(P, crypto_sign_verify)(sg, n, msg, BMSG, pk) == 0); \
  }

int main(void) {
  binit("PQClean", PQVER);
  memset(msg, 0x5a, sizeof msg);
#include "pqlist.h"
  return bfails != 0;
}
