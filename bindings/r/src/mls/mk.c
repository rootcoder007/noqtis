/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The multi-KEM of the hybrid MLS suites (nqlmk3, mls.h): X448 +
 * ML-KEM-1024 + FrodoKEM-1344-SHAKE, the max profile KEM of
 * src/xdh/kc.c (NQKCMAX) behind the interface the cipher suites see.
 * Its combiner hashes every component's secret, ciphertext and public
 * key with a label, so the shared secret stays secret while any one of
 * the three does (kc.c says how). The secret key is kc.c's 64-byte
 * seed; ek = ek_M || ek_F || ek_X and ct = ct_M || ct_F || ct_X;
 * the encapsulation randomness is ML-KEM's m (32), FrodoKEM's
 * u || salt (96) and the ephemeral X448 scalar (56). */
#include <string.h>

#include "core/int.h"
#include "mls/mls.h"
#include "xdh/xdh.h"

#define NPK (1568 + 21520 + 56)
#define NCT (1568 + 21696 + 56)
#define NRND (32 + 96 + 56)

static int kg(const uint8_t *sk, uint8_t *pk) {
  uint8_t s[NQKCSEED];
  int rc = nqkckgd(NQKCMAX, sk, NQKCSEED, pk, NPK, s, sizeof s);
  nqwipe(s, sizeof s);
  return rc;
}

static int encd(const uint8_t *pk, const uint8_t *rnd, uint8_t *ct,
                uint8_t *ss) {
  return nqkcencd(NQKCMAX, pk, NPK, rnd, NRND, ct, NCT, ss, 32);
}

static int dec(const uint8_t *sk, const uint8_t *ct, uint8_t *ss) {
  return nqkcdec(NQKCMAX, sk, NQKCSEED, ct, NCT, ss, 32);
}

const nqlmk nqlmk3 = {NPK, NQKCSEED, NCT, 32, kg, NRND, encd, dec};
