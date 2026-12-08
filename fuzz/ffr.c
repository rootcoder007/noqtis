/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over FrodoKEM, eFrodoKEM, X-Wing and the FrodoKEM
 * hybrids: decapsulation keys and ciphertexts of any length on nqdec,
 * encapsulation keys on nqencd. Checks: decapsulation succeeds exactly
 * when both lengths are right (implicit rejection: any bytes of the
 * right length are a key and a ciphertext), gives the same secret twice,
 * and leaves the secret zeroed when it fails; encapsulation succeeds
 * exactly for a key of the right length; a key pair made from the input
 * decapsulates its own encapsulation to the same secret.
 *
 * Input: a selector byte (the algorithm), then length-prefixed pieces
 * (fz.h): decapsulation key, ciphertext, encapsulation key, seed. */
#include "fz.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

static const nqkalg algs[16] = {
    NQFR640A,  NQFR640S,  NQFR976A,   NQFR976S,   NQFR1344A, NQFR1344S,
    NQEFR640A, NQEFR640S, NQEFR976A,  NQEFR976S,  NQEFR1344A, NQEFR1344S,
    NQXWING,   NQXFR640,  NQXFR976,   NQXFR1344};

static uint8_t pk[21576], sk[43088], ct[21752];

static void one(nqkalg alg, const uint8_t *k, size_t kn, const uint8_t *c,
                size_t cn, const uint8_t *e, size_t en, const uint8_t *sd,
                size_t sn) {
  uint8_t s1[32], s2[32], seed[160];
  nqksz z;
  size_t i, ks, es;
  int rc;
  if (nqksize(alg, &z) != NQOK) abort();
  memset(s1, 0x5a, sizeof s1);
  rc = nqdec(alg, k, kn, c, cn, s1, sizeof s1);
  if ((rc == NQOK) != (kn == z.sk && cn == z.ct)) abort();
  if (rc != NQOK) {
    for (i = 0; i < z.ss; i++) {
      if (s1[i] != 0) abort();
    }
  } else {
    if (nqdec(alg, k, kn, c, cn, s2, sizeof s2) != NQOK ||
        memcmp(s1, s2, z.ss) != 0) {
      abort();
    }
  }
  es = fzeseed((int)alg);
  memset(seed, 3, sizeof seed);
  rc = nqencd(alg, e, en, seed, es, ct, sizeof ct, s1, sizeof s1);
  if ((rc == NQOK) != (en == z.pk)) abort();
  /* a key pair from the seed piece, and its own ciphertext */
  ks = fzkseed((int)alg);
  for (i = 0; i < ks; i++) seed[i] = sn > 0 ? sd[i % sn] : (uint8_t)i;
  if (nqkkgd(alg, seed, ks, pk, z.pk, sk, z.sk) != NQOK) abort();
  if (nqencd(alg, pk, z.pk, seed, es, ct, z.ct, s1, sizeof s1) != NQOK)
    abort();
  if (nqdec(alg, sk, z.sk, ct, z.ct, s2, sizeof s2) != NQOK ||
      memcmp(s1, s2, z.ss) != 0) {
    abort();
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  fzin in;
  const uint8_t *p[4];
  uint8_t *b[4];
  size_t n[4], i;
  unsigned sel;
  in.p = data;
  in.n = size;
  sel = fzbyte(&in) % 16;
  for (i = 0; i < 4; i++) {
    p[i] = fzpart(&in, &n[i]);
    b[i] = fzdup(p[i], n[i]);
  }
  for (i = 0; i < 4; i++) {
    if (b[i] == NULL) goto out;
  }
  one(algs[sel], b[0], n[0], b[1], n[1], b[2], n[2], b[3], n[3]);
out:
  for (i = 0; i < 4; i++) free(b[i]);
  return 0;
}
