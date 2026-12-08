/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Constant-time check of FrodoKEM and the hybrid KEMs (ctgrind): with
 * the library built with -DNQCTGRIND and this run under valgrind
 * memcheck, the seeds, the encapsulation randomness and the secret key
 * are marked undefined, so a branch or a memory index that depends on
 * them is reported as a use of an uninitialised value. The one value
 * the module declassifies is seedA (NQFRPUB in src/frodo/kem.c), which
 * the public key carries. Decapsulation runs on the right ciphertext
 * and on a changed one (the implicit-rejection path).
 *
 * Without NQCTGRIND it runs the same calls as a plain smoke test. */
#include <stdint.h>
#include <string.h>

#ifdef NQCTGRIND
#include <valgrind/memcheck.h>
#define SECRET(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define PUBLIC(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))
#else
#define SECRET(p, n) ((void)(p), (void)(n))
#define PUBLIC(p, n) ((void)(p), (void)(n))
#endif

#include "noqtis.h"
#include "nqt.h"

static uint8_t pk[21576], sk[43088], ct[21752];

int main(void) {
  static const nqkalg algs[] = {NQFR640A, NQFR640S, NQEFR640A, NQFR976S,
                                NQFR1344A, NQXWING, NQXFR640, NQXFR976};
  static const size_t ks[] = {64, 64, 48, 88, 112, 32, 64, 96};
  static const size_t es[] = {48, 48, 16, 72, 96, 64, 80, 128};
  size_t i, j;
  for (i = 0; i < sizeof algs / sizeof algs[0]; i++) {
    uint8_t seed[160], ss[32], ss2[32], ss3[32];
    nqksz z;
    NQTEQI(nqksize(algs[i], &z), NQOK);
    for (j = 0; j < sizeof seed; j++) seed[j] = (uint8_t)(7 * j + i);
    SECRET(seed, ks[i]);
    NQTEQI(nqkkgd(algs[i], seed, ks[i], pk, z.pk, sk, z.sk), NQOK);
    PUBLIC(pk, z.pk);
    for (j = 0; j < sizeof seed; j++) seed[j] = (uint8_t)(11 * j + i);
    SECRET(seed, es[i]);
    NQTEQI(nqencd(algs[i], pk, z.pk, seed, es[i], ct, z.ct, ss, z.ss), NQOK);
    PUBLIC(ct, z.ct);
    PUBLIC(ss, z.ss);
    SECRET(sk, z.sk);
    NQTEQI(nqdec(algs[i], sk, z.sk, ct, z.ct, ss2, z.ss), NQOK);
    PUBLIC(ss2, z.ss);
    ct[z.ct / 2] ^= 1;
    NQTEQI(nqdec(algs[i], sk, z.sk, ct, z.ct, ss3, z.ss), NQOK);
    PUBLIC(ss3, z.ss);
    PUBLIC(sk, z.sk);
    NQTEQM(ss, ss2, z.ss);
    NQTCHK(memcmp(ss, ss3, z.ss) != 0);
  }
  return nqtdone("tfrodoct");
}
