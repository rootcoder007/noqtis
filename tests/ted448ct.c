/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Ed448 constant-time check (ed/ed448.c). Built with -DNQCTGRIND
 * (library and test) and run under valgrind memcheck, the private key
 * is marked undefined, so any branch or memory index that depends on
 * it, on the clamped scalar, the prefix or the secret nonce is
 * reported, in key generation and in signing (with and without a
 * context). The public key and the signature are declared public
 * before they are used. Without NQCTGRIND this is a plain keygen /
 * sign / verify test. */
#include <stdint.h>
#include <string.h>

#include "noqtis.h"
#include "ed/ed.h"
#include "nqt.h"

#ifdef NQCTGRIND
#include <valgrind/memcheck.h>
#define SECRET(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define PUBLIC(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))
#else
#define SECRET(p, n) ((void)0)
#define PUBLIC(p, n) ((void)0)
#endif

int main(void) {
  static const uint8_t msg[] = "constant time";
  static const uint8_t ctx[] = "ct";
  uint8_t sk[NQE4SK], pk[NQE4PK], sig[NQE4SIG];
  int v, rc;
  size_t i;
  for (i = 0; i < sizeof sk; i++) sk[i] = (uint8_t)(i * 29 + 3);
  SECRET(sk, sizeof sk);
  rc = nqe4kg(sk, pk);
  PUBLIC(&rc, sizeof rc);
  PUBLIC(pk, sizeof pk);
  NQTEQI(rc, NQOK);
  for (v = 0; v < 2; v++) {
    rc = nqe4sign(sk, msg, sizeof msg - 1, v == 0 ? NULL : ctx,
                  v == 0 ? 0 : sizeof ctx - 1, sig);
    PUBLIC(&rc, sizeof rc);
    PUBLIC(sig, sizeof sig);
    NQTEQI(rc, NQOK);
    NQTEQI(nqe4vrfy(pk, msg, sizeof msg - 1, v == 0 ? NULL : ctx,
                    v == 0 ? 0 : sizeof ctx - 1, sig), NQOK);
  }
  return nqtdone("ted448ct");
}
