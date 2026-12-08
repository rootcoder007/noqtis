/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* X25519 (RFC 7748): the Montgomery ladder of section 5 over the field
 * of xdh/f25519.h. A public key, the multiple of the base point, goes
 * through Ed25519's fixed-base comb instead (ed/ed.c, nqedbu): the same
 * u-coordinate, in a fraction of the time. */
#include <string.h>

#include "core/int.h"
#include "ed/ed.h"
#include "xdh/f25519.h"
#include "xdh/xdh.h"

int nqx25519(uint8_t *out, const uint8_t *k, const uint8_t *u) {
  static const fe a24 = {121665};
  uint8_t e[32], z = 0;
  /* nine field elements: each product lands in a temporary that is
   * dead by then (a small stack for kernels) */
  fe x1, x2, z2, x3, z3, a, b, c, d;
  uint32_t sw = 0;
  int t, i;
  if (out == NULL || k == NULL || u == NULL) return NQEARG;
  memcpy(e, k, 32);
  e[0] &= 248;
  e[31] &= 127;
  e[31] |= 64;
  fld(x1, u);
  f1(x2);
  f0(z2);
  fcp(x3, x1);
  f1(z3);
  for (t = 254; t >= 0; t--) {
    uint32_t kt = (uint32_t)(e[t / 8] >> (t % 8)) & 1u;
    sw ^= kt;
    fcsw(x2, x3, sw);
    fcsw(z2, z3, sw);
    sw = kt;
    fadd(a, x2, z2);
    fsub(b, x2, z2);
    fadd(c, x3, z3);
    fsub(d, x3, z3);
    fmul(d, d, a); /* DA */
    fmul(c, c, b); /* CB */
    fsq(a, a);     /* AA */
    fsq(b, b);     /* BB */
    fadd(x3, d, c);
    fsq(x3, x3);
    fsub(z3, d, c);
    fsq(z3, z3);
    fmul(z3, z3, x1);
    fsub(z2, a, b); /* E */
    fmul(x2, a, b);
    fmul(b, a24, z2);
    fadd(b, b, a);
    fmul(z2, b, z2);
  }
  fcsw(x2, x3, sw);
  fcsw(z2, z3, sw);
  finv(z2, z2);
  fmul(x2, x2, z2);
  fst(out, x2);
  for (i = 0; i < 32; i++) z |= out[i];
  nqwipe(e, sizeof e);
  nqwipe(x2, sizeof x2);
  nqwipe(z2, sizeof z2);
  nqwipe(x3, sizeof x3);
  nqwipe(z3, sizeof z3);
  nqwipe(a, sizeof a);
  nqwipe(b, sizeof b);
  nqwipe(c, sizeof c);
  nqwipe(d, sizeof d);
  NQXPUB(&z, sizeof z);
  return z == 0 ? NQEVRFY : NQOK;
}

int nqx25519b(uint8_t *pk, const uint8_t *sk) {
  if (pk == NULL || sk == NULL) return NQEARG;
  /* never zero: B has prime order and the clamped scalar is not a
   * multiple of it */
  nqedbu(pk, sk);
  return NQOK;
}
