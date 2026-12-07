/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* X448 (RFC 7748 section 5), for the X448 + FrodoKEM hybrids, over the
 * field of xdh/f448.h. The ladder swaps under a mask and inverts
 * with the fixed exponent p - 2: time depends on neither the scalar nor
 * the point. */
#include <string.h>

#include "core/int.h"
#include "xdh/f448.h"
#include "xdh/xdh.h"

int nqx448(uint8_t *out, const uint8_t *k, const uint8_t *u) {
  uint8_t e[56], z = 0;
  fe x1, x2, z2, x3, z3, a, aa, b, bb, ee, c, d, da, cb;
  uint32_t swap = 0, kt;
  int t, i;
  if (out == NULL || k == NULL || u == NULL) return NQEARG;
  memcpy(e, k, 56);
  e[0] &= 252;
  e[55] |= 128;
  unpack(x1, u);
  memset(x2, 0, sizeof x2);
  x2[0] = 1;
  memset(z2, 0, sizeof z2);
  memcpy(x3, x1, sizeof x3);
  memset(z3, 0, sizeof z3);
  z3[0] = 1;
  for (t = 447; t >= 0; t--) {
    kt = (uint32_t)(e[t >> 3] >> (t & 7)) & 1u;
    swap ^= kt;
    cswap(x2, x3, swap);
    cswap(z2, z3, swap);
    swap = kt;
    add(a, x2, z2);
    mul(aa, a, a);
    sub(b, x2, z2);
    mul(bb, b, b);
    sub(ee, aa, bb);
    add(c, x3, z3);
    sub(d, x3, z3);
    mul(da, d, a);
    mul(cb, c, b);
    add(x3, da, cb);
    mul(x3, x3, x3);
    sub(z3, da, cb);
    mul(z3, z3, z3);
    mul(z3, z3, x1);
    mul(x2, aa, bb);
    mul1(z2, ee, 39081);
    add(z2, z2, aa);
    mul(z2, z2, ee);
  }
  cswap(x2, x3, swap);
  cswap(z2, z3, swap);
  inv(z2, z2);
  mul(x2, x2, z2);
  pack(e, x2);
  for (i = 0; i < 56; i++) z |= e[i];
  memcpy(out, e, 56);
  nqwipe(e, sizeof e);
  nqwipe(x2, sizeof x2);
  nqwipe(z2, sizeof z2);
  nqwipe(x3, sizeof x3);
  nqwipe(z3, sizeof z3);
  nqwipe(a, sizeof a);
  nqwipe(aa, sizeof aa);
  nqwipe(b, sizeof b);
  nqwipe(bb, sizeof bb);
  nqwipe(ee, sizeof ee);
  nqwipe(c, sizeof c);
  nqwipe(d, sizeof d);
  nqwipe(da, sizeof da);
  nqwipe(cb, sizeof cb);
  /* whether the shared secret is zero is public: the peer chose u */
  NQXPUB(&z, 1);
  return z == 0 ? NQEVRFY : NQOK;
}

int nqx448b(uint8_t *pk, const uint8_t *sk) {
  uint8_t u[56];
  memset(u, 0, sizeof u);
  u[0] = 5;
  return nqx448(pk, sk, u);
}
