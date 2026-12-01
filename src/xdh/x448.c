/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* X448 (RFC 7748 section 5), for the X448 + FrodoKEM hybrids.
 *
 * The field GF(p), p = 2^448 - 2^224 - 1, is held in sixteen limbs of 28
 * bits; products are 64-bit, and 2^448 = 2^224 + 1 folds the top half of
 * a product back onto limbs 0 and 8. Every value stays non-negative (a
 * subtraction adds 2p first). The ladder swaps under a mask and inverts
 * with the fixed exponent p - 2: time depends on neither the scalar nor
 * the point. */
#include <string.h>

#include "core/int.h"
#include "xdh/xdh.h"

#define M28 0x0fffffffu

typedef uint32_t fe[16];

/* limbs back under 2^28, but for a little over it in limbs 1 and 9 */
static void carry(fe a) {
  uint32_t c;
  int i;
  for (i = 0; i < 15; i++) {
    a[i + 1] += a[i] >> 28;
    a[i] &= M28;
  }
  c = a[15] >> 28;
  a[15] &= M28;
  a[0] += c;
  a[8] += c;
  a[1] += a[0] >> 28;
  a[0] &= M28;
  a[9] += a[8] >> 28;
  a[8] &= M28;
}

static void add(fe r, const fe a, const fe b) {
  int i;
  for (i = 0; i < 16; i++) r[i] = a[i] + b[i];
  carry(r);
}

/* r = a - b + 2p */
static void sub(fe r, const fe a, const fe b) {
  int i;
  for (i = 0; i < 16; i++) {
    r[i] = a[i] + (i == 8 ? 0x1ffffffcu : 0x1ffffffeu) - b[i];
  }
  carry(r);
}

/* the 64-bit columns c[0..15] into r */
static void red(fe r, uint64_t c[16]) {
  int i, k;
  for (k = 0; k < 2; k++) {
    uint64_t t;
    for (i = 0; i < 15; i++) {
      c[i + 1] += c[i] >> 28;
      c[i] &= M28;
    }
    t = c[15] >> 28;
    c[15] &= M28;
    c[0] += t;
    c[8] += t;
  }
  for (i = 0; i < 16; i++) r[i] = (uint32_t)c[i];
  carry(r);
}

static void mul(fe r, const fe a, const fe b) {
  uint64_t c[31];
  int i, j;
  memset(c, 0, sizeof c);
  for (i = 0; i < 16; i++) {
    for (j = 0; j < 16; j++) c[i + j] += (uint64_t)a[i] * b[j];
  }
  /* 2^(28 i) = 2^(28 (i - 16)) (2^224 + 1), from the top down */
  for (i = 30; i >= 16; i--) {
    c[i - 16] += c[i];
    c[i - 8] += c[i];
  }
  red(r, c);
}

static void mul1(fe r, const fe a, uint32_t k) {
  uint64_t c[16];
  int i;
  for (i = 0; i < 16; i++) c[i] = (uint64_t)a[i] * k;
  red(r, c);
}

/* r = a^(p - 2) = 1 / a (0 for 0); p - 2 has every bit set but 224 and
 * 1, and the exponent is public */
static void inv(fe r, const fe a) {
  fe t;
  int i;
  memcpy(t, a, sizeof t);
  for (i = 446; i >= 0; i--) {
    mul(t, t, t);
    if (i != 224 && i != 1) mul(t, t, a);
  }
  memcpy(r, t, sizeof t);
  nqwipe(t, sizeof t);
}

static void cswap(fe a, fe b, uint32_t bit) {
  uint32_t m = nqctbar(0u - bit), x;
  int i;
  for (i = 0; i < 16; i++) {
    x = m & (a[i] ^ b[i]);
    a[i] ^= x;
    b[i] ^= x;
  }
}

static void unpack(fe r, const uint8_t s[56]) {
  uint64_t acc = 0;
  unsigned bits = 0;
  int i = 0, j;
  for (j = 0; j < 56; j++) {
    acc |= (uint64_t)s[j] << bits;
    bits += 8;
    if (bits >= 28) {
      r[i++] = (uint32_t)(acc & M28);
      acc >>= 28;
      bits -= 28;
    }
  }
}

/* the canonical value (below p), little-endian */
static void pack(uint8_t s[56], const fe a) {
  fe t, u;
  uint32_t c, m;
  uint64_t acc = 0;
  unsigned bits = 0;
  int i, j = 0;
  memcpy(t, a, sizeof t);
  carry(t);
  carry(t);
  carry(t);
  /* u = t + 2^224 + 1 = t - p + 2^448: when that reaches 2^448, t >= p */
  memcpy(u, t, sizeof u);
  u[0] += 1;
  u[8] += 1;
  for (i = 0; i < 15; i++) {
    u[i + 1] += u[i] >> 28;
    u[i] &= M28;
  }
  c = u[15] >> 28;
  u[15] &= M28;
  m = nqctbar(0u - c);
  for (i = 0; i < 16; i++) t[i] ^= m & (t[i] ^ u[i]);
  for (i = 0; i < 16; i++) {
    acc |= (uint64_t)t[i] << bits;
    bits += 28;
    while (bits >= 8) {
      s[j++] = (uint8_t)acc;
      acc >>= 8;
      bits -= 8;
    }
  }
  nqwipe(t, sizeof t);
  nqwipe(u, sizeof u);
}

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
