/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The field GF(p), p = 2^448 - 2^224 - 1, of X448 (x448.c) and Ed448
 * (ed/ed448.c): sixteen limbs of 28 bits; products are 64-bit, and
 * 2^448 = 2^224 + 1 folds the top half of a product back onto limbs 0
 * and 8. Every value stays non-negative (a subtraction adds 2p first).
 * Internal; static inline, so each file keeps only what it calls. */
#ifndef NQF448_H
#define NQF448_H

#include <stdint.h>
#include <string.h>

#include "noqtis.h"
#include "core/int.h"

#define M28 0x0fffffffu

typedef uint32_t fe[16];

/* limbs back under 2^28, but for a little over it in limbs 1 and 9 */
static inline void carry(fe a) {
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

static inline void add(fe r, const fe a, const fe b) {
  int i;
  for (i = 0; i < 16; i++) r[i] = a[i] + b[i];
  carry(r);
}

/* r = a - b + 2p */
static inline void sub(fe r, const fe a, const fe b) {
  int i;
  for (i = 0; i < 16; i++) {
    r[i] = a[i] + (i == 8 ? 0x1ffffffcu : 0x1ffffffeu) - b[i];
  }
  carry(r);
}

/* the 64-bit columns c[0..15] into r */
static inline void red(fe r, uint64_t c[16]) {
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

static inline void mul(fe r, const fe a, const fe b) {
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

static inline void mul1(fe r, const fe a, uint32_t k) {
  uint64_t c[16];
  int i;
  for (i = 0; i < 16; i++) c[i] = (uint64_t)a[i] * k;
  red(r, c);
}

/* r = a^(p - 2) = 1 / a (0 for 0); p - 2 has every bit set but 224 and
 * 1, and the exponent is public */
static inline void inv(fe r, const fe a) {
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

static inline void cswap(fe a, fe b, uint32_t bit) {
  uint32_t m = nqctbar(0u - bit), x;
  int i;
  for (i = 0; i < 16; i++) {
    x = m & (a[i] ^ b[i]);
    a[i] ^= x;
    b[i] ^= x;
  }
}

static inline void unpack(fe r, const uint8_t s[56]) {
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
static inline void pack(uint8_t s[56], const fe a) {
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

#endif /* NQF448_H */
