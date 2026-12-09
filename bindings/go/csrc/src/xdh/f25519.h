/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The field GF(2^255 - 19) of X25519 (x25519.c) and Ed25519 (ed/ed.c).
 *
 * Where the compiler has a 128-bit integer (GCC and clang on 64-bit
 * targets), five unsigned limbs of 51 bits, multiplied with 64 x 64 ->
 * 128-bit products: 25 of them per multiplication, 15 per squaring.
 * Elsewhere (MSVC, 32-bit targets, or -DNQF25519P to force it) ten
 * limbs of 26 and 25 bits alternately, with 32 x 32 -> 64-bit products.
 * Both keep every value non-negative (a subtraction adds 4p first) and
 * carry after every operation, so any result is a valid input to any
 * other; only fst gives the canonical value. Nothing here branches on or
 * indexes by a value. Internal; static inline, so each file keeps only
 * what it calls. */
#ifndef NQF25519_H
#define NQF25519_H
/* NQKERN: the multiply and the inversion stay out of line, so a
 * function using the field keeps under the kernel's 1 KiB frame limit
 * (inlined, their temporaries pile up in the caller's frame). */
#if defined(NQKERN) && defined(__GNUC__) && !defined(__clang__) && \
    !defined(__OPTIMIZE__)
/* GCC at -O0 (a Debug NQKERN build) keeps every 128-bit product of the
 * multiply in its own slot: 1552 bytes on aarch64. These two functions
 * are optimised whatever the level, as a kernel always is */
#define NQFEBIG \
  static __attribute__((__noinline__, __unused__, __optimize__("O1")))
#elif defined(NQKERN) && (defined(__GNUC__) || defined(__clang__))
#define NQFEBIG static __attribute__((__noinline__, __unused__))
#else
#define NQFEBIG static inline
#endif

#include <stdint.h>
#include <string.h>

#include "noqtis.h"
#include "core/int.h"

#if defined(__SIZEOF_INT128__) && !defined(NQF25519P)

#define NQF51 1
#define NL 5
typedef uint64_t fw;
typedef fw fe[5];
__extension__ typedef unsigned __int128 nqu128;

#define M51 0x7ffffffffffffu

/* every limb back under 2^51, but for a little over it in limb 1 */
static inline void fcar(fe h) {
  uint64_t c;
  int i;
  for (i = 0; i < 4; i++) {
    c = h[i] >> 51;
    h[i] &= M51;
    h[i + 1] += c;
  }
  c = h[4] >> 51;
  h[4] &= M51;
  h[0] += 19 * c;
  h[1] += h[0] >> 51;
  h[0] &= M51;
}

static inline void fadd(fe h, const fe f, const fe g) {
  int i;
  for (i = 0; i < 5; i++) h[i] = f[i] + g[i];
  fcar(h);
}

/* f - g + 4p */
static inline void fsub(fe h, const fe f, const fe g) {
  int i;
  h[0] = f[0] + 4 * (M51 - 18) - g[0];
  for (i = 1; i < 5; i++) h[i] = f[i] + 4 * M51 - g[i];
  fcar(h);
}

/* the five 128-bit columns into h */
static inline void fred(fe h, nqu128 t0, nqu128 t1, nqu128 t2, nqu128 t3,
                        nqu128 t4) {
  uint64_t c;
  t1 += (uint64_t)(t0 >> 51);
  t2 += (uint64_t)(t1 >> 51);
  t3 += (uint64_t)(t2 >> 51);
  t4 += (uint64_t)(t3 >> 51);
  c = (uint64_t)(t4 >> 51);
  h[0] = ((uint64_t)t0 & M51) + 19 * c;
  h[1] = ((uint64_t)t1 & M51) + (h[0] >> 51);
  h[0] &= M51;
  h[2] = (uint64_t)t2 & M51;
  h[3] = (uint64_t)t3 & M51;
  h[4] = (uint64_t)t4 & M51;
}

NQFEBIG void fmul(fe h, const fe f, const fe g) {
  const uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
  const uint64_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
  const uint64_t u1 = 19 * g1, u2 = 19 * g2, u3 = 19 * g3, u4 = 19 * g4;
  nqu128 t0, t1, t2, t3, t4;
  t0 = (nqu128)f0 * g0 + (nqu128)f1 * u4 + (nqu128)f2 * u3 +
       (nqu128)f3 * u2 + (nqu128)f4 * u1;
  t1 = (nqu128)f0 * g1 + (nqu128)f1 * g0 + (nqu128)f2 * u4 +
       (nqu128)f3 * u3 + (nqu128)f4 * u2;
  t2 = (nqu128)f0 * g2 + (nqu128)f1 * g1 + (nqu128)f2 * g0 +
       (nqu128)f3 * u4 + (nqu128)f4 * u3;
  t3 = (nqu128)f0 * g3 + (nqu128)f1 * g2 + (nqu128)f2 * g1 +
       (nqu128)f3 * g0 + (nqu128)f4 * u4;
  t4 = (nqu128)f0 * g4 + (nqu128)f1 * g3 + (nqu128)f2 * g2 +
       (nqu128)f3 * g1 + (nqu128)f4 * g0;
  fred(h, t0, t1, t2, t3, t4);
}

NQFEBIG void fsq(fe h, const fe f) {
  const uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
  const uint64_t d0 = 2 * f0, d1 = 2 * f1, d2 = 38 * f2, d3 = 19 * f3,
                 d4 = 19 * f4;
  nqu128 t0, t1, t2, t3, t4;
  t0 = (nqu128)f0 * f0 + (nqu128)d1 * d4 + (nqu128)d2 * f3;
  t1 = (nqu128)d0 * f1 + (nqu128)d2 * f4 + (nqu128)d3 * f3;
  t2 = (nqu128)d0 * f2 + (nqu128)f1 * f1 + (nqu128)(2 * f3) * d4;
  t3 = (nqu128)d0 * f3 + (nqu128)d1 * f2 + (nqu128)f4 * d4;
  t4 = (nqu128)d0 * f4 + (nqu128)d1 * f3 + (nqu128)f2 * f2;
  fred(h, t0, t1, t2, t3, t4);
}

/* 32 bytes, little-endian, bit 255 ignored */
static inline void fld(fe h, const uint8_t *s) {
  h[0] = nqld64l(s) & M51;
  h[1] = (nqld64l(s + 6) >> 3) & M51;
  h[2] = (nqld64l(s + 12) >> 6) & M51;
  h[3] = (nqld64l(s + 19) >> 1) & M51;
  h[4] = (nqld64l(s + 24) >> 12) & M51;
}

/* four little-endian words, a value below p (the tables of ed.c) */
static inline void flw(fe h, const uint64_t *w) {
  h[0] = w[0] & M51;
  h[1] = ((w[0] >> 51) | (w[1] << 13)) & M51;
  h[2] = ((w[1] >> 38) | (w[2] << 26)) & M51;
  h[3] = ((w[2] >> 25) | (w[3] << 39)) & M51;
  h[4] = w[3] >> 12;
}

/* the canonical encoding of f mod p */
static inline void fst(uint8_t *s, const fe f) {
  fe h;
  uint64_t q;
  int i;
  memcpy(h, f, sizeof h);
  fcar(h);
  fcar(h);
  /* q = floor((h + 19) / 2^255), 1 exactly when h >= p (h < 2p) */
  q = (h[0] + 19) >> 51;
  for (i = 1; i < 5; i++) q = (h[i] + q) >> 51;
  h[0] += 19 * q;
  for (i = 0; i < 4; i++) {
    h[i + 1] += h[i] >> 51;
    h[i] &= M51;
  }
  h[4] &= M51;
  nqst64l(s, h[0] | (h[1] << 51));
  nqst64l(s + 8, (h[1] >> 13) | (h[2] << 38));
  nqst64l(s + 16, (h[2] >> 26) | (h[3] << 25));
  nqst64l(s + 24, (h[3] >> 39) | (h[4] << 12));
  nqwipe(h, sizeof h);
}

#else /* ten limbs of 25.5 bits */

#define NL 10
typedef uint32_t fw;
typedef fw fe[10];

#define M26 0x3ffffffu
#define M25 0x1ffffffu

/* bits of limb i */
#define W(i) ((i) % 2 == 0 ? 26 : 25)

/* t (any limbs below 2^62) into h, every limb back under its width
 * (limb 1 may end up to 2^15 over: one more carry from limb 0) */
static inline void fct(fe h, uint64_t *t) {
  uint64_t c;
  int i;
  for (i = 0; i < 9; i++) {
    c = t[i] >> W(i);
    t[i] &= i % 2 == 0 ? M26 : M25;
    t[i + 1] += c;
  }
  c = t[9] >> 25;
  t[9] &= M25;
  t[0] += 19 * c;
  c = t[0] >> 26;
  t[0] &= M26;
  t[1] += c;
  for (i = 0; i < 10; i++) h[i] = (uint32_t)t[i];
}

/* every limb below 2^26 after a carry, so a product of two limbs,
 * doubled and times 19, stays below 2^58, and ten of them below 2^62 */
NQFEBIG void fmul(fe h, const fe f, const fe g) {
  uint64_t t[10];
  int i, j;
  for (i = 0; i < 10; i++) t[i] = 0;
  for (i = 0; i < 10; i++) {
    for (j = 0; j < 10; j++) {
      uint64_t p = (uint64_t)f[i] * g[j];
      /* two odd limbs: weights add up to one bit less than the sum's */
      if (i % 2 == 1 && j % 2 == 1) p *= 2;
      /* 2^255 = 19 */
      if (i + j >= 10) {
        t[i + j - 10] += 19 * p;
      } else {
        t[i + j] += p;
      }
    }
  }
  fct(h, t);
}

NQFEBIG void fsq(fe h, const fe f) { fmul(h, f, f); }

static inline void fadd(fe h, const fe f, const fe g) {
  uint64_t t[10];
  int i;
  for (i = 0; i < 10; i++) t[i] = (uint64_t)f[i] + g[i];
  fct(h, t);
}

/* f - g + 4p: no limb goes negative for carried inputs */
static inline void fsub(fe h, const fe f, const fe g) {
  uint64_t t[10];
  int i;
  for (i = 0; i < 10; i++) {
    uint64_t q = i == 0 ? 4 * (uint64_t)(M26 - 18)
                        : 4 * (uint64_t)(i % 2 == 0 ? M26 : M25);
    t[i] = (uint64_t)f[i] + q - g[i];
  }
  fct(h, t);
}

/* 32 bytes, little-endian, bit 255 ignored */
static inline void fld(fe h, const uint8_t *s) {
  int i, bits = 0;
  uint64_t acc = 0;
  size_t o = 0;
  for (i = 0; i < 10; i++) {
    while (bits < W(i)) {
      acc |= (uint64_t)s[o++] << bits;
      bits += 8;
    }
    h[i] = (uint32_t)acc & (i % 2 == 0 ? M26 : M25);
    acc >>= W(i);
    bits -= W(i);
  }
}

static inline void flw(fe h, const uint64_t *w) {
  uint8_t s[32];
  int i;
  for (i = 0; i < 4; i++) nqst64l(s + 8 * i, w[i]);
  fld(h, s);
}

/* the canonical encoding of f mod p */
static inline void fst(uint8_t *s, const fe f) {
  fe h;
  uint32_t q, c;
  uint64_t acc = 0;
  int i, bits = 0;
  size_t o = 0;
  memcpy(h, f, sizeof h);
  /* q = floor((h + 19) / 2^255), 1 exactly when h >= p (h < 2p) */
  q = (h[0] + 19) >> 26;
  for (i = 1; i < 10; i++) q = (h[i] + q) >> W(i);
  /* h + 19q - q 2^255 */
  h[0] += 19 * q;
  for (i = 0; i < 9; i++) {
    c = h[i] >> W(i);
    h[i] &= i % 2 == 0 ? M26 : M25;
    h[i + 1] += c;
  }
  h[9] &= M25;
  for (i = 0; i < 10; i++) {
    acc |= (uint64_t)h[i] << bits;
    bits += W(i);
    while (bits >= 8) {
      s[o++] = (uint8_t)acc;
      acc >>= 8;
      bits -= 8;
    }
  }
  s[o] = (uint8_t)acc; /* the last 7 bits */
  nqwipe(h, sizeof h);
}

#endif

static inline void f0(fe h) { memset(h, 0, sizeof(fe)); }

static inline void f1(fe h) {
  memset(h, 0, sizeof(fe));
  h[0] = 1;
}

static inline void fcp(fe h, const fe f) { memcpy(h, f, sizeof(fe)); }

static inline void fneg(fe h, const fe f) {
  fe z;
  f0(z);
  fsub(h, z, f);
}

/* swaps f and g when b is 1, leaves them when 0 */
static inline void fcsw(fe f, fe g, uint32_t b) {
  const fw m = (fw)0 - (fw)nqctbar(b);
  fw x;
  int i;
  for (i = 0; i < NL; i++) {
    x = m & (f[i] ^ g[i]);
    f[i] ^= x;
    g[i] ^= x;
  }
}

/* h = g when b is 1, unchanged when 0 */
static inline void fcmv(fe h, const fe g, uint32_t b) {
  const fw m = (fw)0 - (fw)nqctbar(b);
  int i;
  for (i = 0; i < NL; i++) h[i] ^= m & (h[i] ^ g[i]);
}

/* h = f^(2^n) */
static inline void fnsq(fe h, const fe f, int n) {
  fsq(h, f);
  while (--n > 0) fsq(h, h);
}

/* h = f^(2^n - 1), n >= 1: from the top bit of n down, x^(2^k - 1)
 * doubles k (k squarings and a product) and adds one (a squaring and a
 * product); about n squarings and 2 lg n products in all */
static inline void fpw(fe h, const fe f, unsigned n) {
  fe t;
  unsigned k = 1, b = 0;
  while ((n >> (b + 1)) != 0) b++;
  fcp(h, f);
  while (b-- > 0) {
    fnsq(t, h, (int)k);
    fmul(h, t, h);
    k *= 2;
    if ((n >> b) & 1) {
      fsq(h, h);
      fmul(h, h, f);
      k++;
    }
  }
  nqwipe(t, sizeof t);
}

/* h = 1 / f = f^(p - 2), p - 2 = (2^250 - 1) 2^5 + 11 (0 for 0) */
NQFEBIG void finv(fe h, const fe f) {
  fe t, u;
  fpw(t, f, 250);
  fnsq(t, t, 5);
  fsq(u, f);       /* f^2 */
  fmul(t, t, u);
  fnsq(u, u, 2);   /* f^8 */
  fmul(t, t, u);
  fmul(h, t, f);   /* + 2 + 8 + 1 = 11 */
  nqwipe(t, sizeof t);
  nqwipe(u, sizeof u);
}

/* h = f^((p - 5) / 8) = f^(2^252 - 3) = f^((2^250 - 1) 4 + 1), for the
 * square root */
static inline void fp58(fe h, const fe f) {
  fe t;
  fpw(t, f, 250);
  fnsq(t, t, 2);
  fmul(h, t, f);
  nqwipe(t, sizeof t);
}

#endif /* NQF25519_H */
