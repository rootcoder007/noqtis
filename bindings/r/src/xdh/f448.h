/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The field GF(p), p = 2^448 - 2^224 - 1, of X448 (x448.c) and Ed448
 * (ed/ed448.c). Where the compiler has a 128-bit integer (GCC and clang
 * on 64-bit targets), eight limbs of 56 bits with 64 x 64 -> 128-bit
 * products; elsewhere (MSVC, 32-bit targets, or -DNQF448P to force it)
 * sixteen limbs of 28 bits with 64-bit products. Either way 2^448 =
 * 2^224 + 1 folds the top half of a product back onto the bottom limb
 * and the middle one, and every value stays non-negative (a subtraction
 * adds 2p first). Internal; static inline, so each file keeps only what
 * it calls. */
#ifndef NQF448_H
#define NQF448_H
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

#if defined(__SIZEOF_INT128__) && !defined(NQF448P)

#define F4L 8  /* limbs */
#define F4B 56 /* bits per limb */
typedef uint64_t f4w;
__extension__ typedef unsigned __int128 nqw128;
#define M56 0xffffffffffffffu

typedef f4w fe[8];

/* limbs back under 2^56, but for a little over it in limbs 1 and 5 */
static inline void carry(fe a) {
  uint64_t c;
  int i;
  for (i = 0; i < 7; i++) {
    a[i + 1] += a[i] >> 56;
    a[i] &= M56;
  }
  c = a[7] >> 56;
  a[7] &= M56;
  a[0] += c;
  a[4] += c;
  a[1] += a[0] >> 56;
  a[0] &= M56;
  a[5] += a[4] >> 56;
  a[4] &= M56;
}

/* r = a - b + 2p */
static inline void sub(fe r, const fe a, const fe b) {
  int i;
  for (i = 0; i < 8; i++) {
    r[i] = a[i] + (i == 4 ? 2 * (M56 - 1) : 2 * M56) - b[i];
  }
  carry(r);
}

/* the 128-bit columns c[0..7] (each below 2^122) into r: one carry pass,
 * the top carry t (below 2^66) folded onto limbs 0 and 4, whose own
 * carries then go one limb up */
static inline void red(fe r, nqw128 c[8]) {
  nqw128 t;
  int i;
  for (i = 0; i < 7; i++) {
    c[i + 1] += c[i] >> 56;
    c[i] &= M56;
  }
  t = c[7] >> 56;
  c[7] &= M56;
  c[0] += t;
  c[4] += t;
  c[1] += c[0] >> 56;
  c[0] &= M56;
  c[5] += c[4] >> 56;
  c[4] &= M56;
  for (i = 0; i < 8; i++) r[i] = (uint64_t)c[i];
}

/* r = a b by Karatsuba over the halves of 224 bits: with phi = 2^224,
 * phi^2 = phi + 1, so a b = (lo + hh) + phi (mm - lo), lo = a0 b0,
 * hh = a1 b1, mm = (a0 + a1)(b0 + b1): three 4 x 4 products where the
 * schoolbook takes four. mm - lo has no negative column. The columns
 * 8 to 10 fold back as 2^(56 i) = 2^(56 (i - 8)) (2^224 + 1). */
NQFEBIG void kmul(fe r, const f4w *a, const f4w *b, int sq) {
  nqw128 c[11], lo[7], hh[7], mm[7];
  uint64_t sa[4], sb[4];
  int i, j;
  for (i = 0; i < 4; i++) {
    sa[i] = a[i] + a[i + 4];
    sb[i] = b[i] + b[i + 4];
  }
  for (i = 0; i < 7; i++) lo[i] = hh[i] = mm[i] = 0;
  if (sq) {
    for (i = 0; i < 4; i++) {
      lo[2 * i] += (nqw128)a[i] * a[i];
      hh[2 * i] += (nqw128)a[i + 4] * a[i + 4];
      mm[2 * i] += (nqw128)sa[i] * sa[i];
      for (j = i + 1; j < 4; j++) {
        lo[i + j] += (nqw128)(2 * a[i]) * a[j];
        hh[i + j] += (nqw128)(2 * a[i + 4]) * a[j + 4];
        mm[i + j] += (nqw128)(2 * sa[i]) * sa[j];
      }
    }
  } else {
    for (i = 0; i < 4; i++) {
      for (j = 0; j < 4; j++) {
        lo[i + j] += (nqw128)a[i] * b[j];
        hh[i + j] += (nqw128)a[i + 4] * b[j + 4];
        mm[i + j] += (nqw128)sa[i] * sb[j];
      }
    }
  }
  for (i = 0; i < 11; i++) c[i] = 0;
  for (i = 0; i < 7; i++) {
    c[i] += lo[i] + hh[i];
    c[i + 4] += mm[i] - lo[i];
  }
  for (i = 10; i >= 8; i--) {
    c[i - 8] += c[i];
    c[i - 4] += c[i];
  }
  red(r, c);
}

NQFEBIG void mul(fe r, const fe a, const fe b) { kmul(r, a, b, 0); }
static inline void sqr(fe r, const fe a) { kmul(r, a, a, 1); }

static inline void mul1(fe r, const fe a, uint32_t k) {
  nqw128 c[8];
  int i;
  for (i = 0; i < 8; i++) c[i] = (nqw128)a[i] * k;
  red(r, c);
}

#else /* sixteen limbs of 28 bits */

#define F4L 16
#define F4B 28
typedef uint32_t f4w;
#define M28 0x0fffffffu

typedef f4w fe[16];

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

NQFEBIG void mul(fe r, const fe a, const fe b) {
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

static inline void sqr(fe r, const fe a) { mul(r, a, a); }

static inline void mul1(fe r, const fe a, uint32_t k) {
  uint64_t c[16];
  int i;
  for (i = 0; i < 16; i++) c[i] = (uint64_t)a[i] * k;
  red(r, c);
}

#endif

static inline void add(fe r, const fe a, const fe b) {
  int i;
  for (i = 0; i < F4L; i++) r[i] = a[i] + b[i];
  carry(r);
}

/* r = a^(2^n), n >= 1 */
static inline void nsq(fe r, const fe a, int n) {
  sqr(r, a);
  while (--n > 0) sqr(r, r);
}

/* r = a^(2^n - 1), n >= 1: from the top bit of n down, x^(2^k - 1)
 * doubles k (k squarings and a product) and adds one (a squaring and a
 * product) */
static inline void pw(fe r, const fe a, unsigned n) {
  fe t;
  unsigned k = 1, b = 0;
  while ((n >> (b + 1)) != 0) b++;
  memcpy(r, a, sizeof(fe));
  while (b-- > 0) {
    nsq(t, r, (int)k);
    mul(r, t, r);
    k *= 2;
    if ((n >> b) & 1) {
      sqr(r, r);
      mul(r, r, a);
      k++;
    }
  }
  nqwipe(t, sizeof t);
}

/* r = a^(p - 2) = 1 / a (0 for 0); p - 2 = 2^448 - 2^224 - 3 has every
 * bit set but 224 and 1: (2^223 - 1) 2^225 + (2^222 - 1) 4 + 1 */
NQFEBIG void inv(fe r, const fe a) {
  fe t, u;
  pw(u, a, 222);
  sqr(t, u);
  mul(t, t, a);       /* 2^223 - 1 */
  nsq(t, t, 223);
  mul(t, t, u);
  nsq(t, t, 2);
  mul(r, t, a);
  nqwipe(t, sizeof t);
  nqwipe(u, sizeof u);
}

static inline void cswap(fe a, fe b, uint32_t bit) {
  const f4w m = (f4w)0 - (f4w)nqctbar(bit);
  f4w x;
  int i;
  for (i = 0; i < F4L; i++) {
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
    if (bits >= F4B) {
      r[i++] = (f4w)(acc & (((uint64_t)1 << F4B) - 1));
      acc >>= F4B;
      bits -= F4B;
    }
  }
}

/* the canonical value (below p), little-endian */
static inline void pack(uint8_t s[56], const fe a) {
  const f4w msk = (f4w)((((uint64_t)1 << F4B) - 1));
  fe t, u;
  f4w c, m;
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
  u[F4L / 2] += 1;
  for (i = 0; i < F4L - 1; i++) {
    u[i + 1] += u[i] >> F4B;
    u[i] &= msk;
  }
  c = u[F4L - 1] >> F4B;
  u[F4L - 1] &= msk;
  m = (f4w)0 - (f4w)nqctbar((uint32_t)c);
  for (i = 0; i < F4L; i++) t[i] ^= m & (t[i] ^ u[i]);
  for (i = 0; i < F4L; i++) {
    /* a limb's bits go out a byte at a time (56 bits: seven whole
     * bytes; 28: three and a half, the half kept for the next) */
    acc |= (uint64_t)t[i] << bits;
    bits += F4B;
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
