/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* ML-DSA's NTT, inverse NTT and pointwise products with NEON, four
 * coefficients a register: avx.c's steps at half the width (see
 * src/core/cpu.h; poly.c calls these when nqcpu() allows). Every
 * operation is the one poly.c does on the same coefficient, in the same
 * 32-bit wrapping arithmetic, with the same Montgomery reduction, so
 * the results are equal bit for bit; tsimd and fuzz/fsimd.c check that
 * they are. The high halves come from the full 64-bit products, not
 * from the doubling vqdmulh, which saturates at -2^31 * -2^31. The
 * layers of length 2 and 1 run on eight coefficients at a time,
 * regrouped by trn/uzp so that each pair of a butterfly lies in one
 * lane of two registers. */
#include "core/cpu.h"
#include "mldsa/md.h"

#ifdef NQNEON

#include <arm_neon.h>

#define LD(p) vld1q_s32(p)
#define ST(p, v) vst1q_s32((p), (v))

/* (a b) >> 32 lane by lane, exact */
static int32x4_t mh(int32x4_t a, int32x4_t b) {
  const int64x2_t l = vmull_s32(vget_low_s32(a), vget_low_s32(b));
  const int64x2_t h = vmull_high_s32(a, b);
  return vuzp2q_s32(vreinterpretq_s32_s64(l), vreinterpretq_s32_s64(h));
}

/* the low 32 bits of a b lane by lane, wrapping as MUL does: on
 * unsigned lanes, as gcc's arm_neon.h multiplies the vector types in C
 * and its UBSan takes a signed wrap for an overflow */
static int32x4_t ml(int32x4_t a, int32x4_t b) {
  return vreinterpretq_s32_u32(
      vmulq_u32(vreinterpretq_u32_s32(a), vreinterpretq_u32_s32(b)));
}

/* nqmdmr(z * b) lane by lane: t = low(b z) q^-1, then high(b z) -
 * high(t q), exact because the low halves agree */
static int32x4_t mmul(int32x4_t b, int32x4_t z) {
  const int32x4_t t = ml(ml(b, z), vdupq_n_s32(58728449));
  return vsubq_s32(mh(b, z), mh(t, vdupq_n_s32(NQMDQ)));
}

/* forward butterfly: x + z y, x - z y */
#define FB(x, y, z)                                                      \
  do {                                                                   \
    const int32x4_t t_ = mmul((y), (z));                                 \
    (y) = vsubq_s32((x), t_);                                            \
    (x) = vaddq_s32((x), t_);                                            \
  } while (0)

/* inverse butterfly: x + y, z (x - y) */
#define IB(x, y, z)                                                      \
  do {                                                                   \
    const int32x4_t t_ = (x);                                            \
    (x) = vaddq_s32(t_, (y));                                            \
    (y) = mmul(vsubq_s32(t_, (y)), (z));                                 \
  } while (0)

/* the eight coefficients at a, b (four each) for the layer of length
 * 2: x the first halves of the two blocks of four, y the second; and
 * back (the same two operations) */
#define S64(x, y, a, b)                                                  \
  do {                                                                   \
    const int64x2_t p_ = vreinterpretq_s64_s32(a),                       \
                    q_ = vreinterpretq_s64_s32(b);                       \
    (x) = vreinterpretq_s32_s64(vtrn1q_s64(p_, q_));                     \
    (y) = vreinterpretq_s32_s64(vtrn2q_s64(p_, q_));                     \
  } while (0)

/* for the layer of length 1: x the even coefficients in order, y the
 * odd; vzip undoes it */
#define S32(x, y, a, b)                                                  \
  do {                                                                   \
    (x) = vuzp1q_s32((a), (b));                                          \
    (y) = vuzp2q_s32((a), (b));                                          \
  } while (0)

#define U32(a, b, x, y)                                                  \
  do {                                                                   \
    (a) = vzip1q_s32((x), (y));                                          \
    (b) = vzip2q_s32((x), (y));                                          \
  } while (0)

/* zetas u, v for lanes 0-1 and 2-3 */
static int32x4_t z22(int32_t u, int32_t v) {
  return vcombine_s32(vdup_n_s32(u), vdup_n_s32(v));
}

/* four zetas in reverse order, negated */
static int32x4_t nrev(const int32_t *p) {
  const int32x4_t v = vrev64q_s32(LD(p));
  return vnegq_s32(vextq_s32(v, v, 2));
}

void nqmdnttx(int32_t a[NQMDN]) {
  unsigned len, st, j, k = 0;
  for (len = 128; len >= 4; len >>= 1) {
    for (st = 0; st < NQMDN; st += 2 * len) {
      const int32x4_t z = vdupq_n_s32(nqmdzt[++k]);
      for (j = st; j < st + len; j += 4) {
        int32x4_t x = LD(a + j), y = LD(a + j + len);
        FB(x, y, z);
        ST(a + j, x);
        ST(a + j + len, y);
      }
    }
  }
  /* eight coefficients j .. j + 7: the groups of length 2 are zetas
   * 64 + j / 4 and the next, those of length 1 128 + j / 2 .. + 3 */
  for (j = 0; j < NQMDN; j += 8) {
    int32x4_t p = LD(a + j), q = LD(a + j + 4), x, y;
    S64(x, y, p, q);
    FB(x, y, z22(nqmdzt[64 + j / 4], nqmdzt[65 + j / 4]));
    S64(p, q, x, y);
    S32(x, y, p, q);
    FB(x, y, LD(nqmdzt + 128 + j / 2));
    U32(p, q, x, y);
    ST(a + j, p);
    ST(a + j + 4, q);
  }
}

void nqmdintx(int32_t a[NQMDN]) {
  const int32x4_t f = vdupq_n_s32(41978); /* 2^64 / 256 mod q */
  unsigned len, st, j, k = 64;
  /* the negated zetas 255 - j / 2 down to 252 - j / 2 for the groups of
   * length 1 at j, 127 - j / 4 and 126 - j / 4 for those of length 2 */
  for (j = 0; j < NQMDN; j += 8) {
    int32x4_t p = LD(a + j), q = LD(a + j + 4), x, y;
    S32(x, y, p, q);
    IB(x, y, nrev(nqmdzt + 252 - j / 2));
    U32(p, q, x, y);
    S64(x, y, p, q);
    IB(x, y, z22(-nqmdzt[127 - j / 4], -nqmdzt[126 - j / 4]));
    S64(p, q, x, y);
    ST(a + j, p);
    ST(a + j + 4, q);
  }
  for (len = 4; len < NQMDN; len <<= 1) {
    for (st = 0; st < NQMDN; st += 2 * len) {
      const int32x4_t z = vdupq_n_s32(-nqmdzt[--k]);
      for (j = st; j < st + len; j += 4) {
        int32x4_t x = LD(a + j), y = LD(a + j + len);
        IB(x, y, z);
        ST(a + j, x);
        ST(a + j + len, y);
      }
    }
  }
  for (j = 0; j < NQMDN; j += 4) ST(a + j, mmul(LD(a + j), f));
}

void nqmdpwx(int32_t c[NQMDN], const int32_t a[NQMDN],
             const int32_t b[NQMDN], int acc) {
  unsigned i;
  for (i = 0; i < NQMDN; i += 4) {
    int32x4_t r = mmul(LD(a + i), LD(b + i));
    if (acc) r = vaddq_s32(r, LD(c + i));
    ST(c + i, r);
  }
}

#else
/* ISO C forbids an empty translation unit */
typedef int nqmdnon;
#endif
