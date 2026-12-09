/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* ML-KEM's NTT, inverse NTT and NTT-domain inner product with NEON,
 * eight coefficients a register: avx.c's steps at half the width (see
 * src/core/cpu.h; kem.c calls these when nqcpu() allows). Each step is
 * kem.c's on the same coefficient in the same 16-bit wrapping
 * arithmetic, with the same Montgomery and Barrett reductions, so the
 * results are equal bit for bit (tsimd and fuzz/fsimd.c check it). The
 * high halves of the products come from the full 32-bit products, not
 * from the doubling vqdmulh, which saturates at -2^15 * -2^15. The
 * layers of length 4 and 2 run on 16 coefficients at a time, regrouped
 * by uzp/trn so that each pair of a butterfly lies in one lane of two
 * registers; no table lookup depends on a coefficient. */
#include "core/cpu.h"
#include "mlkem/ring.h"

#ifdef NQNEON

#include <arm_neon.h>

/* the zeta of each degree-one product, pair by pair: kem.c's
 * zetas[64 + p / 2], negated for odd p */
static const int16_t zp[128] = {
    -1103, 1103, 430, -430, 555, -555, 843, -843, -1251, 1251, 871, -871,
    1550, -1550, 105, -105, 422, -422, 587, -587, 177, -177, -235, 235, -291,
    291, -460, 460, 1574, -1574, 1653, -1653, -246, 246, 778, -778, 1159,
    -1159, -147, 147, -777, 777, 1483, -1483, -602, 602, 1119, -1119, -1590,
    1590, 644, -644, -872, 872, 349, -349, 418, -418, 329, -329, -156, 156,
    -75, 75, 817, -817, 1097, -1097, 603, -603, 610, -610, 1322, -1322,
    -1285, 1285, -1465, 1465, 384, -384, -1215, 1215, -136, 136, 1218, -1218,
    -1335, 1335, -874, 874, 220, -220, -1187, 1187, -1659, 1659, -1185, 1185,
    -1530, 1530, -1278, 1278, 794, -794, -1510, 1510, -854, 854, -870, 870,
    478, -478, -108, 108, -308, 308, 996, -996, 991, -991, 958, -958, -1460,
    1460, 1522, -1522, 1628, -1628
};

#define LD(p) vld1q_s16(p)
#define ST(p, v) vst1q_s16((p), (v))

/* (a b) >> 16 lane by lane, exact */
static int16x8_t mh(int16x8_t a, int16x8_t b) {
  const int32x4_t l = vmull_s16(vget_low_s16(a), vget_low_s16(b));
  const int32x4_t h = vmull_high_s16(a, b);
  return vuzp2q_s16(vreinterpretq_s16_s32(l), vreinterpretq_s16_s32(h));
}

/* the low 16 bits of a b lane by lane, wrapping as MUL does: on
 * unsigned lanes, as gcc's arm_neon.h multiplies the vector types in C
 * and its UBSan takes a signed wrap for an overflow */
static int16x8_t ml(int16x8_t a, int16x8_t b) {
  return vreinterpretq_s16_u16(
      vmulq_u16(vreinterpretq_u16_s16(a), vreinterpretq_u16_s16(b)));
}

/* nqmkmr(b * z) lane by lane: t = low(b z) q^-1, then high(b z) -
 * high(t q), which is exact because the low halves agree */
static int16x8_t mr8(int16x8_t b, int16x8_t z) {
  const int16x8_t t = ml(ml(b, z), vdupq_n_s16(-3327));
  return vsubq_s16(mh(b, z), mh(t, vdupq_n_s16(NQMKQ)));
}

/* nqmkbr: (20159 a + 2^25) >> 26 is ((20159 a) >> 16 + 2^9) >> 10 */
static int16x8_t br8(int16x8_t a) {
  int16x8_t t = mh(a, vdupq_n_s16(20159));
  t = vshrq_n_s16(vaddq_s16(t, vdupq_n_s16(512)), 10);
  return vsubq_s16(a, ml(t, vdupq_n_s16(NQMKQ)));
}

#define FB(x, y, z)                                                      \
  do {                                                                   \
    const int16x8_t t_ = mr8((y), (z));                                  \
    (y) = vsubq_s16((x), t_);                                            \
    (x) = vaddq_s16((x), t_);                                            \
  } while (0)

#define IB(x, y, z)                                                      \
  do {                                                                   \
    const int16x8_t t_ = (x);                                            \
    (x) = br8(vaddq_s16(t_, (y)));                                       \
    (y) = mr8(vsubq_s16((y), t_), (z));                                  \
  } while (0)

/* the 16 coefficients at a, b (eight each) regrouped for the layer of
 * length 4: x the first halves of the two blocks of eight, y the
 * second; and back (the same two operations) */
#define S64(x, y, a, b)                                                  \
  do {                                                                   \
    const int64x2_t p_ = vreinterpretq_s64_s16(a),                       \
                    q_ = vreinterpretq_s64_s16(b);                       \
    (x) = vreinterpretq_s16_s64(vtrn1q_s64(p_, q_));                     \
    (y) = vreinterpretq_s16_s64(vtrn2q_s64(p_, q_));                     \
  } while (0)

/* for the layer of length 2: x the first pair of each group of four,
 * in order, y the second; U32 undoes it */
#define S32(x, y, a, b)                                                  \
  do {                                                                   \
    const int32x4_t p_ = vreinterpretq_s32_s16(a),                       \
                    q_ = vreinterpretq_s32_s16(b);                       \
    (x) = vreinterpretq_s16_s32(vuzp1q_s32(p_, q_));                     \
    (y) = vreinterpretq_s16_s32(vuzp2q_s32(p_, q_));                     \
  } while (0)

#define U32(a, b, x, y)                                                  \
  do {                                                                   \
    const int32x4_t p_ = vreinterpretq_s32_s16(x),                       \
                    q_ = vreinterpretq_s32_s16(y);                       \
    (a) = vreinterpretq_s16_s32(vzip1q_s32(p_, q_));                     \
    (b) = vreinterpretq_s16_s32(vzip2q_s32(p_, q_));                     \
  } while (0)

/* zetas u, v for lanes 0-3 and 4-7 */
static int16x8_t z44(int16_t u, int16_t v) {
  return vcombine_s16(vdup_n_s16(u), vdup_n_s16(v));
}

/* z0 z0 z1 z1 z2 z2 z3 z3 */
static int16x8_t z22(int16x4_t z) {
  const int16x8_t w = vcombine_s16(z, z);
  return vzip1q_s16(w, w);
}

void nqmknttx(int16_t *r, const int16_t *zt) {
  unsigned len, st, j, k = 1;
  for (len = 128; len >= 8; len >>= 1) {
    for (st = 0; st < 256; st += 2 * len) {
      const int16x8_t z = vdupq_n_s16(zt[k++]);
      for (j = st; j < st + len; j += 8) {
        int16x8_t x = LD(r + j), y = LD(r + j + len);
        FB(x, y, z);
        ST(r + j, x);
        ST(r + j + len, y);
      }
    }
  }
  /* sixteen coefficients j .. j + 15: the groups of length 4 are
   * zetas 32 + j / 8 and the next, those of length 2 64 + j / 4 .. + 3 */
  for (j = 0; j < 256; j += 16) {
    int16x8_t a = LD(r + j), b = LD(r + j + 8), x, y;
    S64(x, y, a, b);
    FB(x, y, z44(zt[32 + j / 8], zt[33 + j / 8]));
    S64(a, b, x, y);
    S32(x, y, a, b);
    FB(x, y, z22(vld1_s16(zt + 64 + j / 4)));
    U32(a, b, x, y);
    ST(r + j, br8(a));
    ST(r + j + 8, br8(b));
  }
}

void nqmkintx(int16_t *r, const int16_t *zt) {
  unsigned len, st, j, k = 31;
  /* the groups of length 2 at j: zetas 127 - j / 4 down to 124 - j / 4;
   * of length 4: 63 - j / 8 and 62 - j / 8 */
  for (j = 0; j < 256; j += 16) {
    int16x8_t a = LD(r + j), b = LD(r + j + 8), x, y;
    S32(x, y, a, b);
    IB(x, y, z22(vrev64_s16(vld1_s16(zt + 124 - j / 4))));
    U32(a, b, x, y);
    S64(x, y, a, b);
    IB(x, y, z44(zt[63 - j / 8], zt[62 - j / 8]));
    S64(a, b, x, y);
    ST(r + j, a);
    ST(r + j + 8, b);
  }
  for (len = 8; len <= 128; len <<= 1) {
    for (st = 0; st < 256; st += 2 * len) {
      const int16x8_t z = vdupq_n_s16(zt[k--]);
      for (j = st; j < st + len; j += 8) {
        int16x8_t x = LD(r + j), y = LD(r + j + len);
        IB(x, y, z);
        ST(r + j, x);
        ST(r + j + len, y);
      }
    }
  }
  /* 2^-7 * 2^32 mod q */
  for (j = 0; j < 256; j += 8) {
    ST(r + j, mr8(LD(r + j), vdupq_n_s16(1441)));
  }
}

/* the products of the eight coefficients at a and b, pair by pair
 * (kem.c's bmul), with z the pair's zeta in its even lane: r0 in the
 * even lanes, r1 in the odd */
static int16x8_t bm8(int16x8_t a, int16x8_t b, int16x8_t z) {
  const int16x8_t p = mr8(a, b), q = mr8(vrev32q_s16(a), b);
  const int16x8_t r0 = vaddq_s16(mr8(vrev32q_s16(p), z), p);
  const int16x8_t r1 = vaddq_s16(q, vrev32q_s16(q));
  return vreinterpretq_s16_u32(
      vbslq_u32(vdupq_n_u32(0xffff0000u), vreinterpretq_u32_s16(r1),
                vreinterpretq_u32_s16(r0)));
}

void nqmkdotx(int16_t *r, const int16_t *a, const int16_t *b, int k) {
  unsigned j;
  int i;
  for (j = 0; j < 256; j += 8) {
    const int16x4_t zq = vld1_s16(zp + j / 2);
    const int16x8_t z = vzip1q_s16(vcombine_s16(zq, zq), vdupq_n_s16(0));
    int16x8_t s = bm8(LD(a + j), LD(b + j), z);
    for (i = 1; i < k; i++) {
      s = vaddq_s16(s, bm8(LD(a + 256 * i + j), LD(b + 256 * i + j), z));
    }
    ST(r + j, br8(s));
  }
}

#else
/* ISO C forbids an empty translation unit */
typedef int nqmknon;
#endif
