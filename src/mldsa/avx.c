/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* ML-DSA's NTT, inverse NTT and pointwise products with AVX2, eight
 * coefficients a register (see src/core/cpu.h; poly.c calls these when
 * nqcpu() allows). Every operation is the one poly.c does on the same
 * coefficient, in the same 32-bit wrapping arithmetic, with the same
 * Montgomery reduction, so the results are equal bit for bit; tsimd and
 * fuzz/fsimd.c check that they are. The layers that pair coefficients
 * closer than eight apart (lengths 4, 2 and 1) run on 64 coefficients
 * at a time transposed as an 8 x 8 matrix of words, so that each pair
 * lies in one lane of two registers. The approach follows the AVX2 code
 * of the CRYSTALS-Dilithium reference (public domain / Apache-2.0); the
 * code is our own, for poly.c's order of coefficients. */
#include "core/cpu.h"
#include "mldsa/md.h"

#ifdef NQX64

#include <immintrin.h>

/* zetas for the short layers, per 64-coefficient group g and lane b
 * (block b of the group): z2 (length 2) and z1 (length 1) forward; y4,
 * y2, y1 the negated ones of the inverse; entry 8 (n g + i) + b for
 * the i-th of a group's n butterflies of that length per block */
static const int32_t z2[64] = {
    -3930395, -3677745, -1452451, 2176455, -1257611, -4083598, -3190144,
    -3632928, -1528703, -3041255, 3475950, -1585221, 1939314, -1000202,
    -3157330, 126922, 3412210, 2147896, -2967645, -411027, -671102, -22981,
    -381987, 1852771, -983419, 2715295, -3693493, -2477047, -1228525,
    -1308169, 1349076, -1430430, -3343383, 508951, 44288, 904516, -3724342,
    1653064, 2389356, 759969, 264944, 3097992, -1100098, 3958618, -8578,
    -3249728, -210977, -1316856, 189548, 3159746, -2409325, 1315589, 1285669,
    -812732, -3019102, -3628969, -3553272, -1851402, -177440, 1341330,
    -1584928, -1439742, -3881060, 3839961
};

static const int32_t z1[128] = {
    2091667, -3342478, 266997, -3520352, 900702, 495491, -655327, -3556995,
    3407706, 2244091, 2434439, -3759364, 1859098, -1613174, -3122442, -525098,
    2316500, -2446433, -1235728, -1197226, 909542, -43260, 2031748, -768622,
    3817976, -3562462, 3513181, -3193378, 819034, -522500, 3207046, -3595838,
    342297, 3437287, 2842341, 4055324, -3767016, -2994039, -1333058, -451100,
    286988, -3342277, 2691481, 1247620, 1250494, 1869119, 1237275, 1312455,
    -2437823, 1735879, -2590150, 2486353, 2635921, 1903435, -3318210, 3306115,
    4108315, 203044, 1265009, 1595974, -3548272, -1050970, -1430225, -1962642,
    -1279661, 1500165, -542412, -2584293, -2013608, 1957272, -3183426, 810149,
    1917081, 777191, -2831860, -3724270, 2432395, 3369112, 162844, 1652634,
    -2546312, 2235880, -1671176, 594136, 2454455, 185531, 1616392, -3694233,
    -1374803, 3406031, -1846953, -3776993, -164721, -1207385, 3014001,
    -1799107, -3038916, 2213111, -426683, -1667432, -2939036, 183443, -554416,
    3937738, 3523897, -975884, 1723600, -1104333, -2235985, -976891, 3919660,
    1400424, 3866901, 1717735, -1803090, -260646, -420899, 1612842, -48306,
    -846154, 269760, 472078, 1910376, -3833893, -2286327, -3545687, -1362209,
    1976782
};

static const int32_t y4[32] = {
    2797779, -2071892, 2556880, -3900724, -3881043, -954230, -531354, -811944,
    -3699596, 1600420, 2140649, -3507263, 3821735, -3505694, 1643818, 1699267,
    539299, -2348700, 300467, -3539968, 2867647, -3574422, 3043716, 3861115,
    -3915439, 2537516, 3592148, 1661693, -3530437, -3077325, -95776, -2706023
};

static const int32_t y2[64] = {
    -3839961, 3881060, 1439742, 1584928, -1341330, 177440, 1851402, 3553272,
    3628969, 3019102, 812732, -1285669, -1315589, 2409325, -3159746, -189548,
    1316856, 210977, 3249728, 8578, -3958618, 1100098, -3097992, -264944,
    -759969, -2389356, -1653064, 3724342, -904516, -44288, -508951, 3343383,
    1430430, -1349076, 1308169, 1228525, 2477047, 3693493, -2715295, 983419,
    -1852771, 381987, 22981, 671102, 411027, 2967645, -2147896, -3412210,
    -126922, 3157330, 1000202, -1939314, 1585221, -3475950, 3041255, 1528703,
    3632928, 3190144, 4083598, 1257611, -2176455, 1452451, 3677745, 3930395
};

static const int32_t y1[128] = {
    -1976782, 1362209, 3545687, 2286327, 3833893, -1910376, -472078, -269760,
    846154, 48306, -1612842, 420899, 260646, 1803090, -1717735, -3866901,
    -1400424, -3919660, 976891, 2235985, 1104333, -1723600, 975884, -3523897,
    -3937738, 554416, -183443, 2939036, 1667432, 426683, -2213111, 3038916,
    1799107, -3014001, 1207385, 164721, 3776993, 1846953, -3406031, 1374803,
    3694233, -1616392, -185531, -2454455, -594136, 1671176, -2235880, 2546312,
    -1652634, -162844, -3369112, -2432395, 3724270, 2831860, -777191,
    -1917081, -810149, 3183426, -1957272, 2013608, 2584293, 542412, -1500165,
    1279661, 1962642, 1430225, 1050970, 3548272, -1595974, -1265009, -203044,
    -4108315, -3306115, 3318210, -1903435, -2635921, -2486353, 2590150,
    -1735879, 2437823, -1312455, -1237275, -1869119, -1250494, -1247620,
    -2691481, 3342277, -286988, 451100, 1333058, 2994039, 3767016, -4055324,
    -2842341, -3437287, -342297, 3595838, -3207046, 522500, -819034, 3193378,
    -3513181, 3562462, -3817976, 768622, -2031748, 43260, -909542, 1197226,
    1235728, 2446433, -2316500, 525098, 3122442, 1613174, -1859098, 3759364,
    -2434439, -2244091, -3407706, 3556995, 655327, -495491, -900702, 3520352,
    -266997, 3342478, -2091667
};


#define Q8 _mm256_set1_epi32(NQMDQ)
#define QI8 _mm256_set1_epi32(58728449)

/* nqmdmr(z * b) lane by lane: the 64-bit products of the even and of
 * the odd lanes, t = low(p) q^-1, and the high half of p - t q */
NQAVX2 static __m256i mmul(__m256i b, __m256i z) {
  const __m256i bo = _mm256_srli_epi64(b, 32), zo = _mm256_srli_epi64(z, 32);
  __m256i pe = _mm256_mul_epi32(b, z), po = _mm256_mul_epi32(bo, zo);
  __m256i te = _mm256_mul_epi32(pe, QI8), to = _mm256_mul_epi32(po, QI8);
  pe = _mm256_sub_epi64(pe, _mm256_mul_epi32(te, Q8));
  po = _mm256_sub_epi64(po, _mm256_mul_epi32(to, Q8));
  return _mm256_blend_epi32(_mm256_srli_epi64(pe, 32), po, 0xaa);
}

/* the 8 x 8 transpose of 32-bit words (an involution) */
NQAVX2 static void tr8(__m256i v[8]) {
  __m256i a[8], b[8];
  int i;
  for (i = 0; i < 8; i += 2) {
    a[i] = _mm256_unpacklo_epi32(v[i], v[i + 1]);
    a[i + 1] = _mm256_unpackhi_epi32(v[i], v[i + 1]);
  }
  for (i = 0; i < 8; i += 4) {
    b[i] = _mm256_unpacklo_epi64(a[i], a[i + 2]);
    b[i + 1] = _mm256_unpackhi_epi64(a[i], a[i + 2]);
    b[i + 2] = _mm256_unpacklo_epi64(a[i + 1], a[i + 3]);
    b[i + 3] = _mm256_unpackhi_epi64(a[i + 1], a[i + 3]);
  }
  for (i = 0; i < 4; i++) {
    v[i] = _mm256_permute2x128_si256(b[i], b[i + 4], 0x20);
    v[i + 4] = _mm256_permute2x128_si256(b[i], b[i + 4], 0x31);
  }
}

#define LD(p) _mm256_loadu_si256((const __m256i *)(const void *)(p))
#define ST(p, v) _mm256_storeu_si256((__m256i *)(void *)(p), (v))

/* forward butterfly: x + z y, x - z y */
#define FB(x, y, z)                                                      \
  do {                                                                   \
    const __m256i t_ = mmul((y), (z));                                   \
    (y) = _mm256_sub_epi32((x), t_);                                     \
    (x) = _mm256_add_epi32((x), t_);                                     \
  } while (0)

/* inverse butterfly: x + y, z (x - y) */
#define IB(x, y, z)                                                      \
  do {                                                                   \
    const __m256i t_ = (x);                                              \
    (x) = _mm256_add_epi32(t_, (y));                                     \
    (y) = mmul(_mm256_sub_epi32(t_, (y)), (z));                          \
  } while (0)

NQAVX2 void nqmdnttx(int32_t a[NQMDN]) {
  __m256i v[8];
  unsigned len, st, j, k = 0, g, c;
  for (len = 128; len >= 8; len >>= 1) {
    for (st = 0; st < NQMDN; st += 2 * len) {
      const __m256i z = _mm256_set1_epi32(nqmdzt[++k]);
      for (j = st; j < st + len; j += 8) {
        __m256i x = LD(a + j), y = LD(a + j + len);
        FB(x, y, z);
        ST(a + j, x);
        ST(a + j + len, y);
      }
    }
  }
  for (g = 0; g < 4; g++) {
    for (c = 0; c < 8; c++) v[c] = LD(a + 64 * g + 8 * c);
    tr8(v); /* v[c], lane b: coefficient 64 g + 8 b + c */
    {
      const __m256i z = LD(nqmdzt + 32 + 8 * g);
      for (c = 0; c < 4; c++) FB(v[c], v[c + 4], z);
    }
    for (c = 0; c < 8; c++) {
      if ((c & 2) == 0) FB(v[c], v[c + 2], LD(z2 + 8 * (2 * g + (c >> 2))));
    }
    for (c = 0; c < 8; c += 2) {
      FB(v[c], v[c + 1], LD(z1 + 8 * (4 * g + (c >> 1))));
    }
    tr8(v);
    for (c = 0; c < 8; c++) ST(a + 64 * g + 8 * c, v[c]);
  }
}

NQAVX2 void nqmdintx(int32_t a[NQMDN]) {
  const __m256i f = _mm256_set1_epi32(41978); /* 2^64 / 256 mod q */
  __m256i v[8];
  unsigned len, st, j, k = 32, g, c;
  for (g = 0; g < 4; g++) {
    for (c = 0; c < 8; c++) v[c] = LD(a + 64 * g + 8 * c);
    tr8(v);
    for (c = 0; c < 8; c += 2) {
      IB(v[c], v[c + 1], LD(y1 + 8 * (4 * g + (c >> 1))));
    }
    for (c = 0; c < 8; c++) {
      if ((c & 2) == 0) IB(v[c], v[c + 2], LD(y2 + 8 * (2 * g + (c >> 2))));
    }
    {
      const __m256i z = LD(y4 + 8 * g);
      for (c = 0; c < 4; c++) IB(v[c], v[c + 4], z);
    }
    tr8(v);
    for (c = 0; c < 8; c++) ST(a + 64 * g + 8 * c, v[c]);
  }
  for (len = 8; len < NQMDN; len <<= 1) {
    for (st = 0; st < NQMDN; st += 2 * len) {
      const __m256i z = _mm256_set1_epi32(-nqmdzt[--k]);
      for (j = st; j < st + len; j += 8) {
        __m256i x = LD(a + j), y = LD(a + j + len);
        IB(x, y, z);
        ST(a + j, x);
        ST(a + j + len, y);
      }
    }
  }
  for (j = 0; j < NQMDN; j += 8) ST(a + j, mmul(LD(a + j), f));
}

NQAVX2 void nqmdpwx(int32_t c[NQMDN], const int32_t a[NQMDN],
                    const int32_t b[NQMDN], int acc) {
  unsigned i;
  for (i = 0; i < NQMDN; i += 8) {
    __m256i r = mmul(LD(a + i), LD(b + i));
    if (acc) r = _mm256_add_epi32(r, LD(c + i));
    ST(c + i, r);
  }
}

#else
/* ISO C forbids an empty translation unit */
typedef int nqmdnox;
#endif
