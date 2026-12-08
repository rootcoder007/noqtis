/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* ML-KEM's NTT, inverse NTT and NTT-domain inner product with AVX2,
 * sixteen coefficients a register (see src/core/cpu.h; kem.c calls these
 * when nqcpu() allows). Each step is kem.c's on the same coefficient in
 * the same 16-bit wrapping arithmetic, with the same Montgomery and
 * Barrett reductions, so the results are equal bit for bit (tsimd and
 * fuzz/fsimd.c check it). The layers of length 8, 4 and 2 run on the
 * polynomial transposed as a 16 x 16 matrix, which puts each pair of a
 * butterfly in one lane of two registers. After the AVX2 code of the
 * CRYSTALS-Kyber reference (public domain / Apache-2.0) in approach;
 * the code is our own, for kem.c's order of coefficients. */
#include "core/cpu.h"
#include "mlkem/ring.h"

#ifdef NQX64

#include <immintrin.h>

/* zetas of the transposed layers, entry 16 i + b for block b's i-th
 * butterfly group: f8, f4, f2 forward, i2, i4, i8 inverse; zb: the zeta
 * of each degree-one product in the even lane of its pair */
static const int16_t f8[16] = {
    573, -1325, 264, 383, -829, 1458, -1602, -130, -681, 1017, 732, 608,
    -1542, 411, -205, -1571
};

static const int16_t f4[32] = {
    1223, -552, -1293, -282, 516, -320, -1618, 126, -853, -271, 107, -247,
    -398, -1508, 448, 677, 652, 1015, 1491, -1544, -8, -666, -1162, 1469, -90,
    830, -1421, -951, 961, -725, -1065, -1275
};

static const int16_t f2[64] = {
    -1103, -1251, 422, -291, -246, -777, -1590, 418, 817, 1322, -1215, -874,
    -1185, -1510, -108, 958, 430, 871, 587, -460, 778, 1483, 644, 329, 1097,
    -1285, -136, 220, -1530, -854, -308, -1460, 555, 1550, 177, 1574, 1159,
    -602, -872, -156, 603, -1465, 1218, -1187, -1278, -870, 996, 1522, 843,
    105, -235, 1653, -147, 1119, 349, -75, 610, 384, -1335, -1659, 794, 478,
    991, 1628
};

static const int16_t i2[64] = {
    1628, 991, 478, 794, -1659, -1335, 384, 610, -75, 349, 1119, -147, 1653,
    -235, 105, 843, 1522, 996, -870, -1278, -1187, 1218, -1465, 603, -156,
    -872, -602, 1159, 1574, 177, 1550, 555, -1460, -308, -854, -1530, 220,
    -136, -1285, 1097, 329, 644, 1483, 778, -460, 587, 871, 430, 958, -108,
    -1510, -1185, -874, -1215, 1322, 817, 418, -1590, -777, -246, -291, 422,
    -1251, -1103
};

static const int16_t i4[32] = {
    -1275, -1065, -725, 961, -951, -1421, 830, -90, 1469, -1162, -666, -8,
    -1544, 1491, 1015, 652, 677, 448, -1508, -398, -247, 107, -271, -853, 126,
    -1618, -320, 516, -282, -1293, -552, 1223
};

static const int16_t i8[16] = {
    -1571, -205, 411, -1542, 608, 732, 1017, -681, -130, -1602, 1458, -829,
    383, 264, -1325, 573
};

static const int16_t zb[256] = {
    -1103, 0, 1103, 0, 430, 0, -430, 0, 555, 0, -555, 0, 843, 0, -843, 0,
    -1251, 0, 1251, 0, 871, 0, -871, 0, 1550, 0, -1550, 0, 105, 0, -105, 0,
    422, 0, -422, 0, 587, 0, -587, 0, 177, 0, -177, 0, -235, 0, 235, 0, -291,
    0, 291, 0, -460, 0, 460, 0, 1574, 0, -1574, 0, 1653, 0, -1653, 0, -246, 0,
    246, 0, 778, 0, -778, 0, 1159, 0, -1159, 0, -147, 0, 147, 0, -777, 0, 777,
    0, 1483, 0, -1483, 0, -602, 0, 602, 0, 1119, 0, -1119, 0, -1590, 0, 1590,
    0, 644, 0, -644, 0, -872, 0, 872, 0, 349, 0, -349, 0, 418, 0, -418, 0,
    329, 0, -329, 0, -156, 0, 156, 0, -75, 0, 75, 0, 817, 0, -817, 0, 1097, 0,
    -1097, 0, 603, 0, -603, 0, 610, 0, -610, 0, 1322, 0, -1322, 0, -1285, 0,
    1285, 0, -1465, 0, 1465, 0, 384, 0, -384, 0, -1215, 0, 1215, 0, -136, 0,
    136, 0, 1218, 0, -1218, 0, -1335, 0, 1335, 0, -874, 0, 874, 0, 220, 0,
    -220, 0, -1187, 0, 1187, 0, -1659, 0, 1659, 0, -1185, 0, 1185, 0, -1530,
    0, 1530, 0, -1278, 0, 1278, 0, 794, 0, -794, 0, -1510, 0, 1510, 0, -854,
    0, 854, 0, -870, 0, 870, 0, 478, 0, -478, 0, -108, 0, 108, 0, -308, 0,
    308, 0, 996, 0, -996, 0, 991, 0, -991, 0, 958, 0, -958, 0, -1460, 0, 1460,
    0, 1522, 0, -1522, 0, 1628, 0, -1628, 0
};


#define LD(p) _mm256_loadu_si256((const __m256i *)(const void *)(p))
#define ST(p, v) _mm256_storeu_si256((__m256i *)(void *)(p), (v))

/* nqmkmr(b * z) lane by lane: t = low(b z) q^-1, then high(b z) -
 * high(t q), which is exact because the low halves agree */
NQAVX2 static __m256i mr16(__m256i b, __m256i z) {
  const __m256i t = _mm256_mullo_epi16(_mm256_mullo_epi16(b, z),
                                       _mm256_set1_epi16(-3327));
  return _mm256_sub_epi16(_mm256_mulhi_epi16(b, z),
                          _mm256_mulhi_epi16(t, _mm256_set1_epi16(NQMKQ)));
}

/* nqmkbr: (20159 a + 2^25) >> 26 is ((20159 a) >> 16 + 2^9) >> 10 */
NQAVX2 static __m256i br16(__m256i a) {
  __m256i t = _mm256_mulhi_epi16(a, _mm256_set1_epi16(20159));
  t = _mm256_srai_epi16(_mm256_add_epi16(t, _mm256_set1_epi16(512)), 10);
  return _mm256_sub_epi16(a, _mm256_mullo_epi16(t, _mm256_set1_epi16(NQMKQ)));
}

/* the 16 x 16 transpose of 16-bit words (an involution): 8 x 8 within
 * each 128-bit half, rows 0-7 and 8-15 apart, then the halves crossed */
NQAVX2 static void tr8x(__m256i o[8], const __m256i x[8]) {
  __m256i t[8], s[8];
  int i;
  for (i = 0; i < 8; i += 2) {
    t[i] = _mm256_unpacklo_epi16(x[i], x[i + 1]);
    t[i + 1] = _mm256_unpackhi_epi16(x[i], x[i + 1]);
  }
  for (i = 0; i < 8; i += 4) {
    s[i] = _mm256_unpacklo_epi32(t[i], t[i + 2]);
    s[i + 1] = _mm256_unpackhi_epi32(t[i], t[i + 2]);
    s[i + 2] = _mm256_unpacklo_epi32(t[i + 1], t[i + 3]);
    s[i + 3] = _mm256_unpackhi_epi32(t[i + 1], t[i + 3]);
  }
  for (i = 0; i < 4; i++) {
    o[2 * i] = _mm256_unpacklo_epi64(s[i], s[i + 4]);
    o[2 * i + 1] = _mm256_unpackhi_epi64(s[i], s[i + 4]);
  }
}

NQAVX2 static void tr16(__m256i v[16]) {
  __m256i o[8], p[8];
  int c;
  tr8x(o, v);
  tr8x(p, v + 8);
  for (c = 0; c < 8; c++) {
    v[c] = _mm256_permute2x128_si256(o[c], p[c], 0x20);
    v[c + 8] = _mm256_permute2x128_si256(o[c], p[c], 0x31);
  }
}

#define FB(x, y, z)                                                      \
  do {                                                                   \
    const __m256i t_ = mr16((y), (z));                                   \
    (y) = _mm256_sub_epi16((x), t_);                                     \
    (x) = _mm256_add_epi16((x), t_);                                     \
  } while (0)

#define IB(x, y, z)                                                      \
  do {                                                                   \
    const __m256i t_ = (x);                                              \
    (x) = br16(_mm256_add_epi16(t_, (y)));                               \
    (y) = mr16(_mm256_sub_epi16((y), t_), (z));                          \
  } while (0)

NQAVX2 void nqmknttx(int16_t *r, const int16_t *zt) {
  __m256i v[16];
  unsigned len, st, j, k = 1, c;
  for (len = 128; len >= 16; len >>= 1) {
    for (st = 0; st < 256; st += 2 * len) {
      const __m256i z = _mm256_set1_epi16(zt[k++]);
      for (j = st; j < st + len; j += 16) {
        __m256i x = LD(r + j), y = LD(r + j + len);
        FB(x, y, z);
        ST(r + j, x);
        ST(r + j + len, y);
      }
    }
  }
  for (c = 0; c < 16; c++) v[c] = LD(r + 16 * c);
  tr16(v); /* v[c], lane b: coefficient 16 b + c */
  for (c = 0; c < 8; c++) FB(v[c], v[c + 8], LD(f8));
  for (c = 0; c < 16; c++) {
    if ((c & 4) == 0) FB(v[c], v[c + 4], LD(f4 + 16 * (c >> 3)));
  }
  for (c = 0; c < 16; c++) {
    if ((c & 2) == 0) FB(v[c], v[c + 2], LD(f2 + 16 * (c >> 2)));
  }
  tr16(v);
  for (c = 0; c < 16; c++) ST(r + 16 * c, br16(v[c]));
}

NQAVX2 void nqmkintx(int16_t *r, const int16_t *zt) {
  __m256i v[16];
  unsigned len, st, j, k = 15, c;
  for (c = 0; c < 16; c++) v[c] = LD(r + 16 * c);
  tr16(v);
  for (c = 0; c < 16; c++) {
    if ((c & 2) == 0) IB(v[c], v[c + 2], LD(i2 + 16 * (c >> 2)));
  }
  for (c = 0; c < 16; c++) {
    if ((c & 4) == 0) IB(v[c], v[c + 4], LD(i4 + 16 * (c >> 3)));
  }
  for (c = 0; c < 8; c++) IB(v[c], v[c + 8], LD(i8));
  tr16(v);
  for (c = 0; c < 16; c++) ST(r + 16 * c, v[c]);
  for (len = 16; len <= 128; len <<= 1) {
    for (st = 0; st < 256; st += 2 * len) {
      const __m256i z = _mm256_set1_epi16(zt[k--]);
      for (j = st; j < st + len; j += 16) {
        __m256i x = LD(r + j), y = LD(r + j + len);
        IB(x, y, z);
        ST(r + j, x);
        ST(r + j + len, y);
      }
    }
  }
  /* 2^-7 * 2^32 mod q */
  for (j = 0; j < 256; j += 16) {
    ST(r + j, mr16(LD(r + j), _mm256_set1_epi16(1441)));
  }
}

/* the 16-bit halves of each 32-bit word swapped: a pair's two
 * coefficients trade lanes */
#define SW(x)                                                            \
  _mm256_or_si256(_mm256_slli_epi32((x), 16), _mm256_srli_epi32((x), 16))

/* the products of the sixteen coefficients at a and b, pair by pair
 * (kem.c's bmul): r0 in the even lanes, r1 in the odd */
NQAVX2 static __m256i bm16(__m256i a, __m256i b, __m256i z) {
  const __m256i p = mr16(a, b), q = mr16(SW(a), b);
  const __m256i r0 = _mm256_add_epi16(mr16(SW(p), z), p);
  const __m256i r1 = _mm256_add_epi16(q, SW(q));
  return _mm256_blend_epi16(r0, r1, 0xaa);
}

NQAVX2 void nqmkdotx(int16_t *r, const int16_t *a, const int16_t *b,
                     int k) {
  unsigned j;
  int i;
  for (j = 0; j < 256; j += 16) {
    const __m256i z = LD(zb + j);
    __m256i s = bm16(LD(a + j), LD(b + j), z);
    for (i = 1; i < k; i++) {
      const __m256i u = bm16(LD(a + 256 * i + j), LD(b + 256 * i + j), z);
      s = _mm256_add_epi16(s, u);
    }
    ST(r + j, br16(s));
  }
}

#else
/* ISO C forbids an empty translation unit */
typedef int nqmknox;
#endif
