/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* SHA-256 on x86-64 vector units, chosen at run time by sha2.c
 * (core/cpu.h): the SHA extensions for one message, and AVX2 for eight
 * independent compressions at once (SLH-DSA's hash chains). Built with
 * per-function target attributes, so the rest of the library needs no
 * vector flags; an empty file elsewhere. */
#include "core/cpu.h"
#include "hash/s2.h"

#if defined(NQS2X)
#include <immintrin.h>
#include <string.h>

#include "noqtis.h"
#include "core/int.h"

/* nb blocks of p into h, with the SHA extensions */
__attribute__((target("sha,ssse3,sse4.1"))) void
nqs2ni(uint32_t h[8], const uint8_t *p, size_t nb) {
  const __m128i bs =
      _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
  __m128i s0, s1, t, m[4], k, s0k, s1k;
  int i;
  t = _mm_loadu_si128((const __m128i *)(const void *)h);       /* DCBA */
  s1 = _mm_loadu_si128((const __m128i *)(const void *)(h + 4)); /* HGFE */
  t = _mm_shuffle_epi32(t, 0xb1);                               /* CDAB */
  s1 = _mm_shuffle_epi32(s1, 0x1b);                             /* EFGH */
  s0 = _mm_alignr_epi8(t, s1, 8);                               /* ABEF */
  s1 = _mm_blend_epi16(s1, t, 0xf0);                            /* CDGH */
  while (nb-- > 0) {
    s0k = s0;
    s1k = s1;
    for (i = 0; i < 16; i++) {
      if (i < 4) {
        m[i] = _mm_shuffle_epi8(
            _mm_loadu_si128((const __m128i *)(const void *)(p + 16 * i)),
            bs);
      } else {
        /* W[4i + j] from the four groups before it */
        t = _mm_sha256msg1_epu32(m[i & 3], m[(i + 1) & 3]);
        t = _mm_add_epi32(t,
                          _mm_alignr_epi8(m[(i + 3) & 3], m[(i + 2) & 3], 4));
        m[i & 3] = _mm_sha256msg2_epu32(t, m[(i + 3) & 3]);
      }
      k = _mm_loadu_si128((const __m128i *)(const void *)(nqs2k + 4 * i));
      k = _mm_add_epi32(m[i & 3], k);
      s1 = _mm_sha256rnds2_epu32(s1, s0, k);
      k = _mm_shuffle_epi32(k, 0x0e);
      s0 = _mm_sha256rnds2_epu32(s0, s1, k);
    }
    s0 = _mm_add_epi32(s0, s0k);
    s1 = _mm_add_epi32(s1, s1k);
    p += 64;
  }
  t = _mm_shuffle_epi32(s0, 0x1b);   /* FEBA */
  s1 = _mm_shuffle_epi32(s1, 0xb1);  /* DCHG */
  s0 = _mm_blend_epi16(t, s1, 0xf0); /* DCBA */
  s1 = _mm_alignr_epi8(s1, t, 8);    /* HGFE */
  _mm_storeu_si128((__m128i *)(void *)h, s0);
  _mm_storeu_si128((__m128i *)(void *)(h + 4), s1);
}

#define ROR(x, n) _mm256_or_si256(_mm256_srli_epi32((x), (n)), \
                                  _mm256_slli_epi32((x), 32 - (n)))

/* eight compressions: lane i is h[i] with the block b[i] */
__attribute__((target("avx2"))) void nqs2v8(uint32_t h[8][8],
                                            const uint8_t *const b[8]) {
  __m256i w[16], s[8], a, e, t1, t2, x;
  uint32_t c[8][8];
  int i, j;
  /* transposed: word j of every lane in one register */
  for (j = 0; j < 16; j++) {
    w[j] = _mm256_setr_epi32(
        (int)nqld32b(b[0] + 4 * j), (int)nqld32b(b[1] + 4 * j),
        (int)nqld32b(b[2] + 4 * j), (int)nqld32b(b[3] + 4 * j),
        (int)nqld32b(b[4] + 4 * j), (int)nqld32b(b[5] + 4 * j),
        (int)nqld32b(b[6] + 4 * j), (int)nqld32b(b[7] + 4 * j));
  }
  for (j = 0; j < 8; j++) {
    s[j] = _mm256_setr_epi32((int)h[0][j], (int)h[1][j], (int)h[2][j],
                             (int)h[3][j], (int)h[4][j], (int)h[5][j],
                             (int)h[6][j], (int)h[7][j]);
  }
  for (i = 0; i < 64; i++) {
    if (i >= 16) {
      const __m256i v15 = w[(i - 15) & 15], v2 = w[(i - 2) & 15];
      x = _mm256_xor_si256(_mm256_xor_si256(ROR(v15, 7), ROR(v15, 18)),
                           _mm256_srli_epi32(v15, 3));
      t1 = _mm256_xor_si256(_mm256_xor_si256(ROR(v2, 17), ROR(v2, 19)),
                            _mm256_srli_epi32(v2, 10));
      w[i & 15] = _mm256_add_epi32(
          _mm256_add_epi32(w[i & 15], x),
          _mm256_add_epi32(w[(i - 7) & 15], t1));
    }
    a = s[0];
    e = s[4];
    t1 = _mm256_add_epi32(
        s[7], _mm256_xor_si256(_mm256_xor_si256(ROR(e, 6), ROR(e, 11)),
                               ROR(e, 25)));
    /* ch(e, f, g) = g ^ (e & (f ^ g)) */
    x = _mm256_xor_si256(
        s[6], _mm256_and_si256(e, _mm256_xor_si256(s[5], s[6])));
    t1 = _mm256_add_epi32(_mm256_add_epi32(t1, x),
                          _mm256_add_epi32(_mm256_set1_epi32((int)nqs2k[i]),
                                           w[i & 15]));
    t2 = _mm256_xor_si256(_mm256_xor_si256(ROR(a, 2), ROR(a, 13)),
                          ROR(a, 22));
    /* maj(a, b, c) = (a & b) | (c & (a | b)) */
    x = _mm256_or_si256(_mm256_and_si256(a, s[1]),
                        _mm256_and_si256(s[2], _mm256_or_si256(a, s[1])));
    t2 = _mm256_add_epi32(t2, x);
    s[7] = s[6];
    s[6] = s[5];
    s[5] = s[4];
    s[4] = _mm256_add_epi32(s[3], t1);
    s[3] = s[2];
    s[2] = s[1];
    s[1] = s[0];
    s[0] = _mm256_add_epi32(t1, t2);
  }
  for (j = 0; j < 8; j++) {
    _mm256_storeu_si256((__m256i *)(void *)c[j], s[j]);
  }
  for (i = 0; i < 8; i++) {
    for (j = 0; j < 8; j++) h[i][j] += c[j][i];
  }
  /* the blocks may hold secrets (HMAC keys, SLH-DSA chain values) */
  nqwipe(w, sizeof w);
  nqwipe(c, sizeof c);
}

#else
/* ISO C wants something in a translation unit */
typedef int nqs2xnone;
#endif
