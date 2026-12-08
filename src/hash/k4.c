/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Four SHAKE sponges side by side (see h.h): Keccak-f[1600] on four
 * states at once, one 64-bit lane of each in the four words of an AVX2
 * register; with NEON on two at a time, in the two words of a 128-bit
 * register, twice: the same round in the same order, so that one
 * set of checks covers both. (Whether two NEON states at once beat two
 * scalar ones depends on the core; this has not been measured.) The
 * matrices of ML-KEM and ML-DSA and FrodoKEM's A are
 * many independent SHAKE128 streams of the same length, which is what
 * this is for. */
#include <string.h>

#include "core/cpu.h"
#include "core/int.h"
#include "hash/h.h"

#ifdef NQK4

#ifdef NQX64
#include <immintrin.h>

typedef __m256i V; /* lane i of four states */
#define VF NQAVX2
#define X(a, b) _mm256_xor_si256((a), (b))
/* ~a & b */
#define N(a, b) _mm256_andnot_si256((a), (b))
#define R(a, n)                                                          \
  _mm256_or_si256(_mm256_slli_epi64((a), (n)), _mm256_srli_epi64((a), 64 - (n)))
#define RC(x) _mm256_set1_epi64x((long long)(x))
#define W 4 /* states a register */
#else
#include <arm_neon.h>

typedef uint64x2_t V; /* lane i of two states */
#define VF
#define X(a, b) veorq_u64((a), (b))
/* ~a & b */
#define N(a, b) vbicq_u64((b), (a))
/* the shift left, and the bits shifted out inserted at the right */
#define R(a, n) vsriq_n_u64(vshlq_n_u64((a), (n)), (a), 64 - (n))
#define RC(x) vdupq_n_u64(x)
#define W 2
#endif

static const uint64_t rc[24] = {
    0x0000000000000001u, 0x0000000000008082u, 0x800000000000808au,
    0x8000000080008000u, 0x000000000000808bu, 0x0000000080000001u,
    0x8000000080008081u, 0x8000000000008009u, 0x000000000000008au,
    0x0000000000000088u, 0x0000000080008009u, 0x000000008000000au,
    0x000000008000808bu, 0x800000000000008bu, 0x8000000000008089u,
    0x8000000000008003u, 0x8000000000008002u, 0x8000000000000080u,
    0x000000000000800au, 0x800000008000000au, 0x8000000080008081u,
    0x8000000000008080u, 0x0000000080000001u, 0x8000000080008008u};

/* the round of sha3.c, unrolled the same way, on W states */
VF static void kp4(V s[25]) {
  V a0, a1, a2, a3, a4, a5, a6, a7, a8,
      a9, a10, a11, a12, a13, a14, a15, a16, a17,
      a18, a19, a20, a21, a22, a23, a24;
  V e0, e1, e2, e3, e4, e5, e6, e7, e8,
      e9, e10, e11, e12, e13, e14, e15, e16, e17,
      e18, e19, e20, e21, e22, e23, e24;
  V b0, b1, b2, b3, b4, c0, c1, c2, c3, c4, d0, d1, d2, d3, d4;
  unsigned r;
  a0 = s[0];
  a1 = s[1];
  a2 = s[2];
  a3 = s[3];
  a4 = s[4];
  a5 = s[5];
  a6 = s[6];
  a7 = s[7];
  a8 = s[8];
  a9 = s[9];
  a10 = s[10];
  a11 = s[11];
  a12 = s[12];
  a13 = s[13];
  a14 = s[14];
  a15 = s[15];
  a16 = s[16];
  a17 = s[17];
  a18 = s[18];
  a19 = s[19];
  a20 = s[20];
  a21 = s[21];
  a22 = s[22];
  a23 = s[23];
  a24 = s[24];
  for (r = 0; r < 24; r += 2) {
    c0 = X(X(X(a0, a5), X(a10, a15)), a20);
    c1 = X(X(X(a1, a6), X(a11, a16)), a21);
    c2 = X(X(X(a2, a7), X(a12, a17)), a22);
    c3 = X(X(X(a3, a8), X(a13, a18)), a23);
    c4 = X(X(X(a4, a9), X(a14, a19)), a24);
    d0 = X(c4, R(c1, 1));
    d1 = X(c0, R(c2, 1));
    d2 = X(c1, R(c3, 1));
    d3 = X(c2, R(c4, 1));
    d4 = X(c3, R(c0, 1));
    b0 = X(a0, d0);
    b1 = R(X(a6, d1), 44);
    b2 = R(X(a12, d2), 43);
    b3 = R(X(a18, d3), 21);
    b4 = R(X(a24, d4), 14);
    e0 = X(b0, N(b1, b2));
    e1 = X(b1, N(b2, b3));
    e2 = X(b2, N(b3, b4));
    e3 = X(b3, N(b4, b0));
    e4 = X(b4, N(b0, b1));
    b0 = R(X(a3, d3), 28);
    b1 = R(X(a9, d4), 20);
    b2 = R(X(a10, d0), 3);
    b3 = R(X(a16, d1), 45);
    b4 = R(X(a22, d2), 61);
    e5 = X(b0, N(b1, b2));
    e6 = X(b1, N(b2, b3));
    e7 = X(b2, N(b3, b4));
    e8 = X(b3, N(b4, b0));
    e9 = X(b4, N(b0, b1));
    b0 = R(X(a1, d1), 1);
    b1 = R(X(a7, d2), 6);
    b2 = R(X(a13, d3), 25);
    b3 = R(X(a19, d4), 8);
    b4 = R(X(a20, d0), 18);
    e10 = X(b0, N(b1, b2));
    e11 = X(b1, N(b2, b3));
    e12 = X(b2, N(b3, b4));
    e13 = X(b3, N(b4, b0));
    e14 = X(b4, N(b0, b1));
    b0 = R(X(a4, d4), 27);
    b1 = R(X(a5, d0), 36);
    b2 = R(X(a11, d1), 10);
    b3 = R(X(a17, d2), 15);
    b4 = R(X(a23, d3), 56);
    e15 = X(b0, N(b1, b2));
    e16 = X(b1, N(b2, b3));
    e17 = X(b2, N(b3, b4));
    e18 = X(b3, N(b4, b0));
    e19 = X(b4, N(b0, b1));
    b0 = R(X(a2, d2), 62);
    b1 = R(X(a8, d3), 55);
    b2 = R(X(a14, d4), 39);
    b3 = R(X(a15, d0), 41);
    b4 = R(X(a21, d1), 2);
    e20 = X(b0, N(b1, b2));
    e21 = X(b1, N(b2, b3));
    e22 = X(b2, N(b3, b4));
    e23 = X(b3, N(b4, b0));
    e24 = X(b4, N(b0, b1));
    e0 = X(e0, RC(rc[r]));
    c0 = X(X(X(e0, e5), X(e10, e15)), e20);
    c1 = X(X(X(e1, e6), X(e11, e16)), e21);
    c2 = X(X(X(e2, e7), X(e12, e17)), e22);
    c3 = X(X(X(e3, e8), X(e13, e18)), e23);
    c4 = X(X(X(e4, e9), X(e14, e19)), e24);
    d0 = X(c4, R(c1, 1));
    d1 = X(c0, R(c2, 1));
    d2 = X(c1, R(c3, 1));
    d3 = X(c2, R(c4, 1));
    d4 = X(c3, R(c0, 1));
    b0 = X(e0, d0);
    b1 = R(X(e6, d1), 44);
    b2 = R(X(e12, d2), 43);
    b3 = R(X(e18, d3), 21);
    b4 = R(X(e24, d4), 14);
    a0 = X(b0, N(b1, b2));
    a1 = X(b1, N(b2, b3));
    a2 = X(b2, N(b3, b4));
    a3 = X(b3, N(b4, b0));
    a4 = X(b4, N(b0, b1));
    b0 = R(X(e3, d3), 28);
    b1 = R(X(e9, d4), 20);
    b2 = R(X(e10, d0), 3);
    b3 = R(X(e16, d1), 45);
    b4 = R(X(e22, d2), 61);
    a5 = X(b0, N(b1, b2));
    a6 = X(b1, N(b2, b3));
    a7 = X(b2, N(b3, b4));
    a8 = X(b3, N(b4, b0));
    a9 = X(b4, N(b0, b1));
    b0 = R(X(e1, d1), 1);
    b1 = R(X(e7, d2), 6);
    b2 = R(X(e13, d3), 25);
    b3 = R(X(e19, d4), 8);
    b4 = R(X(e20, d0), 18);
    a10 = X(b0, N(b1, b2));
    a11 = X(b1, N(b2, b3));
    a12 = X(b2, N(b3, b4));
    a13 = X(b3, N(b4, b0));
    a14 = X(b4, N(b0, b1));
    b0 = R(X(e4, d4), 27);
    b1 = R(X(e5, d0), 36);
    b2 = R(X(e11, d1), 10);
    b3 = R(X(e17, d2), 15);
    b4 = R(X(e23, d3), 56);
    a15 = X(b0, N(b1, b2));
    a16 = X(b1, N(b2, b3));
    a17 = X(b2, N(b3, b4));
    a18 = X(b3, N(b4, b0));
    a19 = X(b4, N(b0, b1));
    b0 = R(X(e2, d2), 62);
    b1 = R(X(e8, d3), 55);
    b2 = R(X(e14, d4), 39);
    b3 = R(X(e15, d0), 41);
    b4 = R(X(e21, d1), 2);
    a20 = X(b0, N(b1, b2));
    a21 = X(b1, N(b2, b3));
    a22 = X(b2, N(b3, b4));
    a23 = X(b3, N(b4, b0));
    a24 = X(b4, N(b0, b1));
    a0 = X(a0, RC(rc[r + 1]));
  }
  s[0] = a0;
  s[1] = a1;
  s[2] = a2;
  s[3] = a3;
  s[4] = a4;
  s[5] = a5;
  s[6] = a6;
  s[7] = a7;
  s[8] = a8;
  s[9] = a9;
  s[10] = a10;
  s[11] = a11;
  s[12] = a12;
  s[13] = a13;
  s[14] = a14;
  s[15] = a15;
  s[16] = a16;
  s[17] = a17;
  s[18] = a18;
  s[19] = a19;
  s[20] = a20;
  s[21] = a21;
  s[22] = a22;
  s[23] = a23;
  s[24] = a24;
}

VF static void perm(nqk4ctx *c) {
  V s[25];
  int i, h;
  for (h = 0; h < 4; h += W) {
    for (i = 0; i < 25; i++) {
#ifdef NQX64
      s[i] = _mm256_loadu_si256((const __m256i *)(const void *)c->s[i]);
#else
      s[i] = vreinterpretq_u64_u8(vld1q_u8((const uint8_t *)(c->s[i] + h)));
#endif
    }
    kp4(s);
    for (i = 0; i < 25; i++) {
#ifdef NQX64
      _mm256_storeu_si256((__m256i *)(void *)c->s[i], s[i]);
#else
      vst1q_u8((uint8_t *)(c->s[i] + h), vreinterpretq_u8_u64(s[i]));
#endif
    }
  }
}

int nqk4ok(void) {
  return (nqcpu() & NQCVX) != 0;
}

void nqk4abs(nqk4ctx *c, unsigned bits, const uint8_t *const in[4],
             size_t len) {
  size_t off = 0, i, n;
  int j;
  memset(c, 0, sizeof *c);
  c->rate = 200 - 2 * (size_t)(bits / 8);
  for (;;) {
    n = len - off < c->rate ? len - off : c->rate;
    for (j = 0; j < 4; j++) {
      for (i = 0; i + 8 <= n; i += 8) {
        c->s[i / 8][j] ^= nqld64l(in[j] + off + i);
      }
      for (; i < n; i++) {
        c->s[i / 8][j] ^= (uint64_t)in[j][off + i] << (8 * (i % 8));
      }
    }
    off += n;
    if (n < c->rate) break;
    perm(c);
  }
  /* SHAKE's 1111 and the first 1 of pad10*1, then the last 1 */
  for (j = 0; j < 4; j++) {
    c->s[n / 8][j] ^= (uint64_t)0x1f << (8 * (n % 8));
    c->s[(c->rate - 1) / 8][j] ^= (uint64_t)0x80 << 56;
  }
}

void nqk4sqz(nqk4ctx *c, uint8_t *const out[4]) {
  size_t i;
  int j;
  perm(c);
  for (j = 0; j < 4; j++) {
    for (i = 0; i < c->rate / 8; i++) nqst64l(out[j] + 8 * i, c->s[i][j]);
  }
}

#else
/* ISO C forbids an empty translation unit */
typedef int nqk4none;
#endif
