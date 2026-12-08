/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Keccak-f[1600], SHA3-224/256/384/512 and SHAKE128/256 (FIPS 202). */
#include <string.h>

#include "core/int.h"
#include "hash/h.h"

/* iota round constants, FIPS 202 3.2.5 */
static const uint64_t rc[24] = {
    0x0000000000000001u, 0x0000000000008082u, 0x800000000000808au,
    0x8000000080008000u, 0x000000000000808bu, 0x0000000080000001u,
    0x8000000080008081u, 0x8000000000008009u, 0x000000000000008au,
    0x0000000000000088u, 0x0000000080008009u, 0x000000008000000au,
    0x000000008000808bu, 0x800000000000008bu, 0x8000000000008089u,
    0x8000000000008003u, 0x8000000000008002u, 0x8000000000000080u,
    0x000000000000800au, 0x800000008000000au, 0x8000000080008081u,
    0x8000000000008080u, 0x0000000080000001u, 0x8000000080008008u};

static uint64_t rol(uint64_t x, unsigned n) {
  return (x << n) | (x >> (64 - n));
}

/* The rounds from r0 to the last: all 24 (Keccak-f[1600]), or the last
 * 12 (Keccak-p[1600, 12], FIPS 202 section 3.3). Unrolled, with the
 * state in 25 locals: theta's column parities, then rho and pi folded
 * into the loads of chi's rows (lane (x, y) is s[x + 5y]; row Y of the
 * result takes lane (x, X) to position X where 2x + 3X = Y mod 5). */
static void keccakp(uint64_t s[25], unsigned r0) {
  uint64_t a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12,
      a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24;
  uint64_t e0, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12,
      e13, e14, e15, e16, e17, e18, e19, e20, e21, e22, e23, e24;
  uint64_t b0, b1, b2, b3, b4, c0, c1, c2, c3, c4, d0, d1, d2, d3, d4;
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
  /* two rounds a turn, a to e and back; r0 is even */
  for (r = r0; r < 24; r += 2) {
    c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
    c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
    c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
    c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
    c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
    d0 = c4 ^ rol(c1, 1);
    d1 = c0 ^ rol(c2, 1);
    d2 = c1 ^ rol(c3, 1);
    d3 = c2 ^ rol(c4, 1);
    d4 = c3 ^ rol(c0, 1);
    b0 = a0 ^ d0;
    b1 = rol(a6 ^ d1, 44);
    b2 = rol(a12 ^ d2, 43);
    b3 = rol(a18 ^ d3, 21);
    b4 = rol(a24 ^ d4, 14);
    e0 = b0 ^ (~b1 & b2);
    e1 = b1 ^ (~b2 & b3);
    e2 = b2 ^ (~b3 & b4);
    e3 = b3 ^ (~b4 & b0);
    e4 = b4 ^ (~b0 & b1);
    b0 = rol(a3 ^ d3, 28);
    b1 = rol(a9 ^ d4, 20);
    b2 = rol(a10 ^ d0, 3);
    b3 = rol(a16 ^ d1, 45);
    b4 = rol(a22 ^ d2, 61);
    e5 = b0 ^ (~b1 & b2);
    e6 = b1 ^ (~b2 & b3);
    e7 = b2 ^ (~b3 & b4);
    e8 = b3 ^ (~b4 & b0);
    e9 = b4 ^ (~b0 & b1);
    b0 = rol(a1 ^ d1, 1);
    b1 = rol(a7 ^ d2, 6);
    b2 = rol(a13 ^ d3, 25);
    b3 = rol(a19 ^ d4, 8);
    b4 = rol(a20 ^ d0, 18);
    e10 = b0 ^ (~b1 & b2);
    e11 = b1 ^ (~b2 & b3);
    e12 = b2 ^ (~b3 & b4);
    e13 = b3 ^ (~b4 & b0);
    e14 = b4 ^ (~b0 & b1);
    b0 = rol(a4 ^ d4, 27);
    b1 = rol(a5 ^ d0, 36);
    b2 = rol(a11 ^ d1, 10);
    b3 = rol(a17 ^ d2, 15);
    b4 = rol(a23 ^ d3, 56);
    e15 = b0 ^ (~b1 & b2);
    e16 = b1 ^ (~b2 & b3);
    e17 = b2 ^ (~b3 & b4);
    e18 = b3 ^ (~b4 & b0);
    e19 = b4 ^ (~b0 & b1);
    b0 = rol(a2 ^ d2, 62);
    b1 = rol(a8 ^ d3, 55);
    b2 = rol(a14 ^ d4, 39);
    b3 = rol(a15 ^ d0, 41);
    b4 = rol(a21 ^ d1, 2);
    e20 = b0 ^ (~b1 & b2);
    e21 = b1 ^ (~b2 & b3);
    e22 = b2 ^ (~b3 & b4);
    e23 = b3 ^ (~b4 & b0);
    e24 = b4 ^ (~b0 & b1);
    e0 ^= rc[r];
    c0 = e0 ^ e5 ^ e10 ^ e15 ^ e20;
    c1 = e1 ^ e6 ^ e11 ^ e16 ^ e21;
    c2 = e2 ^ e7 ^ e12 ^ e17 ^ e22;
    c3 = e3 ^ e8 ^ e13 ^ e18 ^ e23;
    c4 = e4 ^ e9 ^ e14 ^ e19 ^ e24;
    d0 = c4 ^ rol(c1, 1);
    d1 = c0 ^ rol(c2, 1);
    d2 = c1 ^ rol(c3, 1);
    d3 = c2 ^ rol(c4, 1);
    d4 = c3 ^ rol(c0, 1);
    b0 = e0 ^ d0;
    b1 = rol(e6 ^ d1, 44);
    b2 = rol(e12 ^ d2, 43);
    b3 = rol(e18 ^ d3, 21);
    b4 = rol(e24 ^ d4, 14);
    a0 = b0 ^ (~b1 & b2);
    a1 = b1 ^ (~b2 & b3);
    a2 = b2 ^ (~b3 & b4);
    a3 = b3 ^ (~b4 & b0);
    a4 = b4 ^ (~b0 & b1);
    b0 = rol(e3 ^ d3, 28);
    b1 = rol(e9 ^ d4, 20);
    b2 = rol(e10 ^ d0, 3);
    b3 = rol(e16 ^ d1, 45);
    b4 = rol(e22 ^ d2, 61);
    a5 = b0 ^ (~b1 & b2);
    a6 = b1 ^ (~b2 & b3);
    a7 = b2 ^ (~b3 & b4);
    a8 = b3 ^ (~b4 & b0);
    a9 = b4 ^ (~b0 & b1);
    b0 = rol(e1 ^ d1, 1);
    b1 = rol(e7 ^ d2, 6);
    b2 = rol(e13 ^ d3, 25);
    b3 = rol(e19 ^ d4, 8);
    b4 = rol(e20 ^ d0, 18);
    a10 = b0 ^ (~b1 & b2);
    a11 = b1 ^ (~b2 & b3);
    a12 = b2 ^ (~b3 & b4);
    a13 = b3 ^ (~b4 & b0);
    a14 = b4 ^ (~b0 & b1);
    b0 = rol(e4 ^ d4, 27);
    b1 = rol(e5 ^ d0, 36);
    b2 = rol(e11 ^ d1, 10);
    b3 = rol(e17 ^ d2, 15);
    b4 = rol(e23 ^ d3, 56);
    a15 = b0 ^ (~b1 & b2);
    a16 = b1 ^ (~b2 & b3);
    a17 = b2 ^ (~b3 & b4);
    a18 = b3 ^ (~b4 & b0);
    a19 = b4 ^ (~b0 & b1);
    b0 = rol(e2 ^ d2, 62);
    b1 = rol(e8 ^ d3, 55);
    b2 = rol(e14 ^ d4, 39);
    b3 = rol(e15 ^ d0, 41);
    b4 = rol(e21 ^ d1, 2);
    a20 = b0 ^ (~b1 & b2);
    a21 = b1 ^ (~b2 & b3);
    a22 = b2 ^ (~b3 & b4);
    a23 = b3 ^ (~b4 & b0);
    a24 = b4 ^ (~b0 & b1);
    a0 ^= rc[r + 1];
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

void nqkeccak(uint64_t s[25]) {
  keccakp(s, 0);
}

void nqkeccak12(uint64_t s[25]) {
  keccakp(s, 12);
}

static void xorb(nqkctx *c, size_t i, unsigned v) {
  c->s[i >> 3] ^= (uint64_t)(v & 0xffu) << (8 * (i & 7));
}

static void kini(nqkctx *c, size_t rate, unsigned dom, unsigned dnb) {
  memset(c, 0, sizeof *c);
  c->rate = rate;
  c->dom = dom;
  c->dnb = dnb;
}

void nqs3ini(nqkctx *c, unsigned bits) {
  /* capacity is twice the digest */
  kini(c, 200 - 2 * (size_t)(bits / 8), 2, 2);
}

void nqshkini(nqkctx *c, unsigned bits) {
  kini(c, 200 - 2 * (size_t)(bits / 8), 15, 4);
}

void nqkabs(nqkctx *c, const uint8_t *in, size_t len) {
  if (c->sq || len == 0) return;
  while (len > 0) {
    if ((c->pos & 7) == 0 && len >= 8) {
      /* whole lanes (every rate is a multiple of 8) */
      size_t n = c->rate - c->pos < len ? c->rate - c->pos : len, i;
      n &= ~(size_t)7;
      for (i = 0; i < n; i += 8) {
        c->s[(c->pos + i) >> 3] ^= nqld64l(in + i);
      }
      in += n;
      len -= n;
      c->pos += n;
    } else {
      xorb(c, c->pos++, *in++);
      len--;
    }
    if (c->pos == c->rate) {
      nqkeccak(c->s);
      c->pos = 0;
    }
  }
}

void nqkpad(nqkctx *c, uint8_t last, unsigned nb) {
  /* the trailing message bits, the domain bits, then the first 1 of
   * pad10*1 at bit t; at most 7 + 4 + 1 = 12 bits */
  unsigned t, w;
  if (c->sq) return;
  nb &= 7;
  t = nb + c->dnb;
  w = ((unsigned)last & ((1u << nb) - 1)) | (c->dom << nb) | (1u << t);
  xorb(c, c->pos, w);
  if (t >= 8) {
    if (++c->pos == c->rate) {
      nqkeccak(c->s);
      c->pos = 0;
    }
    xorb(c, c->pos, w >> 8);
    t -= 8;
  }
  /* the final 1 of pad10*1 must be a different bit from the first */
  if (c->pos == c->rate - 1 && t == 7) {
    nqkeccak(c->s);
  }
  xorb(c, c->rate - 1, 0x80);
  nqkeccak(c->s);
  c->pos = 0;
  c->sq = 1;
}

void nqksqz(nqkctx *c, uint8_t *out, size_t len) {
  if (!c->sq) nqkpad(c, 0, 0);
  while (len > 0) {
    if (c->pos == c->rate) {
      nqkeccak(c->s);
      c->pos = 0;
    }
    if ((c->pos & 7) == 0 && len >= 8) {
      size_t n = c->rate - c->pos < len ? c->rate - c->pos : len, i;
      n &= ~(size_t)7;
      for (i = 0; i < n; i += 8) nqst64l(out + i, c->s[(c->pos + i) >> 3]);
      out += n;
      len -= n;
      c->pos += n;
      continue;
    }
    *out++ = (uint8_t)(c->s[c->pos >> 3] >> (8 * (c->pos & 7)));
    c->pos++;
    len--;
  }
}

void nqs3(unsigned bits, const uint8_t *in, size_t len, uint8_t *out) {
  nqkctx c;
  nqs3ini(&c, bits);
  nqkabs(&c, in, len);
  nqksqz(&c, out, bits / 8);
  nqwipe(&c, sizeof c);
}

void nqshk(unsigned bits, const uint8_t *in, size_t len, uint8_t *out,
           size_t outlen) {
  nqkctx c;
  nqshkini(&c, bits);
  nqkabs(&c, in, len);
  nqksqz(&c, out, outlen);
  nqwipe(&c, sizeof c);
}
