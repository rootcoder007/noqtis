/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* First-order masked ML-KEM decapsulation (FIPS 203 ML-KEM.Decaps).
 *
 * Every value that depends on the decapsulation key is held as two
 * shares, each uniform on its own: Boolean (x = x0 ^ x1) or arithmetic
 * mod q (a = a0 + a1). Linear steps act share by share; the non-linear
 * ones use fresh randomness so that no single intermediate value depends
 * on the secret.
 *
 *   s-hat     arithmetic shares, split afresh from dk on every call
 *   w         v - s.u, share by share (linear)
 *   m'        Boolean shares, by masked Compress_1 (Bos et al., TCHES
 *             2021)
 *   (K', r)   masked SHA3-512 of m' || h (masked Keccak, chi through
 *             Trichina's AND)
 *   K-bar     masked SHAKE256 of z || c, z split afresh
 *   c'        re-encryption under masked r: masked PRF, masked
 *             centred-binomial sampling, share-by-share arithmetic,
 *             m' converted to arithmetic shares
 *   c' == c   each coefficient of c' tested, in shares, against the
 *             public interval that compresses to c's value (Bhasin et
 *             al., TCHES 2021); the answers are ANDed in shares and the
 *             result is never unmasked
 *   K         K' or K-bar selected in shares, then unmasked
 *
 * Bitsliced Boolean arithmetic (32 coefficients to a word, Bronchain and
 * Cassiers, TCHES 2022): ripple-carry addition (Goubin 2001), comparison
 * with public constants by the sign of a masked subtraction, and
 * Boolean-to-arithmetic conversion by a masked modular subtraction of a
 * fresh arithmetic share.
 *
 * Pure C11: an opaque volatile copy keeps the compiler from recombining
 * shares. The register scrubbing and the hand-scheduled share-pair
 * assembly of the reference (which also cover the transition leakage
 * model on Cortex-M4) are not here: they are not ISO C. */
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "core/lk.h"
#include "hash/h.h"
#include "mlkem/mlkem.h"
#include "mlkem/ring.h"
#include "msk/msk.h"

/* ---- randomness: the mask generator of src/msk (ChaCha12 keyed from
 * nqrand) ---- */

/* uniform on [0, q) from 64 random bits by multiply and shift, no loop
 * (distance from uniform below 2^-32) */
static int16_t rq(nqmrg *g) {
  const uint64_t r = nqmr64(g);
  const uint64_t lo = ((r & 0xffffffffu) * NQMKQ) >> 32;
  const uint64_t hi = (r >> 32) * NQMKQ + lo;
  return (int16_t)(hi >> 32);
}

/* v + q when v < 0, without a branch */
static int16_t caddq(int32_t v) {
  const uint32_t m = nqmkop(0u - ((uint32_t)v >> 31));
  return (int16_t)(int32_t)((uint32_t)v + (NQMKQ & m));
}

/* TVLA build: every coefficient of one share polynomial to the hook */
#ifdef NQTVLA
static void lkp(const nqmkpoly *a, int n) {
  int i, j;
  for (i = 0; i < n; i++) {
    for (j = 0; j < 256; j++) NQLK((uint16_t)a[i].c[j], NQLKSH);
  }
}
#define NQLKP(a, n) lkp((a), (n))
#else
#define NQLKP(a, n) ((void)0)
#endif

/* ---- share-pair gadgets: x[0], x[1] are the shares of one word ---- */

/* z = x & y, Trichina; all loads first, so z may alias x or y */
static void mand(uint32_t z[2], const uint32_t x[2], const uint32_t y[2],
                 uint32_t r) {
  const uint32_t x0 = x[0], x1 = x[1], y0 = y[0], y1 = y[1];
  uint32_t t = nqmkop(r ^ (x0 & y0));
  t = nqmkop(t ^ (x0 & y1));
  t = nqmkop(t ^ (x1 & y0));
  t = nqmkop(t ^ (x1 & y1));
  z[0] = r;
  z[1] = t;
}

static void mxor(uint32_t z[2], const uint32_t x[2], const uint32_t y[2]) {
  const uint32_t a = nqmkop(x[0] ^ y[0]);
  const uint32_t b = nqmkop(x[1] ^ y[1]);
  z[0] = a;
  z[1] = b;
}

/* the complement flips one share */
static void mnot(uint32_t z[2], const uint32_t x[2]) {
  z[0] = nqmkop(~x[0]);
  z[1] = x[1];
}

/* ---- bitsliced numbers: bit b of 32 lanes in w[b][0] ^ w[b][1] ---- */

#define NB 14 /* two's-complement width: every value compared is < 2q */

typedef struct {
  uint32_t w[NB][2];
} bsl;

static void bsclr(bsl *z, int from) {
  int b;
  for (b = from; b < NB; b++) z->w[b][0] = z->w[b][1] = 0;
}

/* one share's 32 values, bitsliced */
static void slice(uint32_t o[NB], const int16_t v[32], int bits) {
  uint32_t a[32];
  int b;
  for (b = 0; b < 32; b++) a[b] = (uint16_t)v[b];
  nqmbs(o, a, bits);
  for (b = bits; b < NB; b++) o[b] = 0;
  nqwipe(a, sizeof a);
}

/* the same for one public value in every lane: each word 0 or all ones */
static void slice1(uint32_t o[NB], int c, int bits) {
  int b;
  for (b = 0; b < NB; b++) {
    o[b] = b < bits ? 0u - (((unsigned)c >> b) & 1u) : 0;
  }
}

/* Boolean shares of one arithmetic share's values, re-masked: two
 * arithmetic shares never meet unmasked in one Boolean sharing */
static void bshare(bsl *o, const int16_t v[32], nqmrg *g) {
  uint32_t w[NB];
  int b;
  slice(w, v, NB);
  for (b = 0; b < NB; b++) {
    const uint32_t r = nqmr32(g);
    o->w[b][0] = nqmkop(w[b] ^ r);
    o->w[b][1] = r;
  }
  nqwipe(w, sizeof w);
}

/* z = x + y mod 2^bits, ripple carry; z must not alias x or y */
static void sadd(bsl *z, const bsl *x, const bsl *y, int bits, nqmrg *g) {
  uint32_t c[2] = {0, 0}, p[2], h[2], t[2];
  int i;
  for (i = 0; i < bits; i++) {
    mxor(p, x->w[i], y->w[i]);
    mxor(z->w[i], p, c);
    if (i + 1 < bits) {
      mand(t, x->w[i], y->w[i], nqmr32(g));
      mand(h, c, p, nqmr32(g));
      mxor(c, t, h);
    }
  }
  bsclr(z, bits);
}

/* z = x + c mod 2^bits for public lane constants c, bitsliced in cw */
static void saddw(bsl *z, const bsl *x, const uint32_t cw[NB], int bits,
                  nqmrg *g) {
  uint32_t k[2] = {0, 0}, p[2], t[2], h[2];
  int i;
  for (i = 0; i < bits; i++) {
    p[0] = nqmkop(x->w[i][0] ^ cw[i]);
    p[1] = x->w[i][1];
    mxor(z->w[i], p, k);
    if (i + 1 < bits) {
      NQLKKD(NQLKPB);
      t[0] = nqmkop(x->w[i][0] & cw[i]); /* x & c is linear */
      NQLKKD(NQLKPB);
      t[1] = nqmkop(x->w[i][1] & cw[i]);
      mand(h, k, p, nqmr32(g));
      mxor(k, t, h);
    }
  }
  bsclr(z, bits);
}

/* z = x + c mod 2^bits, c the same public value in every lane */
static void saddc(bsl *z, const bsl *x, int c, int bits, nqmrg *g) {
  uint32_t cw[NB];
  slice1(cw, c, bits);
  saddw(z, x, cw, bits, g);
}

/* s = bit NB - 1 of x + c (c bitsliced in cw): saddw's carry chain
 * without the sum words below the top */
static void stop(uint32_t s[2], const bsl *x, const uint32_t cw[NB],
                 nqmrg *g) {
  uint32_t k[2] = {0, 0}, p[2], t[2], h[2];
  int i;
  for (i = 0; i < NB - 1; i++) {
    p[0] = nqmkop(x->w[i][0] ^ cw[i]);
    p[1] = x->w[i][1];
    NQLKKD(NQLKPB);
    t[0] = nqmkop(x->w[i][0] & cw[i]);
    NQLKKD(NQLKPB);
    t[1] = nqmkop(x->w[i][1] & cw[i]);
    mand(h, k, p, nqmr32(g));
    mxor(k, t, h);
  }
  p[0] = nqmkop(x->w[NB - 1][0] ^ cw[NB - 1]);
  p[1] = x->w[NB - 1][1];
  mxor(s, p, k);
}

/* lane-wise x < c (both below 2^(NB - 1)): the sign of x - c */
static void sless(uint32_t s[2], const bsl *x, const int16_t c[32],
                  nqmrg *g) {
  int16_t n[32];
  uint32_t cw[NB];
  int j;
  for (j = 0; j < 32; j++) n[j] = (int16_t)((1 << NB) - c[j]);
  slice(cw, n, NB);
  stop(s, x, cw, g);
}

static void slessc(uint32_t s[2], const bsl *x, int16_t c, nqmrg *g) {
  uint32_t cw[NB];
  slice1(cw, (1 << NB) - c, NB);
  stop(s, x, cw, g);
}

/* T = a0 + a1 in [0, 2q - 2] as Boolean shares */
static void ssum(bsl *t, const int16_t a0[32], const int16_t a1[32],
                 nqmrg *g) {
  bsl x, y;
  bshare(&x, a0, g);
  bshare(&y, a1, g);
  sadd(t, &x, &y, NB, g);
  nqwipe(&x, sizeof x);
  nqwipe(&y, sizeof y);
}

/* z = s ? x : y, lane-wise */
static void ssel(bsl *z, const uint32_t s[2], const bsl *x, const bsl *y,
                 nqmrg *g) {
  uint32_t d[2], t[2];
  int b;
  for (b = 0; b < NB; b++) {
    mxor(d, x->w[b], y->w[b]);
    mand(t, s, d, nqmr32(g));
    mxor(z->w[b], y->w[b], t);
  }
}

/* T mod q for T in [0, 2q) */
static void sredq(bsl *o, const bsl *t, nqmrg *g) {
  uint32_t s[2];
  bsl tm;
  saddc(&tm, t, (1 << NB) - NQMKQ, NB, g); /* T - q */
  slessc(s, t, NQMKQ, g);   /* T < q: keep T */
  ssel(o, s, t, &tm, g);
  nqwipe(&tm, sizeof tm);
}

/* the AND of all 32 lanes, in bit 0 */
static void sall(uint32_t o[2], const uint32_t x[2], nqmrg *g) {
  uint32_t a[2], t[2];
  unsigned k;
  a[0] = x[0];
  a[1] = x[1];
  for (k = 16; k >= 1; k >>= 1) {
    t[0] = nqmkop(a[0] >> k);
    t[1] = nqmkop(a[1] >> k);
    mand(a, a, t, nqmr32(g));
  }
  o[0] = a[0] & 1u;
  o[1] = a[1] & 1u;
}

/* masked Compress_1: bit 1 exactly when x in [833, 2496]; with T the
 * share sum, x is T or T - q, so [833 <= T < 2497] ^ [4162 <= T < 5826] */
static void sdec1(uint32_t b[2], const int16_t a0[32],
                  const int16_t a1[32], nqmrg *g) {
  static const int16_t kc[4] = {833, 2497, 4162, 5826};
  uint32_t l[4][2], n[2], p[2], q[2];
  bsl t;
  int i;
  ssum(&t, a0, a1, g);
  for (i = 0; i < 4; i++) slessc(l[i], &t, kc[i], g);
  mnot(n, l[0]);
  mand(p, n, l[1], nqmr32(g));
  mnot(n, l[2]);
  mand(q, n, l[3], nqmr32(g));
  mxor(b, p, q);
  nqwipe(&t, sizeof t);
  nqwipe(l, sizeof l);
}

/* lane j: (x_j - lo_j) mod q < w_j, for shares in [0, q), 0 < w <= q */
static void sint(uint32_t o[2], const int16_t a0[32], const int16_t a1[32],
                 const int16_t lo[32], const int16_t w[32], nqmrg *g) {
  int16_t s0[32], cq[32];
  uint32_t a[2], b[2], c[2], d[2];
  bsl t;
  int j;
  for (j = 0; j < 32; j++) {
    s0[j] = caddq((int32_t)a0[j] - (int32_t)lo[j]);
    cq[j] = (int16_t)(NQMKQ + w[j]);
  }
  ssum(&t, s0, a1, g);
  sless(a, &t, w, g);      /* T < w */
  slessc(b, &t, NQMKQ, g); /* T < q */
  sless(c, &t, cq, g);     /* T < q + w */
  mnot(b, b);
  mand(d, b, c, nqmr32(g));
  mxor(o, a, d);
  nqwipe(s0, sizeof s0);
  nqwipe(&t, sizeof t);
}

/* Boolean (values below q) to arithmetic shares mod q: a1 fresh,
 * a0 = (v - a1) mod q computed in the Boolean domain, then recombined
 * (uniform whatever v is) */
static void sb2a(int16_t a0[32], int16_t a1[32], const bsl *v, nqmrg *g) {
  bsl m, y; /* m, once added, holds the reduced sum */
  uint32_t t[32];
  int j, b;
  /* r goes straight into a1, and q - r waits in a0 until a0 is made */
  for (j = 0; j < 32; j++) {
    a1[j] = rq(g);
    a0[j] = (int16_t)(NQMKQ - a1[j]); /* in [1, q] */
  }
  bshare(&m, a0, g);
  sadd(&y, v, &m, NB, g); /* v + q - r in [1, 2q) */
  sredq(&m, &y, g);
  for (b = 0; b < NB; b++) t[b] = m.w[b][0] ^ m.w[b][1];
  nqmub(t, t, NB);
  for (j = 0; j < 32; j++) a0[j] = (int16_t)t[j];
  nqwipe(t, sizeof t);
  nqwipe(&m, sizeof m);
  nqwipe(&y, sizeof y);
}

/* masked SamplePolyCBD_eta for coefficients l0 .. l0 + 31; b0 ^ b1 is
 * the PRF output */
static void scbd(int16_t a0[32], int16_t a1[32], const uint8_t *b0,
                 const uint8_t *b1, int l0, int eta, nqmrg *g) {
  bsl ax, ay, bit, sum; /* after the loop: ~y in bit, x + ~y in sum,
                         * the result in ax */
  int k, s, j, b;
  memset(&ax, 0, sizeof ax);
  memset(&ay, 0, sizeof ay);
  memset(&bit, 0, sizeof bit);
  for (k = 0; k < 2 * eta; k++) {
    bsl *acc = k < eta ? &ax : &ay;
    for (s = 0; s < 2; s++) {
      const uint8_t *buf = s ? b1 : b0;
      uint32_t w = 0;
      for (j = 0; j < 32; j++) {
        const size_t pos =
            (size_t)(2 * eta) * (size_t)(l0 + j) + (size_t)k;
        w |= (((uint32_t)buf[pos >> 3] >> (pos & 7)) & 1u) << j;
      }
      bit.w[0][s] = w;
    }
    sadd(&sum, acc, &bit, 2, g);
    for (b = 0; b < 2; b++) {
      acc->w[b][0] = sum.w[b][0];
      acc->w[b][1] = sum.w[b][1];
    }
  }
  /* x - y + eta = x + ~y + 1 + eta in 4-bit arithmetic */
  memset(&bit, 0, sizeof bit);
  for (b = 0; b < 4; b++) mnot(bit.w[b], ay.w[b]);
  sadd(&sum, &ax, &bit, 4, g);
  saddc(&ax, &sum, eta + 1, 4, g); /* in [0, 2 eta] */
  sb2a(a0, a1, &ax, g);
  for (j = 0; j < 32; j++) a0[j] = caddq((int32_t)a0[j] - eta);
  nqwipe(&ax, sizeof ax);
  nqwipe(&ay, sizeof ay);
  nqwipe(&bit, sizeof bit);
  nqwipe(&sum, sizeof sum);
}

/* ---- masked decapsulation ---- */

/* everything the masked path holds, wiped together */
typedef struct {
  nqmkpoly s0[NQMKKX], s1[NQMKKX], u[NQMKKX], t[NQMKKX];
  nqmkpoly a[NQMKKX * NQMKKX];
  nqmkpoly r0[NQMKKX], r1[NQMKKX], e0[NQMKKX], e1[NQMKKX];
  nqmkpoly u0[NQMKKX], u1[NQMKKX];
  nqmkpoly v, w0, w1, f0, f1, v0, v1, raw, c;
  uint32_t mw[8][2];
  uint8_t m0[32], m1[32], gi0[64], gi1[64], g0[64], g1[64];
  uint8_t kb0[32], kb1[32], pi0[33], pi1[33], pb0[192], pb1[192];
  uint8_t j0[32 + NQMKCTX], j1[32 + NQMKCTX];
  int16_t lo[2048], wd[2048], l[32], wl[32], c0[32], c1[32];
  uint32_t all[2], o[2], ok[2], msk[2], kp[2], kq[2], d[2], x[2];
  bsl mb;
  nqmrg g;
} mdst;

/* the cyclic interval of canonical x with Compress_d(x) == c, every c:
 * Compress_d rounds x 2^d / q half up, so the interval of c starts at
 * ceil((2c - 1) q / 2^(d + 1)), that of 0 as if it were 2^d's (public
 * values, so the division is harmless) */
static void cint(int16_t *lo, int16_t *w, int d) {
  const int n = 1 << d;
  int c;
  for (c = 0; c < n; c++) {
    const int cc = c ? c : n;
    lo[c] = (int16_t)(((2 * cc - 1) * NQMKQ + 2 * n - 1) / (2 * n));
  }
  for (c = 0; c < n; c++) {
    w[c] = (int16_t)((lo[(c + 1) & (n - 1)] - lo[c] + NQMKQ) % NQMKQ);
  }
}

static void mprf(nqmkpoly *p0, nqmkpoly *p1, mdst *s, uint8_t n, int eta,
                 nqmrg *g) {
  int q;
  memcpy(s->pi0, s->g0 + 32, 32);
  memcpy(s->pi1, s->g1 + 32, 32);
  s->pi0[32] = n;
  s->pi1[32] = 0;
  nqmkec(s->pb0, s->pb1, (size_t)64 * (size_t)eta, s->pi0, s->pi1, 33, 32,
         136, 0x1f, g);
  for (q = 0; q < 8; q++) {
    scbd(p0->c + 32 * q, p1->c + 32 * q, s->pb0, s->pb1, 32 * q, eta, g);
  }
}

/* o = AND over lanes of [Compress_d(x) == c] for 32 coefficients */
static void mcmp(mdst *s, const int16_t *x0, const int16_t *x1,
                 const int16_t *cv, nqmrg *g) {
  int j;
  for (j = 0; j < 32; j++) {
    s->l[j] = s->lo[cv[j]];
    s->wl[j] = s->wd[cv[j]];
  }
  sint(s->o, x0, x1, s->l, s->wl, g);
  mand(s->all, s->all, s->o, nqmr32(g));
}

static void mdec(const nqmkprm *p, const uint8_t *dk, const uint8_t *ct,
                 uint8_t *ss, mdst *s, nqmrg *g) {
  const int k = p->k;
  const uint8_t *ek = dk + 384 * k, *h = ek + p->ek, *z = h + 32;
  int i, j, q, bad;
  uint8_t n = 0;

  /* 1. s-hat, split into fresh arithmetic shares */
  NQLKST(1);
  for (i = 0; i < k; i++) {
    nqmkbd(&s->raw, dk + 384 * i, 12);
    for (j = 0; j < 256; j++) s->s0[i].c[j] = rq(g);
    for (j = 0; j < 256; j++) {
      const int16_t v = nqmkps(nqmkbr(s->raw.c[j]));
      NQLK((uint16_t)v, NQLKUN); /* the stored key is not masked */
      s->s1[i].c[j] = caddq((int32_t)v - s->s0[i].c[j]);
    }
  }
  NQLKP(s->s0, k);
  NQLKP(s->s1, k);

  /* 2. the public ciphertext */
  for (i = 0; i < k; i++) {
    nqmkbd(&s->u[i], ct + 32 * p->du * i, p->du);
    for (j = 0; j < 256; j++) {
      s->u[i].c[j] = nqmkdc((uint16_t)s->u[i].c[j], p->du);
    }
    nqmkntt(&s->u[i]);
  }
  nqmkbd(&s->v, ct + 32 * p->du * k, p->dv);
  for (j = 0; j < 256; j++) s->v.c[j] = nqmkdc((uint16_t)s->v.c[j], p->dv);

  /* 3. w = v - s.u, share by share */
  NQLKST(3);
  nqmkdot(&s->w0, s->s0, s->u, k);
  nqmkint(&s->w0);
  nqmksub(&s->w0, &s->v, &s->w0);
  nqmkcan(&s->w0);
  nqmkdot(&s->w1, s->s1, s->u, k);
  nqmkint(&s->w1);
  for (j = 0; j < 256; j++) s->w1.c[j] = (int16_t)-s->w1.c[j];
  nqmkcan(&s->w1);
  NQLKP(&s->w0, 1);
  NQLKP(&s->w1, 1);

  /* 4. m' = Compress_1(w), Boolean shares, 32 bits a word */
  NQLKST(4);
  for (q = 0; q < 8; q++) {
    sdec1(s->mw[q], s->w0.c + 32 * q, s->w1.c + 32 * q, g);
  }
  for (q = 0; q < 8; q++) {
    for (j = 0; j < 4; j++) {
      s->m0[4 * q + j] = (uint8_t)(s->mw[q][0] >> (8 * j));
    }
  }
  for (q = 0; q < 8; q++) {
    for (j = 0; j < 4; j++) {
      s->m1[4 * q + j] = (uint8_t)(s->mw[q][1] >> (8 * j));
    }
  }

  /* 5. (K', r) = G(m' || h) */
  NQLKST(5);
  memcpy(s->gi0, s->m0, 32);
  memcpy(s->gi0 + 32, h, 32);
  memcpy(s->gi1, s->m1, 32);
  memset(s->gi1 + 32, 0, 32);
  nqmkec(s->g0, s->g1, 64, s->gi0, s->gi1, 64, 32, 72, 0x06, g);

  /* 6. K-bar = J(z || c), z split afresh */
  NQLKST(6);
  for (i = 0; i < 32; i++) s->j1[i] = (uint8_t)nqmr32(g);
  for (i = 0; i < 32; i++) {
    NQLK(z[i], NQLKUN);
    s->j0[i] = (uint8_t)(z[i] ^ s->j1[i]);
  }
  memcpy(s->j0 + 32, ct, p->ct);
  memset(s->j1 + 32, 0, p->ct);
  nqmkec(s->kb0, s->kb1, 32, s->j0, s->j1, 32 + p->ct, 32, 136, 0x1f, g);

  /* 7. re-encryption of m' under r, in shares */
  NQLKST(7);
  bad = nqmkekd(s->t, ek, k); /* ek is public */
  nqmkmat(s->a, ek + 384 * k, k, 1);
  for (i = 0; i < k; i++) mprf(&s->r0[i], &s->r1[i], s, n++, p->eta1, g);
  for (i = 0; i < k; i++) mprf(&s->e0[i], &s->e1[i], s, n++, 2, g);
  mprf(&s->f0, &s->f1, s, n++, 2, g);
  for (i = 0; i < k; i++) nqmkntt(&s->r0[i]);
  for (i = 0; i < k; i++) nqmkntt(&s->r1[i]);
  for (i = 0; i < k; i++) {
    nqmkdot(&s->u0[i], &s->a[i * NQMKKX], s->r0, k);
    nqmkint(&s->u0[i]);
    nqmkadd(&s->u0[i], &s->u0[i], &s->e0[i]);
    nqmkcan(&s->u0[i]);
  }
  for (i = 0; i < k; i++) {
    nqmkdot(&s->u1[i], &s->a[i * NQMKKX], s->r1, k);
    nqmkint(&s->u1[i]);
    nqmkadd(&s->u1[i], &s->u1[i], &s->e1[i]);
    nqmkcan(&s->u1[i]);
  }
  nqmkdot(&s->v0, s->t, s->r0, k);
  nqmkint(&s->v0);
  nqmkadd(&s->v0, &s->v0, &s->f0);
  nqmkdot(&s->v1, s->t, s->r1, k);
  nqmkint(&s->v1);
  nqmkadd(&s->v1, &s->v1, &s->f1);
  /* + Decompress_1(m'): m' to arithmetic shares, times (q + 1) / 2 */
  for (q = 0; q < 8; q++) {
    memset(&s->mb, 0, sizeof s->mb);
    s->mb.w[0][0] = s->mw[q][0];
    s->mb.w[0][1] = s->mw[q][1];
    sb2a(s->c0, s->c1, &s->mb, g);
    for (j = 0; j < 32; j++) {
      const int16_t a = (int16_t)nqmkmq((uint32_t)s->c0[j] * 1665u);
      s->v0.c[32 * q + j] = nqmkbr((int16_t)(s->v0.c[32 * q + j] + a));
    }
    for (j = 0; j < 32; j++) {
      const int16_t a = (int16_t)nqmkmq((uint32_t)s->c1[j] * 1665u);
      s->v1.c[32 * q + j] = nqmkbr((int16_t)(s->v1.c[32 * q + j] + a));
    }
  }
  nqmkcan(&s->v0);
  nqmkcan(&s->v1);
  NQLKP(s->u0, k);
  NQLKP(s->u1, k);
  NQLKP(&s->v0, 1);
  NQLKP(&s->v1, 1);

  /* 8. c' == c, compared decompressed and in shares */
  NQLKST(8);
  s->all[0] = 0xffffffffu;
  s->all[1] = 0;
  cint(s->lo, s->wd, p->du);
  for (i = 0; i < k; i++) {
    nqmkbd(&s->c, ct + 32 * p->du * i, p->du);
    for (q = 0; q < 8; q++) {
      mcmp(s, s->u0[i].c + 32 * q, s->u1[i].c + 32 * q, s->c.c + 32 * q,
           g);
    }
  }
  cint(s->lo, s->wd, p->dv);
  nqmkbd(&s->c, ct + 32 * p->du * k, p->dv);
  for (q = 0; q < 8; q++) {
    mcmp(s, s->v0.c + 32 * q, s->v1.c + 32 * q, s->c.c + 32 * q, g);
  }
  sall(s->ok, s->all, g);
  /* a non-canonical ek never re-encrypts (public) */
  s->ok[0] &= (uint32_t)bad - 1u;
  s->ok[1] &= (uint32_t)bad - 1u;

  /* 9. K = ok ? K' : K-bar, in shares, then unmasked */
  NQLKST(9);
  s->msk[0] = nqmkop(0u - (s->ok[0] & 1u));
  s->msk[1] = nqmkop(0u - (s->ok[1] & 1u));
  for (i = 0; i < 8; i++) {
    uint32_t out;
    s->kp[0] = nqld32l(s->g0 + 4 * i);
    s->kp[1] = nqld32l(s->g1 + 4 * i);
    s->kq[0] = nqld32l(s->kb0 + 4 * i);
    s->kq[1] = nqld32l(s->kb1 + 4 * i);
    mxor(s->d, s->kp, s->kq);
    mand(s->x, s->msk, s->d, nqmr32(g));
    mxor(s->d, s->kq, s->x);
    out = s->d[0] ^ s->d[1]; /* the shared secret, the output */
    NQLK(out, NQLKOUT);
    nqst32l(ss + 4 * i, out);
  }
}

int nqmkdec(int k, const uint8_t *dk, size_t dklen, const uint8_t *ct,
            size_t ctlen, uint8_t *ss, size_t sslen) {
  nqmkprm p;
  int rc = NQOK;
  if (nqmkpar(k, &p) != NQOK || dk == NULL || ct == NULL || ss == NULL) {
    return NQEARG;
  }
  if (sslen < NQMKSS) {
    rc = NQEBUF;
  } else if (ctlen != p.ct || nqmkdkc(k, dk, dklen) != NQOK) {
    rc = NQEDEC;
  } else {
    NQWK(mdst, s);
    if (NQWKNO(s)) {
      rc = NQEMEM;
    } else {
      rc = nqmrini(&s->g);
      if (rc == NQOK) mdec(&p, dk, ct, ss, s, &s->g);
      NQWKEND(s);
    }
  }
  if (rc != NQOK) memset(ss, 0, sslen);
  return rc;
}
