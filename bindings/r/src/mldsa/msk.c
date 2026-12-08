/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* First-order masked ML-DSA signing (FIPS 204 ML-DSA.Sign_internal), two
 * shares.
 *
 * s1, s2, t0 and K are split into fresh arithmetic (mod q) or Boolean
 * shares as soon as they are unpacked. rho'' = H(K || rnd || mu) and y =
 * ExpandMask(rho'', kappa) come out of a masked SHAKE256 (Keccak-f with
 * chi through Trichina's AND) as Boolean shares, which are converted to
 * arithmetic shares mod q. The linear algebra (NTT, A y, c s1, c s2,
 * c t0) runs on each share alone. The non-linear steps (HighBits, the
 * norm checks, the hint) add the two shares inside the Boolean domain,
 * bitsliced 32 coefficients to a word (a ripple-carry adder over Boolean
 * shares, Goubin 2001; Bronchain and Cassiers, TCHES 2022), and compare
 * against public constants. Unmasked are only values the algorithm
 * publishes or a bit of control flow it already reveals: w1 = HighBits(w)
 * (hashed into c~, recomputed by every verifier), the three rejection
 * decisions as one bit each, HighBits(w - c s2 + c t0) (from which the
 * hint follows, also recomputed by the verifier), and z once accepted.
 *
 * The output is byte-identical to nqmdspl (the unmasked signer): the same
 * rho'', y and accept / reject decisions; the tests compare the two.
 *
 * The masks and the masked SHAKE256 are src/msk's: ChaCha12 keyed from
 * the operating system's CSPRNG, and its masked Keccak.
 * This is ISO C: an opaque copy through a volatile object stops the
 * compiler from recombining shares. Register-level scrubbing between the
 * share passes (assembly in the reference this follows) is outside ISO C
 * and not done here. */
#include <string.h>

#include "core/int.h"
#include "core/lk.h"
#include "hash/h.h"
#include "mldsa/md.h"
#include "mldsa/mldsa.h"
#include "msk/msk.h"

#define MQ NQMDQ
#define MB 25 /* width of the bitsliced arithmetic: 2q < 2^24 */
#define MX 26

/* Kept out of line where a caller's frame would otherwise collect the
 * locals of every gadget inlined into it (kernel stacks are small). */
#if defined(__GNUC__) || defined(__clang__)
#define NOINL __attribute__((__noinline__))
#else
#define NOINL
#endif

/* ---- randomness: the mask generator of src/msk (ChaCha12 keyed from
 * nqrand) ---- */

typedef nqmrg rng;

/* uniform on [0, q) up to q / 2^64 + 2^-32, by multiply-and-shift: no
 * loop, so the time never depends on the randomness */
static int32_t rq(rng *r) {
  uint64_t h = nqmr32(r), l = nqmr32(r);
  uint64_t lo = (l * (uint64_t)MQ) >> 32;
  uint64_t hi = h * (uint64_t)MQ + lo;
  return (int32_t)(hi >> 32);
}

/* ---- share primitives ---- */

/* an opaque copy: the compiler cannot see through it to recombine */
static uint32_t opq(uint32_t x) {
  volatile uint32_t v = x;
  NQLKO(x);
  return v;
}

/* v + q when v < 0, through a mask (no conditional) */
static int32_t caddm(int32_t v) {
  uint32_t m = opq(0u - ((uint32_t)v >> 31));
  return (int32_t)((uint32_t)v + ((uint32_t)MQ & m));
}

static int32_t canon(int32_t a) {
  return nqmdcq(nqmdrd(a));
}

/* z = x & y, Trichina; z may alias x or y */
static void and2(uint32_t z[2], const uint32_t x[2], const uint32_t y[2],
                 uint32_t r) {
  uint32_t x0 = x[0], x1 = x[1], y0 = y[0], y1 = y[1];
  uint32_t t = opq(r ^ (x0 & y0));
  t = opq(t ^ (x0 & y1));
  t = opq(t ^ (x1 & y0));
  t = opq(t ^ (x1 & y1));
  z[0] = r;
  z[1] = t;
}

static void xor2(uint32_t z[2], const uint32_t x[2], const uint32_t y[2]) {
  uint32_t a = x[0] ^ y[0], b;
  z[0] = opq(a);
  b = x[1] ^ y[1];
  z[1] = opq(b);
}

static void not2(uint32_t z[2], const uint32_t x[2]) {
  z[0] = opq(~x[0]);
  z[1] = x[1];
}

/* ---- bitsliced Boolean numbers: bit b of 32 lanes in w[b][share] ---- */

typedef struct {
  uint32_t w[MX][2];
} bs;

/* one share's 32 values, bitsliced */
static void bsl(uint32_t out[MX], const int32_t v[32], int bits) {
  uint32_t a[32];
  int b;
  for (b = 0; b < 32; b++) a[b] = (uint32_t)v[b];
  nqmbs(out, a, bits);
  for (b = bits; b < MX; b++) out[b] = 0;
  nqwipe(a, sizeof a);
}

/* the same for one public value in every lane: each word 0 or all ones */
static void bsl1(uint32_t out[MX], int32_t c, int bits) {
  int b;
  for (b = 0; b < MX; b++) {
    out[b] = b < bits ? 0u - (((uint32_t)c >> b) & 1u) : 0;
  }
}

/* fresh Boolean shares of one arithmetic share's values */
static void bsh(bs *o, const int32_t v[32], rng *r) {
  uint32_t w[MX];
  int b;
  bsl(w, v, MB);
  for (b = 0; b < MB; b++) {
    uint32_t m = nqmr32(r);
    o->w[b][0] = opq(w[b] ^ m);
    o->w[b][1] = m;
  }
  for (b = MB; b < MX; b++) o->w[b][0] = o->w[b][1] = 0;
  nqwipe(w, sizeof w);
}

static void bclr(bs *z, int bits) {
  int i;
  for (i = bits; i < MX; i++) z->w[i][0] = z->w[i][1] = 0;
}

/* z = x + y mod 2^bits; z must not alias x or y */
static void sadd(bs *z, const bs *x, const bs *y, int bits, rng *r) {
  uint32_t c[2] = {0, 0}, p[2], g[2], h[2];
  int i;
  for (i = 0; i < bits; i++) {
    xor2(p, x->w[i], y->w[i]);
    xor2(z->w[i], p, c);
    if (i + 1 < bits) {
      and2(g, x->w[i], y->w[i], nqmr32(r));
      and2(h, c, p, nqmr32(r));
      xor2(c, g, h);
    }
  }
  bclr(z, bits);
}

/* z = x + c mod 2^bits, c public per lane and bitsliced in cw; z must
 * not alias x */
static void saddw(bs *z, const bs *x, const uint32_t cw[MX], int bits,
                  rng *r) {
  uint32_t k[2] = {0, 0}, p[2], g[2], h[2];
  int i;
  for (i = 0; i < bits; i++) {
    p[0] = opq(x->w[i][0] ^ cw[i]);
    p[1] = opq(x->w[i][1]);
    xor2(z->w[i], p, k);
    if (i + 1 < bits) {
      NQLKKD(NQLKPB);
      g[0] = opq(x->w[i][0] & cw[i]);
      NQLKKD(NQLKPB);
      g[1] = opq(x->w[i][1] & cw[i]);
      and2(h, k, p, nqmr32(r));
      xor2(k, g, h);
    }
  }
  bclr(z, bits);
}

/* z = x + c mod 2^MB for one public c in every lane */
static void saddc(bs *z, const bs *x, int32_t c, rng *r) {
  uint32_t cw[MX];
  bsl1(cw, c, MB);
  saddw(z, x, cw, MB, r);
}

/* s = bit MB - 1 of x + c (c bitsliced in cw): saddw's carry chain
 * without the sum words below the top */
static void stop(uint32_t s[2], const bs *x, const uint32_t cw[MX],
                 rng *r) {
  uint32_t k[2] = {0, 0}, p[2], g[2], h[2];
  int i;
  for (i = 0; i < MB - 1; i++) {
    p[0] = opq(x->w[i][0] ^ cw[i]);
    p[1] = opq(x->w[i][1]);
    NQLKKD(NQLKPB);
    g[0] = opq(x->w[i][0] & cw[i]);
    NQLKKD(NQLKPB);
    g[1] = opq(x->w[i][1] & cw[i]);
    and2(h, k, p, nqmr32(r));
    xor2(k, g, h);
  }
  p[0] = opq(x->w[MB - 1][0] ^ cw[MB - 1]);
  p[1] = opq(x->w[MB - 1][1]);
  xor2(s, p, k);
}

/* s = [x < c] per lane (bit j), for x and public c below 2^(MB - 1):
 * the sign of x - c */
static void sless(uint32_t s[2], const bs *x, const int32_t c[32], rng *r) {
  int32_t neg[32];
  uint32_t cw[MX];
  int j;
  for (j = 0; j < 32; j++) neg[j] = (1 << MB) - c[j];
  bsl(cw, neg, MB);
  stop(s, x, cw, r);
}

static void sless1(uint32_t s[2], const bs *x, int32_t c, rng *r) {
  uint32_t cw[MX];
  bsl1(cw, (1 << MB) - c, MB);
  stop(s, x, cw, r);
}

/* T = a0 + a1 (in [0, 2q - 2]) as Boolean shares */
static void ssum(bs *t, const int32_t a0[32], const int32_t a1[32],
                 rng *r) {
  bs x, y;
  bsh(&x, a0, r);
  bsh(&y, a1, r);
  sadd(t, &x, &y, MB, r);
  nqwipe(&x, sizeof x);
  nqwipe(&y, sizeof y);
}

/* z = s ? x : y per lane */
static void ssel(bs *z, const uint32_t s[2], const bs *x, const bs *y,
                 rng *r) {
  uint32_t d[2], t[2];
  int b;
  for (b = 0; b < MB; b++) {
    xor2(d, x->w[b], y->w[b]);
    and2(t, s, d, nqmr32(r));
    xor2(z->w[b], y->w[b], t);
  }
  bclr(z, MB);
}

/* T mod q for T in [0, 2q); tm is the caller's scratch */
static void sredq(bs *o, const bs *t, bs *tm, rng *r) {
  uint32_t s[2];
  saddc(tm, t, (1 << MB) - MQ, r);
  sless1(s, t, MQ, r);
  ssel(o, s, t, tm, r);
  nqwipe(tm, sizeof *tm);
}

/* bit 0 of o: the AND of the 32 lanes of x */
static void sall(uint32_t o[2], const uint32_t x[2], rng *r) {
  uint32_t a[2], t[2];
  unsigned k;
  a[0] = x[0];
  a[1] = x[1];
  for (k = 16; k >= 1; k >>= 1) {
    t[0] = opq(a[0] >> k);
    t[1] = opq(a[1] >> k);
    and2(a, a, t, nqmr32(r));
  }
  o[0] = opq(a[0] & 1u);
  o[1] = opq(a[1] & 1u);
}

/* lane j: (x_j - lo) mod q < w, x shared as a0 + a1 in [0, q) */
static void sinint(uint32_t o[2], const int32_t a0[32], const int32_t a1[32],
                   int32_t lo, int32_t w, bs *t, rng *r) {
  int32_t s0[32];
  uint32_t a[2], b[2], c[2], nb[2], d[2];
  int j;
  /* t: the caller's scratch; lo and w are the same in every lane */
  for (j = 0; j < 32; j++) s0[j] = caddm(a0[j] - lo);
  ssum(t, s0, a1, r);
  sless1(a, t, w, r);      /* T < w */
  sless1(b, t, MQ, r);     /* T < q */
  sless1(c, t, MQ + w, r); /* T < q + w */
  not2(nb, b);
  and2(d, nb, c, nqmr32(r));
  xor2(o, a, d);
  nqwipe(s0, sizeof s0);
  nqwipe(t, sizeof *t);
}

typedef struct {
  int32_t rr[32], nr[32];
  uint32_t t[32];
  bs m, y, z, tm;
} b2ws;

/* Boolean shares of values below q to arithmetic shares mod q: a1 is
 * fresh, a0 = (v - a1) mod q is formed in the Boolean domain, and only
 * then recombined (it is uniform whatever v is) */
static void b2a(int32_t a0[32], int32_t a1[32], const bs *v, b2ws *x,
                rng *r) {
  int32_t *rr = x->rr, *nr = x->nr; /* x: the caller's scratch */
  bs *m = &x->m, *y = &x->y, *z = &x->z;
  int j, b;
  for (j = 0; j < 32; j++) {
    rr[j] = rq(r);
    nr[j] = MQ - rr[j];
  }
  bsh(m, nr, r);
  sadd(y, v, m, MB, r);
  sredq(z, y, &x->tm, r);
  for (b = 0; b < MB; b++) x->t[b] = z->w[b][0] ^ z->w[b][1];
  nqmub(x->t, x->t, MB);
  for (j = 0; j < 32; j++) a0[j] = (int32_t)x->t[j];
  for (j = 0; j < 32; j++) a1[j] = rr[j];
  nqwipe(x, sizeof *x);
}

/* ---- ML-DSA gadgets ---- */

/* b' of 32 lanes of a = a0 + a1 mod q: a + gamma2 - 1, less q - 1 when
 * that reaches q - 1, so HighBits(a) = floor(b' / (2 gamma2)) for every
 * a, the interval Decompose folds to 0 included */
static void bprime(bs *bp, const int32_t *a0, const int32_t *a1,
                   int32_t g2, bs x[4], rng *r) {
  uint32_t s[2];
  /* x: the caller's scratch, T, T mod q, b and b - (q - 1) */
  ssum(&x[0], a0, a1, r);
  sredq(&x[1], &x[0], &x[2], r);
  saddc(&x[2], &x[1], g2 - 1, r);
  saddc(&x[3], &x[2], (1 << MB) - (MQ - 1), r);
  sless1(s, &x[2], MQ - 1, r);
  ssel(bp, s, &x[2], &x[3], r);
  nqwipe(x, 4 * sizeof *x);
}

/* HighBits per lane, by a binary search whose comparisons each reveal
 * one bit of the (public) result and nothing else */
static void revhb(int32_t *w1, const bs *bp, int32_t g2, rng *r) {
  const int32_t high = (MQ - 1) / (2 * g2);
  int32_t p, thr[32];
  int j;
  for (j = 0; j < 32; j++) w1[j] = 0;
  for (p = 32; p >= 1; p >>= 1) {
    uint32_t s[2], ge;
    for (j = 0; j < 32; j++) {
      int32_t c = w1[j] + p;
      thr[j] = c <= high - 1 ? 2 * c * g2 : (1 << (MB - 1)) - 1;
    }
    sless(s, bp, thr, r);
    ge = ~(s[0] ^ s[1]); /* bits of w1 */
    NQMDPUB(&ge, sizeof ge);
    for (j = 0; j < 32; j++) w1[j] += (int32_t)((ge >> j) & 1u) * p;
  }
}

/* lane j set when LowBits(v) lies inside +-(gamma2 - beta - 1), given
 * HighBits(v) = w1 (the r0 check); fails when HighBits(v) differs */
NOINL static void lowok(uint32_t o[2], const bs *bp, const int32_t *w1,
                  int32_t g2, int32_t beta, int32_t lh[2][32], rng *r) {
  int32_t *lo = lh[0], *hi = lh[1]; /* the caller's scratch */
  uint32_t a[2], b[2], na[2];
  int j;
  for (j = 0; j < 32; j++) {
    int32_t base = 2 * g2 * w1[j];
    lo[j] = base + (w1[j] == 0 ? beta + 1 : beta);
    hi[j] = base + 2 * g2 - beta - 1;
  }
  sless(a, bp, lo, r);
  sless(b, bp, hi, r);
  not2(na, a);
  and2(o, na, b, nqmr32(r));
}

/* shares of an all-lanes AND over many words; okrev gives the one bit */
typedef struct {
  uint32_t a[2];
} allok;

static void okini(allok *k) {
  k->a[0] = 0xffffffffu;
  k->a[1] = 0;
}

static void okadd(allok *k, const uint32_t o[2], rng *r) {
  and2(k->a, k->a, o, nqmr32(r));
}

static int okrev(const allok *k, rng *r) {
  uint32_t b[2];
  int ok;
  sall(b, k->a, r);
  ok = (int)((b[0] ^ b[1]) & 1u);
  NQMDPUB(&ok, sizeof ok); /* the accept / reject decision */
  return ok;
}

/* ||a||_inf < bnd (centred) over n polynomials held as shares in [0, q) */
static int normok(const nqmdpl *a0, const nqmdpl *a1, unsigned n,
                  int32_t bnd, bs *t, rng *r) {
  allok k;
  unsigned i, g;
  okini(&k);
  for (i = 0; i < n; i++) {
    for (g = 0; g < NQMDN; g += 32) {
      uint32_t o[2];
      sinint(o, a0[i].c + g, a1[i].c + g, MQ - bnd + 1, 2 * bnd - 1, t, r);
      okadd(&k, o, r);
    }
  }
  return okrev(&k, r);
}

/* ---- the masked signer ---- */

/* y for one polynomial: SHAKE256(rho'' || nonce) through the masked
 * sponge, unpacked bit by bit on each share (linear over GF(2)),
 * converted to arithmetic shares and mapped to gamma1 - value */
typedef struct {
  uint8_t in0[66], in1[66], b0[640], b1[640];
  int32_t c0[32], c1[32];
  uint32_t t[MX];
  bs v;
  b2ws x;
} mgws;

NOINL static void mg1(const nqmdp *p, int32_t *a0, int32_t *a1,
                const uint8_t rp0[64], const uint8_t rp1[64],
                uint16_t nonce, mgws *m, rng *r) {
  uint8_t *in0 = m->in0, *in1 = m->in1, *b0 = m->b0, *b1 = m->b1;
  int32_t *c0 = m->c0, *c1 = m->c1;
  bs *v = &m->v;
  unsigned g, s, b, j;
  memcpy(in0, rp0, 64);
  memcpy(in1, rp1, 64);
  in0[64] = (uint8_t)nonce;
  in0[65] = (uint8_t)(nonce >> 8);
  in1[64] = in1[65] = 0;
  nqmshk(b0, b1, 32 * (size_t)p->zb, in0, in1, sizeof m->in0, r);
  for (g = 0; g < 8; g++) {
    for (s = 0; s < 2; s++) {
      const uint8_t *buf = s ? b1 : b0;
      for (j = 0; j < 32; j++) {
        /* the zb-bit field of coefficient 32 g + j, bits in order */
        size_t pos = (size_t)(32 * g + j) * p->zb;
        unsigned sh = (unsigned)(pos & 7u), nb = (sh + p->zb + 7) / 8, k;
        uint32_t x = 0;
        for (k = 0; k < nb; k++) x |= (uint32_t)buf[(pos >> 3) + k] << (8 * k);
        c0[j] = (int32_t)((x >> sh) & ((1u << p->zb) - 1u));
      }
      bsl(m->t, c0, (int)p->zb);
      for (b = 0; b < MX; b++) v->w[b][s] = m->t[b];
    }
    b2a(c0, c1, v, &m->x, r);
    for (j = 0; j < 32; j++) a0[32 * g + j] = caddm(p->g1 - c0[j]);
    for (j = 0; j < 32; j++) a1[32 * g + j] = caddm(-c1[j]);
  }
  nqwipe(m, sizeof *m);
}

/* TVLA build: every coefficient of n share polynomials to the hook */
#ifdef NQTVLA
static void lkp(const nqmdpl *a, unsigned n) {
  unsigned i, j;
  for (i = 0; i < n; i++) {
    for (j = 0; j < NQMDN; j++) NQLK((uint32_t)a[i].c[j], NQLKSH);
  }
}
#define NQLKP(a, n) lkp((a), (n))
#else
#define NQLKP(a, n) ((void)0)
#endif

/* fresh arithmetic shares of n polynomials, in place: v[1] holds the
 * values on entry */
static void split(nqmdpl *v0, nqmdpl *v1, unsigned n, rng *r) {
  unsigned i, j;
  for (i = 0; i < n; i++) {
    for (j = 0; j < NQMDN; j++) v0[i].c[j] = rq(r);
    for (j = 0; j < NQMDN; j++) {
      NQLK((uint32_t)canon(v1[i].c[j]), NQLKUN); /* the stored key */
      v1[i].c[j] = caddm(canon(v1[i].c[j]) - v0[i].c[j]);
    }
  }
  NQLKP(v0, n);
  NQLKP(v1, n);
}

typedef struct {
  nqmdpl s1[2][NQMDL], s2[2][NQMDK], t0[2][NQMDK];
  nqmdpl y[2][NQMDL], z[2][NQMDL], w[2][NQMDK], u[2][NQMDK];
  nqmdpl w1[NQMDK], cp;
  nqmdpl tp; /* scratch: an entry of A, a product in lin */
  bs bp, bx[4];
  int32_t lh[2][32];
  mgws mg;
  uint8_t hb[NQMDK * NQMDN], wb[NQMDK * 192];
  uint8_t rho[32], key[32], k0[32], k1[32], in0[128], in1[128];
  uint8_t rp0[64], rp1[64];
  nqkctx c;
  rng r;
} smws;

/* every polynomial of a vector through one share's linear step:
 * d = intt(c * a) (+ e unless NULL, - when neg), canonical */
static void lin(nqmdpl *d, const nqmdpl *cp, const nqmdpl *a,
                const nqmdpl *e, int neg, unsigned n, nqmdpl *t) {
  unsigned i, j;
  for (i = 0; i < n; i++) {
    nqmdpw(t->c, cp->c, a[i].c);
    nqmdint(t->c);
    for (j = 0; j < NQMDN; j++) {
      int32_t x = t->c[j];
      if (e != NULL) x = neg ? e[i].c[j] - x : e[i].c[j] + x;
      d[i].c[j] = canon(x);
    }
  }
  nqwipe(t, sizeof *t);
}

static int smk(const nqmdp *p, const uint8_t *sk, const uint8_t mu[64],
               const uint8_t rnd[32], uint8_t *sig, smws *W) {
  unsigned i, j, g, s, att;
  size_t w1len = (size_t)p->k * 32 * p->w1b;
  rng *r = &W->r;
  if (nqmrini(r) != NQOK) return NQERNG;
  NQLKAT(0);
  NQLKST(1);
  if (nqmdsku(p, sk, W->rho, W->key, W->s1[1], W->s2[1], W->t0[1])) {
    return NQEDEC;
  }
  split(W->s1[0], W->s1[1], p->l, r);
  split(W->s2[0], W->s2[1], p->k, r);
  split(W->t0[0], W->t0[1], p->k, r);
  for (i = 0; i < 32; i++) W->k0[i] = (uint8_t)nqmr32(r);
  for (i = 0; i < 32; i++) {
    NQLK(W->key[i], NQLKUN);
    W->k1[i] = (uint8_t)(W->key[i] ^ W->k0[i]);
  }
  nqwipe(W->key, sizeof W->key);
  /* rho'' = H(K || rnd || mu), K masked; rnd and mu ride on share 0 */
  memcpy(W->in0, W->k0, 32);
  memcpy(W->in0 + 32, rnd, 32);
  memcpy(W->in0 + 64, mu, 64);
  memcpy(W->in1, W->k1, 32);
  memset(W->in1 + 32, 0, 96);
  NQLKST(2);
  nqmshk(W->rp0, W->rp1, 64, W->in0, W->in1, 128, r);
  for (s = 0; s < 2; s++) {
    for (i = 0; i < p->l; i++) nqmdntt(W->s1[s][i].c);
    for (i = 0; i < p->k; i++) {
      nqmdntt(W->s2[s][i].c);
      nqmdntt(W->t0[s][i].c);
    }
  }
  for (att = 0; att < NQMDTRIES; att++) {
    allok ok;
    unsigned n = 0;
    NQLKAT(att);
    NQLKST(3);
    for (i = 0; i < p->l; i++) {
      mg1(p, W->y[0][i].c, W->y[1][i].c, W->rp0, W->rp1,
          (uint16_t)(att * p->l + i), &W->mg, r);
    }
    NQLKP(W->y[0], p->l);
    NQLKP(W->y[1], p->l);
    /* w = A y */
    NQLKST(4);
    for (s = 0; s < 2; s++) {
      for (i = 0; i < p->l; i++) {
        W->z[s][i] = W->y[s][i];
        nqmdntt(W->z[s][i].c);
      }
    }
    nqmdmat(p, W->rho, W->w[0], W->z[0], W->w[1], W->z[1], &W->tp);
    for (s = 0; s < 2; s++) {
      for (i = 0; i < p->k; i++) {
        nqmdred(W->w[s][i].c);
        nqmdint(W->w[s][i].c);
        for (j = 0; j < NQMDN; j++) W->w[s][i].c[j] = canon(W->w[s][i].c[j]);
      }
    }
    NQLKP(W->w[0], p->k);
    NQLKP(W->w[1], p->k);
    /* w1 = HighBits(w), revealed */
    NQLKST(5);
    for (i = 0; i < p->k; i++) {
      for (g = 0; g < NQMDN; g += 32) {
        bprime(&W->bp, W->w[0][i].c + g, W->w[1][i].c + g, p->g2, W->bx, r);
        revhb(W->w1[i].c + g, &W->bp, p->g2, r);
      }
      nqmdw1p(p, W->wb + i * 32 * p->w1b, W->w1[i].c);
    }
    nqshkini(&W->c, 256);
    nqkabs(&W->c, mu, NQMDMU);
    nqkabs(&W->c, W->wb, w1len);
    nqksqz(&W->c, sig, p->ctl);
    NQMDPUB(sig, p->ctl); /* c~ is the signature's first field */
    nqmdchal(p, W->cp.c, sig);
    nqmdntt(W->cp.c);
    /* z = y + c s1 */
    NQLKST(6);
    for (s = 0; s < 2; s++) {
      lin(W->z[s], &W->cp, W->s1[s], W->y[s], 0, p->l, &W->tp);
    }
    NQLKP(W->z[0], p->l);
    NQLKP(W->z[1], p->l);
    if (!normok(W->z[0], W->z[1], p->l, p->g1 - p->beta, W->bx, r)) continue;
    /* v = w - c s2 (in w), and the r0 check on its low bits */
    NQLKST(7);
    for (s = 0; s < 2; s++) {
      lin(W->w[s], &W->cp, W->s2[s], W->w[s], 1, p->k, &W->tp);
    }
    NQLKP(W->w[0], p->k);
    NQLKP(W->w[1], p->k);
    okini(&ok);
    for (i = 0; i < p->k; i++) {
      for (g = 0; g < NQMDN; g += 32) {
        uint32_t o[2];
        bprime(&W->bp, W->w[0][i].c + g, W->w[1][i].c + g, p->g2, W->bx, r);
        lowok(o, &W->bp, W->w1[i].c + g, p->g2, p->beta, W->lh, r);
        okadd(&ok, o, r);
      }
    }
    if (!okrev(&ok, r)) continue;
    /* c t0 */
    NQLKST(8);
    for (s = 0; s < 2; s++) {
      lin(W->u[s], &W->cp, W->t0[s], NULL, 0, p->k, &W->tp);
    }
    NQLKP(W->u[0], p->k);
    NQLKP(W->u[1], p->k);
    if (!normok(W->u[0], W->u[1], p->k, p->g2, W->bx, r)) continue;
    /* the hint: HighBits(w - c s2 + c t0) against w1 */
    NQLKST(9);
    for (s = 0; s < 2; s++) {
      for (i = 0; i < p->k; i++) {
        for (j = 0; j < NQMDN; j++) {
          W->u[s][i].c[j] = canon(W->w[s][i].c[j] + W->u[s][i].c[j]);
        }
      }
    }
    for (i = 0; i < p->k; i++) {
      for (g = 0; g < NQMDN; g += 32) {
        int32_t hu[32];
        bprime(&W->bp, W->u[0][i].c + g, W->u[1][i].c + g, p->g2, W->bx, r);
        revhb(hu, &W->bp, p->g2, r);
        for (j = 0; j < 32; j++) {
          uint8_t b = (uint8_t)(hu[j] != W->w1[i].c[g + j]);
          W->hb[i * NQMDN + g + j] = b;
          n += (unsigned)b;
        }
      }
    }
    if (n > p->omega) continue;
    /* accepted: z is part of the signature */
    NQLKST(10);
    for (i = 0; i < p->l; i++) {
      for (j = 0; j < NQMDN; j++) {
        int32_t zz = caddm(W->z[0][i].c[j] + W->z[1][i].c[j] - MQ);
        zz -= MQ & (((MQ - 1) / 2 - zz) >> 31);
        W->y[0][i].c[j] = zz;
        NQLK((uint32_t)zz, NQLKOUT);
      }
      NQMDPUB(W->y[0][i].c, sizeof W->y[0][i].c);
      nqmdzp(p, sig + p->ctl + (size_t)i * 32 * p->zb, W->y[0][i].c);
    }
    nqmdhpk(p, sig + p->ctl + (size_t)p->l * 32 * p->zb, W->hb);
    return NQOK;
  }
  return NQEDEC;
}

int nqmdsmk(const nqmdp *p, const uint8_t *sk, const uint8_t mu[64],
            const uint8_t rnd[32], uint8_t *sig) {
  NQWK(smws, W);
  int rc;
  if (NQWKNO(W)) return NQEMEM;
  rc = smk(p, sk, mu, rnd, sig, W);
  NQWKEND(W);
  return rc;
}
