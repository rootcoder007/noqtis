/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Ed25519 (RFC 8032) in portable C11: the field is xdh/f25519.h, shared
 * with X25519 (five 51-bit limbs where the compiler has a 128-bit
 * integer, ten of 25.5 bits elsewhere), points in extended coordinates
 * (X, Y, Z, T) with the formulas of Hisil, Wong, Carter and Dawson.
 *
 * A secret multiple of the base point B goes through a fixed-base comb:
 * the scalar in 64 signed digits of radix 16, each picking one of eight
 * precomputed multiples (src/ed/edtb.h, from dev/edtb.py) by reading all
 * eight under a mask, then 64 mixed additions and four doublings. Time
 * and memory addresses depend on neither the scalar nor its digits.
 * Verification, on public values only, multiplies in variable time:
 * [S]B + [k](-A) through width-5 sliding windows over both scalars at
 * once, with the odd multiples of B precomputed and those of A made on
 * the fly. Scalars mod L follow the public-domain TweetNaCl, written
 * here without shifting negative values (floor division by a power of
 * two instead): int64_t is two's complement by definition, so & on it
 * is exact. */
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "core/lk.h"
#include "ed/ed.h"
#include "ed/edtb.h"
#include "hash/h.h"
#include "xdh/f25519.h"

/* Constant-time checking (tests/tedct.c, built with -DNQCTGRIND): what the
 * check after signing works on is public once the signature is out (the
 * public key, R, S and k = H(R || A || M)), so it is marked defined and
 * the verification's public branches are not reported. A no-op otherwise. */
#ifdef NQCTGRIND
#include <valgrind/memcheck.h>
#define NQEDDECL(p, n) ((void)VALGRIND_MAKE_MEM_DEFINED((p), (n)))
#else
#define NQEDDECL(p, n) ((void)0)
#endif

/* d = -121665/121666, 2d and sqrt(-1), as little-endian words */
static const uint64_t cd[4] = {0x75eb4dca135978a3u, 0x00700a4d4141d8abu,
                               0x8cc740797779e898u, 0x52036cee2b6ffe73u};
static const uint64_t cd2[4] = {0xebd69b9426b2f159u, 0x00e0149a8283b156u,
                                0x198e80f2eef3d130u, 0x2406d9dc56dffce7u};
static const uint64_t ci[4] = {0xc4ee1b274a0ea0b0u, 0x2f431806ad2fe478u,
                               0x2b4d00993dfbd7a7u, 0x2b8324804fc1df0bu};
/* the group order L = 2^252 + 27742317777372353535851937790883648493 */
static const int64_t cl[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12,
                               0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
                               0xde, 0x14, 0,    0,    0,    0,    0,
                               0,    0,    0,    0,    0,    0,    0,
                               0,    0,    0,    0x10};

/* floor(v / 2^k), exact for negative v */
static int64_t fl(int64_t v, unsigned k) {
  int64_t m = ((int64_t)1 << k) - 1;
  return (v - (v & m)) / ((int64_t)1 << k);
}

/* 1 when f is 0 mod p; f's low bit; the time is the same for every f */
static int fisz(const fe f) {
  uint8_t d[32];
  unsigned acc = 0;
  int i;
  fst(d, f);
  for (i = 0; i < 32; i++) acc |= d[i];
  return acc == 0;
}

static int fpar(const fe f) {
  uint8_t d[32];
  fst(d, f);
  return d[0] & 1;
}

/* 1 when f = g mod p */
static int feq(const fe f, const fe g) {
  fe t;
  fsub(t, f, g);
  return fisz(t);
}

/* ---- points ---- */

typedef fe ge[4]; /* X, Y, Z, T: x = X/Z, y = Y/Z, x y = T/Z */

/* a point ready to be added: Y + X, Y - X, Z, 2d T (Z = 1 for the
 * table entries) */
typedef struct {
  fe yp, ym, z, t2;
} gc;

static void g0(ge p) {
  f0(p[0]);
  f1(p[1]);
  f1(p[2]);
  f0(p[3]);
}

/* r = p + q, or p - q when neg (public); q's Z is taken as 1 when aff.
 * r may be p. The temporaries here and in gdbl and gsel are not wiped
 * (each call would cost a third of the time): the callers that work on
 * secrets wipe their own and leave the rest to the next call's frame. */
static void gadc(ge r, ge p, const gc *q, int aff, int neg) {
  fe a, b, c, d;
  fsub(a, p[1], p[0]);
  fmul(a, a, neg ? q->yp : q->ym);
  fadd(b, p[1], p[0]);
  fmul(b, b, neg ? q->ym : q->yp);
  fmul(c, p[3], q->t2);
  if (aff) {
    fadd(d, p[2], p[2]);
  } else {
    fmul(d, p[2], q->z);
    fadd(d, d, d);
  }
  fsub(r[3], b, a);           /* E */
  fadd(b, b, a);              /* H */
  if (neg) {
    fadd(a, d, c);            /* F */
    fsub(c, d, c);            /* G */
  } else {
    fsub(a, d, c);
    fadd(c, d, c);
  }
  fmul(r[0], r[3], a);
  fmul(r[1], c, b);
  fmul(r[2], a, c);
  fmul(r[3], r[3], b);
}

/* r = 2p; p's T is not read, and r's is made only when t is 1 (public):
 * a doubling followed by another needs none. r may be p. */
static void gdbl(ge r, ge p, int t) {
  fe a, b, c, d;
  fsq(a, p[0]);               /* XX */
  fsq(b, p[1]);               /* YY */
  fsq(c, p[2]);
  fadd(c, c, c);              /* 2 ZZ */
  fadd(d, p[0], p[1]);
  fsq(d, d);                  /* (X + Y)^2 */
  fadd(r[1], b, a);           /* YY + XX */
  fsub(b, b, a);              /* YY - XX */
  fsub(a, d, r[1]);           /* X' */
  fsub(c, c, b);              /* T' */
  fmul(r[0], a, c);
  if (t) fmul(r[3], a, r[1]);
  fmul(r[1], r[1], b);
  fmul(r[2], b, c);
}

/* p for gadc */
static void gcache(gc *q, ge p) {
  fe t;
  fadd(q->yp, p[1], p[0]);
  fsub(q->ym, p[1], p[0]);
  fcp(q->z, p[2]);
  flw(t, cd2);
  fmul(q->t2, p[3], t);
}

/* p = p + q, both extended */
static void gadd(ge p, ge q) {
  gc c;
  gcache(&c, q);
  gadc(p, p, &c, 0, 0);
  nqwipe(&c, sizeof c);
}

static void gpack(uint8_t r[32], ge p) {
  fe zi, x, y;
  finv(zi, p[2]);
  fmul(x, p[0], zi);
  fmul(y, p[1], zi);
  fst(r, y);
  r[31] = (uint8_t)(r[31] ^ (fpar(x) << 7));
  nqwipe(zi, sizeof zi);
  nqwipe(x, sizeof x);
  nqwipe(y, sizeof y);
}

/* TVLA build: every limb of a point's coordinates to the hook */
#ifdef NQTVLA
static void lkg(ge p) {
  int i, j;
  for (i = 0; i < 4; i++) {
    for (j = 0; j < NL; j++) NQLK((uint64_t)p[i][j], NQLKSH);
  }
}
#define NQLKG(p) lkg(p)
#else
#define NQLKG(p) ((void)0)
#endif

/* ---- fixed base, constant time ---- */

/* s (s[31] < 128) as 64 digits in [-8, 8], s = sum e[i] 16^i */
static void rec16(int8_t e[64], const uint8_t s[32]) {
  int i, c = 0, v;
  for (i = 0; i < 32; i++) {
    e[2 * i] = (int8_t)(s[i] & 15);
    e[2 * i + 1] = (int8_t)(s[i] >> 4);
  }
  for (i = 0; i < 63; i++) {
    v = e[i] + c;
    c = (v + 8) >> 4; /* v + 8 is not negative */
    e[i] = (int8_t)(v - c * 16);
  }
  e[63] = (int8_t)(e[63] + c);
}

/* q = b 16^(2 i) B (b in [-8, 8]) from row i of the table: all eight
 * entries read, the one wanted kept under a mask, negated under a mask */
static void gsel(gc *q, int i, int b) {
  const uint32_t neg = (uint32_t)b >> 31;
  const uint32_t ub = (uint32_t)b;
  const uint32_t ab = ub ^ ((0u - neg) & (ub ^ (0u - ub))); /* |b| */
  uint64_t w[12] = {1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0};
  fe t;
  int j, k;
  for (j = 0; j < 8; j++) {
    /* the barrier on the bit itself, or the compiler branches on it */
    const uint32_t eq = nqctbar(1u & ~nqctmask(ab ^ (uint32_t)(j + 1)));
    const uint64_t m = (uint64_t)0 - (uint64_t)eq;
    for (k = 0; k < 12; k++) w[k] ^= m & (w[k] ^ edtb[i][j][k]);
  }
  flw(q->yp, w);
  flw(q->ym, w + 4);
  flw(q->t2, w + 8);
  fcsw(q->yp, q->ym, neg);
  fneg(t, q->t2);
  fcmv(q->t2, t, neg);
}

/* p = [s]B (s[31] < 128), from the identity in the projective
 * coordinates (0 : l : l : 0): with l random, no intermediate is a fixed
 * function of s. ref10's order: the odd digits, four doublings, the even
 * digits. */
static void gcomb(ge p, const uint8_t s[32], const fe l) {
  int8_t e[64];
  gc q;
  int i;
  rec16(e, s);
  f0(p[0]);
  fcp(p[1], l);
  fcp(p[2], l);
  f0(p[3]);
  for (i = 1; i < 64; i += 2) {
    gsel(&q, i / 2, e[i]);
    gadc(p, p, &q, 1, 0);
    NQLKG(p);
  }
  for (i = 0; i < 4; i++) gdbl(p, p, i == 3);
  for (i = 0; i < 64; i += 2) {
    gsel(&q, i / 2, e[i]);
    gadc(p, p, &q, 1, 0);
    NQLKG(p);
  }
  nqwipe(e, sizeof e);
  nqwipe(&q, sizeof q);
}

/* the Montgomery u = (1 + y) / (1 - y) of [k]B, for nqx25519b; k is
 * clamped as X25519 does */
void nqedbu(uint8_t u[32], const uint8_t k[32]) {
  uint8_t e[32];
  ge p;
  fe a, b;
  memcpy(e, k, 32);
  e[0] &= 248;
  e[31] &= 127;
  e[31] |= 64;
  f1(a);
  gcomb(p, e, a);
  fadd(a, p[2], p[1]);
  fsub(b, p[2], p[1]);
  finv(b, b);
  fmul(a, a, b);
  fst(u, a);
  nqwipe(e, sizeof e);
  nqwipe(p, sizeof p);
  nqwipe(a, sizeof a);
  nqwipe(b, sizeof b);
}

/* ---- variable time, for public scalars and points ---- */

/* r[0 .. 255]: the width-5 signed sliding-window digits of a (each 0 or
 * odd, |r[i]| <= 15), a = sum r[i] 2^i; ref10's slide */
static void slide(int8_t r[256], const uint8_t a[32]) {
  int i, b, k;
  for (i = 0; i < 256; i++) r[i] = (int8_t)(1 & (a[i >> 3] >> (i & 7)));
  for (i = 0; i < 256; i++) {
    if (r[i] == 0) continue;
    for (b = 1; b <= 6 && i + b < 256; b++) {
      if (r[i + b] == 0) continue;
      if (r[i] + (r[i + b] << b) <= 15) {
        r[i] = (int8_t)(r[i] + (r[i + b] << b));
        r[i + b] = 0;
      } else if (r[i] - (r[i + b] << b) >= -15) {
        r[i] = (int8_t)(r[i] - (r[i + b] << b));
        for (k = i + b; k < 256; k++) {
          if (r[k] == 0) {
            r[k] = 1;
            break;
          }
          r[k] = 0;
        }
      } else {
        break;
      }
    }
  }
}

/* the scratch of vmul */
typedef struct {
  gc ai[8], bi[8];
  int8_t sa[256], sb[256];
} vw;

/* p = [a]A + [b]B in variable time (b NULL: [a]A alone) */
static void vmul(ge p, vw *v, ge a, const uint8_t ka[32],
                 const uint8_t *kb) {
  ge t;
  int i, j;
  slide(v->sa, ka);
  memset(v->sb, 0, sizeof v->sb);
  if (kb != NULL) slide(v->sb, kb);
  gcache(&v->ai[0], a);
  gdbl(t, a, 1);
  gcache(&v->bi[0], t); /* 2A, until the odd multiples of B come */
  memcpy(p, a, sizeof(ge));
  for (j = 1; j < 8; j++) {
    gadc(p, p, &v->bi[0], 0, 0);
    gcache(&v->ai[j], p);
  }
  for (j = 0; j < 8; j++) {
    flw(v->bi[j].yp, edodd[j]);
    flw(v->bi[j].ym, edodd[j] + 4);
    flw(v->bi[j].t2, edodd[j] + 8);
  }
  for (i = 255; i >= 0 && v->sa[i] == 0 && v->sb[i] == 0; i--) {
  }
  g0(p);
  for (; i >= 0; i--) {
    gdbl(p, p, v->sa[i] != 0 || v->sb[i] != 0);
    if (v->sa[i] > 0) gadc(p, p, &v->ai[v->sa[i] / 2], 0, 0);
    if (v->sa[i] < 0) gadc(p, p, &v->ai[-v->sa[i] / 2], 0, 1);
    if (v->sb[i] > 0) gadc(p, p, &v->bi[v->sb[i] / 2], 1, 0);
    if (v->sb[i] < 0) gadc(p, p, &v->bi[-v->sb[i] / 2], 1, 1);
  }
}

/* In the kernel build these keep their own frames: red's and scma's
 * 512-byte sums and hdom's SHA-512 state, inlined together into
 * nqedsignz, exceed the 1 KiB a kernel frame may hold (1088 bytes with
 * clang -O2 on aarch64) */
#if defined(NQKERN) && (defined(__GNUC__) || defined(__clang__))
#define EDNOINL __attribute__((__noinline__))
#elif defined(NQKERN) && defined(_MSC_VER)
#define EDNOINL __declspec(noinline)
#else
#define EDNOINL
#endif

/* r = x mod L, x as 64 signed limbs of 8 bits */
static void modl(uint8_t r[32], int64_t x[64]) {
  int64_t c;
  int i, j;
  for (i = 63; i >= 32; i--) {
    c = 0;
    for (j = i - 32; j < i - 12; j++) {
      x[j] += c - 16 * x[i] * cl[j - (i - 32)];
      c = fl(x[j] + 128, 8);
      x[j] -= c * 256;
    }
    x[j] += c;
    x[i] = 0;
  }
  c = 0;
  for (j = 0; j < 32; j++) {
    x[j] += c - fl(x[31], 4) * cl[j];
    c = fl(x[j], 8);
    x[j] &= 255;
  }
  for (j = 0; j < 32; j++) x[j] -= c * cl[j];
  for (i = 0; i < 32; i++) {
    x[i + 1] += fl(x[i], 8);
    r[i] = (uint8_t)(x[i] & 255);
  }
}

/* r (64 bytes) = r mod L, in its first 32 bytes */
EDNOINL static void red(uint8_t r[64]) {
  int64_t x[64];
  int i;
  for (i = 0; i < 64; i++) x[i] = r[i];
  memset(r, 0, 64);
  modl(r, x);
  nqwipe(x, sizeof x);
}


/* ---- first-order masking of the secret scalar ---- */

/* a nonzero field element from the random source (1 in the TVLA
 * control, where every mask is zero) */
static int rfe(fe o) {
  uint8_t b[32];
  int rc;
  do {
    rc = nqrand(b, sizeof b);
    b[31] &= 127;
    fld(o, b);
  } while (rc == NQOK && fisz(o));
  if (NQLKZM(1) == 0) f1(o);
  nqwipe(b, sizeof b);
  return rc;
}

/* p = [s]B (s below L) through the comb, from the identity in random
 * projective coordinates */
static int gbasem(ge p, const uint8_t s[32]) {
  fe l;
  int rc = rfe(l);
  gcomb(p, s, l);
  nqwipe(l, sizeof l);
  return rc;
}

/* x (64 limbs, each in [0, 255]) from the signed limbs of a value that
 * is not negative */
static void norm(int64_t x[64]) {
  int i;
  for (i = 0; i < 63; i++) {
    const int64_t c = fl(x[i], 8);
    x[i] -= c * 256;
    x[i + 1] += c;
  }
}

/* s = a - b mod L, for a and b below L */
static void scsub(uint8_t s[32], const uint8_t a[32], const uint8_t b[32]) {
  int64_t x[64];
  int i;
  for (i = 0; i < 64; i++) x[i] = 0;
  for (i = 0; i < 32; i++) x[i] = (int64_t)a[i] - b[i] + cl[i];
  norm(x);
  modl(s, x);
  nqwipe(x, sizeof x);
}

/* s = r + k a mod L (r may be NULL for 0) */
EDNOINL static void scma(uint8_t s[32], const uint8_t *r,
                         const uint8_t k[32], const uint8_t a[32]) {
  int64_t x[64];
  int i, j;
  for (i = 0; i < 64; i++) x[i] = 0;
  if (r != NULL) {
    for (i = 0; i < 32; i++) x[i] = r[i];
  }
  for (i = 0; i < 32; i++) {
    for (j = 0; j < 32; j++) x[i + j] += (int64_t)k[i] * (int64_t)a[j];
  }
  modl(s, x);
  nqwipe(x, sizeof x);
}

/* the clamped scalar a of sk (mod L) as two shares, a = a0 + a1 mod L,
 * a0 uniform and fresh on every call; and h, the 64-byte hash of sk,
 * whose second half is the nonce prefix */
static int split(const uint8_t sk[NQEDSK], uint8_t h[64], uint8_t a0[32],
                 uint8_t a1[32]) {
  uint8_t t[64], u[64];
  int rc, i;
  NQLKST(1);
  nqs512(sk, NQEDSK, h);
  h[0] &= 248;
  h[31] &= 127;
  h[31] |= 64;
  memcpy(t, h, 32);
  memset(t + 32, 0, 32);
  red(t); /* a mod L */
  rc = nqrand(u, sizeof u);
  for (i = 0; i < 64; i++) u[i] = (uint8_t)NQLKZM(u[i]);
  red(u);
  memcpy(a0, u, 32);
  scsub(a1, t, a0);
  for (i = 0; i < 32; i++) NQLK(t[i], NQLKUN);
  NQLKST(2);
  for (i = 0; i < 32; i++) NQLK(a0[i], NQLKSH);
  for (i = 0; i < 32; i++) NQLK(a1[i], NQLKSH);
  nqwipe(t, sizeof t);
  nqwipe(u, sizeof u);
  return rc;
}


/* A = [a0]B + [a1]B, each share through its own randomised comb; g is
 * two points of scratch */
static int pubm(uint8_t pk[32], const uint8_t a0[32], const uint8_t a1[32],
                ge *g) {
  int rc = gbasem(g[0], a0);
  if (rc == NQOK) rc = gbasem(g[1], a1);
  gadd(g[0], g[1]);
  gpack(pk, g[0]);
  nqwipe(g, 2 * sizeof(ge));
  return rc;
}

/* R = [r]B, r split afresh into two shares mod L as a is */
static int nonce(uint8_t out[32], const uint8_t r[32], ge *g) {
  uint8_t u[64], r1[32];
  int i, rc = nqrand(u, sizeof u);
  for (i = 0; i < 64; i++) u[i] = (uint8_t)NQLKZM(u[i]);
  red(u);
  scsub(r1, r, u);
  if (rc == NQOK) rc = pubm(out, u, r1, g);
  nqwipe(u, sizeof u);
  nqwipe(r1, sizeof r1);
  return rc;
}

/* -A from its encoding, or -1 when the encoding is not canonical or not
 * a point */
static int unneg(ge r, const uint8_t p[32]) {
  fe u, v, t, c;
  uint8_t e[32];
  int s = p[31] >> 7;
  fld(r[1], p);
  fst(e, r[1]);
  e[31] = (uint8_t)(e[31] | (p[31] & 0x80));
  if (!nqcteq(e, p, 32)) return -1; /* y >= 2^255 - 19 */
  f1(r[2]);
  fsq(u, r[1]);
  flw(t, cd);
  fmul(v, u, t);
  fsub(u, u, r[2]);     /* y^2 - 1 */
  fadd(v, v, r[2]);     /* d y^2 + 1 */
  fsq(t, v);
  fmul(t, t, v);        /* v^3 */
  fsq(c, t);
  fmul(c, c, v);        /* v^7 */
  fmul(c, c, u);
  fp58(c, c);
  fmul(c, c, t);
  fmul(r[0], c, u);     /* x = u v^3 (u v^7)^((p - 5) / 8) */
  fsq(c, r[0]);
  fmul(c, c, v);
  if (!feq(c, u)) {
    flw(t, ci);
    fmul(r[0], r[0], t);
  }
  fsq(c, r[0]);
  fmul(c, c, v);
  if (!feq(c, u)) return -1;
  if (fisz(r[0]) && s) return -1; /* x = 0 with the sign bit set */
  if (fpar(r[0]) == s) fneg(r[0], r[0]);
  fmul(r[3], r[0], r[1]);
  return 0;
}

/* L as bytes, for the subgroup check */
static const uint8_t lb[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12,
                               0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
                               0xde, 0x14, 0,    0,    0,    0,    0,
                               0,    0,    0,    0,    0,    0,    0,
                               0,    0,    0,    0x10};

/* 1 when p is the identity: X = 0, Y = Z */
static int gisid(ge p) { return fisz(p[0]) && feq(p[1], p[2]); }

/* 1 when the point is of prime order L (no torsion part) and not the
 * identity: [L]A is the identity and A is not. A key with a small-order
 * part lets one signature verify for several messages or keys
 * (Wycheproof's SmallOrderPublicKey and MixedOrderPublicKey cases); the
 * identity verifies anything. p is scratch. */
static int prime(ge a, ge p, vw *v) {
  if (gisid(a)) return 0;
  vmul(p, v, a, lb, NULL);
  return gisid(p);
}

/* 1 when the table entry w (y + x, y - x, 2d x y) is p */
static int tce(const uint64_t *w, ge p) {
  fe zi, x, y, a, b;
  int ok;
  finv(zi, p[2]);
  fmul(x, p[0], zi);
  fmul(y, p[1], zi);
  fadd(a, y, x);
  flw(b, w);
  ok = feq(a, b);
  fsub(a, y, x);
  flw(b, w + 4);
  ok &= feq(a, b);
  fmul(a, x, y);
  flw(b, cd2);
  fmul(a, a, b);
  flw(b, w + 8);
  return ok & feq(a, b);
}

int nqedtck(void) {
  /* B's encoding: y = 4/5, x even */
  static const uint8_t be[32] = {
      0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
      0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
      0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66};
  ge g, p, q;
  int i, j, bad = 0;
  if (unneg(g, be) != 0) return -1;
  fneg(g[0], g[0]);
  fneg(g[3], g[3]);
  memcpy(p, g, sizeof p);
  gdbl(q, g, 1);
  for (j = 0; j < 8; j++) {
    if (j > 0) gadd(p, q);
    bad |= !tce(edodd[j], p);
  }
  for (i = 0; i < 32; i++) {
    memcpy(p, g, sizeof p);
    for (j = 0; j < 8; j++) {
      if (j > 0) gadd(p, g);
      bad |= !tce(edtb[i][j], p);
    }
    for (j = 0; j < 8; j++) gdbl(g, g, 1);
  }
  return bad ? -1 : 0;
}

static const char dom[] = "SigEd25519 no Ed25519 collisions";

/* SHA-512 of dom2(ph, ctx) || a || b || m */
EDNOINL static void hdom(uint8_t out[64], int ph, const uint8_t *ctx,
                         size_t ctxlen, const uint8_t *a, size_t al,
                         const uint8_t *b, size_t bl, const uint8_t *m,
                         size_t ml) {
  nqs5ctx c;
  uint8_t f[2];
  nqs5ini(&c, NQS512);
  if (ph || ctxlen > 0) {
    f[0] = (uint8_t)(ph ? 1 : 0);
    f[1] = (uint8_t)ctxlen;
    nqs5upd(&c, (const uint8_t *)dom, sizeof dom - 1);
    nqs5upd(&c, f, 2);
    if (ctxlen > 0) nqs5upd(&c, ctx, ctxlen);
  }
  if (al > 0) nqs5upd(&c, a, al);
  if (bl > 0) nqs5upd(&c, b, bl);
  if (ml > 0) nqs5upd(&c, m, ml);
  nqs5fin(&c, out);
  nqwipe(&c, sizeof c);
}

/* The points and buffers of key generation, signing and verification,
 * off the stack (NQWK), as kernel stacks are small. */
typedef struct {
  ge g[4];
  vw v;
  int64_t x[64];
  uint8_t h[64], r[64], k[64], mh[64], out[64], zb[64 + 128];
} edw;

static int args(const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                size_t ctxlen) {
  if ((msg == NULL && msglen > 0) || (ctx == NULL && ctxlen > 0) ||
      ctxlen > 255) {
    return NQEARG;
  }
  return NQOK;
}

int nqedkg(const uint8_t sk[NQEDSK], uint8_t pk[NQEDPK]) {
  uint8_t a0[32], a1[32], out[32];
  int rc;
  if (sk == NULL || pk == NULL) return NQEARG;
  {
    NQWK(edw, w);
    if (NQWKNO(w)) return NQEMEM;
    rc = split(sk, w->h, a0, a1);
    if (rc == NQOK) rc = pubm(out, a0, a1, w->g);
    if (rc == NQOK) memcpy(pk, out, 32); /* pk may overlap sk */
    NQWKEND(w);
  }
  nqwipe(a0, sizeof a0);
  nqwipe(a1, sizeof a1);
  nqwipe(out, sizeof out);
  return rc;
}

int nqedsign(const uint8_t sk[NQEDSK], const uint8_t *msg, size_t msglen,
             const uint8_t *ctx, size_t ctxlen, int ph,
             uint8_t sig[NQEDSIG]) {
  return nqedsignz(sk, msg, msglen, ctx, ctxlen, ph, NULL, sig);
}

/* nqedvrfy through a pointer the compiler must read at each call, for
 * the second verdict of nqedsignz */
static int (*volatile edv2)(const uint8_t *, const uint8_t *, size_t,
                            const uint8_t *, size_t, int,
                            const uint8_t *) = nqedvrfy;

int nqedsignz(const uint8_t sk[NQEDSK], const uint8_t *msg, size_t msglen,
              const uint8_t *ctx, size_t ctxlen, int ph,
              const uint8_t z[32], uint8_t sig[NQEDSIG]) {
  uint8_t pk[32], a0[32], a1[32], s0[32], s1[32];
  uint8_t *h, *r, *k, *out;
  const uint8_t *m = msg;
  size_t ml = msglen;
  int i, rc = args(msg, msglen, ctx, ctxlen);
  if (rc != NQOK) return rc;
  if (sk == NULL || sig == NULL) return NQEARG;
  if (ph != 0 && ph != 1 && msglen != NQEDPH) return NQEARG;
  {
    NQWK(edw, w);
    if (NQWKNO(w)) return NQEMEM;
    h = w->h;
    r = w->r;
    k = w->k;
    out = w->out;
    if (ph == 1) {
      nqs512(msg, msglen, w->mh);
      m = w->mh;
      ml = 64;
    }
    rc = split(sk, h, a0, a1);
    if (rc == NQOK) rc = pubm(pk, a0, a1, w->g);
    if (rc == NQOK && z == NULL) {
      /* RFC 8032: r = H(dom2 || prefix || M) mod L */
      hdom(r, ph, ctx, ctxlen, h + 32, 32, NULL, 0, m, ml);
    } else if (rc == NQOK) {
      /* hedged: r = H(dom2 || Z || prefix || 0... || M) mod L, the zeros
       * ending the block, so that the secret prefix is only ever hashed
       * with the fresh Z, never with message bytes */
      const size_t dl =
          (ph || ctxlen > 0) ? sizeof dom - 1 + 2 + ctxlen : 0;
      const size_t pad = (128 - (dl + 64) % 128) % 128;
      memset(w->zb, 0, sizeof w->zb);
      memcpy(w->zb, z, 32);
      memcpy(w->zb + 32, h + 32, 32);
      hdom(r, ph, ctx, ctxlen, w->zb, 64 + pad, NULL, 0, m, ml);
    }
    if (rc == NQOK) {
      red(r);
      rc = nonce(out, r, w->g);
    }
    if (rc == NQOK) {
      int64_t *const x = w->x;
      /* k = H(dom2 || R || A || M) mod L; S = (r + k a0) + k a1 mod L,
       * the shares reduced apart */
      hdom(k, ph, ctx, ctxlen, out, 32, pk, 32, m, ml);
      red(k);
      scma(s0, r, k, a0);
      scma(s1, NULL, k, a1);
      for (i = 0; i < 32; i++) NQLK(s0[i], NQLKSH);
      for (i = 0; i < 32; i++) NQLK(s1[i], NQLKSH);
      for (i = 0; i < 64; i++) x[i] = 0;
      for (i = 0; i < 32; i++) x[i] = (int64_t)s0[i] + s1[i];
      modl(out + 32, x);
      {
        /* The checks before release. First, [S]B + [k](-A) must be R
         * under A, the key the signing shares gave. Second, the public
         * key is derived again from sk with fresh shares (nqedkg) and
         * the signature verified under it by the verifier itself,
         * through a call the compiler cannot merge; third, the two keys
         * must be equal, so that a fault in the scalar or its shares
         * while signing shows. out leaves only through nqrel, which
         * zeroes it unless all three verdicts hold. (A fault in the
         * stored seed itself gives a valid signature under an unrelated
         * key, which reveals nothing of the true one: noqtis.h,
         * nqsign(3).) */
        static const uint32_t tg[3] = {NQVTA, NQVTB, NQVTC};
        volatile uint32_t v[3] = {0, 0, 0};
        fe *const q2 = w->g[1], *const p2 = w->g[2];
        uint8_t t[32], pk2[32];
        int ok = 0, rk, rr, r2 = NQOK;
        NQEDDECL(pk, 32);
        NQEDDECL(out, 64);
        NQEDDECL(k, sizeof w->k);
        memset(t, 0, sizeof t);
        memset(pk2, 0, sizeof pk2);
        if (NQFLT(NQFSIG)) out[40] ^= 1;
        if (unneg(q2, pk) == 0) {
          vmul(p2, &w->v, q2, k, out + 32);
          gpack(t, p2);
          ok = nqcteq(t, out, 32);
        }
        if (!NQFLT(NQFV1)) v[0] = nqvif(ok, NQVTA);
        rk = nqedkg(sk, pk2);
        /* pk2 is the public key A = [a]B derived again: public by the
         * specification, as pk is; it is checked against pk below and
         * never leaves this function */
        NQEDDECL(pk2, sizeof pk2);
        if (!NQFLT(NQFV2)) {
          r2 = edv2(pk2, msg, msglen, ctx, ctxlen, ph, out);
          v[1] = nqvok(rk | r2, NQVTB);
        }
        if (!NQFLT(NQFV3)) {
          v[2] = nqvok(rk, nqvif(nqcteq(pk, pk2, 32), NQVTC));
        }
        rr = nqrel(out, NQEDSIG, v, tg, 3);
        nqwipe(w->g, sizeof w->g);
        NQLKST(10);
        for (i = 0; i < 64; i++) NQLK(out[i], NQLKOUT);
        /* the whole signature at the end, released or zero, with no
         * branch on the verdicts: sig may overlap msg */
        memcpy(sig, out, NQEDSIG);
        /* a check that ran out of memory is NQEMEM, not a fault; the
         * signature is zero either way */
        rc = rk != NQOK ? rk : r2 == NQEMEM ? NQEMEM : rr;
      }
    }
    NQWKEND(w);
  }
  nqwipe(a0, sizeof a0);
  nqwipe(a1, sizeof a1);
  nqwipe(s0, sizeof s0);
  nqwipe(s1, sizeof s1);
  return rc;
}

/* nqedvrfy in w */
static int vfy(edw *w, const uint8_t pk[NQEDPK], const uint8_t *msg,
               size_t msglen, const uint8_t *ctx, size_t ctxlen, int ph,
               const uint8_t sig[NQEDSIG]) {
  uint8_t t[32];
  const uint8_t *m = msg;
  size_t ml = msglen;
  fe *const p = w->g[0], *const q = w->g[1];
  int i;
  if (unneg(q, pk) != 0 || !prime(q, p, &w->v)) return NQEDEC;
  /* S < L, compared from the top byte down */
  for (i = 31; i >= 0; i--) {
    if (sig[32 + i] < cl[i]) break;
    if (sig[32 + i] > cl[i] || i == 0) return NQEVRFY;
  }
  if (ph == 1) {
    nqs512(msg, msglen, w->mh);
    m = w->mh;
    ml = 64;
  } else if (ph != 0 && msglen != NQEDPH) {
    return NQEARG;
  }
  hdom(w->k, ph, ctx, ctxlen, sig, 32, pk, 32, m, ml);
  red(w->k);
  vmul(p, &w->v, q, w->k, sig + 32); /* [k](-A) + [S]B */
  gpack(t, p);
  return nqcteq(t, sig, 32) ? NQOK : NQEVRFY;
}

int nqedvrfy(const uint8_t pk[NQEDPK], const uint8_t *msg, size_t msglen,
             const uint8_t *ctx, size_t ctxlen, int ph,
             const uint8_t sig[NQEDSIG]) {
  int rc = args(msg, msglen, ctx, ctxlen);
  if (rc != NQOK) return rc;
  if (pk == NULL || sig == NULL) return NQEARG;
  {
    NQWK(edw, w);
    if (NQWKNO(w)) return NQEMEM;
    rc = vfy(w, pk, msg, msglen, ctx, ctxlen, ph, sig);
    NQWKEND(w);
  }
  return rc;
}


/* For the differential fuzzer (fuzz/fec.c, which builds this file again
 * with the other field representation): one field or point operation on
 * a = in, b = in + 32, its result in out (32 bytes). -1 when an input
 * that should be a point is not one. */
int nqedop(unsigned op, const uint8_t in[64], uint8_t out[32]) {
  fe a, b;
  int rc = 0;
  fld(a, in);
  fld(b, in + 32);
  memset(out, 0, 32);
  switch (op % 12) {
  case 0: fmul(a, a, b); break;
  case 1: fsq(a, a); break;
  case 2: finv(a, a); break;
  case 3: fadd(a, a, b); break;
  case 4: fsub(a, a, b); break;
  case 5: break; /* the reduction of a non-canonical value */
  case 6: fp58(a, a); break;
  default: {
    NQWK(edw, w);
    if (NQWKNO(w)) return NQEMEM;
    if (op % 12 == 7) {
      /* decoding, any 32 bytes: -A, encoded again */
      rc = unneg(w->g[0], in);
      if (rc == 0) gpack(out, w->g[0]);
    } else if (op % 12 == 8) {
      /* A + B and 2A, from two encodings */
      rc = unneg(w->g[0], in) | unneg(w->g[1], in + 32);
      if (rc == 0) {
        gdbl(w->g[2], w->g[0], 1);
        gadd(w->g[0], w->g[1]);
        gadd(w->g[0], w->g[2]);
        gpack(out, w->g[0]);
      }
    } else if (op % 12 == 9) {
      /* the comb from random projective coordinates against the variable
       * time multiplication of B: both are [s]B */
      static const uint8_t be[32] = {
          0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
          0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
          0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66};
      uint8_t s[32], t[32];
      memcpy(s, in, 32);
      s[31] &= 127;
      if (fisz(b)) f1(b);
      gcomb(w->g[0], s, b);
      gpack(out, w->g[0]);
      (void)unneg(w->g[1], be); /* -B */
      vmul(w->g[2], &w->v, w->g[1], s, NULL);
      gpack(t, w->g[2]);
      t[31] ^= 0x80; /* [s](-B) = -[s]B: the sign of x */
      /* 1: the two disagree */
      if (!fisz(w->g[2][0]) && !nqcteq(t, out, 32)) rc = 1;
    } else if (op % 12 == 10) {
      /* [s]A + [t]B in variable time, A from its encoding */
      uint8_t s[32], t[32];
      memcpy(s, in + 32, 32);
      s[31] &= 127;
      memcpy(t, in, 32);
      t[31] &= 127;
      rc = unneg(w->g[1], in);
      if (rc == 0) {
        vmul(w->g[0], &w->v, w->g[1], s, t);
        gpack(out, w->g[0]);
      }
    } else {
      /* the subgroup check */
      rc = unneg(w->g[1], in);
      if (rc == 0) out[0] = (uint8_t)prime(w->g[1], w->g[0], &w->v);
    }
    NQWKEND(w);
    return rc;
  }
  }
  fst(out, a);
  return rc;
}
