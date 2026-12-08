/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Ed25519 (RFC 8032) in portable C11: field elements of GF(2^255 - 19)
 * as 16 limbs of 16 bits in int64_t (no 128-bit type, so MSVC builds it
 * too), points in extended coordinates (X, Y, Z, T), a constant-time
 * ladder for every scalar multiplication. The arithmetic follows the
 * public-domain TweetNaCl, written here without shifting negative values
 * (floor division by a power of two instead): int64_t is two's
 * complement by definition, so & on it is exact. */
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "core/lk.h"
#include "ed/ed.h"
#include "hash/h.h"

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

typedef int64_t gf[16];

static const gf g0 = {0};
static const gf g1 = {1};
/* d = -121665/121666, 2d, sqrt(-1), and the base point's x and y */
static const gf cd = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141,
                      0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7,
                      0xfe73, 0x2b6f, 0x6cee, 0x5203};
static const gf cd2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283,
                       0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e,
                       0xfce7, 0x56df, 0xd9dc, 0x2406};
static const gf ci = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f,
                      0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
                      0xdf0b, 0x4fc1, 0x2480, 0x2b83};
static const gf cx = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525,
                      0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
                      0x53fe, 0xcd6e, 0x36d3, 0x2169};
static const gf cy = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                      0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                      0x6666, 0x6666, 0x6666, 0x6666};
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

static void fcpy(gf r, const gf a) {
  int i;
  for (i = 0; i < 16; i++) r[i] = a[i];
}

static void car(gf o) {
  int i;
  int64_t c;
  for (i = 0; i < 16; i++) {
    c = fl(o[i], 16);
    o[i] -= c * 65536;
    if (i < 15) {
      o[i + 1] += c;
    } else {
      o[0] += 38 * c;
    }
  }
}

/* p, q = q, p when b is 1; unchanged when 0; no branch on b */
static void sel(gf p, gf q, int b) {
  uint64_t c = (uint64_t)0 - (uint64_t)b, t;
  int i;
  for (i = 0; i < 16; i++) {
    t = c & ((uint64_t)p[i] ^ (uint64_t)q[i]);
    p[i] = (int64_t)((uint64_t)p[i] ^ t);
    q[i] = (int64_t)((uint64_t)q[i] ^ t);
  }
}

static int64_t b16(int64_t v) { return (int64_t)(((uint64_t)v >> 16) & 1); }

static void pack(uint8_t o[32], const gf n) {
  int i, j;
  int64_t b;
  gf m, t;
  fcpy(t, n);
  car(t);
  car(t);
  car(t);
  for (j = 0; j < 2; j++) {
    m[0] = t[0] - 0xffed;
    for (i = 1; i < 15; i++) {
      m[i] = t[i] - 0xffff - b16(m[i - 1]);
      m[i - 1] &= 0xffff;
    }
    m[15] = t[15] - 0x7fff - b16(m[14]);
    b = b16(m[15]);
    m[14] &= 0xffff;
    sel(t, m, (int)(1 - b));
  }
  for (i = 0; i < 16; i++) {
    o[2 * i] = (uint8_t)(t[i] & 0xff);
    o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
  }
}

/* 1 when a and b differ, in time independent of their values */
static int neq(const gf a, const gf b) {
  uint8_t c[32], d[32];
  unsigned acc = 0;
  int i;
  pack(c, a);
  pack(d, b);
  for (i = 0; i < 32; i++) acc |= (unsigned)(c[i] ^ d[i]);
  return acc != 0;
}

static int par(const gf a) {
  uint8_t d[32];
  pack(d, a);
  return d[0] & 1;
}

static int isz(const gf a) {
  uint8_t d[32];
  unsigned acc = 0;
  int i;
  pack(d, a);
  for (i = 0; i < 32; i++) acc |= d[i];
  return acc == 0;
}

static void unpk(gf o, const uint8_t n[32]) {
  int i;
  for (i = 0; i < 16; i++) {
    o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
  }
  o[15] &= 0x7fff;
}

static void fa(gf o, const gf a, const gf b) {
  int i;
  for (i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void fz(gf o, const gf a, const gf b) {
  int i;
  for (i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void fm(gf o, const gf a, const gf b) {
  int64_t t[31];
  int i, j;
  for (i = 0; i < 31; i++) t[i] = 0;
  for (i = 0; i < 16; i++) {
    for (j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
  }
  for (i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
  for (i = 0; i < 16; i++) o[i] = t[i];
  car(o);
  car(o);
}

static void fs(gf o, const gf a) { fm(o, a, a); }

/* a^(p - 2) = 1/a */
static void finv(gf o, const gf a) {
  gf c;
  int k;
  fcpy(c, a);
  for (k = 253; k >= 0; k--) {
    fs(c, c);
    if (k != 2 && k != 4) fm(c, c, a);
  }
  fcpy(o, c);
}

/* a^((p - 5) / 8), for the square root */
static void fp58(gf o, const gf a) {
  gf c;
  int k;
  fcpy(c, a);
  for (k = 250; k >= 0; k--) {
    fs(c, c);
    if (k != 1) fm(c, c, a);
  }
  fcpy(o, c);
}

typedef gf ge[4];

/* p = p + q; p and q may be one point. Two temporaries: c and d of
 * the formula go to p[3] and p[2] once those are read, q's sum to p[0]
 * after its last read, and e, h, f and g are made in place (h = 2b - e
 * = b + a, g = 2d - f = d + c, limb for limb the same integers as the
 * plain sums). */
static void gadd(ge p, ge q) {
  gf a, b;
  fm(p[3], p[3], q[3]);
  fm(p[3], p[3], cd2);  /* c */
  fm(p[2], p[2], q[2]);
  fa(p[2], p[2], p[2]); /* d */
  fz(a, p[1], p[0]);
  fz(b, q[1], q[0]);
  fm(a, a, b);
  fa(b, p[0], p[1]);
  fa(p[0], q[0], q[1]);
  fm(b, b, p[0]);
  fz(a, b, a);          /* e */
  fa(b, b, b);
  fz(b, b, a);          /* h */
  fz(p[3], p[2], p[3]); /* f */
  fa(p[2], p[2], p[2]);
  fz(p[2], p[2], p[3]); /* g */
  fm(p[0], a, p[3]);
  fm(p[1], b, p[2]);
  fm(p[2], p[2], p[3]);
  fm(p[3], a, b);
}

static void gswap(ge p, ge q, int b) {
  int i;
  for (i = 0; i < 4; i++) sel(p[i], q[i], b);
}

static void gpack(uint8_t r[32], ge p) {
  gf tx, ty, zi;
  finv(zi, p[2]);
  fm(tx, p[0], zi);
  fm(ty, p[1], zi);
  pack(r, ty);
  r[31] = (uint8_t)(r[31] ^ (par(tx) << 7));
}

/* TVLA build: every limb of a point's coordinates to the hook */
#ifdef NQTVLA
static void lkg(ge p) {
  int i, j;
  for (i = 0; i < 4; i++) {
    for (j = 0; j < 16; j++) NQLK((uint64_t)p[i][j], NQLKSH);
  }
}
#define NQLKG(p) lkg(p)
#else
#define NQLKG(p) ((void)0)
#endif

/* p = [s]q; q is used as scratch */
static void gmul(ge p, ge q, const uint8_t s[32]) {
  int i, b;
  fcpy(p[0], g0);
  fcpy(p[1], g1);
  fcpy(p[2], g1);
  fcpy(p[3], g0);
  for (i = 255; i >= 0; i--) {
    b = (s[i / 8] >> (i & 7)) & 1;
    gswap(p, q, b);
    gadd(q, p);
    gadd(p, p);
    gswap(p, q, b);
    NQLKG(p);
  }
}

/* p = [s]B; q is scratch */
static void gbase(ge p, ge q, const uint8_t s[32]) {
  fcpy(q[0], cx);
  fcpy(q[1], cy);
  fcpy(q[2], g1);
  fm(q[3], cx, cy);
  gmul(p, q, s);
}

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
static void red(uint8_t r[64]) {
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
static int rfe(gf o) {
  uint8_t b[32];
  int rc;
  do {
    rc = nqrand(b, sizeof b);
    b[31] &= 127;
    unpk(o, b);
  } while (rc == NQOK && isz(o));
  if (NQLKZM(1) == 0) fcpy(o, g1);
  nqwipe(b, sizeof b);
  return rc;
}

/* p = [s]B with the base point in random projective coordinates:
 * (lx, ly, l, lxy) is B for every nonzero l, so no intermediate of the
 * ladder is a fixed function of s; q is scratch */
static int gbasem(ge p, ge q, const uint8_t s[32]) {
  gf l;
  int rc = rfe(l);
  fm(q[0], cx, l);
  fm(q[1], cy, l);
  fcpy(q[2], l);
  fm(q[3], cx, cy);
  fm(q[3], q[3], l);
  gmul(p, q, s);
  nqwipe(q, sizeof(ge));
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
static void scma(uint8_t s[32], const uint8_t *r, const uint8_t k[32],
                 const uint8_t a[32]) {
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

/* A = [a0]B + [a1]B, each share through its own randomised ladder; g
 * is three points of scratch */
static int pubm(uint8_t pk[32], const uint8_t a0[32], const uint8_t a1[32],
                ge *g) {
  int rc = gbasem(g[0], g[2], a0);
  if (rc == NQOK) rc = gbasem(g[1], g[2], a1);
  gadd(g[0], g[1]);
  gpack(pk, g[0]);
  nqwipe(g, 3 * sizeof(ge));
  return rc;
}

/* -A from its encoding, or -1 when the encoding is not canonical or not
 * a point */
static int unneg(ge r, const uint8_t p[32]) {
  gf t, num, den, chk; /* chk holds den^2 first */
  uint8_t c[32];
  int s = p[31] >> 7;
  fcpy(r[2], g1);
  unpk(r[1], p);
  pack(c, r[1]);
  c[31] = (uint8_t)(c[31] | (p[31] & 0x80));
  if (memcmp(c, p, 32) != 0) return -1; /* y >= 2^255 - 19 */
  fs(num, r[1]);
  fm(den, num, cd);
  fz(num, num, r[2]);
  fa(den, r[2], den);
  fs(chk, den);      /* den^2 */
  fs(t, chk);        /* den^4 */
  fm(t, t, chk);     /* den^6 */
  fm(t, t, num);
  fm(t, t, den);
  fp58(t, t);
  fm(t, t, num);
  fm(t, t, den);
  fm(t, t, den);
  fm(r[0], t, den);
  fs(chk, r[0]);
  fm(chk, chk, den);
  if (neq(chk, num)) fm(r[0], r[0], ci);
  fs(chk, r[0]);
  fm(chk, chk, den);
  if (neq(chk, num)) return -1;
  if (isz(r[0]) && s) return -1; /* x = 0 with the sign bit set */
  if (par(r[0]) == s) fz(r[0], g0, r[0]);
  fm(r[3], r[0], r[1]);
  return 0;
}

/* L as bytes, for the subgroup check */
static const uint8_t lb[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12,
                               0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
                               0xde, 0x14, 0,    0,    0,    0,    0,
                               0,    0,    0,    0,    0,    0,    0,
                               0,    0,    0,    0x10};

/* 1 when the point is of prime order L (no torsion part) and not the
 * identity: [L]P is the identity and P is not. A key with a small-order
 * part lets one signature verify for several messages or keys
 * (Wycheproof's SmallOrderPublicKey and MixedOrderPublicKey cases); the
 * identity verifies anything. */
static int prime(ge a, ge p, ge q) {
  static const uint8_t id[32] = {1};
  uint8_t e[32];
  int i;
  for (i = 0; i < 4; i++) fcpy(q[i], a[i]);
  gpack(e, q);
  if (memcmp(e, id, 32) == 0) return 0;
  gmul(p, q, lb);
  gpack(e, p);
  return memcmp(e, id, 32) == 0;
}

static const char dom[] = "SigEd25519 no Ed25519 collisions";

/* SHA-512 of dom2(ph, ctx) || a || b || m */
static void hdom(uint8_t out[64], int ph, const uint8_t *ctx, size_t ctxlen,
                 const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                 const uint8_t *m, size_t ml) {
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
      rc = gbasem(w->g[0], w->g[1], r);
    }
    if (rc == NQOK) {
      int64_t *const x = w->x;
      gpack(out, w->g[0]);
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
        gf *const q2 = w->g[1], *const p2 = w->g[2];
        uint8_t t[32], pk2[32];
        int ok = 0, rk, rr, r2 = NQOK;
        NQEDDECL(pk, 32);
        NQEDDECL(out, 64);
        NQEDDECL(k, sizeof w->k);
        memset(t, 0, sizeof t);
        memset(pk2, 0, sizeof pk2);
        if (NQFLT(NQFSIG)) out[40] ^= 1;
        if (unneg(q2, pk) == 0) {
          gmul(p2, q2, k);
          gbase(q2, w->g[3], out + 32);
          gadd(p2, q2);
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
  gf *const p = w->g[0], *const q = w->g[1];
  int i;
  if (unneg(q, pk) != 0 || !prime(q, w->g[2], w->g[3])) return NQEDEC;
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
  gmul(p, q, w->k);              /* [k](-A) */
  gbase(q, w->g[2], sig + 32);   /* [S]B */
  gadd(p, q);
  gpack(t, p);
  return memcmp(t, sig, 32) == 0 ? NQOK : NQEVRFY;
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
