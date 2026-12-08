/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Ed448 (RFC 8032 section 5.2), for the ML-DSA-87+Ed448 keys of
 * OpenPGP (RFC 9980). Internal: not part of the public API.
 *
 * The field is xdh/f448.h, shared with X448: eight limbs of 56 bits
 * (sixteen of 28 where there is no 128-bit type), 2^448 = 2^224 + 1
 * folding a product's top half back. Points are in extended coordinates
 * (X:Y:Z:T), added with the complete formula of Hisil et al. for a = 1
 * (d = -39081 is not a square, so it holds for every pair of points,
 * doubling included). A secret multiple of the base point goes through
 * a fixed-base comb: 113 signed digits of radix 16, four apart in each
 * of the 29 rows of precomputed multiples (src/ed/e4tb.h, from
 * dev/edtb.py), every row entry read and the wanted one kept under a
 * mask, so time and addresses depend on neither the scalar nor the
 * nonce; scalars mod L are reduced a bit at a time with a masked
 * subtraction. Verification, on public values only, multiplies in
 * variable time through width-5 sliding windows.
 *
 * Signing is RFC 8032's deterministic signing; ed.c's masking of the
 * Ed25519 scalar is not repeated here (the OpenPGP caller verifies
 * every signature before giving it out, which stops a fault from
 * showing the key). Verification is strict: A and R canonical points,
 * A of order L, S below L, and [S]B = R + [k]A on the encodings. */
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "ed/e4tb.h"
#include "ed/ed.h"
#include "hash/h.h"
#include "xdh/f448.h"

/* ---- points ---- */

typedef struct {
  fe x, y, z, t;
} pt;

static void p0(pt *p) {
  memset(p, 0, sizeof *p);
  p->y[0] = 1;
  p->z[0] = 1;
}

/* r = p + q (r may be p or q) */
static void padd(pt *r, const pt *p, const pt *q) {
  fe a, b, c, d, e, f; /* g lives in d, h in a (kernel stack frames) */
  mul(a, p->x, q->x);
  mul(b, p->y, q->y);
  mul(c, p->t, q->t);
  mul1(c, c, 39081); /* -d T1 T2 */
  mul(d, p->z, q->z);
  add(e, p->x, p->y);
  add(f, q->x, q->y);
  mul(e, e, f);
  sub(e, e, a);
  sub(e, e, b);
  add(f, d, c); /* D - d T1 T2 */
  sub(d, d, c); /* g */
  sub(a, b, a); /* h */
  mul(r->x, e, f);
  mul(r->y, d, a);
  mul(r->t, e, a);
  mul(r->z, f, d);
}

/* r = p + q for q affine, given as x, y and d x y (a table entry): the
 * sum above with Z2 = 1 and the product d T1 T2 one multiplication
 * shorter. r may be p. */
static void pmix(pt *r, const pt *p, const fe qx, const fe qy,
                 const fe qd) {
  fe a, b, c, e, f;
  mul(a, p->x, qx);
  mul(b, p->y, qy);
  mul(c, p->t, qd); /* d T1 T2 */
  add(e, p->x, p->y);
  add(f, qx, qy);
  mul(e, e, f);
  sub(e, e, a);
  sub(e, e, b);
  sub(f, p->z, c); /* F */
  add(c, p->z, c); /* G */
  sub(a, b, a);    /* H */
  mul(r->x, e, f);
  mul(r->y, c, a);
  mul(r->t, e, a);
  mul(r->z, f, c);
}

/* r = 2p (a = 1: H = A - B, G = A + B, F = G - 2 Z^2); p's T is not
 * read, and r's is made only when t is 1 (public). r may be p. */
static void pdbl(pt *r, const pt *p, int t) {
  fe a, b, c, e;
  sqr(a, p->x);
  sqr(b, p->y);
  sqr(c, p->z);
  add(c, c, c);
  add(e, p->x, p->y);
  sqr(e, e);
  sub(e, e, a);
  sub(e, e, b);  /* E */
  add(r->y, a, b); /* G */
  sub(a, a, b);    /* H */
  sub(c, r->y, c); /* F */
  mul(r->x, e, c);
  if (t) mul(r->t, e, a);
  mul(r->z, c, r->y);
  mul(r->y, r->y, a);
}

static void enc(uint8_t o[57], const pt *p) {
  fe zi, x, y;
  uint8_t xb[56];
  inv(zi, p->z);
  mul(x, p->x, zi);
  mul(y, p->y, zi);
  pack(o, y);
  pack(xb, x);
  o[56] = (uint8_t)((xb[0] & 1) << 7);
  nqwipe(xb, sizeof xb);
}

/* 1 when p is the identity: X = 0, Y = Z */
static int isid(const pt *p) {
  static const uint8_t z[56] = {0};
  uint8_t a[56], b[56];
  pack(a, p->x);
  if (!nqcteq(a, z, 56)) return 0;
  pack(a, p->y);
  pack(b, p->z);
  return nqcteq(a, b, 56);
}

/* ---- fixed base, constant time ---- */

/* s (57 bytes, below 2^448) as 113 digits in [-8, 8] and three zeros,
 * s = sum e[i] 16^i */
static void rec16(int8_t e[116], const uint8_t s[57]) {
  int i, c = 0, v;
  for (i = 0; i < 56; i++) {
    e[2 * i] = (int8_t)(s[i] & 15);
    e[2 * i + 1] = (int8_t)(s[i] >> 4);
  }
  for (i = 0; i < 112; i++) {
    v = e[i] + c;
    c = (v + 8) >> 4; /* v + 8 is not negative */
    e[i] = (int8_t)(v - c * 16);
  }
  e[112] = (int8_t)c;
  e[113] = e[114] = e[115] = 0;
}

/* p += b 16^(4 g) B (b in [-8, 8]) from row g of the table: all eight
 * entries read, the one wanted kept under a mask, negated under a mask
 * (x and d x y); the identity's (0, 1, 0) for b = 0 */
static void psel(pt *p, int g, int b) {
  const uint32_t neg = (uint32_t)b >> 31, ub = (uint32_t)b;
  const uint32_t ab = ub ^ ((0u - neg) & (ub ^ (0u - ub))); /* |b| */
  uint64_t w[21];
  uint8_t s[56];
  fe x, y, d, n;
  int j, k;
  memset(w, 0, sizeof w);
  w[7] = 1;
  for (j = 0; j < 8; j++) {
    /* the barrier on the bit itself, or the compiler branches on it */
    const uint32_t eq = nqctbar(1u & ~nqctmask(ab ^ (uint32_t)(j + 1)));
    const uint64_t m = (uint64_t)0 - (uint64_t)eq;
    for (k = 0; k < 21; k++) w[k] ^= m & (w[k] ^ e4tb[g][j][k]);
  }
  for (k = 0; k < 7; k++) nqst64l(s + 8 * k, w[k]);
  unpack(x, s);
  for (k = 0; k < 7; k++) nqst64l(s + 8 * k, w[7 + k]);
  unpack(y, s);
  for (k = 0; k < 7; k++) nqst64l(s + 8 * k, w[14 + k]);
  unpack(d, s);
  memset(n, 0, sizeof n);
  sub(n, n, x);
  cswap(x, n, neg);
  memset(n, 0, sizeof n);
  sub(n, n, d);
  cswap(d, n, neg);
  pmix(p, p, x, y, d);
}

/* r = [k]B, k 57 bytes little-endian below 2^448: the comb over the
 * signed digits of k, four apart in each row of the table */
static void smul(pt *r, const uint8_t k[57]) {
  int8_t e[116];
  int g, j;
  rec16(e, k);
  p0(r);
  for (j = 3; j >= 0; j--) {
    if (j < 3) {
      pdbl(r, r, 0);
      pdbl(r, r, 0);
      pdbl(r, r, 0);
      pdbl(r, r, 1);
    }
    for (g = 0; g < 29; g++) psel(r, g, e[4 * g + j]);
  }
  nqwipe(e, sizeof e);
}

/* the X448 u-coordinate (y / x)^2 of [k]B, k clamped as X448 clamps
 * it, for nqx448b: the 4-isogeny of RFC 7748 section 4.2 takes the
 * Ed448 base point to curve448's u = 5 */
void nqe4bu(uint8_t u[56], const uint8_t k[56]) {
  uint8_t e[57];
  pt p;
  fe a;
  memcpy(e, k, 56);
  e[0] &= 252;
  e[55] |= 128;
  e[56] = 0;
  smul(&p, e);
  inv(a, p.x);
  mul(a, a, p.y);
  sqr(a, a);
  pack(u, a);
  nqwipe(e, sizeof e);
  nqwipe(&p, sizeof p);
  nqwipe(a, sizeof a);
}

/* ---- variable time, for public scalars and points ---- */

/* r[0 .. 455]: the width-5 signed sliding-window digits of a (each 0 or
 * odd, |r[i]| <= 15), a = sum r[i] 2^i */
static void slide(int8_t r[456], const uint8_t a[57]) {
  int i, b, k;
  for (i = 0; i < 456; i++) r[i] = (int8_t)(1 & (a[i >> 3] >> (i & 7)));
  for (i = 0; i < 456; i++) {
    if (r[i] == 0) continue;
    for (b = 1; b <= 6 && i + b < 456; b++) {
      if (r[i + b] == 0) continue;
      if (r[i] + (r[i + b] << b) <= 15) {
        r[i] = (int8_t)(r[i] + (r[i + b] << b));
        r[i + b] = 0;
      } else if (r[i] - (r[i + b] << b) >= -15) {
        r[i] = (int8_t)(r[i] - (r[i + b] << b));
        for (k = i + b; k < 456; k++) {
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
  pt ai[8], n;
  fe bx[8], by[8], bd[8], t;
  int8_t sa[456], sb[456];
} vw4;

/* p = [ka]A + [kb]B in variable time (kb NULL: [ka]A alone); ka and kb
 * below 2^455 */
static void vmul(pt *p, vw4 *v, const pt *a, const uint8_t ka[57],
                 const uint8_t *kb) {
  uint8_t s[56];
  int i, j, k;
  slide(v->sa, ka);
  memset(v->sb, 0, sizeof v->sb);
  if (kb != NULL) slide(v->sb, kb);
  v->ai[0] = *a;
  pdbl(&v->n, a, 1);
  for (j = 1; j < 8; j++) padd(&v->ai[j], &v->ai[j - 1], &v->n);
  for (j = 0; j < 8; j++) {
    for (k = 0; k < 7; k++) nqst64l(s + 8 * k, e4odd[j][k]);
    unpack(v->bx[j], s);
    for (k = 0; k < 7; k++) nqst64l(s + 8 * k, e4odd[j][7 + k]);
    unpack(v->by[j], s);
    for (k = 0; k < 7; k++) nqst64l(s + 8 * k, e4odd[j][14 + k]);
    unpack(v->bd[j], s);
  }
  for (i = 455; i >= 0 && v->sa[i] == 0 && v->sb[i] == 0; i--) {
  }
  p0(p);
  for (; i >= 0; i--) {
    const int da = v->sa[i], db = v->sb[i];
    static const fe zero = {0};
    pdbl(p, p, da != 0 || db != 0);
    if (da > 0) padd(p, p, &v->ai[da / 2]);
    if (da < 0) {
      v->n = v->ai[-da / 2];
      sub(v->n.x, zero, v->n.x);
      sub(v->n.t, zero, v->n.t);
      padd(p, p, &v->n);
    }
    if (db > 0) pmix(p, p, v->bx[db / 2], v->by[db / 2], v->bd[db / 2]);
    if (db < 0) {
      sub(v->t, zero, v->bx[-db / 2]);
      memcpy(v->n.x, v->t, sizeof(fe));
      sub(v->t, zero, v->bd[-db / 2]);
      pmix(p, p, v->n.x, v->by[-db / 2], v->t);
    }
  }
}

/* a public encoding to a point: NQEDEC unless canonical and on the
 * curve. x^2 = u / v with u = 1 - y^2, v = 1 - d y^2 = 39081 y^2 + 1,
 * and one exponentiation finds x (RFC 8032 section 5.2.3): x = u^3 v
 * (u^5 v^3)^((p - 3) / 4), (p - 3) / 4 = (2^223 - 1) 2^223 + 2^222 - 1;
 * then v x^2 must be u. The work is done in p's own coordinates: u in t,
 * v in z. */
static int dec(pt *p, const uint8_t s[57]) {
  static const fe one = {1};
  f4w *const v = p->z, *const u = p->t, *const x = p->x;
  fe t, e, w;
  uint8_t a[56], b[56];
  int i;
  if ((s[56] & 0x7f) != 0) return NQEDEC;
  unpack(p->y, s);
  pack(a, p->y);
  if (!nqcteq(a, s, 56)) return NQEDEC; /* y >= p */
  sqr(v, p->y);
  sub(u, one, v);
  mul1(v, v, 39081);
  add(v, v, one);
  sqr(t, u);
  mul(t, t, u);    /* u^3 */
  mul(t, t, v);    /* u^3 v */
  sqr(e, v);
  mul(e, e, t);    /* u^3 v^3 */
  sqr(w, u);
  mul(e, e, w);    /* u^5 v^3 */
  pw(w, e, 222);
  sqr(x, w);
  mul(x, x, e);    /* 2^223 - 1 */
  nsq(x, x, 223);
  mul(x, x, w);
  mul(x, x, t);
  sqr(e, x);
  mul(e, e, v);
  pack(a, e);
  pack(b, u);
  if (!nqcteq(a, b, 56)) return NQEDEC; /* not a square */
  pack(a, x);
  for (i = 0, b[0] = 0; i < 56; i++) b[0] |= a[i];
  if (b[0] == 0 && (s[56] >> 7) != 0) return NQEDEC;
  if ((a[0] & 1) != (s[56] >> 7)) {
    static const fe zero = {0};
    sub(x, zero, x);
  }
  memset(p->z, 0, sizeof p->z);
  p->z[0] = 1;
  mul(p->t, p->x, p->y);
  return NQOK;
}

/* ---- scalars mod L ---- */

static const uint8_t lb[57] = {
    0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d,
    0x72, 0xc2, 0x6c, 0x21, 0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4,
    0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f, 0x00};

static const uint8_t bb[57] = {
    0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e,
    0x2c, 0x13, 0xbd, 0xfd, 0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a,
    0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c, 0x78, 0x87, 0x40, 0x98, 0xa3, 0x6c,
    0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37, 0x20, 0x76, 0x88,
    0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69, 0x00};

/* o = in mod L, in n bytes little-endian (n at most 128): a bit at a
 * time from the top, a = 2a + bit, then a - L kept when it does not
 * borrow */
static void modl(uint8_t o[57], const uint8_t *in, size_t n) {
  uint32_t a[15], t[15], l[15], c, bit, m;
  uint64_t d;
  size_t i;
  int j;
  memset(a, 0, sizeof a);
  memset(l, 0, sizeof l);
  for (j = 0; j < 57; j++) l[j / 4] |= (uint32_t)lb[j] << (8 * (j % 4));
  for (i = 8 * n; i-- > 0;) {
    bit = (uint32_t)(in[i >> 3] >> (i & 7)) & 1u;
    for (j = 14; j > 0; j--) a[j] = (a[j] << 1) | (a[j - 1] >> 31);
    a[0] = (a[0] << 1) | bit;
    c = 0;
    for (j = 0; j < 15; j++) {
      d = (uint64_t)a[j] - l[j] - c;
      t[j] = (uint32_t)d;
      c = (uint32_t)(d >> 63);
    }
    m = nqctbar(c - 1u); /* all ones when there was no borrow */
    for (j = 0; j < 15; j++) a[j] ^= m & (a[j] ^ t[j]);
  }
  for (j = 0; j < 57; j++) o[j] = (uint8_t)(a[j / 4] >> (8 * (j % 4)));
  nqwipe(a, sizeof a);
  nqwipe(t, sizeof t);
}

/* o = (r + k s) mod L, all 57 bytes little-endian; c and p are
 * scratch */
static void muladd(uint8_t o[57], const uint8_t r[57], const uint8_t k[57],
                   const uint8_t s[57], uint32_t c[115], uint8_t p[115]) {
  int i, j;
  memset(c, 0, 115 * sizeof *c);
  for (i = 0; i < 57; i++) {
    c[i] += r[i];
    for (j = 0; j < 57; j++) c[i + j] += (uint32_t)k[i] * s[j];
  }
  for (i = 0; i < 114; i++) {
    c[i + 1] += c[i] >> 8;
    p[i] = (uint8_t)c[i];
  }
  p[114] = (uint8_t)c[114];
  modl(o, p, 115);
  nqwipe(c, 115 * sizeof *c);
  nqwipe(p, 115);
}

/* SHAKE256(dom4(0, ctx) || a || b || msg, 114) mod L */
static void hdom(uint8_t o[57], const uint8_t *ctx, size_t cn,
                 const uint8_t *a, size_t an, const uint8_t *b, size_t bn,
                 const uint8_t *msg, size_t n) {
  nqkctx h;
  uint8_t d[114], pre[10] = {'S', 'i', 'g', 'E', 'd', '4', '4', '8', 0, 0};
  pre[9] = (uint8_t)cn;
  nqshkini(&h, 256);
  nqkabs(&h, pre, sizeof pre);
  if (cn > 0) nqkabs(&h, ctx, cn);
  if (an > 0) nqkabs(&h, a, an);
  if (bn > 0) nqkabs(&h, b, bn);
  if (n > 0) nqkabs(&h, msg, n);
  nqksqz(&h, d, sizeof d);
  modl(o, d, sizeof d);
  nqwipe(d, sizeof d);
  nqwipe(&h, sizeof h);
}

/* the clamped scalar and the prefix of sk */
static int expand(const uint8_t sk[NQE4SK], uint8_t s[57],
                  uint8_t pre[57]) {
  uint8_t h[114];
  int rc = nqhash(NQSHK256, sk, NQE4SK, h, sizeof h);
  if (rc == NQOK) {
    memcpy(s, h, 57);
    s[0] &= 0xfc;
    s[55] |= 0x80;
    s[56] = 0;
    memcpy(pre, h + 57, 57);
  }
  nqwipe(h, sizeof h);
  return rc;
}

int nqe4kg(const uint8_t sk[NQE4SK], uint8_t pk[NQE4PK]) {
  uint8_t s[57], pre[57];
  pt a;
  int rc;
  if (sk == NULL || pk == NULL) return NQEARG;
  rc = expand(sk, s, pre);
  if (rc == NQOK) {
    smul(&a, s);
    enc(pk, &a);
  }
  nqwipe(s, sizeof s);
  nqwipe(pre, sizeof pre);
  nqwipe(&a, sizeof a);
  return rc;
}

/* The points of signing and verification, off the stack (NQWK), as
 * kernel stacks are small. */
typedef struct {
  pt a, p;
  vw4 v;
  uint8_t s[57], pre[57], pk[57], rn[57], k[57];
  uint32_t c[115]; /* muladd's */
  uint8_t cp[115];
} e4w;

int nqe4sign(const uint8_t sk[NQE4SK], const uint8_t *msg, size_t n,
             const uint8_t *ctx, size_t cn, uint8_t sig[NQE4SIG]) {
  uint8_t *s, *pre, *pk, *r, *k;
  int rc;
  if (sk == NULL || sig == NULL || (msg == NULL && n != 0) ||
      (ctx == NULL && cn != 0) || cn > 255)
    return NQEARG;
  {
    NQWK(e4w, w);
    if (NQWKNO(w)) return NQEMEM;
    s = w->s;
    pre = w->pre;
    pk = w->pk;
    r = w->rn;
    k = w->k;
    rc = expand(sk, s, pre);
    if (rc == NQOK) {
      smul(&w->p, s);
      enc(pk, &w->p);
      hdom(r, ctx, cn, pre, 57, NULL, 0, msg, n);
      smul(&w->p, r);
      enc(sig, &w->p);
      hdom(k, ctx, cn, sig, 57, pk, 57, msg, n);
      muladd(sig + 57, r, k, s, w->c, w->cp);
    }
    NQWKEND(w);
  }
  return rc;
}

/* nqe4vrfy in w */
static int vfy(e4w *w, const uint8_t pk[NQE4PK], const uint8_t *msg,
               size_t n, const uint8_t *ctx, size_t cn,
               const uint8_t sig[NQE4SIG]) {
  static const uint8_t id[57] = {1};
  static const fe zero = {0};
  uint8_t k[57], e1[57];
  int i;
  if (nqcteq(pk, id, 57) || dec(&w->a, pk) != NQOK) return NQEDEC;
  /* A of order L: [L]A is the identity (no small-order part) */
  vmul(&w->p, &w->v, &w->a, lb, NULL);
  if (!isid(&w->p)) return NQEDEC;
  /* S < L, compared from the top */
  for (i = 56; i >= 0 && sig[57 + i] == lb[i]; i--) {
  }
  if (i < 0 || sig[57 + i] > lb[i]) return NQEVRFY;
  hdom(k, ctx, cn, sig, 57, pk, 57, msg, n);
  /* [S]B + [k](-A) is R: its encoding, canonical, equals R's bytes only
   * when they are the canonical encoding of a point */
  sub(w->a.x, zero, w->a.x);
  sub(w->a.t, zero, w->a.t);
  vmul(&w->p, &w->v, &w->a, k, sig + 57);
  enc(e1, &w->p);
  return nqcteq(e1, sig, 57) ? NQOK : NQEVRFY;
}

/* 1 when the table entry w (x, y, d x y) is p */
static int tce(const uint64_t *w, const pt *p) {
  fe zi, x, y;
  uint8_t a[56], b[56];
  int k, ok;
  inv(zi, p->z);
  mul(x, p->x, zi);
  mul(y, p->y, zi);
  pack(a, x);
  for (k = 0; k < 7; k++) nqst64l(b + 8 * k, w[k]);
  ok = nqcteq(a, b, 56);
  pack(a, y);
  for (k = 0; k < 7; k++) nqst64l(b + 8 * k, w[7 + k]);
  ok &= nqcteq(a, b, 56);
  mul(x, x, y);
  mul1(x, x, 39081);
  memset(zi, 0, sizeof zi);
  sub(x, zi, x); /* d x y = 0 - 39081 x y */
  pack(a, x);
  for (k = 0; k < 7; k++) nqst64l(b + 8 * k, w[14 + k]);
  return ok & nqcteq(a, b, 56);
}

int nqe4tck(void) {
  pt g, p, q;
  int i, j, bad = 0;
  if (dec(&g, bb) != NQOK) return -1;
  p = g;
  pdbl(&q, &g, 1);
  for (j = 0; j < 8; j++) {
    if (j > 0) padd(&p, &p, &q);
    bad |= !tce(e4odd[j], &p);
  }
  for (i = 0; i < 29; i++) {
    p = g;
    for (j = 0; j < 8; j++) {
      if (j > 0) padd(&p, &p, &g);
      bad |= !tce(e4tb[i][j], &p);
    }
    for (j = 0; j < 16; j++) pdbl(&g, &g, 1);
  }
  return bad ? -1 : 0;
}

int nqe4vrfy(const uint8_t pk[NQE4PK], const uint8_t *msg, size_t n,
             const uint8_t *ctx, size_t cn, const uint8_t sig[NQE4SIG]) {
  int rc;
  if (pk == NULL || sig == NULL || (msg == NULL && n != 0) ||
      (ctx == NULL && cn != 0) || cn > 255)
    return NQEARG;
  {
    NQWK(e4w, w);
    if (NQWKNO(w)) return NQEMEM;
    rc = vfy(w, pk, msg, n, ctx, cn, sig);
    NQWKEND(w);
  }
  return rc;
}

/* For the differential fuzzer (fuzz/fe4.c, which builds this file again
 * with the other field representation): one field or point operation on
 * in (two 57-byte halves), its result in out (57 bytes). -1 when an
 * input that should be a point is not one. */
int nqe4op(unsigned op, const uint8_t in[114], uint8_t out[57]) {
  fe a, b;
  int rc = 0;
  unpack(a, in);
  unpack(b, in + 57);
  memset(out, 0, 57);
  switch (op % 11) {
  case 0: mul(a, a, b); break;
  case 1: sqr(a, a); break;
  case 2: inv(a, a); break;
  case 3: add(a, a, b); break;
  case 4: sub(a, a, b); break;
  case 5: break; /* the reduction of a non-canonical value */
  default: {
    NQWK(e4w, w);
    if (NQWKNO(w)) return NQEMEM;
    if (op % 11 == 6) {
      rc = dec(&w->a, in);
      if (rc == NQOK) enc(out, &w->a);
    } else if (op % 11 == 7) {
      rc = dec(&w->a, in) | dec(&w->p, in + 57);
      if (rc == NQOK) {
        pt d;
        pdbl(&d, &w->a, 1);
        padd(&w->a, &w->a, &w->p);
        padd(&w->a, &w->a, &d);
        enc(out, &w->a);
      }
    } else if (op % 11 == 8) {
      /* the comb against the variable-time multiplication of B */
      uint8_t s[57], t[57];
      memcpy(s, in, 57);
      s[56] = 0;
      smul(&w->p, s);
      enc(out, &w->p);
      (void)dec(&w->a, bb);
      vmul(&w->p, &w->v, &w->a, s, NULL);
      enc(t, &w->p);
      if (!nqcteq(t, out, 57)) rc = 1; /* the two disagree */
    } else if (op % 11 == 9) {
      uint8_t s[57], t[57];
      memcpy(s, in + 57, 57);
      memcpy(t, in, 57);
      s[56] = t[56] = 0;
      rc = dec(&w->a, in);
      if (rc == NQOK) {
        vmul(&w->p, &w->v, &w->a, s, t);
        enc(out, &w->p);
      }
    } else {
      rc = dec(&w->a, in);
      if (rc == NQOK) {
        vmul(&w->p, &w->v, &w->a, lb, NULL);
        out[0] = (uint8_t)isid(&w->p);
      }
    }
    NQWKEND(w);
    return rc;
  }
  }
  pack(out, a);
  return rc;
}
