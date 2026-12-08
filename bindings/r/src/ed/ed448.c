/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Ed448 (RFC 8032 section 5.2), for the ML-DSA-87+Ed448 keys of
 * OpenPGP (RFC 9980). Internal: not part of the public API.
 *
 * The field is xdh/f448.h, shared with X448: sixteen limbs of 28 bits,
 * 2^448 = 2^224 + 1 folding a product's top half back. Points are in
 * extended coordinates (X:Y:Z:T), added with the complete formula of
 * Hisil et al. for a = 1 (d = -39081 is not a square, so it holds for
 * every pair of points, doubling included). Scalar multiplication
 * doubles and adds every bit, keeping the sum under a mask, and scalars
 * mod L are reduced a bit at a time with a masked subtraction: time
 * depends on neither the secret scalar nor the nonce.
 *
 * Signing is RFC 8032's deterministic signing; ed.c's masking of the
 * Ed25519 scalar is not repeated here (the OpenPGP caller verifies
 * every signature before giving it out, which stops a fault from
 * showing the key). Verification is strict: A and R canonical points,
 * A of order L, S below L, and [S]B = R + [k]A on the encodings. */
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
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

static void pcmov(pt *r, const pt *q, uint32_t bit) {
  uint32_t m = nqctbar(0u - bit);
  int i;
  for (i = 0; i < 16; i++) {
    r->x[i] ^= m & (r->x[i] ^ q->x[i]);
    r->y[i] ^= m & (r->y[i] ^ q->y[i]);
    r->z[i] ^= m & (r->z[i] ^ q->z[i]);
    r->t[i] ^= m & (r->t[i] ^ q->t[i]);
  }
}

/* r = [k]p, k 57 bytes little-endian, every one of its 456 bits */
static void smul(pt *r, const pt *p, const uint8_t k[57]) {
  pt q, s;
  int i;
  p0(&s);
  for (i = 455; i >= 0; i--) {
    padd(&s, &s, &s);
    padd(&q, &s, p);
    pcmov(&s, &q, (uint32_t)(k[i >> 3] >> (i & 7)) & 1u);
  }
  *r = s;
  nqwipe(&q, sizeof q);
  nqwipe(&s, sizeof s);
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

/* a public encoding to a point: NQEDEC unless canonical and on the
 * curve. The work is done in p's own coordinates: v and w in z and t,
 * x in x. */
static int dec(pt *p, const uint8_t s[57]) {
  static const fe one = {1};
  uint32_t *const v = p->z, *const w = p->t, *const x = p->x;
  uint8_t a[56], b[56];
  int i;
  if ((s[56] & 0x7f) != 0) return NQEDEC;
  unpack(p->y, s);
  pack(a, p->y);
  if (!nqcteq(a, s, 56)) return NQEDEC; /* y >= p */
  /* x^2 = (y^2 - 1) / (d y^2 - 1) = (1 - y^2) / (39081 y^2 + 1) */
  mul(v, p->y, p->y);
  sub(w, one, v);
  mul1(v, v, 39081);
  add(v, v, one);
  inv(v, v);
  mul(w, w, v);
  /* x = w^((p + 1) / 4) = (w^(2^224 - 1))^(2^222) */
  memcpy(x, w, sizeof(fe));
  for (i = 1; i < 224; i++) {
    mul(x, x, x);
    mul(x, x, w);
  }
  for (i = 0; i < 222; i++) mul(x, x, x);
  mul(v, x, x);
  pack(a, v);
  pack(b, w);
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
  pt b, a;
  int rc;
  if (sk == NULL || pk == NULL) return NQEARG;
  rc = expand(sk, s, pre);
  if (rc == NQOK) rc = dec(&b, bb);
  if (rc == NQOK) {
    smul(&a, &b, s);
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
  pt a, r, b, p, q;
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
    if (rc == NQOK) rc = dec(&w->b, bb);
    if (rc == NQOK) {
      smul(&w->p, &w->b, s);
      enc(pk, &w->p);
      hdom(r, ctx, cn, pre, 57, NULL, 0, msg, n);
      smul(&w->p, &w->b, r);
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
  uint8_t k[57], e1[57], e2[57];
  int i;
  if (nqcteq(pk, id, 57) || dec(&w->a, pk) != NQOK) return NQEDEC;
  /* A of order L: [L]A is the identity (no small-order part) */
  smul(&w->p, &w->a, lb);
  enc(e1, &w->p);
  if (!nqcteq(e1, id, 57)) return NQEDEC;
  if (dec(&w->r, sig) != NQOK) return NQEVRFY;
  /* S < L, compared from the top */
  for (i = 56; i >= 0 && sig[57 + i] == lb[i]; i--) {
  }
  if (i < 0 || sig[57 + i] > lb[i]) return NQEVRFY;
  hdom(k, ctx, cn, sig, 57, pk, 57, msg, n);
  if (dec(&w->b, bb) != NQOK) return NQEVRFY;
  smul(&w->p, &w->b, sig + 57);
  smul(&w->q, &w->a, k);
  padd(&w->q, &w->q, &w->r);
  enc(e1, &w->p);
  enc(e2, &w->q);
  return nqcteq(e1, e2, 57) ? NQOK : NQEVRFY;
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
