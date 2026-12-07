/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Ed448 (RFC 8032 section 5.2), pure, with an optional context: for the
 * composite signature SLH-DSA-SHAKE-256s+ML-DSA-87+Ed448 (api/sig.c).
 * Not Ed448ph.
 *
 * The field is X448's (xdh/f448.h). Points are projective (X : Y : Z)
 * and added with the formulas of RFC 8032 section 5.2.4, which are
 * complete on edwards448 (d is not a square), so doubling is the same
 * addition and no input is an exception. Scalar multiplication is a
 * Montgomery ladder over 448 bits with masked swaps, and every scalar
 * operation (mod L, r + k s) is a fixed sequence of word operations: time
 * depends on neither the secret scalar nor the nonce. Signing is RFC
 * 8032's deterministic one and is not masked (Ed25519's is, ed.c).
 *
 * Verification is strict, as Ed25519's: A and R must be canonical
 * encodings of points, A must be of order L (not the identity, no
 * small-order part), S below L, and [S]B = R + [k]A is checked on the
 * encodings. */
#include <string.h>

#include "core/int.h"
#include "ed/ed.h"
#include "hash/h.h"
#include "xdh/f448.h"

typedef struct {
  fe x, y, z;
} pt;

/* the base point B of RFC 8032 section 5.2, little-endian */
static const uint8_t bx[56] = {
    0x5e, 0xc0, 0x0c, 0xc7, 0x2b, 0xa8, 0x26, 0x26, 0x8e, 0x93, 0x00, 0x8b,
    0xe1, 0x80, 0x3b, 0x43, 0x11, 0x65, 0xb6, 0x2a, 0xf7, 0x1a, 0xae, 0x12,
    0x64, 0xa4, 0xd3, 0xa3, 0x24, 0xe3, 0x6d, 0xea, 0x67, 0x17, 0x0f, 0x47,
    0x70, 0x65, 0x14, 0x9e, 0xda, 0x36, 0xbf, 0x22, 0xa6, 0x15, 0x1d, 0x22,
    0xed, 0x0d, 0xed, 0x6b, 0xc6, 0x70, 0x19, 0x4f};
static const uint8_t by[56] = {
    0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e,
    0x2c, 0x13, 0xbd, 0xfd, 0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a,
    0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c, 0x78, 0x87, 0x40, 0x98, 0xa3, 0x6c,
    0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37, 0x20, 0x76, 0x88,
    0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69};
/* the group order L = 2^446 - 13818066809895115352007386748515426880336692
 * 474882178609894547503885, in 32-bit words, little-endian */
static const uint32_t lw[15] = {
    0xab5844f3u, 0x2378c292u, 0x8dc58f55u, 0x216cc272u, 0xaed63690u,
    0xc44edb49u, 0x7cca23e9u, 0xffffffffu, 0xffffffffu, 0xffffffffu,
    0xffffffffu, 0xffffffffu, 0xffffffffu, 0x3fffffffu, 0x00000000u};

static void ident(pt *p) {
  memset(p, 0, sizeof *p);
  p->y[0] = 1;
  p->z[0] = 1;
}

static void base(pt *p) {
  unpack(p->x, bx);
  unpack(p->y, by);
  memset(p->z, 0, sizeof p->z);
  p->z[0] = 1;
}

/* r = p + q (r may be p or q); d = -39081 */
static void padd(pt *r, const pt *p, const pt *q) {
  fe a, b, c, d, e, f, g, h;
  mul(a, p->z, q->z);
  mul(b, a, a);
  mul(c, p->x, q->x);
  mul(d, p->y, q->y);
  mul(e, c, d);
  mul1(e, e, 39081); /* e = -d C D */
  add(f, b, e);      /* F = B - d C D */
  sub(g, b, e);      /* G = B + d C D */
  add(h, p->x, p->y);
  add(e, q->x, q->y);
  mul(h, h, e);
  sub(h, h, c);
  sub(h, h, d);
  sub(d, d, c);
  mul(r->x, a, f);
  mul(r->x, r->x, h);
  mul(r->y, a, g);
  mul(r->y, r->y, d);
  mul(r->z, f, g);
  nqwipe(a, sizeof a);
  nqwipe(b, sizeof b);
  nqwipe(c, sizeof c);
  nqwipe(d, sizeof d);
  nqwipe(e, sizeof e);
  nqwipe(f, sizeof f);
  nqwipe(g, sizeof g);
  nqwipe(h, sizeof h);
}

static void pswap(pt *p, pt *q, uint32_t b) {
  cswap(p->x, q->x, b);
  cswap(p->y, q->y, b);
  cswap(p->z, q->z, b);
}

/* r = [s]p, s 448 bits (56 bytes), a ladder with masked swaps */
static void smul(pt *r, const pt *p, const uint8_t s[56]) {
  pt r0, r1;
  uint32_t sw = 0, b;
  int i;
  ident(&r0);
  r1 = *p;
  for (i = 447; i >= 0; i--) {
    b = (uint32_t)(s[i >> 3] >> (i & 7)) & 1u;
    sw ^= b;
    pswap(&r0, &r1, sw);
    sw = b;
    padd(&r1, &r0, &r1);
    padd(&r0, &r0, &r0);
  }
  pswap(&r0, &r1, sw);
  *r = r0;
  nqwipe(&r0, sizeof r0);
  nqwipe(&r1, sizeof r1);
}

/* the 57-byte encoding: y, and the low bit of x in the top bit */
static void enc(uint8_t o[57], const pt *p) {
  fe zi, x, y;
  uint8_t xb[56];
  inv(zi, p->z);
  mul(x, p->x, zi);
  mul(y, p->y, zi);
  pack(o, y);
  pack(xb, x);
  o[56] = (uint8_t)((xb[0] & 1u) << 7);
  nqwipe(zi, sizeof zi);
  nqwipe(x, sizeof x);
  nqwipe(y, sizeof y);
  nqwipe(xb, sizeof xb);
}

/* r = a^((p - 3) / 4); (p - 3) / 4 = 2^446 - 2^222 - 1 has bits 445 to 0
 * set but 222, and is public */
static void pw(fe r, const fe a) {
  fe t;
  int i;
  memcpy(t, a, sizeof t);
  for (i = 444; i >= 0; i--) {
    mul(t, t, t);
    if (i != 222) mul(t, t, a);
  }
  memcpy(r, t, sizeof t);
}

static int feeq(const fe a, const fe b) {
  uint8_t x[56], y[56];
  pack(x, a);
  pack(y, b);
  return memcmp(x, y, 56) == 0;
}

/* RFC 8032 section 5.2.3, of public data: NQEDEC when s is not the
 * canonical encoding of a point */
static int dec(pt *p, const uint8_t s[57]) {
  fe y, u, v, t, w, x, one, zero;
  uint8_t c[56];
  int x0 = s[56] >> 7, i, nz = 0;
  if ((s[56] & 0x7f) != 0) return NQEDEC;
  unpack(y, s);
  pack(c, y);
  if (memcmp(c, s, 56) != 0) return NQEDEC; /* y >= p */
  memset(one, 0, sizeof one);
  memset(zero, 0, sizeof zero);
  one[0] = 1;
  mul(u, y, y);
  mul1(v, u, 39081);
  sub(v, zero, v); /* d y^2 */
  sub(u, u, one);  /* u = y^2 - 1 */
  sub(v, v, one);  /* v = d y^2 - 1 */
  /* x = u^3 v (u^5 v^3)^((p - 3) / 4) */
  mul(t, u, u);
  mul(t, t, t);
  mul(t, t, u);
  mul(w, v, v);
  mul(w, w, v);
  mul(t, t, w);
  pw(t, t);
  mul(w, u, u);
  mul(w, w, u);
  mul(w, w, v);
  mul(x, w, t);
  /* v x^2 = u, or there is no square root */
  mul(w, x, x);
  mul(w, w, v);
  if (!feeq(w, u)) return NQEDEC;
  pack(c, x);
  for (i = 0; i < 56; i++) nz |= c[i];
  if (nz == 0 && x0 == 1) return NQEDEC;
  if ((c[0] & 1) != x0) sub(x, zero, x);
  memcpy(p->x, x, sizeof x);
  memcpy(p->y, y, sizeof y);
  memcpy(p->z, one, sizeof one);
  return NQOK;
}

/* r = x mod L, x of n bytes, little-endian: a bit at a time from the
 * top, r = 2 r + bit, then L off under a mask when r >= L */
static void modl(uint8_t r[57], const uint8_t *x, size_t n) {
  uint32_t a[15], t[15], m, c, nc;
  uint64_t d, b;
  int i, j;
  memset(a, 0, sizeof a);
  for (i = (int)(n * 8) - 1; i >= 0; i--) {
    c = (uint32_t)(x[i >> 3] >> (i & 7)) & 1u;
    for (j = 0; j < 15; j++) {
      nc = a[j] >> 31;
      a[j] = (a[j] << 1) | c;
      c = nc;
    }
    b = 0;
    for (j = 0; j < 15; j++) {
      d = (uint64_t)a[j] - lw[j] - b;
      t[j] = (uint32_t)d;
      b = d >> 63;
    }
    m = nqctbar(0u - (uint32_t)b); /* all ones when a < L: keep a */
    for (j = 0; j < 15; j++) a[j] = (a[j] & m) | (t[j] & ~m);
  }
  for (i = 0; i < 57; i++) r[i] = (uint8_t)(a[i >> 2] >> (8 * (i & 3)));
  nqwipe(a, sizeof a);
  nqwipe(t, sizeof t);
}

/* s = (r + k a) mod L; k, r below L, a the clamped scalar */
static void muladd(uint8_t s[57], const uint8_t k[57], const uint8_t a[57],
                   const uint8_t r[57]) {
  uint64_t c[114];
  uint8_t x[114];
  int i, j;
  memset(c, 0, sizeof c);
  for (i = 0; i < 57; i++) {
    for (j = 0; j < 57; j++) c[i + j] += (uint64_t)k[i] * a[j];
  }
  for (i = 0; i < 57; i++) c[i] += r[i];
  for (i = 0; i < 113; i++) {
    c[i + 1] += c[i] >> 8;
    x[i] = (uint8_t)c[i];
  }
  x[113] = (uint8_t)c[113];
  modl(s, x, sizeof x);
  nqwipe(c, sizeof c);
  nqwipe(x, sizeof x);
}

/* SHAKE256(dom4(0, ctx) || a || b || c || msg, 114) mod L */
static void hdom(uint8_t out[57], const uint8_t *ctx, size_t ctxlen,
                 const uint8_t *a, size_t an, const uint8_t *b, size_t bn,
                 const uint8_t *msg, size_t msglen) {
  static const uint8_t sig[8] = {'S', 'i', 'g', 'E', 'd', '4', '4', '8'};
  uint8_t h[114], f[2];
  nqkctx k;
  f[0] = 0;
  f[1] = (uint8_t)ctxlen;
  nqshkini(&k, 256);
  nqkabs(&k, sig, sizeof sig);
  nqkabs(&k, f, 2);
  if (ctxlen > 0) nqkabs(&k, ctx, ctxlen);
  nqkabs(&k, a, an);
  if (bn > 0) nqkabs(&k, b, bn);
  if (msglen > 0) nqkabs(&k, msg, msglen);
  nqksqz(&k, h, sizeof h);
  modl(out, h, sizeof h);
  nqwipe(&k, sizeof k);
  nqwipe(h, sizeof h);
}

/* h = SHAKE256(sk, 114), its first half clamped into s */
static void expand(const uint8_t sk[NQED4SK], uint8_t h[114]) {
  nqshk(256, sk, NQED4SK, h, 114);
  h[0] &= 0xfc;
  h[55] |= 0x80;
  h[56] = 0;
}

int nqed4kg(const uint8_t sk[NQED4SK], uint8_t pk[NQED4PK]) {
  uint8_t h[114];
  pt b, a;
  if (sk == NULL || pk == NULL) return NQEARG;
  expand(sk, h);
  base(&b);
  smul(&a, &b, h);
  enc(pk, &a);
  nqwipe(h, sizeof h);
  nqwipe(&a, sizeof a);
  return NQOK;
}

int nqed4sign(const uint8_t sk[NQED4SK], const uint8_t *msg, size_t msglen,
              const uint8_t *ctx, size_t ctxlen, uint8_t sig[NQED4SIG]) {
  uint8_t h[114], pk[NQED4PK], r[57], k[57], rb[57];
  pt b, p;
  if (sk == NULL || sig == NULL || (msg == NULL && msglen > 0) ||
      (ctx == NULL && ctxlen > 0) || ctxlen > 255) {
    return NQEARG;
  }
  expand(sk, h);
  base(&b);
  smul(&p, &b, h);
  enc(pk, &p);
  hdom(r, ctx, ctxlen, h + 57, 57, NULL, 0, msg, msglen);
  smul(&p, &b, r);
  enc(rb, &p);
  hdom(k, ctx, ctxlen, rb, 57, pk, 57, msg, msglen);
  muladd(sig + 57, k, h, r);
  memcpy(sig, rb, 57);
  nqwipe(h, sizeof h);
  nqwipe(r, sizeof r);
  nqwipe(&p, sizeof p);
  return NQOK;
}

/* whether S (57 bytes) is below L; public */
static int below(const uint8_t s[57]) {
  int i;
  for (i = 56; i >= 0; i--) {
    uint8_t l = (uint8_t)(lw[i >> 2] >> (8 * (i & 3)));
    if (s[i] != l) return s[i] < l;
  }
  return 0;
}

int nqed4vrfy(const uint8_t pk[NQED4PK], const uint8_t *msg, size_t msglen,
              const uint8_t *ctx, size_t ctxlen,
              const uint8_t sig[NQED4SIG]) {
  uint8_t k[57], e1[57], e2[57], l[57];
  pt a, r, b, p, q;
  int i;
  if (pk == NULL || sig == NULL || (msg == NULL && msglen > 0) ||
      (ctx == NULL && ctxlen > 0) || ctxlen > 255) {
    return NQEARG;
  }
  if (dec(&a, pk) != NQOK) return NQEDEC;
  /* A of order L: [L]A is the identity, and A is not */
  for (i = 0; i < 57; i++) l[i] = (uint8_t)(lw[i >> 2] >> (8 * (i & 3)));
  smul(&p, &a, l);
  {
    fe z;
    memset(z, 0, sizeof z);
    if (!feeq(p.x, z) || !feeq(p.y, p.z)) return NQEDEC;
    if (feeq(a.x, z)) return NQEDEC;
  }
  if (dec(&r, sig) != NQOK || !below(sig + 57)) return NQEVRFY;
  hdom(k, ctx, ctxlen, sig, 57, pk, 57, msg, msglen);
  base(&b);
  smul(&p, &b, sig + 57);
  smul(&q, &a, k);
  padd(&q, &q, &r);
  enc(e1, &p);
  enc(e2, &q);
  return memcmp(e1, e2, 57) == 0 ? NQOK : NQEVRFY;
}
