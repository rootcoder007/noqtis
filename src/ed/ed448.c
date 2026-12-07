/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Ed448 (RFC 8032 section 5.2), for the ML-DSA-87+Ed448 keys of
 * OpenPGP (RFC 9980). Internal: not part of the public API.
 *
 * The field is the one of X448 (xdh/x448.c): sixteen limbs of 28 bits,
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

#define M28 0x0fffffffu

typedef uint32_t fe[16];

/* ---- the field (as xdh/x448.c) ---- */

static void carry(fe a) {
  uint32_t c;
  int i;
  for (i = 0; i < 15; i++) {
    a[i + 1] += a[i] >> 28;
    a[i] &= M28;
  }
  c = a[15] >> 28;
  a[15] &= M28;
  a[0] += c;
  a[8] += c;
  a[1] += a[0] >> 28;
  a[0] &= M28;
  a[9] += a[8] >> 28;
  a[8] &= M28;
}

static void add(fe r, const fe a, const fe b) {
  int i;
  for (i = 0; i < 16; i++) r[i] = a[i] + b[i];
  carry(r);
}

/* r = a - b + 2p */
static void sub(fe r, const fe a, const fe b) {
  int i;
  for (i = 0; i < 16; i++)
    r[i] = a[i] + (i == 8 ? 0x1ffffffcu : 0x1ffffffeu) - b[i];
  carry(r);
}

static void red(fe r, uint64_t c[16]) {
  int i, k;
  for (k = 0; k < 2; k++) {
    uint64_t t;
    for (i = 0; i < 15; i++) {
      c[i + 1] += c[i] >> 28;
      c[i] &= M28;
    }
    t = c[15] >> 28;
    c[15] &= M28;
    c[0] += t;
    c[8] += t;
  }
  for (i = 0; i < 16; i++) r[i] = (uint32_t)c[i];
  carry(r);
}

static void mul(fe r, const fe a, const fe b) {
  uint64_t c[31];
  int i, j;
  memset(c, 0, sizeof c);
  for (i = 0; i < 16; i++)
    for (j = 0; j < 16; j++) c[i + j] += (uint64_t)a[i] * b[j];
  for (i = 30; i >= 16; i--) {
    c[i - 16] += c[i];
    c[i - 8] += c[i];
  }
  red(r, c);
}

static void mul1(fe r, const fe a, uint32_t k) {
  uint64_t c[16];
  int i;
  for (i = 0; i < 16; i++) c[i] = (uint64_t)a[i] * k;
  red(r, c);
}

/* 1 / a, by the public exponent p - 2 */
static void inv(fe r, const fe a) {
  fe t;
  int i;
  memcpy(t, a, sizeof t);
  for (i = 446; i >= 0; i--) {
    mul(t, t, t);
    if (i != 224 && i != 1) mul(t, t, a);
  }
  memcpy(r, t, sizeof t);
  nqwipe(t, sizeof t);
}

static void unpack(fe r, const uint8_t s[56]) {
  uint64_t acc = 0;
  unsigned bits = 0;
  int i = 0, j;
  for (j = 0; j < 56; j++) {
    acc |= (uint64_t)s[j] << bits;
    bits += 8;
    if (bits >= 28) {
      r[i++] = (uint32_t)(acc & M28);
      acc >>= 28;
      bits -= 28;
    }
  }
}

static void pack(uint8_t s[56], const fe a) {
  fe t, u;
  uint32_t c, m;
  uint64_t acc = 0;
  unsigned bits = 0;
  int i, j = 0;
  memcpy(t, a, sizeof t);
  carry(t);
  carry(t);
  carry(t);
  memcpy(u, t, sizeof u);
  u[0] += 1;
  u[8] += 1;
  for (i = 0; i < 15; i++) {
    u[i + 1] += u[i] >> 28;
    u[i] &= M28;
  }
  c = u[15] >> 28;
  u[15] &= M28;
  m = nqctbar(0u - c);
  for (i = 0; i < 16; i++) t[i] ^= m & (t[i] ^ u[i]);
  for (i = 0; i < 16; i++) {
    acc |= (uint64_t)t[i] << bits;
    bits += 28;
    while (bits >= 8) {
      s[j++] = (uint8_t)acc;
      acc >>= 8;
      bits -= 8;
    }
  }
  nqwipe(t, sizeof t);
  nqwipe(u, sizeof u);
}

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
  fe a, b, c, d, e, f, g, h;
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
  sub(g, d, c);
  sub(h, b, a);
  mul(r->x, e, f);
  mul(r->y, g, h);
  mul(r->t, e, h);
  mul(r->z, f, g);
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
 * curve */
static int dec(pt *p, const uint8_t s[57]) {
  static const fe one = {1};
  fe y2, u, v, w, x, t;
  uint8_t a[56], b[56];
  int i;
  if ((s[56] & 0x7f) != 0) return NQEDEC;
  unpack(p->y, s);
  pack(a, p->y);
  if (memcmp(a, s, 56) != 0) return NQEDEC; /* y >= p */
  /* x^2 = (y^2 - 1) / (d y^2 - 1) = (1 - y^2) / (39081 y^2 + 1) */
  mul(y2, p->y, p->y);
  sub(u, one, y2);
  mul1(v, y2, 39081);
  add(v, v, one);
  inv(v, v);
  mul(w, u, v);
  /* x = w^((p + 1) / 4) = (w^(2^224 - 1))^(2^222) */
  memcpy(x, w, sizeof x);
  for (i = 1; i < 224; i++) {
    mul(x, x, x);
    mul(x, x, w);
  }
  for (i = 0; i < 222; i++) mul(x, x, x);
  mul(t, x, x);
  pack(a, t);
  pack(b, w);
  if (memcmp(a, b, 56) != 0) return NQEDEC; /* not a square */
  pack(a, x);
  for (i = 0, b[0] = 0; i < 56; i++) b[0] |= a[i];
  if (b[0] == 0 && (s[56] >> 7) != 0) return NQEDEC;
  if ((a[0] & 1) != (s[56] >> 7)) {
    static const fe zero = {0};
    sub(x, zero, x);
  }
  memcpy(p->x, x, sizeof x);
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

/* o = (r + k s) mod L, all 57 bytes little-endian */
static void muladd(uint8_t o[57], const uint8_t r[57], const uint8_t k[57],
                   const uint8_t s[57]) {
  uint32_t c[115];
  uint8_t p[115];
  int i, j;
  memset(c, 0, sizeof c);
  for (i = 0; i < 57; i++) {
    c[i] += r[i];
    for (j = 0; j < 57; j++) c[i + j] += (uint32_t)k[i] * s[j];
  }
  for (i = 0; i < 114; i++) {
    c[i + 1] += c[i] >> 8;
    p[i] = (uint8_t)c[i];
  }
  p[114] = (uint8_t)c[114];
  modl(o, p, sizeof p);
  nqwipe(c, sizeof c);
  nqwipe(p, sizeof p);
}

/* SHAKE256(dom4(0, ctx) || a || b || msg, 114) mod L */
static int hdom(uint8_t o[57], const uint8_t *ctx, size_t cn,
                const uint8_t *a, size_t an, const uint8_t *b, size_t bn,
                const uint8_t *msg, size_t n) {
  nqhctx h;
  uint8_t d[114], pre[10] = {'S', 'i', 'g', 'E', 'd', '4', '4', '8', 0, 0};
  int rc;
  pre[9] = (uint8_t)cn;
  rc = nqhini(&h, NQSHK256);
  if (rc == NQOK) rc = nqhupd(&h, pre, sizeof pre);
  if (rc == NQOK && cn > 0) rc = nqhupd(&h, ctx, cn);
  if (rc == NQOK && an > 0) rc = nqhupd(&h, a, an);
  if (rc == NQOK && bn > 0) rc = nqhupd(&h, b, bn);
  if (rc == NQOK && n > 0) rc = nqhupd(&h, msg, n);
  if (rc == NQOK) rc = nqhfin(&h, d, sizeof d);
  if (rc == NQOK) modl(o, d, sizeof d);
  nqwipe(d, sizeof d);
  nqwipe(&h, sizeof h);
  return rc;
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

int nqe4sign(const uint8_t sk[NQE4SK], const uint8_t *msg, size_t n,
             const uint8_t *ctx, size_t cn, uint8_t sig[NQE4SIG]) {
  uint8_t s[57], pre[57], pk[57], r[57], k[57];
  pt b, p;
  int rc;
  if (sk == NULL || sig == NULL || (msg == NULL && n != 0) ||
      (ctx == NULL && cn != 0) || cn > 255)
    return NQEARG;
  rc = expand(sk, s, pre);
  if (rc == NQOK) rc = dec(&b, bb);
  if (rc == NQOK) {
    smul(&p, &b, s);
    enc(pk, &p);
    rc = hdom(r, ctx, cn, pre, 57, NULL, 0, msg, n);
  }
  if (rc == NQOK) {
    smul(&p, &b, r);
    enc(sig, &p);
    rc = hdom(k, ctx, cn, sig, 57, pk, 57, msg, n);
  }
  if (rc == NQOK) muladd(sig + 57, r, k, s);
  nqwipe(s, sizeof s);
  nqwipe(pre, sizeof pre);
  nqwipe(r, sizeof r);
  nqwipe(&p, sizeof p);
  return rc;
}

int nqe4vrfy(const uint8_t pk[NQE4PK], const uint8_t *msg, size_t n,
             const uint8_t *ctx, size_t cn, const uint8_t sig[NQE4SIG]) {
  static const uint8_t id[57] = {1};
  uint8_t k[57], e1[57], e2[57];
  pt a, r, b, p, q;
  int i;
  if (pk == NULL || sig == NULL || (msg == NULL && n != 0) ||
      (ctx == NULL && cn != 0) || cn > 255)
    return NQEARG;
  if (memcmp(pk, id, 57) == 0 || dec(&a, pk) != NQOK) return NQEDEC;
  /* A of order L: [L]A is the identity (no small-order part) */
  smul(&p, &a, lb);
  enc(e1, &p);
  if (memcmp(e1, id, 57) != 0) return NQEDEC;
  if (dec(&r, sig) != NQOK) return NQEVRFY;
  /* S < L, compared from the top */
  for (i = 56; i >= 0 && sig[57 + i] == lb[i]; i--) {
  }
  if (i < 0 || sig[57 + i] > lb[i]) return NQEVRFY;
  if (hdom(k, ctx, cn, sig, 57, pk, 57, msg, n) != NQOK) return NQEVRFY;
  if (dec(&b, bb) != NQOK) return NQEVRFY;
  smul(&p, &b, sig + 57);
  smul(&q, &a, k);
  padd(&q, &q, &r);
  enc(e1, &p);
  enc(e2, &q);
  return memcmp(e1, e2, 57) == 0 ? NQOK : NQEVRFY;
}
