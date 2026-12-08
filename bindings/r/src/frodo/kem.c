/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* FrodoKEM (frodo.h): LWE over Z_q^(n x n) with q = 2^15 or 2^16, the
 * matrix A expanded from a 16-byte seed with AES-128 or SHAKE128, and the
 * salted Fujisaki-Okamoto transform with implicit rejection.
 *
 * Arithmetic is mod 2^16 in unsigned 32-bit products truncated to 16
 * bits; for q = 2^15 the top bit is dropped when a matrix is packed or
 * compared, as the reference does. A is made one row at a time and never
 * held whole.
 *
 * Constant time: no branch and no memory index depends on a secret. The
 * sampler counts table entries below the draw with subtractions; the
 * decapsulation check ORs every difference together and picks k' or s
 * with a mask. A, its seed, the public key and the ciphertext are public;
 * the secrets (S, S', E, E', E'', u, the seeds) only enter products,
 * sums and masks.
 *
 * AES-128 for A: seedA and every block are public, so A is made with an
 * S-box table (pubaes below), about 30 times faster than the bitsliced,
 * constant-time nqaes2 the rest of the library needs for secret keys.
 * The round keys come from nqaesk; the S-box is computed, not stored. */
#include <string.h>

#include "aead/aead.h"
#include "core/cpu.h"
#include "core/int.h"
#include "frodo/frodo.h"
#include "hash/h.h"

/* ctgrind (tests/tfrodoct.c): seedA is SHAKE of the secret z, and the
 * public key carries it, so it is declassified once made; so is the
 * public key that the secret key holds. A no-op otherwise. */
#ifdef NQCTGRIND
#include <valgrind/memcheck.h>
#define NQFRPUB(p, n) ((void)VALGRIND_MAKE_MEM_DEFINED((p), (n)))
#else
#define NQFRPUB(p, n) ((void)0)
#endif

static const uint16_t cdf640[13] = {4643,  13363, 20579, 25843, 29227,
                                    31145, 32103, 32525, 32689, 32745,
                                    32762, 32766, 32767};
static const uint16_t cdf976[11] = {5638,  15915, 23689, 28571,
                                    31116, 32217, 32613, 32731,
                                    32760, 32766, 32767};
static const uint16_t cdf1344[7] = {9142,  23462, 30338, 32361,
                                    32725, 32765, 32767};

/* n, d, b, sec, se, salt, aes, shk, ncdf, cdf, pk, sk, ct */
#define P640(se, sa, a, ct)                                                \
  {640, 15, 2, 16, se, sa, a, 128, 13, cdf640, 9616, 19888, ct}
#define P976(se, sa, a, ct)                                                \
  {976, 16, 3, 24, se, sa, a, 256, 11, cdf976, 15632, 31296, ct}
#define P1344(se, sa, a, ct)                                               \
  {1344, 16, 4, 32, se, sa, a, 256, 7, cdf1344, 21520, 43088, ct}

/* in nqkalg order: FrodoKEM 640/976/1344 AES, SHAKE; then eFrodoKEM */
static const nqfrp pars[12] = {
    P640(32, 32, 1, 9752),   P640(32, 32, 0, 9752),
    P976(48, 48, 1, 15792),  P976(48, 48, 0, 15792),
    P1344(64, 64, 1, 21696), P1344(64, 64, 0, 21696),
    P640(16, 0, 1, 9720),    P640(16, 0, 0, 9720),
    P976(24, 0, 1, 15744),   P976(24, 0, 0, 15744),
    P1344(32, 0, 1, 21632),  P1344(32, 0, 0, 21632),
};

const nqfrp *nqfrpar(nqkalg alg) {
  if (alg < NQFR640A || alg > NQEFR1344S) return NULL;
  return &pars[alg - NQFR640A];
}

/* the working memory: sized for n = 1344 */
typedef struct {
  uint16_t r[2 * NQFRN * 8 + 64]; /* S^T or S', E or E', E'' */
  uint16_t m1[NQFRN * 8];         /* B (key generation), B' */
  uint16_t m2[NQFRN * 8];         /* B unpacked from the public key */
  uint16_t m3[NQFRN * 8];         /* B'' (decapsulation) */
  uint16_t st[NQFRN * 8];         /* S^T from the secret key */
  uint16_t row[4 * NQFRN];        /* four rows of A, NQFRN apart */
  uint16_t c[64], v[64];
  uint8_t sb[256];                /* the AES S-box, for pubaes */
} frwk;

static uint8_t xt(uint8_t a) {
  return (uint8_t)((a << 1) ^ ((a >> 7) * 0x1b));
}

static uint8_t rotl8(uint8_t x, unsigned k) {
  return (uint8_t)((x << k) | (x >> (8 - k)));
}

/* the S-box of FIPS 197 section 5.1.1: p runs over the multiplicative
 * group by powers of 3, q over the inverses by powers of 3^-1 */
static void mksbox(uint8_t sb[256]) {
  uint8_t p = 1, q = 1;
  do {
    p = (uint8_t)(p ^ xt(p));
    q = (uint8_t)(q ^ (q << 1));
    q = (uint8_t)(q ^ (q << 2));
    q = (uint8_t)(q ^ (q << 4));
    if (q & 0x80) q ^= 0x09;
    sb[p] = (uint8_t)(q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^
                      rotl8(q, 4) ^ 0x63);
  } while (p != 1);
  sb[0] = 0x63;
}

/* AES encryption of one block of public data under a public key, in
 * place, with table lookups (never for secrets) */
static void pubaes(const nqaes *k, const uint8_t sb[256], uint8_t *s) {
  uint8_t o[16];
  unsigned r, c, i;
  for (i = 0; i < 16; i++) s[i] ^= k->rk[i];
  for (r = 1; r <= k->nr; r++) {
    for (c = 0; c < 4; c++) {
      for (i = 0; i < 4; i++) o[i + 4 * c] = sb[s[i + 4 * ((c + i) & 3)]];
    }
    for (c = 0; c < 4 && r != k->nr; c++) {
      uint8_t *a = o + 4 * c;
      uint8_t t = (uint8_t)(a[0] ^ a[1] ^ a[2] ^ a[3]), a0 = a[0];
      a[0] = (uint8_t)(a[0] ^ t ^ xt((uint8_t)(a[0] ^ a[1])));
      a[1] = (uint8_t)(a[1] ^ t ^ xt((uint8_t)(a[1] ^ a[2])));
      a[2] = (uint8_t)(a[2] ^ t ^ xt((uint8_t)(a[2] ^ a[3])));
      a[3] = (uint8_t)(a[3] ^ t ^ xt((uint8_t)(a[3] ^ a0)));
    }
    for (i = 0; i < 16; i++) s[i] = (uint8_t)(o[i] ^ k->rk[16 * r + i]);
  }
}

/* 16-bit little-endian words, converted in place from the bytes at w */
static void lew(uint16_t *w, size_t n) {
  const uint8_t *b = (const uint8_t *)w;
  size_t i;
  for (i = 0; i < n; i++) {
    w[i] = (uint16_t)(b[2 * i] | (unsigned)b[2 * i + 1] << 8);
  }
}

/* row i of A (Gen, sections 6.7.1 and 6.7.2), not reduced mod q */
static void arow(const nqfrp *p, const nqaes *ak, const uint8_t *sb,
                 const uint8_t sa[16], unsigned i, uint16_t *row) {
  uint8_t *b = (uint8_t *)row;
  if (p->aes) {
    unsigned j;
    for (j = 0; j < p->n; j += 16) {
      uint8_t *o = b + 2 * j;
      memset(o, 0, 32);
      o[0] = o[16] = (uint8_t)i;
      o[1] = o[17] = (uint8_t)(i >> 8);
      o[2] = (uint8_t)j;
      o[3] = (uint8_t)(j >> 8);
      o[18] = (uint8_t)(j + 8);
      o[19] = (uint8_t)((j + 8) >> 8);
      pubaes(ak, sb, o);
      pubaes(ak, sb, o + 16);
    }
  } else {
    uint8_t in[18];
    in[0] = (uint8_t)i;
    in[1] = (uint8_t)(i >> 8);
    memcpy(in + 2, sa, 16);
    nqshk(128, in, sizeof in, b, 2 * (size_t)p->n);
  }
  lew(row, p->n);
}

/* Sample (section 6.5) over n draws, in place */
static void sample(const nqfrp *p, uint16_t *s, size_t n) {
  size_t i;
  unsigned j;
  for (i = 0; i < n; i++) {
    uint32_t t = (uint32_t)(s[i] >> 1), sg = s[i] & 1u, e = 0;
    for (j = 0; j + 1 < p->ncdf; j++) {
      e += (uint32_t)(((uint32_t)p->cdf[j] - t) >> 31);
    }
    s[i] = (uint16_t)(((0u - sg) ^ e) + sg);
  }
}

/* r = SHAKE(dom || seed, 2n bytes) as n words, sampled */
static void draw(const nqfrp *p, uint8_t dom, const uint8_t *seed,
                 size_t sl, uint16_t *r, size_t n) {
  nqkctx k;
  nqshkini(&k, p->shk);
  nqkabs(&k, &dom, 1);
  nqkabs(&k, seed, sl);
  nqksqz(&k, (uint8_t *)r, 2 * n);
  nqwipe(&k, sizeof k);
  lew(r, n);
  sample(p, r, n);
}

/* Pack (section 6.4): the d low bits of each word, most significant
 * first, as one bit string */
static void pack(uint8_t *out, const uint16_t *in, size_t n, unsigned d) {
  uint32_t acc = 0, m = (1u << d) - 1;
  unsigned bits = 0;
  size_t i;
  for (i = 0; i < n; i++) {
    acc = (acc << d) | (in[i] & m);
    bits += d;
    while (bits >= 8) {
      bits -= 8;
      *out++ = (uint8_t)(acc >> bits);
    }
  }
}

static void unpack(uint16_t *out, const uint8_t *in, size_t n, unsigned d) {
  uint32_t acc = 0, m = (1u << d) - 1;
  unsigned bits = 0;
  size_t i;
  for (i = 0; i < n; i++) {
    while (bits < d) {
      acc = (acc << 8) | *in++;
      bits += 8;
    }
    bits -= d;
    out[i] = (uint16_t)((acc >> bits) & m);
  }
}

/* Encode (section 6.3): b bits of u per entry, scaled to q / 2^b */
static void encode(const nqfrp *p, uint16_t *out, const uint8_t *u) {
  unsigned t, l;
  for (t = 0; t < 64; t++) {
    uint32_t v = 0;
    for (l = 0; l < p->b; l++) {
      unsigned x = t * p->b + l;
      v |= (uint32_t)(((unsigned)u[x >> 3] >> (x & 7)) & 1u) << l;
    }
    out[t] = (uint16_t)(v << (p->d - p->b));
  }
}

static void decode(const nqfrp *p, uint8_t *u, const uint16_t *in) {
  unsigned t, l;
  const uint32_t mq = (1u << p->d) - 1, mb = (1u << p->b) - 1;
  memset(u, 0, p->sec);
  for (t = 0; t < 64; t++) {
    uint32_t v = (((in[t] & mq) + (1u << (p->d - p->b - 1))) >>
                  (p->d - p->b)) & mb;
    for (l = 0; l < p->b; l++) {
      unsigned x = t * p->b + l;
      u[x >> 3] = (uint8_t)(u[x >> 3] | ((v >> l) & 1u) << (x & 7));
    }
  }
}

/* rows i .. i + 3 of A into row, NQFRN apart: with SHAKE and a vector
 * unit four sponges at once (the bytes are arow's), else one by one */
static void arow4(const nqfrp *p, const nqaes *ak, const uint8_t *sb,
                  const uint8_t sa[16], unsigned i, uint16_t *row) {
  unsigned t;
#ifdef NQK4
  if (!p->aes && nqk4ok()) {
    uint8_t in[4][18], *o[4];
    const uint8_t *ip[4];
    nqk4ctx c;
    size_t b;
    for (t = 0; t < 4; t++) {
      in[t][0] = (uint8_t)(i + t);
      in[t][1] = (uint8_t)((i + t) >> 8);
      memcpy(in[t] + 2, sa, 16);
      ip[t] = in[t];
    }
    nqk4abs(&c, 128, ip, 18);
    /* whole blocks: 2 NQFRN bytes is 16 of them, room for any n */
    for (b = 0; b < 2 * (size_t)p->n; b += 168) {
      for (t = 0; t < 4; t++) o[t] = (uint8_t *)(row + (size_t)t * NQFRN) + b;
      nqk4sqz(&c, o);
    }
    for (t = 0; t < 4; t++) lew(row + (size_t)t * NQFRN, p->n);
    return;
  }
#endif
  for (t = 0; t < 4; t++) arow(p, ak, sb, sa, i + t, row + (size_t)t * NQFRN);
}

/* the products of one row of A: out[k] += row . s_k for the 8 rows of
 * S^T, and o_k += s_k row for the 8 coefficients s_k of S' (the AVX2
 * copies are the same C, which the compiler vectorizes for AVX2) */
#define DOT8                                                             \
  {                                                                      \
    unsigned j, k;                                                       \
    for (k = 0; k < 8; k++) {                                            \
      const uint16_t *s = st + (size_t)k * n;                            \
      uint32_t acc = 0;                                                  \
      for (j = 0; j < n; j++) acc += (uint32_t)row[j] * s[j];            \
      out[k] = (uint16_t)(out[k] + acc);                                 \
    }                                                                    \
  }
#define AXPY8                                                            \
  {                                                                      \
    unsigned i, k;                                                       \
    for (k = 0; k < 8; k++) {                                            \
      uint16_t *o = out + (size_t)k * n;                                 \
      const uint32_t s = sp[(size_t)k * n];                              \
      for (i = 0; i < n; i++) o[i] = (uint16_t)(o[i] + s * row[i]);      \
    }                                                                    \
  }
static void dot8(const uint16_t *row, const uint16_t *st, unsigned n,
                 uint16_t *out) DOT8
static void axpy8(const uint16_t *row, const uint16_t *sp, unsigned n,
                  uint16_t *out) AXPY8
#ifdef NQX64
NQAVX2 static void dot8x(const uint16_t *row, const uint16_t *st,
                         unsigned n, uint16_t *out) DOT8
NQAVX2 static void axpy8x(const uint16_t *row, const uint16_t *sp,
                          unsigned n, uint16_t *out) AXPY8
#endif

/* out (n x 8) = A S + E, with S as S^T (8 x n), E in out already */
static void asplus(const nqfrp *p, const nqaes *ak, const uint8_t *sb,
                   const uint8_t *sa, uint16_t *row, const uint16_t *st,
                   uint16_t *out) {
  unsigned i, t;
  for (i = 0; i < p->n; i += 4) {
    arow4(p, ak, sb, sa, i, row);
    for (t = 0; t < 4; t++) {
      const uint16_t *r = row + (size_t)t * NQFRN;
#ifdef NQX64
      if (nqcpu() & NQCAVX2) {
        dot8x(r, st, p->n, out + (i + t) * 8);
        continue;
      }
#endif
      dot8(r, st, p->n, out + (i + t) * 8);
    }
  }
}

/* out (8 x n) = S' A + E', E' in out already */
static void saplus(const nqfrp *p, const nqaes *ak, const uint8_t *sb,
                   const uint8_t *sa, uint16_t *row, const uint16_t *sp,
                   uint16_t *out) {
  unsigned j, t;
  for (j = 0; j < p->n; j += 4) {
    arow4(p, ak, sb, sa, j, row);
    for (t = 0; t < 4; t++) {
      const uint16_t *r = row + (size_t)t * NQFRN;
#ifdef NQX64
      if (nqcpu() & NQCAVX2) {
        axpy8x(r, sp + j + t, p->n, out);
        continue;
      }
#endif
      axpy8(r, sp + j + t, p->n, out);
    }
  }
}

/* v (8 x 8) = S' B + E'', B (n x 8) */
static void sbplus(const nqfrp *p, const uint16_t *sp, const uint16_t *b,
                   const uint16_t *e, uint16_t *v) {
  unsigned i, j, k;
  for (k = 0; k < 8; k++) {
    for (i = 0; i < 8; i++) {
      uint32_t acc = e[k * 8 + i];
      for (j = 0; j < p->n; j++) {
        acc += (uint32_t)sp[(size_t)k * p->n + j] * b[j * 8 + i];
      }
      v[k * 8 + i] = (uint16_t)acc;
    }
  }
}

static int setup(const nqfrp *p, frwk *w, const uint8_t *sa, nqaes *ak) {
  if (!p->aes) return NQOK;
  mksbox(w->sb);
  return nqaesk(ak, sa, 16);
}

/* KeyGenInternal (section 7.1.1) from s || seedSE || z */
static int keygen(const nqfrp *p, frwk *w, const uint8_t *seed,
                  uint8_t *pk, uint8_t *sk) {
  const uint8_t *s = seed, *se = seed + p->sec, *z = se + p->se;
  const size_t nn = (size_t)p->n * 8;
  uint16_t *st = w->r, *e = w->r + nn;
  nqaes ak;
  size_t i;
  int rc;
  nqshk(p->shk, z, 16, pk, 16);
  NQFRPUB(pk, 16);
  rc = setup(p, w, pk, &ak);
  if (rc != NQOK) return rc;
  draw(p, 0x5F, se, p->se, w->r, 2 * nn);
  memcpy(w->m1, e, nn * sizeof *e);
  asplus(p, &ak, w->sb, pk, w->row, st, w->m1);
  pack(pk + 16, w->m1, nn, p->d);
  memcpy(sk, s, p->sec);
  memcpy(sk + p->sec, pk, p->pk);
  for (i = 0; i < nn; i++) {
    sk[p->sec + p->pk + 2 * i] = (uint8_t)st[i];
    sk[p->sec + p->pk + 2 * i + 1] = (uint8_t)(st[i] >> 8);
  }
  nqshk(p->shk, pk, p->pk, sk + p->sec + p->pk + 2 * nn, p->sec);
  nqwipe(&ak, sizeof ak);
  return NQOK;
}

/* S', E', E'' from seedSE, then B'' = S'A + E' into out and
 * C = S'B + E'' + Encode(u) into w->c */
static int reenc(const nqfrp *p, frwk *w, const uint8_t *pk,
                 const uint8_t *seedse, const uint8_t *u, uint16_t *out) {
  const size_t nn = (size_t)p->n * 8;
  nqaes ak;
  size_t i;
  int rc = setup(p, w, pk, &ak);
  if (rc != NQOK) return rc;
  draw(p, 0x96, seedse, p->se, w->r, 2 * nn + 64);
  memcpy(out, w->r + nn, nn * sizeof *out);
  saplus(p, &ak, w->sb, pk, w->row, w->r, out);
  unpack(w->m2, pk + 16, nn, p->d);
  sbplus(p, w->r, w->m2, w->r + 2 * nn, w->v);
  encode(p, w->c, u);
  for (i = 0; i < 64; i++) w->c[i] = (uint16_t)(w->c[i] + w->v[i]);
  nqwipe(&ak, sizeof ak);
  return NQOK;
}

/* SHAKE(pkh || u || salt) = seedSE || k into g */
static void g2(const nqfrp *p, const uint8_t *pkh, const uint8_t *u,
               const uint8_t *salt, uint8_t *g) {
  nqkctx k;
  nqshkini(&k, p->shk);
  nqkabs(&k, pkh, p->sec);
  nqkabs(&k, u, p->sec);
  if (p->salt > 0) nqkabs(&k, salt, p->salt);
  nqksqz(&k, g, (size_t)p->se + p->sec);
  nqwipe(&k, sizeof k);
}

/* ss = SHAKE(ct || key) */
static void fin(const nqfrp *p, const uint8_t *ct, const uint8_t *key,
                uint8_t *ss) {
  nqkctx k;
  nqshkini(&k, p->shk);
  nqkabs(&k, ct, p->ct);
  nqkabs(&k, key, p->sec);
  nqksqz(&k, ss, p->sec);
  nqwipe(&k, sizeof k);
}

static int encaps(const nqfrp *p, frwk *w, const uint8_t *pk,
                  const uint8_t *seed, uint8_t *ct, uint8_t *ss) {
  const size_t nn = (size_t)p->n * 8, c1 = (size_t)p->d * p->n;
  const uint8_t *u = seed, *salt = seed + p->sec;
  uint8_t pkh[NQFRSS], g[64 + NQFRSS];
  int rc;
  nqshk(p->shk, pk, p->pk, pkh, p->sec);
  g2(p, pkh, u, salt, g);
  rc = reenc(p, w, pk, g, u, w->m1);
  if (rc == NQOK) {
    pack(ct, w->m1, nn, p->d);
    pack(ct + c1, w->c, 64, p->d);
    if (p->salt > 0) memcpy(ct + c1 + 8 * p->d, salt, p->salt);
    fin(p, ct, g + p->se, ss);
  }
  nqwipe(g, sizeof g);
  return rc;
}

static int decaps(const nqfrp *p, frwk *w, const uint8_t *sk,
                  const uint8_t *ct, uint8_t *ss) {
  const size_t nn = (size_t)p->n * 8, c1 = (size_t)p->d * p->n;
  const uint8_t *pk = sk + p->sec, *pkh = pk + p->pk + 2 * nn;
  const uint32_t mq = (1u << p->d) - 1;
  uint8_t u[NQFRSS], g[64 + NQFRSS];
  uint16_t cc[64];
  uint32_t diff = 0;
  size_t i, j, k;
  int rc;
  /* the public key inside the secret key is public */
  NQFRPUB(pk, p->pk);
  for (i = 0; i < nn; i++) {
    w->st[i] = (uint16_t)(pk[p->pk + 2 * i] |
                          (unsigned)pk[p->pk + 2 * i + 1] << 8);
  }
  unpack(w->m1, ct, nn, p->d);
  unpack(cc, ct + c1, 64, p->d);
  /* M = C - B'S, B' (8 x n), S from S^T */
  for (i = 0; i < 8; i++) {
    for (j = 0; j < 8; j++) {
      uint32_t acc = 0;
      for (k = 0; k < p->n; k++) {
        acc += (uint32_t)w->m1[i * p->n + k] * w->st[j * p->n + k];
      }
      w->v[i * 8 + j] = (uint16_t)(cc[i * 8 + j] - acc);
    }
  }
  decode(p, u, w->v);
  g2(p, pkh, u, ct + c1 + 8 * p->d, g);
  rc = reenc(p, w, pk, g, u, w->m3);
  if (rc == NQOK) {
    for (i = 0; i < nn; i++) diff |= (w->m1[i] ^ w->m3[i]) & mq;
    for (i = 0; i < 64; i++) diff |= (cc[i] ^ w->c[i]) & mq;
    /* k' when B' = B'' and C = C', s otherwise */
    nqcmov(g + p->se, sk, p->sec, (uint8_t)(nqctmask(diff) & 1u));
    fin(p, ct, g + p->se, ss);
  }
  nqwipe(u, sizeof u);
  nqwipe(g, sizeof g);
  nqwipe(cc, sizeof cc);
  return rc;
}

/* ---- the interface: lengths, working memory, errors ---- */

static int run(int op, const nqfrp *p, const uint8_t *in, const uint8_t *in2,
               uint8_t *o1, uint8_t *o2) {
  NQWK(frwk, w);
  int rc;
  if (NQWKNO(w)) return NQEMEM;
  if (op == 0) {
    rc = keygen(p, w, in, o1, o2);
  } else if (op == 1) {
    rc = encaps(p, w, in, in2, o1, o2);
  } else {
    rc = decaps(p, w, in, in2, o1);
  }
  NQWKEND(w);
  return rc;
}

static size_t kslen(const nqfrp *p) {
  return (size_t)p->sec + p->se + 16;
}

int nqfrkgd(nqkalg alg, const uint8_t *seed, size_t seedlen, uint8_t *pk,
            size_t pklen, uint8_t *sk, size_t sklen) {
  const nqfrp *p = nqfrpar(alg);
  int rc;
  if (p == NULL || seed == NULL || pk == NULL || sk == NULL ||
      seedlen != kslen(p)) {
    return NQEARG;
  }
  if (pklen < p->pk || sklen < p->sk) return NQEBUF;
  rc = run(0, p, seed, NULL, pk, sk);
  if (rc != NQOK) {
    nqwipe(pk, p->pk);
    nqwipe(sk, p->sk);
  }
  return rc;
}

int nqfrkg(nqkalg alg, uint8_t *pk, size_t pklen, uint8_t *sk,
           size_t sklen) {
  const nqfrp *p = nqfrpar(alg);
  uint8_t seed[NQFRKS];
  int rc;
  if (p == NULL) return NQEARG;
  rc = nqrand(seed, kslen(p));
  if (rc == NQOK) rc = nqfrkgd(alg, seed, kslen(p), pk, pklen, sk, sklen);
  nqwipe(seed, sizeof seed);
  return rc;
}

int nqfrencd(nqkalg alg, const uint8_t *pk, size_t pklen,
             const uint8_t *seed, size_t seedlen, uint8_t *ct, size_t ctlen,
             uint8_t *ss, size_t sslen) {
  const nqfrp *p = nqfrpar(alg);
  int rc;
  if (p == NULL || pk == NULL || seed == NULL || ct == NULL || ss == NULL ||
      seedlen != (size_t)p->sec + p->salt) {
    return NQEARG;
  }
  if (ctlen < p->ct || sslen < p->sec) return NQEBUF;
  if (pklen != p->pk) return NQEDEC;
  rc = run(1, p, pk, seed, ct, ss);
  if (rc != NQOK) {
    nqwipe(ct, p->ct);
    nqwipe(ss, p->sec);
  }
  return rc;
}

int nqfrenc(nqkalg alg, const uint8_t *pk, size_t pklen, uint8_t *ct,
            size_t ctlen, uint8_t *ss, size_t sslen) {
  const nqfrp *p = nqfrpar(alg);
  uint8_t seed[NQFRES];
  int rc;
  if (p == NULL) return NQEARG;
  rc = nqrand(seed, (size_t)p->sec + p->salt);
  if (rc == NQOK) {
    rc = nqfrencd(alg, pk, pklen, seed, (size_t)p->sec + p->salt, ct, ctlen,
                  ss, sslen);
  }
  nqwipe(seed, sizeof seed);
  return rc;
}

int nqfrdec(nqkalg alg, const uint8_t *sk, size_t sklen, const uint8_t *ct,
            size_t ctlen, uint8_t *ss, size_t sslen) {
  const nqfrp *p = nqfrpar(alg);
  int rc;
  if (p == NULL || sk == NULL || ct == NULL || ss == NULL) return NQEARG;
  if (sslen < p->sec) return NQEBUF;
  if (sklen != p->sk || ctlen != p->ct) return NQEDEC;
  rc = run(2, p, sk, ct, ss, NULL);
  if (rc != NQOK) nqwipe(ss, p->sec);
  return rc;
}
