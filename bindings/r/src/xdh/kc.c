/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The profile KEMs (xdh.h): n post-quantum KEMs and one Diffie-Hellman
 * group under one combiner, whose shared secret stays secret while any
 * one of the components is secure.
 *
 *   NQKCSTD   standard: X25519 + ML-KEM-768 + FrodoKEM-976-SHAKE
 *   NQKCMAX   max: X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE
 *   NQKCMAXH  max with HQC: X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE
 *             + HQC-256
 *
 * The combiner is the one of X-Wing (draft-connolly-cfrg-xwing-kem) and
 * of the UG / "kitchen sink" combiners of draft-irtf-cfrg-hybrid-kems,
 * taken from two components to n, as Giacon, Heuer and Poettering, "KEM
 * Combiners" (PKC 2018), study it: every component's shared secret,
 * every ciphertext and every public key go into one hash with a label
 * that names the profile,
 *
 *   ss = SHAKE256(ss_1 || ... || ss_n || ss_X || ct || ek || label, 32)
 *
 * where ct = ct_1 || ... || ct_n || ct_X and ek = ek_1 || ... || ek_n ||
 * ek_X are the whole ciphertext and public key. Every part has a fixed
 * length for a given profile, so the concatenation is unambiguous, and
 * the label differs between profiles. Hashing the ciphertexts keeps the
 * result secure (IND-CCA) when only one component is, even one that is
 * not ciphertext-binding; hashing the public keys binds the secret to
 * the recipient.
 *
 * Keys: the decapsulation key is a 64-byte seed. SHAKE256(seed || label)
 * gives each KEM's key-generation seed in turn, then the group's scalar
 * (RandomScalar is the identity: X25519 and X448 clamp it). The
 * encapsulation seed is each KEM's in turn (m, u || salt, m || salt),
 * then the ephemeral scalar. As in X-Wing, a peer's point of small order
 * is not refused: the group's secret is then zero and the post-quantum
 * parts still hold.
 *
 * Every step is a fixed sequence for the profile: no branch or index
 * depends on a secret, and the ML-KEM, FrodoKEM and HQC decapsulations
 * reject implicitly. Every secret is wiped before return. */
#include <string.h>

#include "core/int.h"
#include "hash/h.h"
#include "xdh/xdh.h"

#define NMAX 3

typedef struct {
  nqkalg alg;
  uint8_t nx; /* the group's element, scalar and secret bytes: 32 or 56 */
  uint8_t n;  /* post-quantum KEMs */
  nqkalg k[NMAX];
  const char *label;
  uint8_t nl;
} kcp;

#define LBL(s) s, (uint8_t)(sizeof(s) - 1)

static const kcp pars[3] = {
    {NQKCSTD, 32, 2, {NQMLKEM768, NQFR976S, (nqkalg)0},
     LBL("noqtis-KC-1 standard X25519+ML-KEM-768+FrodoKEM-976-SHAKE")},
    {NQKCMAX, 56, 2, {NQMLKEM1024, NQFR1344S, (nqkalg)0},
     LBL("noqtis-KC-1 max X448+ML-KEM-1024+FrodoKEM-1344-SHAKE")},
    {NQKCMAXH, 56, 3, {NQMLKEM1024, NQFR1344S, NQHQC256},
     LBL("noqtis-KC-1 max X448+ML-KEM-1024+FrodoKEM-1344-SHAKE+HQC-256")},
};

static const kcp *par(nqkalg alg) {
  if (alg < NQKCSTD || alg > NQKCMAXH) return NULL;
  return &pars[alg - NQKCSTD];
}

/* the components' key-generation and encapsulation seed lengths */
static size_t kseed(nqkalg a) {
  switch (a) {
  case NQMLKEM768:
  case NQMLKEM1024:
    return 64;
  case NQFR976S:
    return 24 + 48 + 16;
  case NQFR1344S:
    return 32 + 64 + 16;
  default: /* HQC-256 */
    return 32;
  }
}

static size_t eseed(nqkalg a) {
  switch (a) {
  case NQMLKEM768:
  case NQMLKEM1024:
    return 32;
  case NQFR976S:
    return 24 + 48;
  case NQFR1344S:
    return 32 + 64;
  default: /* HQC-256: m || salt */
    return 32 + 16;
  }
}

/* sizes of the whole, and the largest component secret key */
static int psz(const kcp *p, nqksz *sz, size_t *dkmax) {
  nqksz q;
  int i;
  sz->pk = p->nx;
  sz->sk = NQKCSEED;
  sz->ct = p->nx;
  sz->ss = 32;
  *dkmax = 0;
  for (i = 0; i < p->n; i++) {
    if (nqksize(p->k[i], &q) != NQOK) return NQEARG;
    sz->pk += q.pk;
    sz->ct += q.ct;
    if (q.sk > *dkmax) *dkmax = q.sk;
  }
  return NQOK;
}

int nqkcsz(nqkalg alg, nqksz *sz) {
  const kcp *p = par(alg);
  size_t d;
  return p == NULL ? NQEARG : psz(p, sz, &d);
}

size_t nqkces(nqkalg alg) {
  const kcp *p = par(alg);
  size_t n = 0;
  int i;
  if (p == NULL) return 0;
  for (i = 0; i < p->n; i++) n += eseed(p->k[i]);
  return n + p->nx;
}

static int xdh(const kcp *p, uint8_t *out, const uint8_t *k,
               const uint8_t *u) {
  int rc = p->nx == 32 ? nqx25519(out, k, u) : nqx448(out, k, u);
  return rc == NQEVRFY ? NQOK : rc; /* a zero secret is kept */
}

static int xbase(const kcp *p, uint8_t *pk, const uint8_t *sk) {
  int rc = p->nx == 32 ? nqx25519b(pk, sk) : nqx448b(pk, sk);
  return rc == NQEVRFY ? NQOK : rc;
}

/* SHAKE256(seed || label) to every key-generation seed, then the scalar */
#define XSEED (64 + 112 + 32 + 56)

static void expand(const kcp *p, const uint8_t *seed, uint8_t x[XSEED]) {
  nqkctx k;
  size_t n = p->nx;
  int i;
  for (i = 0; i < p->n; i++) n += kseed(p->k[i]);
  nqshkini(&k, 256);
  nqkabs(&k, seed, NQKCSEED);
  nqkabs(&k, (const uint8_t *)p->label, p->nl);
  nqksqz(&k, x, n);
  nqwipe(&k, sizeof k);
}

/* component i's key pair: its public key into ek at its place, its
 * secret key into dk; x the expanded seed */
static int part(const kcp *p, int i, const uint8_t *x, uint8_t *ek,
                uint8_t *dk, size_t dkn) {
  size_t off = 0, eo = 0;
  nqksz q;
  int j;
  for (j = 0; j < i; j++) {
    off += kseed(p->k[j]);
    (void)nqksize(p->k[j], &q);
    eo += q.pk;
  }
  (void)nqksize(p->k[i], &q);
  return nqkkgd(p->k[i], x + off, kseed(p->k[i]), ek + eo, q.pk, dk, dkn);
}

/* the group's part of x */
static const uint8_t *scalar(const kcp *p, const uint8_t *x) {
  size_t off = 0;
  int i;
  for (i = 0; i < p->n; i++) off += kseed(p->k[i]);
  return x + off;
}

/* ss = SHAKE256(ss_1 .. ss_n || ss_X || ct || ek || label, 32); s holds
 * the component secrets at 32-byte places, the group's at place n */
static void comb(const kcp *p, const nqksz *z, const uint8_t *s,
                 const uint8_t *ct, const uint8_t *ek, uint8_t ss[32]) {
  nqkctx k;
  nqksz q;
  int i;
  nqshkini(&k, 256);
  for (i = 0; i < p->n; i++) {
    (void)nqksize(p->k[i], &q);
    nqkabs(&k, s + 32 * i, q.ss);
  }
  nqkabs(&k, s + 32 * p->n, p->nx);
  nqkabs(&k, ct, z->ct);
  nqkabs(&k, ek, z->pk);
  nqkabs(&k, (const uint8_t *)p->label, p->nl);
  nqksqz(&k, ss, 32);
  nqwipe(&k, sizeof k);
}

int nqkckgd(nqkalg alg, const uint8_t *seed, size_t seedlen, uint8_t *pk,
            size_t pklen, uint8_t *sk, size_t sklen) {
  const kcp *p = par(alg);
  nqksz z;
  size_t dkn;
  uint8_t x[XSEED], *dk;
  int i, rc;
  if (p == NULL || seed == NULL || pk == NULL || sk == NULL ||
      seedlen != NQKCSEED || psz(p, &z, &dkn) != NQOK) {
    return NQEARG;
  }
  if (pklen < z.pk || sklen < NQKCSEED) return NQEBUF;
  dk = (uint8_t *)nqmal(dkn);
  if (dk == NULL) return NQEMEM;
  expand(p, seed, x);
  rc = NQOK;
  for (i = 0; i < p->n && rc == NQOK; i++) rc = part(p, i, x, pk, dk, dkn);
  if (rc == NQOK) rc = xbase(p, pk + z.pk - p->nx, scalar(p, x));
  /* seed may be sk: read before sk is written */
  if (rc == NQOK) memmove(sk, seed, NQKCSEED);
  nqfree(dk, dkn);
  nqwipe(x, sizeof x);
  if (rc != NQOK) {
    nqwipe(pk, z.pk);
    nqwipe(sk, NQKCSEED);
  }
  return rc;
}

int nqkcencd(nqkalg alg, const uint8_t *pk, size_t pklen,
             const uint8_t *seed, size_t seedlen, uint8_t *ct, size_t ctlen,
             uint8_t *ss, size_t sslen) {
  const kcp *p = par(alg);
  nqksz z, q;
  size_t dkn, po = 0, co = 0, so = 0;
  uint8_t s[32 * NMAX + 56];
  int i, rc = NQOK;
  if (p == NULL || pk == NULL || seed == NULL || ct == NULL || ss == NULL ||
      seedlen != nqkces(alg) || psz(p, &z, &dkn) != NQOK) {
    return NQEARG;
  }
  if (ctlen < z.ct || sslen < 32) return NQEBUF;
  if (pklen != z.pk) return NQEDEC;
  for (i = 0; i < p->n && rc == NQOK; i++) {
    (void)nqksize(p->k[i], &q);
    rc = nqencd(p->k[i], pk + po, q.pk, seed + so, eseed(p->k[i]), ct + co,
                q.ct, s + 32 * i, 32);
    po += q.pk;
    co += q.ct;
    so += eseed(p->k[i]);
  }
  if (rc == NQOK) rc = xbase(p, ct + co, seed + so);
  if (rc == NQOK) rc = xdh(p, s + 32 * p->n, seed + so, pk + po);
  if (rc == NQOK) comb(p, &z, s, ct, pk, ss);
  nqwipe(s, sizeof s);
  if (rc != NQOK) {
    nqwipe(ct, z.ct);
    nqwipe(ss, 32);
  }
  return rc;
}

int nqkcdec(nqkalg alg, const uint8_t *sk, size_t sklen, const uint8_t *ct,
            size_t ctlen, uint8_t *ss, size_t sslen) {
  const kcp *p = par(alg);
  nqksz z, q;
  size_t dkn, co = 0;
  uint8_t x[XSEED], s[32 * NMAX + 56], *ek, *dk;
  int i, rc;
  if (p == NULL || sk == NULL || ct == NULL || ss == NULL ||
      psz(p, &z, &dkn) != NQOK) {
    return NQEARG;
  }
  if (sslen < 32) return NQEBUF;
  if (sklen != NQKCSEED || ctlen != z.ct) return NQEDEC;
  ek = (uint8_t *)nqmal(z.pk);
  dk = (uint8_t *)nqmal(dkn);
  rc = ek == NULL || dk == NULL ? NQEMEM : NQOK;
  if (rc == NQOK) expand(p, sk, x);
  for (i = 0; i < p->n && rc == NQOK; i++) {
    (void)nqksize(p->k[i], &q);
    rc = part(p, i, x, ek, dk, dkn);
    if (rc == NQOK) rc = nqdec(p->k[i], dk, q.sk, ct + co, q.ct, s + 32 * i, 32);
    co += q.ct;
  }
  if (rc == NQOK) rc = xbase(p, ek + z.pk - p->nx, scalar(p, x));
  if (rc == NQOK) rc = xdh(p, s + 32 * p->n, scalar(p, x), ct + co);
  if (rc == NQOK) comb(p, &z, s, ct, ek, ss);
  if (ek != NULL) nqfree(ek, z.pk);
  if (dk != NULL) nqfree(dk, dkn);
  nqwipe(x, sizeof x);
  nqwipe(s, sizeof s);
  if (rc != NQOK) nqwipe(ss, 32);
  return rc;
}
