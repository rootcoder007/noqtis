/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Hybrid KEMs (xdh.h): X-Wing, and X25519 or X448 with FrodoKEM.
 *
 * X-Wing is draft-connolly-cfrg-xwing-kem-11: the decapsulation key is a
 * 32-byte seed, SHAKE256(seed, 96 bytes) gives ML-KEM-768's d || z and
 * the X25519 scalar, and the shared secret is
 * SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\").
 *
 * The FrodoKEM hybrids are noqtis's instances of the UG framework of
 * draft-irtf-cfrg-hybrid-kems-12 (universal combiner with a nominal
 * group: secure while either part is, with no extra assumption on the
 * post-quantum KEM). No document defines a FrodoKEM hybrid; these
 * choices are noqtis's own and are fixed here:
 *   - KEM_PQ: FrodoKEM-640-SHAKE with X25519, FrodoKEM-976-SHAKE and
 *     FrodoKEM-1344-SHAKE with X448 (RFC 7748);
 *   - Nseed = max(KEM_PQ.Nseed, Group_T.Nseed): 64, 96, 112 bytes, the
 *     decapsulation key;
 *   - PRG: SHAKE256(seed) to KEM_PQ.Nseed + Group_T.Nseed bytes,
 *     s || seedSE || z for FrodoKEM, then the scalar (RandomScalar is
 *     the identity: X25519 and X448 clamp it);
 *   - KDF: SHAKE256 to Nss = min(KEM_PQ.Nss, Group_T.Nss) = 16, 24, 32
 *     bytes, over ss_PQ || ss_T || ct_PQ || ct_T || ek_PQ || ek_T ||
 *     label;
 *   - label: "noqtis-UG-" and the algorithm's name (suffix-free).
 * Keys, ciphertexts: ek = ek_PQ || ek_T, ct = ct_PQ || ct_T. The
 * encapsulation seed is KEM_PQ's (u || salt) then the ephemeral scalar.
 * As in X-Wing, a peer's point of small order is not refused: the
 * X25519 or X448 secret is then zero and the post-quantum part still
 * holds. */
#include <string.h>

#include "core/int.h"
#include "hash/h.h"
#include "xdh/xdh.h"

typedef struct {
  nqkalg alg, pq;
  uint8_t nx;    /* the group's element and scalar bytes: 32 or 56 */
  uint8_t nss;   /* shared secret bytes */
  uint8_t nseed; /* decapsulation key (seed) bytes */
  uint8_t ks;    /* KEM_PQ's key-generation seed bytes */
  uint8_t es;    /* KEM_PQ's encapsulation seed bytes */
  const char *label;
  uint8_t nl; /* its length: the library calls no strlen (NQFREE) */
} hkp;

#define LBL(s) s, (uint8_t)(sizeof(s) - 1)

static const hkp pars[4] = {
    {NQXWING, NQMLKEM768, 32, 32, 32, 64, 32, LBL("\\.//^\\")},
    {NQXFR640, NQFR640S, 32, 16, 64, 64, 48,
     LBL("noqtis-UG-X25519-FrodoKEM-640-SHAKE")},
    {NQXFR976, NQFR976S, 56, 24, 96, 88, 72,
     LBL("noqtis-UG-X448-FrodoKEM-976-SHAKE")},
    {NQXFR1344, NQFR1344S, 56, 32, 112, 112, 96,
     LBL("noqtis-UG-X448-FrodoKEM-1344-SHAKE")},
};

static const hkp *par(nqkalg alg) {
  if (alg < NQXWING || alg > NQXFR1344) return NULL;
  return &pars[alg - NQXWING];
}

static int xdh(const hkp *p, uint8_t *out, const uint8_t *k,
               const uint8_t *u) {
  int rc = p->nx == 32 ? nqx25519(out, k, u) : nqx448(out, k, u);
  /* an all-zero secret is kept (X-Wing does not refuse it either) */
  return rc == NQEVRFY ? NQOK : rc;
}

static int xbase(const hkp *p, uint8_t *pk, const uint8_t *sk) {
  int rc = p->nx == 32 ? nqx25519b(pk, sk) : nqx448b(pk, sk);
  return rc == NQEVRFY ? NQOK : rc;
}

int nqhksz(nqkalg alg, nqksz *sz) {
  const hkp *p = par(alg);
  nqksz q;
  if (p == NULL || nqksize(p->pq, &q) != NQOK) return NQEARG;
  sz->pk = q.pk + p->nx;
  sz->sk = p->nseed;
  sz->ct = q.ct + p->nx;
  sz->ss = p->nss;
  return NQOK;
}

size_t nqhkks(nqkalg alg) {
  const hkp *p = par(alg);
  return p == NULL ? 0 : p->nseed;
}

size_t nqhkes(nqkalg alg) {
  const hkp *p = par(alg);
  return p == NULL ? 0 : (size_t)p->es + p->nx;
}

/* expandDecapsKey: ek (KEM_PQ's then the group's), KEM_PQ's dk in dk and
 * the scalar in x */
static int expand(const hkp *p, const nqksz *q, const uint8_t *seed,
                  uint8_t *ek, uint8_t *dk, uint8_t x[56]) {
  uint8_t full[112 + 56];
  int rc;
  if (p->alg == NQXWING) {
    nqshk(256, seed, p->nseed, full, 96);
  } else {
    nqshk(256, seed, p->nseed, full, (size_t)p->ks + p->nx);
  }
  rc = nqkkgd(p->pq, full, p->ks, ek, q->pk, dk, q->sk);
  memcpy(x, full + p->ks, p->nx);
  if (rc == NQOK) rc = xbase(p, ek + q->pk, x);
  nqwipe(full, sizeof full);
  return rc;
}

/* the combined secret into ss */
static void comb(const hkp *p, const nqksz *q, const uint8_t *ss_pq,
                 const uint8_t *ss_t, const uint8_t *ct, const uint8_t *ek,
                 uint8_t *ss) {
  nqkctx k;
  if (p->alg == NQXWING) {
    nqs3ini(&k, 256);
    nqkabs(&k, ss_pq, q->ss);
    nqkabs(&k, ss_t, p->nx);
    nqkabs(&k, ct + q->ct, p->nx);
    nqkabs(&k, ek + q->pk, p->nx);
    nqkabs(&k, (const uint8_t *)p->label, p->nl);
    nqksqz(&k, ss, 32);
  } else {
    nqshkini(&k, 256);
    nqkabs(&k, ss_pq, q->ss);
    nqkabs(&k, ss_t, p->nx);
    nqkabs(&k, ct, q->ct + p->nx);
    nqkabs(&k, ek, q->pk + p->nx);
    nqkabs(&k, (const uint8_t *)p->label, p->nl);
    nqksqz(&k, ss, p->nss);
  }
  nqwipe(&k, sizeof k);
}

int nqhkkgd(nqkalg alg, const uint8_t *seed, size_t seedlen, uint8_t *pk,
            size_t pklen, uint8_t *sk, size_t sklen) {
  const hkp *p = par(alg);
  nqksz q;
  uint8_t x[56], *dk;
  int rc;
  if (p == NULL || seed == NULL || pk == NULL || sk == NULL ||
      seedlen != p->nseed || nqksize(p->pq, &q) != NQOK) {
    return NQEARG;
  }
  if (pklen < q.pk + p->nx || sklen < p->nseed) return NQEBUF;
  dk = (uint8_t *)nqmal(q.sk);
  if (dk == NULL) return NQEMEM;
  /* seed may be sk: read it before sk is written */
  rc = expand(p, &q, seed, pk, dk, x);
  if (rc == NQOK) memmove(sk, seed, p->nseed);
  nqfree(dk, q.sk);
  nqwipe(x, sizeof x);
  if (rc != NQOK) {
    nqwipe(pk, q.pk + p->nx);
    nqwipe(sk, p->nseed);
  }
  return rc;
}

int nqhkencd(nqkalg alg, const uint8_t *pk, size_t pklen,
             const uint8_t *seed, size_t seedlen, uint8_t *ct, size_t ctlen,
             uint8_t *ss, size_t sslen) {
  const hkp *p = par(alg);
  nqksz q;
  uint8_t sp[32], st[56];
  int rc;
  if (p == NULL || pk == NULL || seed == NULL || ct == NULL || ss == NULL ||
      seedlen != (size_t)p->es + p->nx || nqksize(p->pq, &q) != NQOK) {
    return NQEARG;
  }
  if (ctlen < q.ct + p->nx || sslen < p->nss) return NQEBUF;
  if (pklen != q.pk + p->nx) return NQEDEC;
  rc = nqencd(p->pq, pk, q.pk, seed, p->es, ct, q.ct, sp, sizeof sp);
  if (rc == NQOK) rc = xbase(p, ct + q.ct, seed + p->es);
  if (rc == NQOK) rc = xdh(p, st, seed + p->es, pk + q.pk);
  if (rc == NQOK) comb(p, &q, sp, st, ct, pk, ss);
  nqwipe(sp, sizeof sp);
  nqwipe(st, sizeof st);
  if (rc != NQOK) {
    nqwipe(ct, q.ct + p->nx);
    nqwipe(ss, p->nss);
  }
  return rc;
}

int nqhkdec(nqkalg alg, const uint8_t *sk, size_t sklen, const uint8_t *ct,
            size_t ctlen, uint8_t *ss, size_t sslen) {
  const hkp *p = par(alg);
  nqksz q;
  uint8_t x[56], sp[32], st[56], *ek, *dk;
  int rc;
  if (p == NULL || sk == NULL || ct == NULL || ss == NULL ||
      nqksize(p->pq, &q) != NQOK) {
    return NQEARG;
  }
  if (sslen < p->nss) return NQEBUF;
  if (sklen != p->nseed || ctlen != q.ct + p->nx) return NQEDEC;
  ek = (uint8_t *)nqmal(q.pk + p->nx);
  dk = (uint8_t *)nqmal(q.sk);
  rc = ek == NULL || dk == NULL ? NQEMEM : NQOK;
  if (rc == NQOK) rc = expand(p, &q, sk, ek, dk, x);
  if (rc == NQOK) rc = nqdec(p->pq, dk, q.sk, ct, q.ct, sp, sizeof sp);
  if (rc == NQOK) rc = xdh(p, st, x, ct + q.ct);
  if (rc == NQOK) comb(p, &q, sp, st, ct, ek, ss);
  if (ek != NULL) nqfree(ek, q.pk + p->nx);
  if (dk != NULL) nqfree(dk, q.sk);
  nqwipe(x, sizeof x);
  nqwipe(sp, sizeof sp);
  nqwipe(st, sizeof st);
  if (rc != NQOK) nqwipe(ss, p->nss);
  return rc;
}
