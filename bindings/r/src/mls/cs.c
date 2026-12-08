/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* MLS cipher suites (RFC 9420 section 5.1 and 17.1;
 * draft-ietf-mls-pq-ciphersuites-08), and HPKE (RFC 9180) in base mode
 * for EncryptWithLabel.
 *
 * Suites 0x0001 to 0x0007 are RFC 9420's. Here 0x0001 and 0x0003 are
 * complete; the others have their hash and AEAD (and X448 for 0x0004
 * and 0x0006) for the test vectors' parts that need no more: noqtis has
 * no Ed448 or ECDSA signing on this branch. 0x0022 is
 * MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87 of the draft, with
 * ML-KEM-1024 as HPKE KEM 0x0042 of draft-ietf-hpke-pq-05 section 3.
 * 0xF0A1 and 0xF0A2 are in RFC 9420's private-use range (0xF000 to
 * 0xFFFF): the multi-KEM of mk.c (HPKE KEM 0xFF5A, an unregistered
 * value: RFC 9180's registry has no private-use range), HKDF-SHA384 and
 * AES-256-GCM as in 0x0022, signed with ML-DSA-87 (0xF0A1) or
 * SLH-DSA-SHAKE-256s (0xF0A2). As the draft says for ML-DSA, the
 * signature keys are the raw public keys, and SignWithLabel signs the
 * SignContent with the pure algorithm and an empty context string. */
#include <string.h>

#include "aead/aead.h"
#include "core/int.h"
#include "hash/h.h"
#include "mlkem/mlkem.h"
#include "mls/mls.h"
#include "xdh/xdh.h"

#define MKPK (1568 + 21520 + 56)
#define MKCT (1568 + 21696 + 56)

static const nqlcs suites[] = {
    {0x0001, NQS256, 32, 1, 1, 1, 16, NQLKX25519, 0x0020, 32, 32, 32,
     NQLSED, NQED25519, 32, 32, 64},
    {0x0002, NQS256, 32, 1, 1, 1, 16, 0, 0x0010, 0, 0, 0, 0, (nqsalg)0, 0, 0,
     0},
    {0x0003, NQS256, 32, 1, 3, 3, 32, NQLKX25519, 0x0020, 32, 32, 32,
     NQLSED, NQED25519, 32, 32, 64},
    {0x0004, NQS512, 64, 3, 1, 2, 32, NQLKX448, 0x0021, 56, 56, 56, 0,
     (nqsalg)0, 0, 0, 0},
    {0x0005, NQS512, 64, 3, 1, 2, 32, 0, 0x0012, 0, 0, 0, 0, (nqsalg)0, 0, 0,
     0},
    {0x0006, NQS512, 64, 3, 3, 3, 32, NQLKX448, 0x0021, 56, 56, 56, 0,
     (nqsalg)0, 0, 0, 0},
    {0x0007, NQS384, 48, 2, 1, 2, 32, 0, 0x0011, 0, 0, 0, 0, (nqsalg)0, 0, 0,
     0},
    {0x0022, NQS384, 48, 2, 1, 2, 32, NQLKMLKEM, 0x0042, 1568, 64, 1568,
     NQLSMLDSA, NQMLDSA87, 2592, 4896, 4627},
    {0xF0A1, NQS384, 48, 2, 1, 2, 32, NQLKMK, 0xFF5A, MKPK, 64, MKCT,
     NQLSMLDSA, NQMLDSA87, 2592, 4896, 4627},
    {0xF0A2, NQS384, 48, 2, 1, 2, 32, NQLKMK, 0xFF5A, MKPK, 64, MKCT,
     NQLSSLH, NQSLHK256S, 64, 128, 29792},
};

const nqlcs *nqlcs_(uint16_t id) {
  for (size_t i = 0; i < sizeof suites / sizeof suites[0]; i++)
    if (suites[i].id == id) return &suites[i];
  return NULL;
}

int nqlhash(const nqlcs *c, const uint8_t *in, size_t n, uint8_t *out) {
  return nqhash(c->h, in, n, out, c->nh);
}

int nqlmac(const nqlcs *c, const uint8_t *key, size_t kn, const uint8_t *in,
           size_t n, uint8_t *out) {
  return nqhmac(c->h, key, kn, in, n, out, c->nh);
}

int nqlext(const nqlcs *c, const uint8_t *salt, size_t sn,
           const uint8_t *ikm, size_t in, uint8_t *prk) {
  return nqhkx(c->h, salt, sn, ikm, in, prk);
}

/* "MLS 1.0 " || label, as an opaque<V> */
static void mlslbn(nqlw *w, const void *label, size_t ln) {
  size_t m = nqlwbeg(w);
  nqlwput(w, "MLS 1.0 ", 8);
  nqlwput(w, label, ln);
  nqlwend(w, m);
}

static void mlslbl(nqlw *w, const char *label) {
  mlslbn(w, label, strlen(label));
}

int nqlxwlb(const nqlcs *c, const uint8_t *sec, size_t sn,
            const uint8_t *label, size_t ln, const uint8_t *ctx, size_t cn,
            uint8_t *out, size_t len) {
  nqlw w = {0};
  int rc;
  if (len > 0xffff) return NQEARG;
  nqlw16(&w, (uint16_t)len);
  mlslbn(&w, label, ln);
  nqlwv(&w, ctx, cn);
  rc = w.err != NQOK ? w.err : nqhke(c->h, sec, sn, w.p, w.n, out, len);
  nqlwfree(&w);
  return rc;
}

int nqlexp(const nqlcs *c, const uint8_t *exp, const uint8_t *label,
           size_t ln, const uint8_t *ctx, size_t cn, uint8_t *out,
           size_t len) {
  uint8_t s[NQLHMAX], h[NQLHMAX];
  int rc = nqlxwlb(c, exp, c->nh, label, ln, NULL, 0, s, c->nh);
  if (rc == NQOK) rc = nqlhash(c, ctx, cn, h);
  if (rc == NQOK) rc = nqlxwl(c, s, c->nh, "exported", h, c->nh, out, len);
  nqwipe(s, sizeof s);
  return rc;
}

int nqlxwl(const nqlcs *c, const uint8_t *sec, size_t sn, const char *label,
           const uint8_t *ctx, size_t cn, uint8_t *out, size_t len) {
  nqlw w = {0};
  int rc;
  if (len > 0xffff) return NQEARG;
  nqlw16(&w, (uint16_t)len);
  mlslbl(&w, label);
  nqlwv(&w, ctx, cn);
  rc = w.err != NQOK ? w.err : nqhke(c->h, sec, sn, w.p, w.n, out, len);
  nqlwfree(&w);
  return rc;
}

int nqlds(const nqlcs *c, const uint8_t *sec, const char *label,
          uint8_t *out) {
  return nqlxwl(c, sec, c->nh, label, NULL, 0, out, c->nh);
}

int nqldts(const nqlcs *c, const uint8_t *sec, const char *label,
           uint32_t gen, uint8_t *out, size_t len) {
  uint8_t g[4] = {(uint8_t)(gen >> 24), (uint8_t)(gen >> 16),
                  (uint8_t)(gen >> 8), (uint8_t)gen};
  return nqlxwl(c, sec, c->nh, label, g, 4, out, len);
}

int nqlref(const nqlcs *c, const char *label, const uint8_t *v, size_t n,
           uint8_t *out) {
  nqlw w = {0};
  int rc;
  nqlwv(&w, label, strlen(label));
  nqlwv(&w, v, n);
  rc = w.err != NQOK ? w.err : nqlhash(c, w.p, w.n, out);
  nqlwfree(&w);
  return rc;
}

/* ---- AEAD ---- */

int nqlseal(const nqlcs *c, const uint8_t *key, const uint8_t *nonce,
            const uint8_t *aad, size_t an, const uint8_t *in, size_t n,
            uint8_t *out) {
  if (c->aead == 3)
    return nqccpe(key, c->nk, nonce, NQLNN, aad, an, in, n, out, out + n);
  nqgcm g;
  int rc = nqgcmk(&g, key, c->nk);
  if (rc == NQOK) rc = nqgcme(&g, nonce, NQLNN, aad, an, in, n, out, out + n);
  nqwipe(&g, sizeof g);
  return rc;
}

int nqlopen(const nqlcs *c, const uint8_t *key, const uint8_t *nonce,
            const uint8_t *aad, size_t an, const uint8_t *in, size_t n,
            uint8_t *out) {
  if (n < NQLTAG) return NQEVRFY;
  n -= NQLTAG;
  if (c->aead == 3)
    return nqccpd(key, c->nk, nonce, NQLNN, aad, an, in, n, in + n, NQLTAG,
                  out);
  nqgcm g;
  int rc = nqgcmk(&g, key, c->nk);
  if (rc == NQOK)
    rc = nqgcmd(&g, nonce, NQLNN, aad, an, in, n, in + n, NQLTAG, out);
  nqwipe(&g, sizeof g);
  return rc;
}

/* ---- HPKE (RFC 9180; draft-ietf-hpke-hpke-06 section 4.4) ---- */

/* the suite_id: "KEM" || kem_id, or "HPKE" || kem_id || kdf_id ||
 * aead_id */
static size_t sid(const nqlcs *c, int kem, uint8_t *s) {
  if (kem) {
    memcpy(s, "KEM", 3);
    s[3] = (uint8_t)(c->kemid >> 8);
    s[4] = (uint8_t)c->kemid;
    return 5;
  }
  memcpy(s, "HPKE", 4);
  s[4] = (uint8_t)(c->kemid >> 8);
  s[5] = (uint8_t)c->kemid;
  s[6] = (uint8_t)(c->kdfid >> 8);
  s[7] = (uint8_t)c->kdfid;
  s[8] = (uint8_t)(c->aeadid >> 8);
  s[9] = (uint8_t)c->aeadid;
  return 10;
}

/* LabeledExtract and LabeledExpand on hash h */
static int lext(nqhalg h, const uint8_t *s, size_t sn, const uint8_t *salt,
                size_t saltn, const char *label, const uint8_t *ikm,
                size_t in, uint8_t *prk) {
  nqlw w = {0};
  int rc;
  nqlwput(&w, "HPKE-v1", 7);
  nqlwput(&w, s, sn);
  nqlwput(&w, label, strlen(label));
  nqlwput(&w, ikm, in);
  rc = w.err != NQOK ? w.err : nqhkx(h, salt, saltn, w.p, w.n, prk);
  nqlwfree(&w);
  return rc;
}

static int lexp(nqhalg h, const uint8_t *s, size_t sn, const uint8_t *prk,
                const char *label, const uint8_t *info, size_t in,
                uint8_t *out, size_t len) {
  nqlw w = {0};
  int rc;
  nqlw16(&w, (uint16_t)len);
  nqlwput(&w, "HPKE-v1", 7);
  nqlwput(&w, s, sn);
  nqlwput(&w, label, strlen(label));
  nqlwput(&w, info, in);
  rc = w.err != NQOK ? w.err
                     : nqhke(h, prk, nqhlen(h), w.p, w.n, out, len);
  nqlwfree(&w);
  return rc;
}

/* SHAKE256.LabeledDerive(ikm, label, "", L) of draft-ietf-hpke-hpke-06 */
static int lder(const nqlcs *c, const uint8_t *ikm, size_t n,
                const char *label, uint8_t *out, size_t len) {
  uint8_t s[10];
  size_t sn = sid(c, 1, s), ln = strlen(label);
  nqlw w = {0};
  nqlwput(&w, ikm, n);
  nqlwput(&w, "HPKE-v1", 7);
  nqlwput(&w, s, sn);
  nqlw16(&w, (uint16_t)ln);
  nqlwput(&w, label, ln);
  nqlw16(&w, (uint16_t)len);
  if (w.err == NQOK) nqshk(256, w.p, w.n, out, len);
  int rc = w.err;
  nqlwfree(&w);
  return rc;
}

static int isx(const nqlcs *c) {
  return c->kem == NQLKX25519 || c->kem == NQLKX448;
}

static nqhalg dhh(const nqlcs *c) {
  return c->kem == NQLKX25519 ? NQS256 : NQS512;
}

static int xdh(const nqlcs *c, uint8_t *out, const uint8_t *k,
               const uint8_t *u) {
  if (u == NULL)
    return c->kem == NQLKX25519 ? nqx25519b(out, k) : nqx448b(out, k);
  return c->kem == NQLKX25519 ? nqx25519(out, k, u) : nqx448(out, k, u);
}

int nqlkdkp(const nqlcs *c, const uint8_t *ikm, size_t n, uint8_t *pk,
            uint8_t *sk) {
  uint8_t s[10], prk[NQLHMAX];
  size_t sn = sid(c, 1, s);
  int rc;
  if (isx(c)) {
    /* RFC 9180 section 7.1.3 */
    rc = lext(dhh(c), s, sn, NULL, 0, "dkp_prk", ikm, n, prk);
    if (rc == NQOK) rc = lexp(dhh(c), s, sn, prk, "sk", NULL, 0, sk, c->nsk);
    if (rc == NQOK) rc = xdh(c, pk, sk, NULL);
    nqwipe(prk, sizeof prk);
    return rc;
  }
  if (c->kem == NQLKMLKEM) {
    uint8_t *dk = nqmal(NQMKDKX);
    if (dk == NULL) return NQEMEM;
    rc = lder(c, ikm, n, "DeriveKeyPair", sk, 64);
    if (rc == NQOK) rc = nqmkkgd(4, sk, 64, pk, c->npk, dk, NQMKDKX);
    nqfree(dk, NQMKDKX);
    return rc;
  }
  if (c->kem == NQLKMK) {
    rc = lder(c, ikm, n, "DeriveKeyPair", sk, c->nsk);
    return rc == NQOK ? nqlmk3.kg(sk, pk) : rc;
  }
  return NQENOSUP;
}

/* Encap: enc (nenc bytes) and the shared secret (*ssn bytes) */
static int encap(const nqlcs *c, const uint8_t *pk, uint8_t *enc,
                 uint8_t *ss, size_t *ssn) {
  int rc;
  if (isx(c)) {
    uint8_t ske[56], dh[56], ctx[112], s[10], prk[NQLHMAX];
    size_t sn = sid(c, 1, s), nx = c->npk;
    *ssn = nqhlen(dhh(c));
    rc = nqrand(ske, nx);
    if (rc == NQOK) rc = xdh(c, enc, ske, NULL);
    if (rc == NQOK) rc = xdh(c, dh, ske, pk);
    memcpy(ctx, enc, nx);
    memcpy(ctx + nx, pk, nx);
    if (rc == NQOK) rc = lext(dhh(c), s, sn, NULL, 0, "eae_prk", dh, nx, prk);
    if (rc == NQOK)
      rc = lexp(dhh(c), s, sn, prk, "shared_secret", ctx, 2 * nx, ss, *ssn);
    nqwipe(ske, sizeof ske);
    nqwipe(dh, sizeof dh);
    nqwipe(prk, sizeof prk);
    return rc;
  }
  *ssn = 32;
  if (c->kem == NQLKMLKEM)
    return nqenc(NQMLKEM1024, pk, c->npk, enc, c->nenc, ss, 32);
  if (c->kem == NQLKMK) {
    uint8_t *rnd = nqmal(nqlmk3.nrnd);
    if (rnd == NULL) return NQEMEM;
    rc = nqrand(rnd, nqlmk3.nrnd);
    if (rc == NQOK) rc = nqlmk3.encd(pk, rnd, enc, ss);
    nqfree(rnd, nqlmk3.nrnd);
    return rc;
  }
  return NQENOSUP;
}

static int decap(const nqlcs *c, const uint8_t *sk, const uint8_t *enc,
                 uint8_t *ss, size_t *ssn) {
  int rc;
  if (isx(c)) {
    uint8_t pk[56], dh[56], ctx[112], s[10], prk[NQLHMAX];
    size_t sn = sid(c, 1, s), nx = c->npk;
    *ssn = nqhlen(dhh(c));
    rc = xdh(c, dh, sk, enc);
    if (rc == NQOK) rc = xdh(c, pk, sk, NULL);
    /* pk is only read once it was made */
    if (rc == NQOK) {
      memcpy(ctx, enc, nx);
      memcpy(ctx + nx, pk, nx);
    }
    if (rc == NQOK) rc = lext(dhh(c), s, sn, NULL, 0, "eae_prk", dh, nx, prk);
    if (rc == NQOK)
      rc = lexp(dhh(c), s, sn, prk, "shared_secret", ctx, 2 * nx, ss, *ssn);
    nqwipe(dh, sizeof dh);
    nqwipe(prk, sizeof prk);
    return rc;
  }
  *ssn = 32;
  if (c->kem == NQLKMLKEM) {
    uint8_t *dk = nqmal(NQMKDKX + NQMKEKX);
    if (dk == NULL) return NQEMEM;
    rc = nqmkkgd(4, sk, 64, dk + NQMKDKX, NQMKEKX, dk, NQMKDKX);
    if (rc == NQOK) rc = nqmkdec(4, dk, NQMKDKX, enc, c->nenc, ss, 32);
    nqfree(dk, NQMKDKX + NQMKEKX);
    return rc;
  }
  if (c->kem == NQLKMK) return nqlmk3.dec(sk, enc, ss);
  return NQENOSUP;
}

/* the base-mode key schedule: key (nk bytes) and base_nonce */
static int hks(const nqlcs *c, const uint8_t *ss, size_t ssn,
               const uint8_t *info, size_t in, uint8_t *key,
               uint8_t *nonce) {
  uint8_t s[10], ksc[1 + 2 * NQLHMAX], sec[NQLHMAX];
  size_t sn = sid(c, 0, s), nh = c->nh;
  int rc;
  ksc[0] = 0; /* mode_base */
  rc = lext(c->h, s, sn, NULL, 0, "psk_id_hash", NULL, 0, ksc + 1);
  if (rc == NQOK)
    rc = lext(c->h, s, sn, NULL, 0, "info_hash", info, in, ksc + 1 + nh);
  if (rc == NQOK) rc = lext(c->h, s, sn, ss, ssn, "secret", NULL, 0, sec);
  if (rc == NQOK)
    rc = lexp(c->h, s, sn, sec, "key", ksc, 1 + 2 * nh, key, c->nk);
  if (rc == NQOK)
    rc = lexp(c->h, s, sn, sec, "base_nonce", ksc, 1 + 2 * nh, nonce, NQLNN);
  nqwipe(sec, sizeof sec);
  return rc;
}

/* EncryptContext: opaque label<V> = "MLS 1.0 " + label, context<V> */
static int ectx(nqlw *w, const char *label, const uint8_t *ctx, size_t cn) {
  mlslbl(w, label);
  nqlwv(w, ctx, cn);
  return w->err;
}

int nqlewl(const nqlcs *c, nqlw *w, const uint8_t *pk, size_t pkn,
           const char *label, const uint8_t *ctx, size_t cn,
           const uint8_t *pt, size_t n) {
  uint8_t ss[NQLHMAX], key[NQLKMAX], nonce[NQLNN];
  size_t ssn = 0, m;
  nqlw info = {0};
  uint8_t *enc;
  int rc;
  if (c->kem == 0) return NQENOSUP;
  if (pkn != c->npk) return NQEDEC;
  if ((enc = nqmal(c->nenc)) == NULL) return NQEMEM;
  rc = encap(c, pk, enc, ss, &ssn);
  if (rc == NQOK) rc = ectx(&info, label, ctx, cn);
  if (rc == NQOK) rc = hks(c, ss, ssn, info.p, info.n, key, nonce);
  if (rc == NQOK) {
    nqlwv(w, enc, c->nenc);
    m = nqlwbeg(w);
    if (w->err == NQOK && n + NQLTAG > n) {
      size_t at = w->n;
      nqlwput(w, pt, n);
      uint8_t t[NQLTAG] = {0};
      nqlwput(w, t, NQLTAG);
      if (w->err == NQOK)
        rc = nqlseal(c, key, nonce, NULL, 0, w->p + at, n, w->p + at);
    }
    nqlwend(w, m);
    if (rc == NQOK) rc = w->err;
  }
  nqwipe(ss, sizeof ss);
  nqwipe(key, sizeof key);
  nqlwfree(&info);
  nqfree(enc, c->nenc);
  return rc;
}

int nqldwl(const nqlcs *c, const uint8_t *sk, const char *label,
           const uint8_t *ctx, size_t cn, const uint8_t *kem, size_t kn,
           const uint8_t *ct, size_t ctn, nqlw *out) {
  uint8_t ss[NQLHMAX], key[NQLKMAX], nonce[NQLNN];
  size_t ssn = 0;
  nqlw info = {0};
  int rc;
  if (c->kem == 0) return NQENOSUP;
  if (kn != c->nenc || ctn < NQLTAG) return NQEDEC;
  rc = decap(c, sk, kem, ss, &ssn);
  if (rc == NQOK) rc = ectx(&info, label, ctx, cn);
  if (rc == NQOK) rc = hks(c, ss, ssn, info.p, info.n, key, nonce);
  if (rc == NQOK) {
    out->n = 0;
    nqlwput(out, ct, ctn);
    rc = out->err;
  }
  if (rc == NQOK) rc = nqlopen(c, key, nonce, NULL, 0, ct, ctn, out->p);
  if (rc == NQOK) out->n = ctn - NQLTAG;
  nqwipe(ss, sizeof ss);
  nqwipe(key, sizeof key);
  nqlwfree(&info);
  return rc;
}

/* ---- signatures ---- */

static int scont(nqlw *w, const char *label, const uint8_t *m, size_t n) {
  mlslbl(w, label);
  nqlwv(w, m, n);
  return w->err;
}

int nqlswl(const nqlcs *c, const uint8_t *sk, const char *label,
           const uint8_t *m, size_t n, uint8_t *sig) {
  nqlw w = {0};
  size_t ol = 0;
  int rc;
  if (c->sig == 0) return NQENOSUP;
  rc = scont(&w, label, m, n);
  if (rc == NQOK)
    rc = nqsign(c->salg, sk, c->ssk, w.p, w.n, NULL, 0, 0, sig, c->ssig, &ol);
  if (rc == NQOK && ol != c->ssig) rc = NQEFLT;
  nqlwfree(&w);
  return rc;
}

#ifdef NQTEST
int nqlfzsig = 0;
#endif

int nqlvwl(const nqlcs *c, const uint8_t *pk, size_t pkn, const char *label,
           const uint8_t *m, size_t n, const uint8_t *sig, size_t sn) {
  nqlw w = {0};
  int rc;
  if (c->sig == 0) return NQENOSUP;
  if (pkn != c->spk || sn != c->ssig) return NQEVRFY;
#ifdef NQTEST
  if (nqlfzsig) return NQOK;
#endif
  rc = scont(&w, label, m, n);
  if (rc == NQOK) rc = nqvrfy(c->salg, pk, pkn, w.p, w.n, NULL, 0, 0, sig, sn);
  nqlwfree(&w);
  return rc == NQOK || rc == NQEMEM ? rc : NQEVRFY;
}

int nqlskg(const nqlcs *c, uint8_t *pk, uint8_t *sk) {
  if (c->sig == 0) return NQENOSUP;
  return nqskg(c->salg, pk, c->spk, sk, c->ssk);
}
