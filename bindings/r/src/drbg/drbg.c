/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* HMAC_DRBG, NIST SP 800-90A Rev. 1 section 10.1.2, over SHA-256 and
 * SHA-512. Every branch depends only on lengths, flags and the counter,
 * never on Key, V, the entropy or the output. */
#include <string.h>

#include "core/int.h"
#include "drbg/drbg.h"

/* 1 when an input of len bytes is longer than SP 800-90A allows. */
static int big(size_t len) {
#if SIZE_MAX > 0xffffffffu
  return (uint64_t)len > NQDMAXL;
#else
  /* a 32-bit size_t cannot exceed the 2^32-byte limit */
  (void)len;
  return 0;
#endif
}

/* NQOK for SHA-256 and SHA-512, NQENOSUP for another known hash. */
static int chkalg(nqhalg alg) {
  if (alg == NQS256 || alg == NQS512) return NQOK;
  return nqhlen(alg) != 0 ? NQENOSUP : NQEARG;
}

/* An optional input: p may be NULL only when len is 0. */
static int chkopt(const uint8_t *p, size_t len) {
  if (p == NULL && len > 0) return NQEARG;
  return big(len) ? NQELIM : NQOK;
}

/* Entropy input: at least the security strength. */
static int chkent(const uint8_t *p, size_t len) {
  if (p == NULL || len < NQDENT) return NQEARG;
  return big(len) ? NQELIM : NQOK;
}

static int mac(nqmctx *c, const nqdrbg *d, const uint8_t *in1,
               size_t len1, const uint8_t *in2, size_t len2) {
  const int rc = nqmini(c, d->alg, d->k, d->n);
  if (rc != NQOK) return rc;
  nqmupd(c, in1, len1);
  if (len2 > 0) nqmupd(c, in2, len2);
  return NQOK;
}

static void part(nqmctx *c, const uint8_t *p, size_t len) {
  if (len > 0) nqmupd(c, p, len);
}

/* HMAC_DRBG_Update (10.1.2.2) with provided_data = a || b || e. c is
 * the caller's HMAC state, one for the whole request (nqmfin wipes it):
 * a state for each step made a frame over 1 KiB, too much for kernels */
static int upd(nqmctx *c, nqdrbg *d, const uint8_t *a, size_t al,
               const uint8_t *b, size_t bl, const uint8_t *e, size_t el) {
  uint8_t r;
  for (r = 0; r < 2; r++) {
    int rc = mac(c, d, d->v, d->n, &r, 1);
    if (rc != NQOK) return rc;
    part(c, a, al);
    part(c, b, bl);
    part(c, e, el);
    /* the new Key: nqmini has already taken the old one */
    nqmfin(c, d->k);
    rc = mac(c, d, d->v, d->n, NULL, 0);
    if (rc != NQOK) return rc;
    nqmfin(c, d->v);
    if (al + bl + el == 0) break;
  }
  return NQOK;
}

/* Reseed algorithm (10.1.2.4). */
static int res(nqmctx *c, nqdrbg *d, const uint8_t *ent, size_t entlen,
               const uint8_t *add, size_t addlen) {
  const int rc = upd(c, d, ent, entlen, add, addlen, NULL, 0);
  if (rc != NQOK) return rc;
  d->rc = 1;
  return NQOK;
}

/* Generate algorithm (10.1.2.5), steps 2 to 7; the checks are done. */
static int gen(nqmctx *c, nqdrbg *d, uint8_t *out, size_t outlen,
               const uint8_t *add, size_t addlen) {
  size_t m;
  if (addlen > 0) {
    const int rc = upd(c, d, add, addlen, NULL, 0, NULL, 0);
    if (rc != NQOK) return rc;
  }
  while (outlen > 0) {
    const int rc = mac(c, d, d->v, d->n, NULL, 0);
    if (rc != NQOK) return rc;
    nqmfin(c, d->v);
    m = outlen < d->n ? outlen : d->n;
    memcpy(out, d->v, m);
    out += m;
    outlen -= m;
  }
  if (upd(c, d, add, addlen, NULL, 0, NULL, 0) != NQOK) return NQEIO;
  d->rc++;
  return NQOK;
}

static int live(const nqdrbg *d) {
  return d->ok == NQDLIVE;
}

/* The checks every generate request shares. */
static int chkgen(const nqdrbg *d, const uint8_t *out, size_t outlen,
                  const uint8_t *add, size_t addlen) {
  if (d == NULL || (out == NULL && outlen > 0)) return NQEARG;
  if (!live(d)) return NQESTATE;
  if (outlen > NQDMAXB) return NQELIM;
  return chkopt(add, addlen);
}

static int fail(uint8_t *out, size_t outlen, int rc) {
  if (out != NULL) nqwipe(out, outlen);
  return rc;
}

int nqdini(nqdrbg *d, nqhalg alg, const uint8_t *ent, size_t entlen,
           const uint8_t *non, size_t nonlen, const uint8_t *ps,
           size_t pslen, int pr) {
  nqmctx c;
  int rc;
  if (d == NULL) return NQEARG;
  nqwipe(d, sizeof *d);
  rc = chkalg(alg);
  if (rc == NQOK) rc = chkent(ent, entlen);
  if (rc == NQOK && (non == NULL || nonlen < NQDNON)) rc = NQEARG;
  if (rc == NQOK && big(nonlen)) rc = NQELIM;
  if (rc == NQOK) rc = chkopt(ps, pslen);
  if (rc != NQOK) return rc;
  d->alg = alg;
  d->n = nqhlen(alg);
  memset(d->v, 1, d->n);
  if ((rc = upd(&c, d, ent, entlen, non, nonlen, ps, pslen)) != NQOK)
    return rc;
  d->rc = 1;
  d->pr = pr != 0;
  d->ok = NQDLIVE;
  return NQOK;
}

int nqdseed(nqdrbg *d, nqhalg alg, const uint8_t *ps, size_t pslen,
            int pr) {
  uint8_t b[48 + NQDNON];
  int rc;
  if (d == NULL) return NQEARG;
  nqwipe(d, sizeof *d);
  rc = chkalg(alg);
  if (rc == NQOK) rc = chkopt(ps, pslen);
  if (rc == NQOK) rc = nqrand(b, sizeof b);
  if (rc == NQOK) {
    rc = nqdini(d, alg, b, 48, b + 48, NQDNON, ps, pslen, pr);
  }
  if (rc == NQOK) d->own = 1;
  nqwipe(b, sizeof b);
  return rc;
}

int nqdres(nqdrbg *d, const uint8_t *ent, size_t entlen,
           const uint8_t *add, size_t addlen) {
  nqmctx c;
  int rc;
  if (d == NULL) return NQEARG;
  if (!live(d)) return NQESTATE;
  rc = chkent(ent, entlen);
  if (rc == NQOK) rc = chkopt(add, addlen);
  if (rc != NQOK) return rc;
  return res(&c, d, ent, entlen, add, addlen);
}

int nqdgen(nqdrbg *d, uint8_t *out, size_t outlen, const uint8_t *add,
           size_t addlen) {
  nqmctx c;
  uint8_t e[NQDENT];
  int rc = chkgen(d, out, outlen, add, addlen);
  if (rc != NQOK) return rc;
  if (d->own && (d->pr || d->rc > NQDMAXR)) {
    /* 9.3.1 step 7: reseed, then generate with no additional input */
    rc = nqrand(e, sizeof e);
    if (rc != NQOK) {
      nqwipe(e, sizeof e);
      return fail(out, outlen, rc);
    }
    rc = res(&c, d, e, sizeof e, add, addlen);
    nqwipe(e, sizeof e);
    if (rc != NQOK) return fail(out, outlen, rc);
    add = NULL;
    addlen = 0;
  } else if (d->rc > NQDMAXR) {
    return fail(out, outlen, NQESTATE);
  }
  return gen(&c, d, out, outlen, add, addlen);
}

int nqdgenp(nqdrbg *d, uint8_t *out, size_t outlen, const uint8_t *add,
            size_t addlen, const uint8_t *ent, size_t entlen) {
  nqmctx c;
  int rc = chkgen(d, out, outlen, add, addlen);
  if (rc == NQOK) rc = chkent(ent, entlen);
  if (rc != NQOK) return rc;
  if (!d->pr) return fail(out, outlen, NQESTATE);
  rc = res(&c, d, ent, entlen, add, addlen);
  if (rc != NQOK) return rc;
  return gen(&c, d, out, outlen, NULL, 0);
}

void nqdfree(nqdrbg *d) {
  if (d != NULL) nqwipe(d, sizeof *d);
}
