/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The public key-encapsulation functions of noqtis.h: dispatch onto
 * ML-KEM (src/mlkem, masked decapsulation), HQC (src/hqc), FrodoKEM
 * (src/frodo), the hybrids X-Wing and X25519 / X448 + FrodoKEM
 * (src/xdh/hk.c) and the profile KEMs (src/xdh/kc.c).
 *
 * Checked here for every algorithm alike: an unknown alg, a NULL pointer
 * or a seed of the wrong length is NQEARG; an output buffer smaller than
 * the algorithm's size is NQEBUF (larger is fine; the module sees the
 * exact size). Input keys and ciphertexts of the wrong length are the
 * module's NQEDEC. On every failure the outputs are zeroed. */
#include <string.h>

#include "frodo/frodo.h"
#include "hqc/hqc.h"
#include "mlkem/mlkem.h"
#include "xdh/xdh.h"

static int ishy(nqkalg alg) {
  return alg >= NQXWING && alg <= NQXFR1344;
}

static int iskc(nqkalg alg) {
  return alg >= NQKCSTD && alg <= NQKCMAXH;
}

static int ishq(nqkalg alg) {
  return alg == NQHQC128 || alg == NQHQC192 || alg == NQHQC256;
}

static int sizes(nqkalg alg, nqksz *sz) {
  int k = nqmkk(alg);
  if (k != 0) {
    sz->pk = NQMKEK(k);
    sz->sk = NQMKDK(k);
    sz->ct = NQMKCT(k);
    sz->ss = NQMKSS;
    return NQOK;
  }
  if (ishq(alg)) {
    return nqhqsz(alg, sz);
  }
  if (ishy(alg)) {
    return nqhksz(alg, sz);
  }
  if (iskc(alg)) {
    return nqkcsz(alg, sz);
  }
  if (nqfrpar(alg) != NULL) {
    const nqfrp *p = nqfrpar(alg);
    sz->pk = p->pk;
    sz->sk = p->sk;
    sz->ct = p->ct;
    sz->ss = p->sec;
    return NQOK;
  }
  return NQEARG;
}

/* m (ML-KEM), m || salt (HQC) or u || salt (FrodoKEM): the
 * encapsulation seed length. */
static size_t eseed(nqkalg alg) {
  const nqfrp *p = nqfrpar(alg);
  if (p != NULL) return (size_t)p->sec + p->salt;
  if (ishy(alg)) return nqhkes(alg);
  if (iskc(alg)) return nqkces(alg);
  switch (alg) {
  case NQHQC128:
    return NQHQM1 + NQHQSALT;
  case NQHQC192:
    return NQHQM3 + NQHQSALT;
  case NQHQC256:
    return NQHQM5 + NQHQSALT;
  default:
    return NQMKMSG;
  }
}

int nqksize(nqkalg alg, nqksz *sz) {
  nqksz s;
  int rc;
  if (sz == NULL) {
    return NQEARG;
  }
  rc = sizes(alg, &s);
  if (rc == NQOK) {
    *sz = s;
  }
  return rc;
}

#define NALG 25
static const char *const names[NALG] = {
    "ML-KEM-512",         "ML-KEM-768",          "ML-KEM-1024",
    "HQC-128",            "HQC-192",             "HQC-256",
    "FrodoKEM-640-AES",   "FrodoKEM-640-SHAKE",  "FrodoKEM-976-AES",
    "FrodoKEM-976-SHAKE", "FrodoKEM-1344-AES",   "FrodoKEM-1344-SHAKE",
    "eFrodoKEM-640-AES",  "eFrodoKEM-640-SHAKE", "eFrodoKEM-976-AES",
    "eFrodoKEM-976-SHAKE", "eFrodoKEM-1344-AES", "eFrodoKEM-1344-SHAKE",
    "X-Wing",             "X25519-FrodoKEM-640-SHAKE",
    "X448-FrodoKEM-976-SHAKE", "X448-FrodoKEM-1344-SHAKE",
    "X25519+ML-KEM-768+FrodoKEM-976-SHAKE",
    "X448+ML-KEM-1024+FrodoKEM-1344-SHAKE",
    "X448+ML-KEM-1024+FrodoKEM-1344-SHAKE+HQC-256"};

/* NULL for an alg outside the table or one this build lacks */
const char *nqkname(nqkalg alg) {
  nqksz z;
  if (alg < NQMLKEM512 || alg > NQKCMAXH || sizes(alg, &z) != NQOK) {
    return NULL;
  }
  return names[alg - NQMLKEM512];
}

int nqkfind(const char *name, nqkalg *alg) {
  unsigned i;
  if (name == NULL || alg == NULL) {
    return NQEARG;
  }
  for (i = 0; i < NALG; i++) {
    if (nqkname((nqkalg)(NQMLKEM512 + (int)i)) == NULL) continue;
    if (strcmp(name, names[i]) == 0) {
      *alg = (nqkalg)(NQMLKEM512 + (int)i);
      return NQOK;
    }
  }
  return NQENOSUP;
}

/* Zeroes a and b (either may be NULL) and returns rc. */
static int fail(int rc, uint8_t *a, size_t alen, uint8_t *b, size_t blen) {
  if (a != NULL) {
    nqwipe(a, alen);
  }
  if (b != NULL) {
    nqwipe(b, blen);
  }
  return rc;
}

/* the largest key-generation and encapsulation seeds */
#define NQHKSEED 112
#define NQHKESEED (32 + 96 + 48 + 56) /* the max profile with HQC */

/* the key-generation seed length */
static size_t kseed(nqkalg alg) {
  const nqfrp *p = nqfrpar(alg);
  if (p != NULL) return (size_t)p->sec + p->se + 16;
  if (ishy(alg)) return nqhkks(alg);
  if (iskc(alg)) return NQKCSEED;
  return ishq(alg) ? (size_t)NQHQSEED : (size_t)NQMKSEED;
}

static int kbuf(nqkalg alg, const uint8_t *pk, size_t pklen,
                const uint8_t *sk, size_t sklen, nqksz *sz) {
  int rc = sizes(alg, sz);
  if (rc != NQOK) {
    return rc;
  }
  if (pk == NULL || sk == NULL) {
    return NQEARG;
  }
  return pklen < sz->pk || sklen < sz->sk ? NQEBUF : NQOK;
}

int nqkkg(nqkalg alg, uint8_t *pk, size_t pklen, uint8_t *sk,
          size_t sklen) {
  nqksz sz;
  int rc = kbuf(alg, pk, pklen, sk, sklen, &sz);
  if (rc != NQOK) {
    return fail(rc, pk, pklen, sk, sklen);
  }
  if (ishq(alg)) {
    rc = nqhqkg(alg, pk, sz.pk, sk, sz.sk);
  } else if (nqfrpar(alg) != NULL) {
    rc = nqfrkg(alg, pk, sz.pk, sk, sz.sk);
  } else if (ishy(alg)) {
    uint8_t sd[NQHKSEED];
    rc = nqrand(sd, kseed(alg));
    if (rc == NQOK) rc = nqhkkgd(alg, sd, kseed(alg), pk, sz.pk, sk, sz.sk);
    nqwipe(sd, sizeof sd);
  } else if (iskc(alg)) {
    uint8_t sd[NQKCSEED];
    rc = nqrand(sd, sizeof sd);
    if (rc == NQOK) rc = nqkckgd(alg, sd, sizeof sd, pk, sz.pk, sk, sz.sk);
    nqwipe(sd, sizeof sd);
  } else {
    rc = nqmkkg(nqmkk(alg), pk, sz.pk, sk, sz.sk);
  }
  return rc == NQOK ? NQOK : fail(rc, pk, sz.pk, sk, sz.sk);
}

int nqkkgd(nqkalg alg, const uint8_t *seed, size_t seedlen, uint8_t *pk,
           size_t pklen, uint8_t *sk, size_t sklen) {
  nqksz sz;
  int rc = kbuf(alg, pk, pklen, sk, sklen, &sz);
  if (rc == NQOK && (seed == NULL || seedlen != kseed(alg))) {
    rc = NQEARG;
  }
  if (rc != NQOK) {
    return fail(rc, pk, pklen, sk, sklen);
  }
  {
    /* a copy, so the seed may overlap pk or sk (z is read from it after
     * pk is written) */
    uint8_t sd[NQHKSEED];
    memcpy(sd, seed, seedlen);
    if (ishq(alg)) {
      rc = nqhqkgd(alg, sd, seedlen, pk, sz.pk, sk, sz.sk);
    } else if (nqfrpar(alg) != NULL) {
      rc = nqfrkgd(alg, sd, seedlen, pk, sz.pk, sk, sz.sk);
    } else if (ishy(alg)) {
      rc = nqhkkgd(alg, sd, seedlen, pk, sz.pk, sk, sz.sk);
    } else if (iskc(alg)) {
      rc = nqkckgd(alg, sd, seedlen, pk, sz.pk, sk, sz.sk);
    } else {
      rc = nqmkkgd(nqmkk(alg), sd, seedlen, pk, sz.pk, sk, sz.sk);
    }
    nqwipe(sd, sizeof sd);
  }
  return rc == NQOK ? NQOK : fail(rc, pk, sz.pk, sk, sz.sk);
}

/* ct and ss buffers, and an input key that is not NULL. */
static int cbuf(nqkalg alg, const uint8_t *key, uint8_t *ct, size_t ctlen,
                uint8_t *ss, size_t sslen, nqksz *sz) {
  int rc = sizes(alg, sz);
  if (rc != NQOK) {
    return rc;
  }
  if (key == NULL || ct == NULL || ss == NULL) {
    return NQEARG;
  }
  return ctlen < sz->ct || sslen < sz->ss ? NQEBUF : NQOK;
}

/* seed NULL: fresh randomness inside the module. */
static int enc(nqkalg alg, const uint8_t *pk, size_t pklen,
               const uint8_t *seed, size_t seedlen, uint8_t *ct,
               size_t ctlen, uint8_t *ss, size_t sslen) {
  nqksz sz;
  int rc = cbuf(alg, pk, ct, ctlen, ss, sslen, &sz);
  if (rc != NQOK) {
    return fail(rc, ct, ctlen, ss, sslen);
  }
  if (ishq(alg)) {
    rc = seed == NULL
             ? nqhqenc(alg, pk, pklen, ct, sz.ct, ss, sz.ss)
             : nqhqencd(alg, pk, pklen, seed, seedlen, ct, sz.ct, ss,
                        sz.ss);
  } else if (ishy(alg) || iskc(alg)) {
    uint8_t es[NQHKESEED];
    if (seed == NULL) {
      rc = nqrand(es, eseed(alg));
      seed = es;
    }
    if (rc == NQOK) {
      rc = ishy(alg) ? nqhkencd(alg, pk, pklen, seed, eseed(alg), ct, sz.ct,
                                ss, sz.ss)
                     : nqkcencd(alg, pk, pklen, seed, eseed(alg), ct, sz.ct,
                                ss, sz.ss);
    }
    nqwipe(es, sizeof es);
  } else if (nqfrpar(alg) != NULL) {
    rc = seed == NULL
             ? nqfrenc(alg, pk, pklen, ct, sz.ct, ss, sz.ss)
             : nqfrencd(alg, pk, pklen, seed, seedlen, ct, sz.ct, ss,
                        sz.ss);
  } else {
    rc = seed == NULL
             ? nqmkenc(nqmkk(alg), pk, pklen, ct, sz.ct, ss, sz.ss)
             : nqmkencd(nqmkk(alg), pk, pklen, seed, seedlen, ct, sz.ct,
                        ss, sz.ss);
  }
  return rc == NQOK ? NQOK : fail(rc, ct, sz.ct, ss, sz.ss);
}

int nqenc(nqkalg alg, const uint8_t *pk, size_t pklen, uint8_t *ct,
          size_t ctlen, uint8_t *ss, size_t sslen) {
  return enc(alg, pk, pklen, NULL, 0, ct, ctlen, ss, sslen);
}

int nqencd(nqkalg alg, const uint8_t *pk, size_t pklen,
           const uint8_t *seed, size_t seedlen, uint8_t *ct, size_t ctlen,
           uint8_t *ss, size_t sslen) {
  nqksz sz;
  if (sizes(alg, &sz) != NQOK || seed == NULL ||
      seedlen != eseed(alg)) {
    return fail(NQEARG, ct, ct == NULL ? 0 : ctlen, ss,
                ss == NULL ? 0 : sslen);
  }
  return enc(alg, pk, pklen, seed, seedlen, ct, ctlen, ss, sslen);
}

int nqdec(nqkalg alg, const uint8_t *sk, size_t sklen, const uint8_t *ct,
          size_t ctlen, uint8_t *ss, size_t sslen) {
  nqksz sz;
  int rc = sizes(alg, &sz);
  if (rc == NQOK && (sk == NULL || ct == NULL || ss == NULL)) {
    rc = NQEARG;
  }
  if (rc == NQOK && sslen < sz.ss) {
    rc = NQEBUF;
  }
  if (rc != NQOK) {
    return fail(rc, ss, sslen, NULL, 0);
  }
  if (ishq(alg)) {
    rc = nqhqdec(alg, sk, sklen, ct, ctlen, ss, sz.ss);
  } else if (nqfrpar(alg) != NULL) {
    rc = nqfrdec(alg, sk, sklen, ct, ctlen, ss, sz.ss);
  } else if (ishy(alg)) {
    rc = nqhkdec(alg, sk, sklen, ct, ctlen, ss, sz.ss);
  } else if (iskc(alg)) {
    rc = nqkcdec(alg, sk, sklen, ct, ctlen, ss, sz.ss);
  } else {
    rc = nqmkdec(nqmkk(alg), sk, sklen, ct, ctlen, ss, sz.ss);
  }
  return rc == NQOK ? NQOK : fail(rc, ss, sz.ss, NULL, 0);
}
