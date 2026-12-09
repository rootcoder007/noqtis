/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The public signature functions of noqtis.h: dispatch onto ML-DSA
 * (src/mldsa), SLH-DSA (src/slh), Ed25519 (src/ed), the hybrid
 * ML-DSA + Ed25519 sets, which run both and join their keys and
 * signatures, and the profile composites SLH-DSA + ML-DSA + Ed25519 or
 * Ed448, which run all three.
 *
 * The checks every function makes here, before the module runs, so that
 * all algorithms answer alike: an alg noqtis does not know is NQEARG; a
 * NULL pointer with a nonzero length (or a NULL output) is NQEARG; a
 * context over 255 bytes (241 for a hybrid) is NQEARG; an output buffer
 * smaller than the algorithm's size is NQEBUF (a larger one is fine: only
 * the defined number of bytes is written, and the module sees the exact
 * size). Input keys and signatures of the wrong length are left to the
 * module (NQEDEC). */
#include <string.h>

#include "api/sx.h"
#include "core/int.h"
#include "ed/ed.h"
#include "mldsa/mldsa.h"
#include "slh/slh.h"

#define CTXMAX 255
/* the hybrid parts' context prefix */
#define HYB "noqtis-hybrid:"
#define HYBL (sizeof HYB - 1)

static int ismd(nqsalg alg) {
  return alg == NQMLDSA44 || alg == NQMLDSA65 || alg == NQMLDSA87;
}

static int ishy(nqsalg alg) {
  return alg == NQMDED44 || alg == NQMDED65 || alg == NQMDED87;
}

/* the profile composites: SLH-DSA || ML-DSA || Ed25519 or Ed448, each
 * part under its own context prefix */
typedef struct {
  nqsalg slh, md;
  size_t ep, es, eg; /* the EdDSA part's pk, sk and sig bytes */
  const char *pre;
} csp;
#define CSPL 19 /* the prefix's length */
static const csp csstd = {NQSLHK128S, NQMLDSA65, NQEDPK, NQEDSK, NQEDSIG,
                          "noqtis-profile-std:"};
static const csp csmax = {NQSLHK256S, NQMLDSA87, NQE4PK, NQE4SK, NQE4SIG,
                          "noqtis-profile-max:"};

static int iscs(nqsalg alg) {
  return alg == NQPSTD || alg == NQPMAX;
}

static const csp *csof(nqsalg alg) {
  return alg == NQPSTD ? &csstd : &csmax;
}

/* the ML-DSA set of a hybrid */
static nqsalg mdof(nqsalg alg) {
  return alg == NQMDED44 ? NQMLDSA44
                         : (alg == NQMDED65 ? NQMLDSA65 : NQMLDSA87);
}

/* NQOK with the sizes of alg, or NQEARG. */
static int sizes(nqsalg alg, nqssz *sz) {
  const nqslp *p;
  int rc;
  if (ismd(alg)) {
    return nqmdsz((int)alg, sz);
  }
  if (alg == NQED25519) {
    sz->pk = NQEDPK;
    sz->sk = NQEDSK;
    sz->sig = NQEDSIG;
    return NQOK;
  }
  if (ishy(alg)) {
    rc = nqmdsz((int)mdof(alg), sz);
    sz->pk += NQEDPK;
    sz->sk += NQEDSK;
    sz->sig += NQEDSIG;
    return rc;
  }
  if (iscs(alg)) {
    const csp *c = csof(alg);
    nqssz a = {0}, b = {0};
    rc = sizes(c->slh, &a);
    if (rc == NQOK) rc = sizes(c->md, &b);
    if (rc != NQOK) return rc;
    sz->pk = a.pk + b.pk + c->ep;
    sz->sk = a.sk + b.sk + c->es;
    sz->sig = a.sig + b.sig + c->eg;
    return NQOK;
  }
  p = nqslpar(alg);
  if (p == NULL) {
    return NQEARG;
  }
  sz->pk = p->pk;
  sz->sk = p->sk;
  sz->sig = p->sig;
  return NQOK;
}

/* ---- the version 2 container (docs/spec/keyfile.md) ---- */

/* the length of P: 32 for Ed25519 and the hybrids, the EdDSA part's for
 * a composite, else 0 */
static size_t xpk(nqsalg alg) {
  if (iscs(alg)) return csof(alg)->ep;
  return alg == NQED25519 || ishy(alg) ? NQEDPK : 0;
}

int nqsxsz(nqsalg alg, size_t *n) {
  nqssz sz;
  if (n == NULL) return NQEARG;
  *n = 0;
  if (sizes(alg, &sz) != NQOK) return NQEARG;
  *n = sz.sk + xpk(alg) + 32;
  return NQOK;
}

int nqsxlen(nqsalg alg, size_t n) {
  nqssz sz;
  size_t x;
  if (sizes(alg, &sz) != NQOK || nqsxsz(alg, &x) != NQOK) return 0;
  return n == sz.sk || n == x;
}

size_t nqsxs(nqsalg alg, size_t n) {
  nqssz sz;
  size_t x;
  if (sizes(alg, &sz) != NQOK || nqsxsz(alg, &x) != NQOK) return n;
  return n == x ? sz.sk : n;
}

/* T of S (sn bytes) and P (pn bytes) */
static int xtag(nqsalg alg, const uint8_t *s, size_t sn, const uint8_t *p,
                size_t pn, uint8_t t[32]) {
  static const char dom[] = "noqtis-sk-2";
  const char *an = nqsname(alg);
  static const uint8_t z = 0;
  nqhctx h;
  int rc = an == NULL ? NQEARG : nqhini(&h, NQS3256);
  if (rc == NQOK) rc = nqhupd(&h, (const uint8_t *)dom, sizeof dom);
  /* the name a byte at a time: the freestanding build has no strlen, and
   * a counting loop is one GCC turns back into a call to it */
  for (; rc == NQOK && *an != 0; an++)
    rc = nqhupd(&h, (const uint8_t *)an, 1);
  if (rc == NQOK) rc = nqhupd(&h, &z, 1);
  if (rc == NQOK) rc = nqhupd(&h, s, sn);
  if (rc == NQOK && pn > 0) rc = nqhupd(&h, p, pn);
  if (rc == NQOK) rc = nqhfin(&h, t, 32);
  nqwipe(&h, sizeof h);
  return rc;
}

/* the EdDSA public key of S (its last 32 or 57 bytes are the key) */
static int xedpk(nqsalg alg, const uint8_t *s, size_t sn,
                 uint8_t pk[NQE4PK]) {
  if (alg == NQPMAX) return nqe4kg(s + sn - NQE4SK, pk);
  return nqedkg(s + sn - NQEDSK, pk);
}

int nqsxmk(nqsalg alg, const uint8_t *sk, size_t sklen, uint8_t *x,
           size_t xlen) {
  nqssz sz;
  size_t xn, e = xpk(alg);
  int rc;
  if (sk == NULL || x == NULL || sizes(alg, &sz) != NQOK) return NQEARG;
  (void)nqsxsz(alg, &xn);
  if (sklen != sz.sk) return NQEDEC;
  if (xlen < xn) return NQEBUF;
  memmove(x, sk, sz.sk); /* x may be sk */
  rc = e > 0 ? xedpk(alg, x, sz.sk, x + sz.sk) : NQOK;
  if (rc == NQOK) rc = xtag(alg, x, sz.sk, x + sz.sk, e, x + sz.sk + e);
  if (rc != NQOK) nqwipe(x, xn);
  return rc;
}

int nqsxchk(nqsalg alg, const uint8_t *x, size_t xlen) {
  nqssz sz;
  size_t xn, e = xpk(alg);
  uint8_t t[32], pk[NQE4PK];
  int rc, ok;
  if (x == NULL || sizes(alg, &sz) != NQOK) return NQEARG;
  (void)nqsxsz(alg, &xn);
  if (xlen == sz.sk) return NQENOSUP; /* S alone: no integrity value */
  if (xlen != xn) return NQEDEC;
  rc = xtag(alg, x, sz.sk, x + sz.sk, e, t);
  ok = rc == NQOK && nqcteq(t, x + sz.sk + e, 32);
  if (rc == NQOK && e > 0) {
    rc = xedpk(alg, x, sz.sk, pk);
    ok &= rc == NQOK && nqcteq(pk, x + sz.sk, e);
  }
  nqwipe(t, sizeof t);
  nqwipe(pk, sizeof pk);
  if (rc != NQOK) return rc;
  return ok ? NQOK : NQEDEC;
}

int nqsxrel(nqsalg alg, const uint8_t *x, size_t xlen, uint8_t *sig,
            size_t n) {
  static const uint32_t tg[2] = {NQVTA, NQVTB};
  volatile uint32_t v[2] = {0, 0};
  nqssz sz;
  size_t xn, e = xpk(alg);
  uint8_t t[32], pk[NQE4PK];
  int rc, rt, rk = NQOK;
  if (sizes(alg, &sz) != NQOK || nqsxsz(alg, &xn) != NQOK) return NQEARG;
  if (xlen == sz.sk) return NQOK; /* S alone: the signers' checks only */
  if (xlen != xn) return NQEDEC;
  memset(t, 0, sizeof t);
  memset(pk, 0, sizeof pk);
  /* T again from the key in memory, after signing */
  rt = xtag(alg, x, sz.sk, x + sz.sk, e, t);
  if (!NQFLT(NQFX1)) {
    v[0] = nqvok(rt, nqvif(nqcteq(t, x + sz.sk + e, 32), NQVTA));
  }
  /* and the public key derived again from the seed, against P */
  if (e > 0) rk = xedpk(alg, x, sz.sk, pk);
  if (!NQFLT(NQFX2)) {
    v[1] = e > 0 ? nqvok(rk, nqvif(nqcteq(pk, x + sz.sk, e), NQVTB))
                 : NQVTB;
  }
  rc = nqrel(sig, n, v, tg, 2);
  /* a check that ran out of memory is NQEMEM, not a fault */
  if (rc != NQOK && (rt == NQEMEM || rk == NQEMEM)) rc = NQEMEM;
  nqwipe(t, sizeof t);
  nqwipe(pk, sizeof pk);
  return rc;
}

int nqsxend(nqsalg alg, const uint8_t *x, size_t xlen, uint8_t *sig,
            size_t n, int rc) {
  if (rc == NQOK) return nqsxrel(alg, x, xlen, sig, n);
  if (rc == NQEDEC && nqsxchk(alg, x, xlen) == NQEDEC) rc = NQEFLT;
  nqwipe(sig, n);
  return rc;
}

int nqssize(nqsalg alg, nqssz *sz) {
  nqssz s;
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

const char *nqsname(nqsalg alg) {
  const nqslp *p;
  switch (alg) {
  case NQMLDSA44:
    return "ML-DSA-44";
  case NQMLDSA65:
    return "ML-DSA-65";
  case NQMLDSA87:
    return "ML-DSA-87";
  case NQED25519:
    return "Ed25519";
  case NQMDED44:
    return "ML-DSA-44+Ed25519";
  case NQMDED65:
    return "ML-DSA-65+Ed25519";
  case NQMDED87:
    return "ML-DSA-87+Ed25519";
  case NQPSTD:
    return "SLH-DSA-SHAKE-128s+ML-DSA-65+Ed25519";
  case NQPMAX:
    return "SLH-DSA-SHAKE-256s+ML-DSA-87+Ed448";
  default:
    break;
  }
  p = nqslpar(alg);
  return p == NULL ? NULL : p->name;
}

int nqsfind(const char *name, nqsalg *alg) {
  static const nqsalg own[9] = {NQMLDSA44, NQMLDSA65, NQMLDSA87,
                                NQED25519, NQMDED44,  NQMDED65,
                                NQMDED87,  NQPSTD,    NQPMAX};
  const nqslp *p;
  unsigned i;
  if (name == NULL || alg == NULL) {
    return NQEARG;
  }
  for (i = 0; i < 9; i++) {
    if (strcmp(name, nqsname(own[i])) == 0) {
      *alg = own[i];
      return NQOK;
    }
  }
  p = nqslfind(name);
  if (p == NULL) {
    return NQENOSUP;
  }
  *alg = p->alg;
  return NQOK;
}

/* Output key buffers: NULL is NQEARG, too small NQEBUF. */
static int kbuf(nqsalg alg, const uint8_t *pk, size_t pklen,
                const uint8_t *sk, size_t sklen, nqssz *sz) {
  int rc = sizes(alg, sz);
  if (rc != NQOK) {
    return rc;
  }
  if (pk == NULL || sk == NULL) {
    return NQEARG;
  }
  if (pklen < sz->pk || sklen < sz->sk) {
    return NQEBUF;
  }
  return NQOK;
}

/* clears the outputs a failed keygen was given, as the KEM functions
 * do, so no caller reads a half-written key */
static int kfail(int rc, uint8_t *pk, size_t pklen, uint8_t *sk,
                 size_t sklen) {
  if (pk != NULL) {
    nqwipe(pk, pklen);
  }
  if (sk != NULL) {
    nqwipe(sk, sklen);
  }
  return rc;
}

/* A hybrid key pair from ML-DSA's xi (32 bytes, or NULL for a fresh one)
 * and the Ed25519 private key (32 bytes, or NULL for a fresh one). */
static int hykg(nqsalg alg, const uint8_t *xi, const uint8_t *es,
                uint8_t *pk, uint8_t *sk, const nqssz *sz) {
  nqsalg md = mdof(alg);
  size_t mp = sz->pk - NQEDPK, ms = sz->sk - NQEDSK;
  int rc;
  rc = xi != NULL ? nqmdkgd((int)md, xi, 32, pk, mp, sk, ms)
                  : nqmdkg((int)md, pk, mp, sk, ms);
  if (rc != NQOK) return rc;
  if (es != NULL) {
    memcpy(sk + ms, es, NQEDSK);
  } else {
    rc = nqrand(sk + ms, NQEDSK);
    if (rc != NQOK) return rc;
  }
  return nqedkg(sk + ms, pk + mp);
}

/* A composite key pair from seed (SLH-DSA's 3n bytes || ML-DSA's xi ||
 * the EdDSA private key), or a fresh one for seed NULL. */
static int cskg(nqsalg alg, const uint8_t *seed, size_t seedlen,
                uint8_t *pk, uint8_t *sk) {
  const csp *c = csof(alg);
  size_t n3 = 3 * (size_t)nqslpar(c->slh)->n;
  nqssz a, b;
  uint8_t *e;
  int rc;
  (void)sizes(c->slh, &a);
  (void)sizes(c->md, &b);
  if (seed != NULL && seedlen != n3 + 32 + c->es) return NQEARG;
  rc = seed != NULL ? nqslkgd(c->slh, seed, n3, pk, a.pk, sk, a.sk)
                    : nqslkg(c->slh, pk, a.pk, sk, a.sk);
  if (rc == NQOK) {
    rc = seed != NULL ? nqmdkgd((int)c->md, seed + n3, 32, pk + a.pk, b.pk,
                                sk + a.sk, b.sk)
                      : nqmdkg((int)c->md, pk + a.pk, b.pk, sk + a.sk, b.sk);
  }
  e = sk + a.sk + b.sk;
  if (rc == NQOK) {
    if (seed != NULL) {
      memcpy(e, seed + n3 + 32, c->es);
    } else {
      rc = nqrand(e, c->es);
    }
  }
  if (rc == NQOK) {
    rc = alg == NQPMAX ? nqe4kg(e, pk + a.pk + b.pk)
                       : nqedkg(e, pk + a.pk + b.pk);
  }
  return rc;
}

int nqskg(nqsalg alg, uint8_t *pk, size_t pklen, uint8_t *sk,
          size_t sklen) {
  nqssz sz;
  int rc = kbuf(alg, pk, pklen, sk, sklen, &sz);
  if (rc != NQOK) {
    return kfail(rc, pk, pklen, sk, sklen);
  }
  if (ismd(alg)) {
    rc = nqmdkg((int)alg, pk, sz.pk, sk, sz.sk);
  } else if (alg == NQED25519) {
    rc = nqrand(sk, NQEDSK);
    if (rc == NQOK) rc = nqedkg(sk, pk);
  } else if (ishy(alg)) {
    rc = hykg(alg, NULL, NULL, pk, sk, &sz);
  } else if (iscs(alg)) {
    rc = cskg(alg, NULL, 0, pk, sk);
  } else {
    rc = nqslkg(alg, pk, sz.pk, sk, sz.sk);
  }
  return rc == NQOK ? NQOK : kfail(rc, pk, sz.pk, sk, sz.sk);
}

int nqskgd(nqsalg alg, const uint8_t *seed, size_t seedlen, uint8_t *pk,
           size_t pklen, uint8_t *sk, size_t sklen) {
  nqssz sz;
  /* the longest seed is the max composite's 96 + 32 + 57 bytes; a copy,
   * so the seed may overlap pk or sk */
  uint8_t sd[96 + 32 + NQE4SK];
  int rc = kbuf(alg, pk, pklen, sk, sklen, &sz);
  if (rc != NQOK) {
    return kfail(rc, pk, pklen, sk, sklen);
  }
  if (seed == NULL || seedlen > sizeof sd) {
    return kfail(NQEARG, pk, sz.pk, sk, sz.sk);
  }
  memcpy(sd, seed, seedlen);
  if (ismd(alg)) {
    rc = nqmdkgd((int)alg, sd, seedlen, pk, sz.pk, sk, sz.sk);
  } else if (alg == NQED25519) {
    if (seedlen != NQEDSK) {
      rc = NQEARG;
    } else {
      memcpy(sk, sd, NQEDSK);
      rc = nqedkg(sk, pk);
    }
  } else if (ishy(alg)) {
    rc = seedlen == 32 + NQEDSK ? hykg(alg, sd, sd + 32, pk, sk, &sz)
                                : NQEARG;
  } else if (iscs(alg)) {
    rc = cskg(alg, sd, seedlen, pk, sk);
  } else {
    rc = nqslkgd(alg, sd, seedlen, pk, sz.pk, sk, sz.sk);
  }
  nqwipe(sd, sizeof sd);
  return rc == NQOK ? NQOK : kfail(rc, pk, sz.pk, sk, sz.sk);
}

/* The common checks of sign and verify. key is sk or pk; out is the
 * signature buffer (sign) or NULL (verify). */
static int args(nqsalg alg, const uint8_t *key, const uint8_t *msg,
                size_t msglen, const uint8_t *ctx, size_t ctxlen,
                const uint8_t *sig, nqssz *sz) {
  int rc = sizes(alg, sz);
  if (rc != NQOK) {
    return rc;
  }
  if (key == NULL || sig == NULL || (msg == NULL && msglen > 0) ||
      (ctx == NULL && ctxlen > 0) || ctxlen > CTXMAX ||
      (ishy(alg) && ctxlen > CTXMAX - HYBL) ||
      (iscs(alg) && ctxlen > CTXMAX - CSPL)) {
    return NQEARG;
  }
  return NQOK;
}

/* the composite's context: its prefix || ctx */
static size_t csctx(const csp *c, uint8_t out[CTXMAX], const uint8_t *ctx,
                    size_t ctxlen) {
  memcpy(out, c->pre, CSPL);
  if (ctxlen > 0) memcpy(out + CSPL, ctx, ctxlen);
  return CSPL + ctxlen;
}

/* all three parts, always: no early exit that would tell which failed */
static int csvrfy(nqsalg alg, const uint8_t *pk, const uint8_t *msg,
                  size_t msglen, const uint8_t *ctx, size_t ctxlen,
                  const uint8_t *sig) {
  const csp *c = csof(alg);
  nqssz a, b;
  uint8_t hc[CTXMAX];
  size_t hl = csctx(c, hc, ctx, ctxlen);
  const uint8_t *ep, *es;
  int r1, r2, r3;
  (void)sizes(c->slh, &a);
  (void)sizes(c->md, &b);
  ep = pk + a.pk + b.pk;
  es = sig + a.sig + b.sig;
  r1 = nqslvrfy(c->slh, pk, a.pk, msg, msglen, hc, hl, 0, sig, a.sig);
  r2 = nqmdvrfy((int)c->md, pk + a.pk, b.pk, msg, msglen, hc, hl, 0,
                sig + a.sig, b.sig);
  r3 = alg == NQPMAX ? nqe4vrfy(ep, msg, msglen, hc, hl, es)
                     : nqedvrfy(ep, msg, msglen, hc, hl, 0, es);
  return r1 != NQOK ? r1 : (r2 != NQOK ? r2 : r3);
}

/* Ed25519's pre-hash flag from ph: 0, or SHA-512 for Ed25519ph; any
 * other hash is NQENOSUP (-1 here). */
static int edph(int ph) {
  if (ph == 0) return 0;
  return ph == (int)NQS512 ? 1 : -1;
}

/* "noqtis-hybrid:" || ctx, the parts' context */
static size_t hyctx(uint8_t out[CTXMAX], const uint8_t *ctx, size_t ctxlen) {
  memcpy(out, HYB, HYBL);
  if (ctxlen > 0) memcpy(out + HYBL, ctx, ctxlen);
  return HYBL + ctxlen;
}

/* Ed25519 on its own or in a hybrid: hedged with a fresh Z (nqsign),
 * or RFC 8032's deterministic signature (det, nqsignd) */
static int edsign(const uint8_t *sk, const uint8_t *msg, size_t msglen,
                  const uint8_t *ctx, size_t ctxlen, int e, int det,
                  uint8_t *sig) {
  uint8_t z[32];
  int rc = det ? NQOK : nqrand(z, sizeof z);
  if (rc == NQOK) {
    rc = nqedsignz(sk, msg, msglen, ctx, ctxlen, e, det ? NULL : z, sig);
  }
  nqwipe(z, sizeof z);
  return rc;
}

/* a composite signature: rnd NULL hedged, else SLH-DSA's n bytes ||
 * ML-DSA's 32; det: Ed25519's deterministic one */
static int cssign(nqsalg alg, const uint8_t *sk, const uint8_t *msg,
                  size_t msglen, const uint8_t *ctx, size_t ctxlen,
                  const uint8_t *rnd, int det, uint8_t *sig, size_t *n) {
  const csp *c = csof(alg);
  size_t sn = nqslpar(c->slh)->n, k1 = 0, k2 = 0, tn;
  nqssz a, b;
  uint8_t hc[CTXMAX], *t;
  size_t hl = csctx(c, hc, ctx, ctxlen);
  const uint8_t *esk;
  int rc;
  (void)sizes(c->slh, &a);
  (void)sizes(c->md, &b);
  esk = sk + a.sk + b.sk;
  tn = b.sig + c->eg;
  t = (uint8_t *)nqmal(tn);
  if (t == NULL) return NQEMEM;
  /* the EdDSA and ML-DSA parts first, aside, while msg is whole: sig may
   * overlap msg, and SLH-DSA, last, signs in place */
  rc = alg == NQPMAX ? nqe4sign(esk, msg, msglen, hc, hl, t + b.sig)
                     : edsign(esk, msg, msglen, hc, hl, 0, det, t + b.sig);
  if (rc == NQOK) {
    rc = nqmdsign((int)c->md, sk + a.sk, b.sk, msg, msglen, hc, hl, 0,
                  rnd != NULL ? rnd + sn : NULL, rnd != NULL ? NQMDRND : 0,
                  t, b.sig, &k2);
  }
  if (rc == NQOK) {
    rc = rnd == NULL ? nqslsign(c->slh, sk, a.sk, msg, msglen, hc, hl, 0,
                                sig, a.sig, &k1)
                     : nqslsignd(c->slh, sk, a.sk, msg, msglen, hc, hl, 0,
                                 rnd, sn, sig, a.sig, &k1);
  }
  if (rc == NQOK) {
    memcpy(sig + a.sig, t, tn);
    *n = a.sig + tn;
  }
  nqfree(t, tn);
  return rc;
}

/* rnd NULL: hedged (fresh randomness inside the module); det: Ed25519's
 * deterministic signature (nqsignd) */
static int sign(nqsalg alg, const uint8_t *sk, size_t sklen,
                const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                size_t ctxlen, int ph, const uint8_t *rnd, size_t rndlen,
                int det, uint8_t *sig, size_t siglen, size_t *outlen) {
  nqssz sz;
  size_t n = 0, kl;
  int rc;
  if (outlen != NULL) {
    *outlen = 0;
  }
  rc = args(alg, sk, msg, msglen, ctx, ctxlen, sig, &sz);
  if (rc != NQOK) {
    return rc;
  }
  if (siglen < sz.sig) {
    return NQEBUF;
  }
  /* a version 2 container (api/sx.h) signs with its key S, and is
   * checked after signing */
  kl = nqsxs(alg, sklen);
  if (ismd(alg)) {
    rc = nqmdsign((int)alg, sk, kl, msg, msglen, ctx, ctxlen, ph, rnd,
                  rndlen, sig, sz.sig, &n);
  } else if (alg == NQED25519) {
    int e = edph(ph);
    if (e < 0) {
      rc = NQENOSUP;
    } else if (kl != NQEDSK) {
      rc = NQEDEC;
    } else {
      rc = edsign(sk, msg, msglen, ctx, ctxlen, e, det, sig);
      n = NQEDSIG;
    }
  } else if (ishy(alg)) {
    uint8_t hc[CTXMAX], es[NQEDSIG];
    size_t hl = hyctx(hc, ctx, ctxlen), ms = sz.sk - NQEDSK,
           mg = sz.sig - NQEDSIG;
    int e = edph(ph);
    if (e < 0) {
      rc = NQENOSUP;
    } else if (kl != sz.sk) {
      rc = NQEDEC;
    } else {
      /* Ed25519 first, while msg is whole: sig may overlap msg, and
       * ML-DSA signs in place */
      rc = edsign(sk + ms, msg, msglen, hc, hl, e, det, es);
      if (rc == NQOK) {
        rc = nqmdsign((int)mdof(alg), sk, ms, msg, msglen, hc, hl, ph, rnd,
                      rndlen, sig, mg, &n);
      }
      if (rc == NQOK) {
        memcpy(sig + mg, es, NQEDSIG);
        n += NQEDSIG;
      }
    }
    nqwipe(es, sizeof es);
  } else if (iscs(alg)) {
    if (ph != 0) {
      rc = NQENOSUP;
    } else if (kl != sz.sk) {
      rc = NQEDEC;
    } else {
      rc = cssign(alg, sk, msg, msglen, ctx, ctxlen, rnd, det, sig, &n);
    }
  } else if (rnd == NULL) {
    rc = nqslsign(alg, sk, kl, msg, msglen, ctx, ctxlen, ph, sig,
                  sz.sig, &n);
  } else {
    rc = nqslsignd(alg, sk, kl, msg, msglen, ctx, ctxlen, ph, rnd,
                   rndlen, sig, sz.sig, &n);
  }
  if (kl != sklen) rc = nqsxend(alg, sk, sklen, sig, sz.sig, rc);
  if (rc != NQOK) {
    nqwipe(sig, sz.sig);
    return rc;
  }
  if (outlen != NULL) {
    *outlen = n;
  }
  return NQOK;
}

int nqsign(nqsalg alg, const uint8_t *sk, size_t sklen, const uint8_t *msg,
           size_t msglen, const uint8_t *ctx, size_t ctxlen, int ph,
           uint8_t *sig, size_t siglen, size_t *outlen) {
  return sign(alg, sk, sklen, msg, msglen, ctx, ctxlen, ph, NULL, 0, 0,
              sig, siglen, outlen);
}

int nqsignd(nqsalg alg, const uint8_t *sk, size_t sklen,
            const uint8_t *msg, size_t msglen, const uint8_t *ctx,
            size_t ctxlen, int ph, const uint8_t *rnd, size_t rndlen,
            uint8_t *sig, size_t siglen, size_t *outlen) {
  const nqslp *p = nqslpar(alg);
  size_t want;
  if (outlen != NULL) {
    *outlen = 0;
  }
  if (ismd(alg) || ishy(alg)) {
    want = NQMDRND;
  } else if (iscs(alg)) {
    want = nqslpar(csof(alg)->slh)->n + (size_t)NQMDRND;
  } else if (alg == NQED25519) {
    want = 0;
  } else if (p != NULL) {
    want = p->n;
  } else {
    return NQEARG;
  }
  /* rnd is required here, and exactly the standard's length (Ed25519 has
   * none: rnd may be NULL) */
  if ((rnd == NULL && want > 0) || rndlen != want) {
    return NQEARG;
  }
  return sign(alg, sk, sklen, msg, msglen, ctx, ctxlen, ph,
              alg == NQED25519 ? NULL : rnd, rndlen, 1, sig, siglen,
              outlen);
}

/* a byte to point at for a signature given as NULL with length 0: an
 * empty signature is a verdict (it does not verify), not NQEARG, as the
 * empty message is; no verifier reads it, every length check fails */
static const uint8_t nqnosig[1] = {0};

int nqvrfy(nqsalg alg, const uint8_t *pk, size_t pklen, const uint8_t *msg,
           size_t msglen, const uint8_t *ctx, size_t ctxlen, int ph,
           const uint8_t *sig, size_t siglen) {
  nqssz sz;
  int rc;
  if (sig == NULL && siglen == 0) sig = nqnosig;
  rc = args(alg, pk, msg, msglen, ctx, ctxlen, sig, &sz);
  if (rc != NQOK) {
    return rc;
  }
  if (ismd(alg)) {
    rc = nqmdvrfy((int)alg, pk, pklen, msg, msglen, ctx, ctxlen, ph, sig,
                  siglen);
  } else if (alg == NQED25519) {
    int e = edph(ph);
    if (e < 0) {
      rc = NQENOSUP;
    } else if (pklen != NQEDPK || siglen != NQEDSIG) {
      rc = NQEDEC;
    } else {
      rc = nqedvrfy(pk, msg, msglen, ctx, ctxlen, e, sig);
    }
  } else if (ishy(alg)) {
    uint8_t hc[CTXMAX];
    size_t hl = hyctx(hc, ctx, ctxlen), mp = sz.pk - NQEDPK,
           mg = sz.sig - NQEDSIG;
    int e = edph(ph);
    if (e < 0) {
      rc = NQENOSUP;
    } else if (pklen != sz.pk || siglen != sz.sig) {
      rc = NQEDEC;
    } else {
      /* both parts, always: no early exit that would tell which failed */
      int r1 = nqmdvrfy((int)mdof(alg), pk, mp, msg, msglen, hc, hl, ph, sig,
                        mg);
      int r2 = nqedvrfy(pk + mp, msg, msglen, hc, hl, e, sig + mg);
      rc = r1 != NQOK ? r1 : r2;
    }
  } else if (iscs(alg)) {
    if (ph != 0) {
      rc = NQENOSUP;
    } else if (pklen != sz.pk || siglen != sz.sig) {
      rc = NQEDEC;
    } else {
      rc = csvrfy(alg, pk, msg, msglen, ctx, ctxlen, sig);
    }
  } else {
    rc = nqslvrfy(alg, pk, pklen, msg, msglen, ctx, ctxlen, ph, sig,
                  siglen);
  }
  /* fail closed: nothing but the module's NQOK is a success */
  return rc == NQOK ? NQOK : (rc < 0 ? rc : NQEVRFY);
}

/* ---- ML-DSA with an external mu ---- */

/* NQOK for an ML-DSA set, NQENOSUP for another algorithm noqtis has,
 * NQEARG for one it does not know */
static int mdonly(nqsalg alg) {
  nqssz z;
  if (ismd(alg)) return NQOK;
  return sizes(alg, &z) == NQOK ? NQENOSUP : NQEARG;
}

int nqsmu(nqsalg alg, const uint8_t *pk, size_t pklen, const uint8_t *msg,
          size_t msglen, const uint8_t *ctx, size_t ctxlen, int ph,
          uint8_t *mu, size_t mulen) {
  int rc = mdonly(alg);
  if (rc != NQOK) return rc;
  if (pk == NULL || mu == NULL || mulen != NQMU ||
      (msg == NULL && msglen > 0) || (ctx == NULL && ctxlen > 0) ||
      ctxlen > CTXMAX) {
    return NQEARG;
  }
  rc = nqmdmu((int)alg, pk, pklen, msg, msglen, ctx, ctxlen, ph, mu);
  if (rc != NQOK) nqwipe(mu, mulen);
  return rc;
}

int nqsignmu(nqsalg alg, const uint8_t *sk, size_t sklen, const uint8_t *mu,
             size_t mulen, const uint8_t *rnd, size_t rndlen, uint8_t *sig,
             size_t siglen, size_t *outlen) {
  nqssz sz;
  size_t n = 0;
  int rc;
  if (outlen != NULL) *outlen = 0;
  rc = mdonly(alg);
  if (rc != NQOK) return rc;
  if (sk == NULL || mu == NULL || sig == NULL || mulen != NQMU ||
      (rnd == NULL && rndlen != 0) || (rnd != NULL && rndlen != NQMDRND)) {
    return NQEARG;
  }
  (void)sizes(alg, &sz);
  if (siglen < sz.sig) return NQEBUF;
  /* the masked signer, as nqsign uses; rnd NULL draws it from nqrand;
   * a version 2 container signs with S and is checked after */
  rc = nqmdsmu((int)alg, sk, nqsxs(alg, sklen), mu, rnd, rndlen, NQMDMASK,
               sig, sz.sig, &n);
  if (nqsxs(alg, sklen) != sklen) {
    rc = nqsxend(alg, sk, sklen, sig, sz.sig, rc);
  }
  if (rc != NQOK) {
    nqwipe(sig, sz.sig);
    return rc;
  }
  if (outlen != NULL) *outlen = n;
  return NQOK;
}

int nqvrfymu(nqsalg alg, const uint8_t *pk, size_t pklen, const uint8_t *mu,
             size_t mulen, const uint8_t *sig, size_t siglen) {
  int rc = mdonly(alg);
  if (rc != NQOK) return rc;
  if (sig == NULL && siglen == 0) sig = nqnosig;
  if (pk == NULL || mu == NULL || sig == NULL || mulen != NQMU) {
    return NQEARG;
  }
  rc = nqmdvmu((int)alg, pk, pklen, mu, sig, siglen);
  /* fail closed, as nqvrfy */
  return rc == NQOK ? NQOK : (rc < 0 ? rc : NQEVRFY);
}
