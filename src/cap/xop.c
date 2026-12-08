/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The signature callbacks src/der needs to check a timestamp token:
 * RSA PKCS#1 v1.5, RSA-PSS and ECDSA through src/cls, ML-DSA and SLH-DSA
 * through nqvrfy, and SHA-1 (ESS signingCertificate v1, key identifiers)
 * through src/hash. Anything else is NQENOSUP; a signature that does not
 * verify is NQEVRFY. */
#include <string.h>

#include "cap/cap.h"
#include "cls/cls.h"
#include "core/int.h"
#include "ed/ed.h"
#include "hash/h.h"

/* Composite ML-DSA verification (RFC 10073 section 3.3) for a message
 * signed with an empty application context, as X.509, CRLs, OCSP and CMS
 * sign: M' = Prefix || Label || 0 || PH(M); ML-DSA verifies M' with the
 * Label as its context, the traditional half verifies M'; both must. */
static int compv(const nqxcmp *a, const uint8_t *pk, size_t pkn,
                 const uint8_t *msg, size_t mn, const uint8_t *sig,
                 size_t sn) {
  static const char pre[] = "CompositeAlgorithmSignatures2025";
  uint8_t mp[sizeof pre - 1 + 64 + 1 + 64];
  size_t ln = strlen(a->label), phn = a->ph == NQSHK256 ? 64 : nqhlen(a->ph);
  size_t n = 0;
  nqssz z;
  nqck k;
  nqpss pp;
  const uint8_t *tpk, *tsig;
  size_t tpn, tsn;
  int rc;
  if (ln > 64 || nqssize(a->ml, &z) != NQOK || pkn <= z.pk || sn <= z.sig) {
    return NQEVRFY;
  }
  memcpy(mp, pre, sizeof pre - 1);
  n = sizeof pre - 1;
  memcpy(mp + n, a->label, ln);
  n += ln;
  mp[n++] = 0; /* len(ctx): the empty context */
  if (nqhash(a->ph, msg, mn, mp + n, phn) != NQOK) return NQEVRFY;
  n += phn;
  rc = nqvrfy(a->ml, pk, z.pk, mp, n, (const uint8_t *)a->label, ln, 0, sig,
              z.sig);
  if (rc != NQOK) return rc == NQEMEM ? NQEMEM : NQEVRFY;
  tpk = pk + z.pk;
  tpn = pkn - z.pk;
  tsig = sig + z.sig;
  tsn = sn - z.sig;
  switch (a->trad) {
  case NQXED:
    if (tpn != NQEDPK || tsn != NQEDSIG) return NQEVRFY;
    rc = nqedvrfy(tpk, mp, n, NULL, 0, 0, tsig);
    break;
  case NQXED448:
    if (tpn != NQE4PK || tsn != NQE4SIG) return NQEVRFY;
    rc = nqe4vrfy(tpk, mp, n, NULL, 0, tsig);
    break;
  case NQXECDSA:
    if (nqecpk(&k, a->curve == NQXP256 ? NQP256 : NQP384, tpk, tpn) !=
            NQOK ||
        tpn == 0 || tpk[0] != 0x04) {
      return NQEVRFY;
    }
    rc = nqecv(&k, a->th, mp, n, tsig, tsn, 0);
    break;
  case NQXRSA:
  case NQXPSS:
    if (nqrsapk(&k, tpk, tpn) != NQOK || k.bits != a->bits) return NQEVRFY;
    if (a->trad == NQXRSA) {
      rc = nqrsav(&k, a->th, mp, n, tsig, tsn);
    } else {
      pp.h = a->th;
      pp.mgf = a->th;
      pp.slen = nqhlen(a->th);
      rc = nqpssv(&k, &pp, mp, n, tsig, tsn);
    }
    break;
  default:
    return NQENOSUP;
  }
  nqwipe(mp, sizeof mp);
  return rc == NQOK || rc == NQEMEM ? rc : NQEVRFY;
}

static int xvrfy(void *user, const nqxvreq *r) {
  nqck k;
  nqpss pp;
  int rc;
  (void)user;
  if (r == NULL || r->key == NULL) return NQEARG;
  if (r->alg.kind == NQXPQ) {
    rc = nqvrfy(r->alg.pq, r->key->key.p, r->key->key.n, r->msg.p,
                r->msg.n, NULL, 0, 0, r->sig.p, r->sig.n);
    return rc == NQOK || rc == NQEMEM ? rc : NQEVRFY;
  }
  if (r->alg.kind == NQXCOMP) {
    const nqxcmp *a = nqxcomp(r->alg.comp);
    if (a == NULL) return NQENOSUP;
    return compv(a, r->key->key.p, r->key->key.n, r->msg.p, r->msg.n,
                 r->sig.p, r->sig.n);
  }
  if (r->alg.kind == NQXED) {
    rc = nqvrfy(NQED25519, r->key->key.p, r->key->key.n, r->msg.p, r->msg.n,
                NULL, 0, 0, r->sig.p, r->sig.n);
    return rc == NQOK ? NQOK : NQEVRFY;
  }
  if (r->dig == NULL || nqckey(&k, r->key->spki.p, r->key->spki.n) != NQOK) {
    return NQEVRFY;
  }
  switch (r->alg.kind) {
  case NQXRSA:
    rc = nqrsavh(&k, r->alg.h, r->dig, r->diglen, r->sig.p, r->sig.n);
    break;
  case NQXPSS:
    pp.h = r->alg.h;
    pp.mgf = r->alg.h;
    pp.slen = nqhlen(r->alg.h);
    rc = nqpssvh(&k, &pp, r->dig, r->diglen, r->sig.p, r->sig.n);
    break;
  case NQXECDSA:
    rc = nqecvh(&k, r->dig, r->diglen, r->sig.p, r->sig.n, 0);
    break;
  default:
    return NQENOSUP;
  }
  return rc == NQOK ? NQOK : NQEVRFY;
}

const nqxops *nqcxops(void) {
  static const nqxops ops = {xvrfy, nqs1hk, NULL};
  return &ops;
}
