/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The multi-KEM of the hybrid MLS suites (nqlmk3, mls.h): ML-KEM-1024
 * (FIPS 203), FrodoKEM-1344-SHAKE (ISO/IEC 18033-2 Amd 2) and X448
 * (RFC 7748), joined so that the shared secret stays secret while any
 * one of the three does.
 *
 * INTERIM. This is the universal combiner of draft-irtf-cfrg-hybrid-
 * kems-12 extended to three parts, as src/xdh/hk.c does for two: no
 * document defines this three-way KEM, and the combiner the pqenc work
 * is writing replaces it behind nqlmk (the cipher suites see only the
 * interface). Its choices, fixed here:
 *   - the secret key is a 32-byte seed; SHAKE256(seed) gives 232 bytes:
 *     ML-KEM's d || z (64), FrodoKEM's s || seedSE || z (112), the X448
 *     scalar (56);
 *   - ek = ek_M || ek_F || ek_X, ct = ct_M || ct_F || ct_X;
 *   - the encapsulation randomness is ML-KEM's m (32), FrodoKEM's
 *     u || salt (96), the ephemeral X448 scalar (56);
 *   - ss = SHA3-256(ss_M || ss_F || ss_X || ct || ek || label), label
 *     "noqtis-UG3-MLKEM1024-FrodoKEM1344SHAKE-X448": every secret,
 *     ciphertext and public key enters the hash, so no part's
 *     ciphertext can be changed or moved to another key unnoticed.
 *   - an X448 point of small order is not refused: that part's secret
 *     is then zero and the other two still hold (as X-Wing does).
 * Decapsulation expands the seed again each time (about 40 ms, most of
 * it FrodoKEM's key generation). */
#include <string.h>

#include "core/int.h"
#include "hash/h.h"
#include "mls/mls.h"
#include "xdh/xdh.h"

#define MPK 1568
#define MSK 3168
#define MCT 1568
#define FPK 21520
#define FSK 43088
#define FCT 21696
#define XN 56
#define NPK (MPK + FPK + XN)
#define NCT (MCT + FCT + XN)
#define NEXP (64 + 112 + XN)
#define NRND (32 + 96 + XN)

static const char lbl[] = "noqtis-UG3-MLKEM1024-FrodoKEM1344SHAKE-X448";

/* the working keys of a seed */
typedef struct {
  uint8_t ek[NPK];
  uint8_t mdk[MSK];
  uint8_t fsk[FSK];
  uint8_t x[XN];
} keys;

static int xdh(uint8_t *out, const uint8_t *k, const uint8_t *u) {
  int rc = u == NULL ? nqx448b(out, k) : nqx448(out, k, u);
  return rc == NQEVRFY ? NQOK : rc;
}

static int expand(const uint8_t *seed, keys *k) {
  uint8_t e[NEXP];
  int rc;
  nqshk(256, seed, 32, e, sizeof e);
  rc = nqkkgd(NQMLKEM1024, e, 64, k->ek, MPK, k->mdk, MSK);
  if (rc == NQOK) rc = nqkkgd(NQFR1344S, e + 64, 112, k->ek + MPK, FPK,
                              k->fsk, FSK);
  memcpy(k->x, e + 176, XN);
  if (rc == NQOK) rc = xdh(k->ek + MPK + FPK, k->x, NULL);
  nqwipe(e, sizeof e);
  return rc;
}

static void comb(const uint8_t *ss3, const uint8_t *ct,
                 const uint8_t *ek, uint8_t *ss) {
  nqkctx k;
  nqs3ini(&k, 256);
  nqkabs(&k, ss3, 32 + 32 + XN);
  nqkabs(&k, ct, NCT);
  nqkabs(&k, ek, NPK);
  nqkabs(&k, (const uint8_t *)lbl, sizeof lbl - 1);
  nqksqz(&k, ss, 32);
  nqwipe(&k, sizeof k);
}

static int kg(const uint8_t *sk, uint8_t *pk) {
  keys *k = nqmal(sizeof *k);
  int rc;
  if (k == NULL) return NQEMEM;
  rc = expand(sk, k);
  if (rc == NQOK) memcpy(pk, k->ek, NPK);
  nqfree(k, sizeof *k);
  return rc;
}

static int encd(const uint8_t *pk, const uint8_t *rnd, uint8_t *ct,
                uint8_t *ss) {
  uint8_t s[32 + 32 + XN];
  int rc = nqencd(NQMLKEM1024, pk, MPK, rnd, 32, ct, MCT, s, 32);
  if (rc == NQOK)
    rc = nqencd(NQFR1344S, pk + MPK, FPK, rnd + 32, 96, ct + MCT, FCT,
                s + 32, 32);
  if (rc == NQOK) rc = xdh(ct + MCT + FCT, rnd + 128, NULL);
  if (rc == NQOK) rc = xdh(s + 64, rnd + 128, pk + MPK + FPK);
  if (rc == NQOK) comb(s, ct, pk, ss);
  nqwipe(s, sizeof s);
  return rc;
}

static int dec(const uint8_t *sk, const uint8_t *ct, uint8_t *ss) {
  uint8_t s[32 + 32 + XN];
  keys *k = nqmal(sizeof *k);
  int rc;
  if (k == NULL) return NQEMEM;
  rc = expand(sk, k);
  if (rc == NQOK) rc = nqdec(NQMLKEM1024, k->mdk, MSK, ct, MCT, s, 32);
  if (rc == NQOK) rc = nqdec(NQFR1344S, k->fsk, FSK, ct + MCT, FCT, s + 32, 32);
  if (rc == NQOK) rc = xdh(s + 64, k->x, ct + MCT + FCT);
  if (rc == NQOK) comb(s, ct, k->ek, ss);
  nqwipe(s, sizeof s);
  nqfree(k, sizeof *k);
  return rc;
}

const nqlmk nqlmk3 = {NPK, 32, NCT, 32, kg, NRND, encd, dec};
