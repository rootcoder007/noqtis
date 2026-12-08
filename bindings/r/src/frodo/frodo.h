/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* FrodoKEM and eFrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026; the
 * FrodoKEM standardization proposal of 2025-09-29 and
 * draft-longa-cfrg-frodokem-03): the twelve parameter sets
 * (e)FrodoKEM-{640,976,1344}-{AES,SHAKE}. Internal interface; the public
 * nqkkg / nqenc / nqdec dispatch here.
 *
 * Encodings are the specification's: pk = seedA || b;
 * sk = s || seedA || b || S^T || pkh; ct = c1 || c2 || salt (no salt for
 * eFrodoKEM); the shared secret is lensec/8 bytes (16, 24 or 32).
 * The key-generation seed is s || seedSE || z, the encapsulation seed
 * u || salt (u alone for eFrodoKEM), as the reference draws them.
 *
 * Returns: NQOK; NQEARG for an alg that is not FrodoKEM, a NULL pointer
 * or a seed of the wrong length; NQEBUF for an output buffer that is too
 * small; NQEDEC for an input key or ciphertext of the wrong length;
 * NQEMEM when the working memory (about 130 KB) cannot be had. A
 * ciphertext of the right length always decapsulates (implicit
 * rejection): a bad one gives SHAKE(c || s) and NQOK. */
#ifndef NQFRODO_H
#define NQFRODO_H

#include <stddef.h>
#include <stdint.h>

#include "noqtis.h"

#define NQFRN 1344     /* the largest n */
#define NQFRPK 21520   /* the largest public key (1344) */
#define NQFRSK 43088   /* the largest secret key */
#define NQFRCT 21696   /* the largest ciphertext */
#define NQFRSS 32      /* the largest shared secret */
#define NQFRKS (32 + 64 + 16) /* the largest key-generation seed */
#define NQFRES (32 + 64)      /* the largest encapsulation seed */

typedef struct {
  uint16_t n;     /* matrix dimension */
  uint8_t d;      /* log2 q: 15 or 16 */
  uint8_t b;      /* message bits per matrix entry */
  uint8_t sec;    /* lensec / 8: s, u, k, pkh and the shared secret */
  uint8_t se;     /* lenSE / 8 */
  uint8_t salt;   /* lensalt / 8; 0 for eFrodoKEM */
  uint8_t aes;    /* 1: A from AES-128, 0: from SHAKE128 */
  uint16_t shk;   /* the SHAKE of the hashes: 128 or 256 */
  uint8_t ncdf;   /* entries of cdf */
  const uint16_t *cdf;
  size_t pk, sk, ct;
} nqfrp;

/* the parameters of alg, NULL when it is not a FrodoKEM set */
const nqfrp *nqfrpar(nqkalg alg);

int nqfrkgd(nqkalg alg, const uint8_t *seed, size_t seedlen, uint8_t *pk,
            size_t pklen, uint8_t *sk, size_t sklen);
int nqfrkg(nqkalg alg, uint8_t *pk, size_t pklen, uint8_t *sk,
           size_t sklen);
int nqfrencd(nqkalg alg, const uint8_t *pk, size_t pklen,
             const uint8_t *seed, size_t seedlen, uint8_t *ct, size_t ctlen,
             uint8_t *ss, size_t sslen);
int nqfrenc(nqkalg alg, const uint8_t *pk, size_t pklen, uint8_t *ct,
            size_t ctlen, uint8_t *ss, size_t sslen);
int nqfrdec(nqkalg alg, const uint8_t *sk, size_t sklen, const uint8_t *ct,
            size_t ctlen, uint8_t *ss, size_t sslen);

#endif /* NQFRODO_H */
