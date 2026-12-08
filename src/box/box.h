/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* What the sealed message (ks.c) and the sealed stream (kf.c) share;
 * internal, not part of noqtis.h. */
#ifndef NQBOX_H
#define NQBOX_H

#include <stddef.h>
#include <stdint.h>

#include "noqtis.h"

#define NQBXCTX 255   /* the longest context */
#define NQBXCT 37741 /* the longest KEM ciphertext (the max profile KEM
                     * with HQC-256) */

/* 1 for the KEMs the sealed formats take: ML-KEM, FrodoKEM (the salted,
 * standard sets), X-Wing, the FrodoKEM hybrids and the profile KEMs
 * (HQC only inside the max one). Not HQC alone, and not
 * eFrodoKEM, whose key must see fewer than 2^8 ciphertexts while a
 * recipient's key is long-lived. */
int nqbxkem(nqkalg alg);
/* hek = SHA3-256 of the public key that belongs to sk (sklen bytes):
 * ML-KEM's secret key holds it (FIPS 203), FrodoKEM's holds the public
 * key, a hybrid's seed derives it. */
int nqbxhek(nqkalg alg, const uint8_t *sk, size_t sklen, uint8_t hek[32]);
/* HKDF-SHA-256 of the shared secret ss (sl bytes), no salt, with info
 * lab || hek || |ctx| || ctx || hdr || ct (hek the SHA3-256 of the
 * recipient's public key): on bytes of okm. hl + cl at most 17 + NQBXCT,
 * lab at most 16 bytes. ML-KEM's secret is 32 bytes, so its bytes are
 * those of the first version. */
int nqbxkd(const char *lab, const uint8_t *ss, size_t sl,
           const uint8_t hek[32],
           const uint8_t *ctx, size_t ctxlen, const uint8_t *hdr, size_t hl,
           const uint8_t *ct, size_t cl, uint8_t *okm, size_t on);

/* The state of a sealed stream (an nqkfctx, copied in and out). */
typedef struct {
  uint32_t mag;
  int st;          /* NQKFENC or NQKFDEC while open */
  nqkalg alg;
  uint32_t chunk;  /* plaintext bytes of each chunk but the last */
  uint32_t ctr;    /* the next chunk's number */
  uint8_t key[32];
  uint8_t pre[7];  /* the nonce prefix */
} nqkfst;

#define NQKFENC 1
#define NQKFDEC 2

#endif /* NQBOX_H */
