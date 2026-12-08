/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Raw hash primitives shared by the modules; not part of the public API.
 *
 * SHA-2 (FIPS 180-4): nqs2* is the SHA-256 family (SHA-224, SHA-256),
 * nqs5* the SHA-512 family (SHA-384, SHA-512, SHA-512/224, SHA-512/256).
 * Keccak (FIPS 202): nqkeccak is Keccak-f[1600]; nqk* is the sponge with
 * the SHA-3 or SHAKE padding, absorbing incrementally and squeezing as
 * often as the caller likes. nqm* is HMAC (FIPS 198-1) over any of the
 * fixed-size hashes.
 *
 * The *bit functions finish a message whose length is not a whole number
 * of bytes: nb (0..7) more bits follow the bytes absorbed so far. For
 * SHA-2 they are the nb most significant bits of last; for Keccak they
 * are the nb least significant bits of last, FIPS 202 order (bit 0
 * first). */
#ifndef NQH_H
#define NQH_H

#include <stddef.h>
#include <stdint.h>

#include "noqtis.h"

/* ---- SHA-224 / SHA-256 ---- */

typedef struct {
  uint32_t h[8];
  uint64_t n;       /* bytes absorbed */
  uint8_t buf[64];
  size_t pos;       /* bytes in buf */
  size_t dlen;      /* digest bytes: 28 or 32 */
} nqs2ctx;

/* dlen 28 gives SHA-224, 32 SHA-256. */
void nqs2ini(nqs2ctx *c, size_t dlen);
void nqs2upd(nqs2ctx *c, const uint8_t *in, size_t len);
/* Writes c->dlen bytes and wipes c. */
void nqs2fin(nqs2ctx *c, uint8_t *out);
void nqs2bit(nqs2ctx *c, uint8_t last, unsigned nb, uint8_t *out);

/* ---- SHA-384 / SHA-512 / SHA-512/t ---- */

typedef struct {
  uint64_t h[8];
  uint64_t n;       /* bytes absorbed */
  uint8_t buf[128];
  size_t pos;
  size_t dlen;      /* 28, 32, 48 or 64 */
} nqs5ctx;

/* alg is NQS384, NQS512, NQS512T224 or NQS512T256. */
void nqs5ini(nqs5ctx *c, nqhalg alg);
void nqs5upd(nqs5ctx *c, const uint8_t *in, size_t len);
void nqs5fin(nqs5ctx *c, uint8_t *out);
void nqs5bit(nqs5ctx *c, uint8_t last, unsigned nb, uint8_t *out);

/* n (1 to 8) independent SHA-256 compressions: h[i] (a state, as
 * nqs2ctx.h holds it) absorbs the 64-byte block b[i]. Eight at once with
 * AVX2; for SLH-DSA's hash chains. */
void nqs2cn(uint32_t h[][8], const uint8_t *const *b, unsigned n);

/* One-shot SHA-256 and SHA-512. */
void nqs256(const uint8_t *in, size_t len, uint8_t out[32]);
void nqs512(const uint8_t *in, size_t len, uint8_t out[64]);

/* ---- Keccak ---- */

void nqkeccak(uint64_t s[25]);
/* Keccak-p[1600, 12]: the last 12 rounds of nqkeccak (TurboSHAKE). */
void nqkeccak12(uint64_t s[25]);

typedef struct {
  uint64_t s[25];
  size_t rate;      /* bytes per block */
  size_t pos;       /* bytes absorbed into, or squeezed from, the block */
  unsigned dom;     /* domain bits: 2 (SHA-3: 01) or 15 (SHAKE: 1111) */
  unsigned dnb;     /* how many: 2 or 4 */
  int sq;           /* 1 once padded and squeezing */
} nqkctx;

/* SHA3-224/256/384/512: bits 224, 256, 384 or 512. */
void nqs3ini(nqkctx *c, unsigned bits);
/* SHAKE128 / SHAKE256: bits 128 or 256. */
void nqshkini(nqkctx *c, unsigned bits);
/* Absorbs; only before the first squeeze. */
void nqkabs(nqkctx *c, const uint8_t *in, size_t len);
/* Pads after nb trailing bits of last (nb 0..7) and starts squeezing. */
void nqkpad(nqkctx *c, uint8_t last, unsigned nb);
/* Squeezes len more bytes; pads first if that has not happened. */
void nqksqz(nqkctx *c, uint8_t *out, size_t len);

/* One-shots: SHA3-bits and SHAKE-bits. */
void nqs3(unsigned bits, const uint8_t *in, size_t len, uint8_t *out);
void nqshk(unsigned bits, const uint8_t *in, size_t len, uint8_t *out,
           size_t outlen);

/* ---- four SHAKE sponges at once (k4.c) ----
 *
 * Only where a vector unit is compiled in (NQK4): callers ask nqk4ok()
 * and otherwise, and in every freestanding build, take the one-sponge
 * path above; the bytes are the same. */
#include "core/cpu.h"
#ifdef NQX64
#define NQK4 1
#endif
#ifdef NQK4
typedef struct {
  uint64_t s[25][4]; /* lane i of sponge j in s[i][j] */
  size_t rate;
} nqk4ctx;

int nqk4ok(void);
/* SHAKE128 or SHAKE256 (bits) of in[j], len bytes each, absorbed and
 * padded. */
void nqk4abs(nqk4ctx *c, unsigned bits, const uint8_t *const in[4],
             size_t len);
/* The next block, rate bytes, of each sponge into out[j]. */
void nqk4sqz(nqk4ctx *c, uint8_t *const out[4]);
#endif

/* ---- TurboSHAKE and KangarooTwelve (RFC 9861; kt.c) ---- */

typedef struct {
  uint64_t s[25];
  size_t rate;      /* bytes per block: 168 (128) or 136 (256) */
  size_t pos;       /* bytes absorbed into, or squeezed from, the block */
} nqtsctx;

/* TurboSHAKE128 / TurboSHAKE256: bits 128 or 256. */
void nqtsini(nqtsctx *c, unsigned bits);
/* Absorbs; only before nqtspad. */
void nqtsabs(nqtsctx *c, const uint8_t *in, size_t len);
/* Ends the input with the domain byte d (0x01 to 0x7f). */
void nqtspad(nqtsctx *c, uint8_t d);
/* Squeezes len more bytes; only after nqtspad. */
void nqtssqz(nqtsctx *c, uint8_t *out, size_t len);
/* The one-shot. */
void nqtshk(unsigned bits, const uint8_t *in, size_t len, uint8_t d,
          uint8_t *out, size_t outlen);

/* ---- any fixed-size hash, and HMAC over it ---- */

typedef struct {
  nqhalg alg;
  union {
    nqs2ctx s2;
    nqs5ctx s5;
    nqkctx k;
  } u;
} nqfctx;

/* Fixed-size algorithms only (not SHAKE); 0 for success, NQEARG if alg
 * is not one. */
int nqfini(nqfctx *c, nqhalg alg);
void nqfupd(nqfctx *c, const uint8_t *in, size_t len);
/* Writes the full digest (nqhlen(alg) bytes) and wipes c. */
void nqffin(nqfctx *c, uint8_t *out);
void nqfbit(nqfctx *c, uint8_t last, unsigned nb, uint8_t *out);
/* The block size HMAC uses; 0 for SHAKE or unknown. */
size_t nqfblk(nqhalg alg);

typedef struct {
  nqfctx in;
  nqfctx out;
} nqmctx;

/* NQOK, NQEARG (bad alg, NULL key with keylen > 0) or NQENOSUP (SHAKE). */
int nqmini(nqmctx *c, nqhalg alg, const uint8_t *key, size_t keylen);
void nqmupd(nqmctx *c, const uint8_t *in, size_t len);
/* Writes the full tag (nqhlen(alg) bytes) and wipes c. */
void nqmfin(nqmctx *c, uint8_t *out);

#define NQHMAX 64   /* the largest fixed digest */

/* ---- SHA-1 (FIPS 180-4), for verification only ---- */

/* Only for the legacy identifiers that verification has to recompute:
 * OCSP CertIDs and responder key hashes, ESS signingCertificate (v1)
 * and the RFC 5280 key identifier. Not a public hash, never a signing
 * hash: nqhash / nqhmac do not offer it. */
typedef struct {
  uint32_t h[5];
  uint64_t n;       /* bytes absorbed */
  uint8_t buf[64];
  size_t pos;
} nqs1ctx;

#define NQS1LEN 20

void nqs1ini(nqs1ctx *c);
void nqs1upd(nqs1ctx *c, const uint8_t *in, size_t len);
/* Writes 20 bytes and wipes c. */
void nqs1fin(nqs1ctx *c, uint8_t *out);
void nqs1(const uint8_t *in, size_t len, uint8_t out[20]);
/* The nqxops.sha1 hook of src/der (user unused): NQOK, or NQEARG for a
 * NULL out or a NULL in with len > 0. */
int nqs1hk(void *user, const uint8_t *in, size_t len, uint8_t out[20]);

/* ---- BLAKE2b (RFC 7693) ---- */

typedef struct {
  uint64_t h[8];
  uint64_t t[2];    /* bytes compressed, 128 bits */
  uint8_t buf[128];
  size_t pos;       /* bytes in buf */
  size_t olen;      /* digest bytes: 1..64 */
} nqb2ctx;

/* An olen-byte digest (1..64), keyed with klen bytes of key (0..64; key
 * may be NULL when klen is 0); NQEARG otherwise. */
int nqb2ini(nqb2ctx *c, size_t olen, const uint8_t *key, size_t klen);
void nqb2upd(nqb2ctx *c, const uint8_t *in, size_t len);
/* Writes c->olen bytes and wipes c. */
void nqb2fin(nqb2ctx *c, uint8_t *out);

/* ---- Argon2 (RFC 9106), on BLAKE2b ---- */

/* y: 0 Argon2d, 1 Argon2i, 2 Argon2id. The arguments and limits of
 * nqa2id (noqtis.h); the memory, m KiB, is allocated once with nqmal
 * and wiped and freed before return. Argon2d and Argon2i are here for
 * the RFC's test vectors only. */
int nqa2(int y, const uint8_t *pw, size_t pwlen, const uint8_t *salt,
         size_t slen, const uint8_t *key, size_t klen, const uint8_t *ad,
         size_t alen, uint32_t t, uint32_t m, uint32_t p, uint8_t *out,
         size_t outlen);

/* ---- HKDF (RFC 5869), on the HMAC above ---- */

/* HKDF-Extract: prk gets nqhlen(alg) bytes; no salt (NULL, 0) is
 * nqhlen(alg) zero bytes (section 2.2). NQENOSUP for SHAKE. */
int nqhkx(nqhalg alg, const uint8_t *salt, size_t slen, const uint8_t *ikm,
          size_t ilen, uint8_t *prk);
/* HKDF-Expand: n bytes of okm, at most 255 * nqhlen(alg). */
int nqhke(nqhalg alg, const uint8_t *prk, size_t plen, const uint8_t *info,
          size_t ilen, uint8_t *okm, size_t n);

#endif /* NQH_H */
