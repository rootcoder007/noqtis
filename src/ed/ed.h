/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Ed25519 (RFC 8032): key generation, signing and verification of
 * Ed25519, Ed25519ctx and Ed25519ph, for the public dispatchers in
 * noqtis.h (Ed25519 alone and the hybrid ML-DSA + Ed25519 sets) and for
 * the tests. Internal: not part of the public API.
 *
 * pk is the 32-byte encoding of A; sk is the 32-byte private key (the
 * seed RFC 8032 hashes); a signature is R || S, 64 bytes.
 *
 * The variant follows ctx and ph: no context and ph 0 is Ed25519; a
 * context of 1 to 255 bytes with ph 0 is Ed25519ctx; ph 1 is Ed25519ph
 * (msg is hashed here with SHA-512), with or without a context; ph 2 is
 * Ed25519ph with msg already its SHA-512 (NQEDPH bytes), for streaming.
 *
 * Signing runs in constant time in the secret key and the secret nonce,
 * and is first-order masked against power and electromagnetic analysis:
 * the clamped scalar a is split afresh on every call into two shares mod
 * L (a = a0 + a1, a0 uniform), A is [a0]B + [a1]B through two ladders,
 * every ladder (also [r]B) starts from the base point in random
 * projective coordinates, and S is (r + k a0) + k a1 mod L with the two
 * products reduced apart. nqedsignz with a fresh 32-byte Z is the hedged
 * variant (the signatures verify as RFC 8032 ones but are not the
 * deterministic ones): r = H(dom2 || Z || prefix || zeros to the end of
 * the SHA-512 block || M), so the secret prefix never meets message bytes
 * in one compression, which is what a power analysis of the nonce hash
 * needs (Samwel et al., CT-RSA 2018). Z NULL is RFC 8032's deterministic
 * signing, for the test vectors. Key generation and signing need the
 * random source for the masks (NQERNG when it fails); a deterministic
 * signature is still the same bytes every time.
 * Verification is strict: A and R must be canonical encodings of points
 * on the curve, A must be of prime order (not the identity, no small-order
 * part), S must be below the group order, and [S]B = R + [k]A is checked
 * on the encodings (cofactorless).
 *
 * Errors: NQEARG for a NULL pointer with a nonzero length or a context
 * over 255 bytes; NQEDEC for a public key that is not a point; NQEVRFY for
 * a signature that does not verify. */
#ifndef NQED_H
#define NQED_H

#include <stddef.h>
#include <stdint.h>

#define NQEDPK 32
#define NQEDSK 32
#define NQEDSIG 64
#define NQEDPH 64  /* the SHA-512 Ed25519ph signs */

int nqedkg(const uint8_t sk[NQEDSK], uint8_t pk[NQEDPK]);
int nqedsign(const uint8_t sk[NQEDSK], const uint8_t *msg, size_t msglen,
             const uint8_t *ctx, size_t ctxlen, int ph,
             uint8_t sig[NQEDSIG]);
int nqedsignz(const uint8_t sk[NQEDSK], const uint8_t *msg, size_t msglen,
              const uint8_t *ctx, size_t ctxlen, int ph,
              const uint8_t z[32], uint8_t sig[NQEDSIG]);
int nqedvrfy(const uint8_t pk[NQEDPK], const uint8_t *msg, size_t msglen,
             const uint8_t *ctx, size_t ctxlen, int ph,
             const uint8_t sig[NQEDSIG]);

/* Ed448 (RFC 8032 section 5.2, ed448.c): pk, sk 57 bytes, a signature
 * R || S of 114; ctx (0 to 255 bytes) is the context of dom4, empty for
 * plain Ed448. Errors as above. */
#define NQE4PK 57
#define NQE4SK 57
#define NQE4SIG 114
int nqe4kg(const uint8_t sk[NQE4SK], uint8_t pk[NQE4PK]);
int nqe4sign(const uint8_t sk[NQE4SK], const uint8_t *msg, size_t n,
             const uint8_t *ctx, size_t cn, uint8_t sig[NQE4SIG]);
int nqe4vrfy(const uint8_t pk[NQE4PK], const uint8_t *msg, size_t n,
             const uint8_t *ctx, size_t cn, const uint8_t sig[NQE4SIG]);

/* The Montgomery u-coordinate of [k]B, k clamped as X25519 clamps it:
 * X25519's public key of k, through Ed25519's fixed-base comb. */
void nqedbu(uint8_t u[32], const uint8_t k[32]);

/* The X448 u-coordinate of [k]B (Ed448's B), k clamped as X448 clamps
 * it: X448's public key of k. */
void nqe4bu(uint8_t u[56], const uint8_t k[56]);

/* For the tests: 0 when every precomputed multiple of B (src/ed/edtb.h)
 * is what the point arithmetic gives, -1 otherwise. */
int nqedtck(void);
int nqe4tck(void);

/* For the differential fuzzer (fuzz/fec.c, fuzz/fe4.c): one field or
 * point operation, numbered op, on the input, its result in out (32 or
 * 57 bytes); -1 when an input that should be a point is not one. */
int nqedop(unsigned op, const uint8_t in[64], uint8_t out[32]);
int nqe4op(unsigned op, const uint8_t in[114], uint8_t out[57]);

#endif
