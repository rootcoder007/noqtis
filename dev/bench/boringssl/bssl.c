/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* BoringSSL in the peer benchmark, through its own interfaces: ML-KEM
 * (768, 1024), ML-DSA, SLH-DSA-SHA2-128s (its one SLH-DSA set besides
 * SHAKE-256f), Ed25519, X25519, SHA-256 and SHA-512. Key generation of
 * ML-KEM and ML-DSA includes encoding the public key, as theirs does. */
#include "../bench.h"

#include <openssl/curve25519.h>
#include <openssl/mldsa.h>
#include <openssl/mlkem.h>
#include <openssl/sha.h>
#include <openssl/slhdsa.h>

#ifndef BSSLVER
#define BSSLVER "?"
#endif

static uint8_t msg[BMSG], buf[BHASH];

#define KEM(nm, l)                                                        \
  if (bwant(nm)) {                                                        \
    static uint8_t pk[MLKEM##l##_PUBLIC_KEY_BYTES],                       \
        ct[MLKEM##l##_CIPHERTEXT_BYTES];                                  \
    static struct MLKEM##l##_private_key sk;                              \
    static struct MLKEM##l##_public_key pub;                              \
    uint8_t ss[32], s2[32];                                               \
    BT(nm, "keygen", (MLKEM##l##_generate_key(pk, NULL, &sk), 1));        \
    MLKEM##l##_public_from_private(&pub, &sk);                            \
    BT(nm, "encaps", (MLKEM##l##_encap(ct, ss, &pub), 1));                \
    BT(nm, "decaps", MLKEM##l##_decap(s2, ct, sizeof ct, &sk));           \
    if (memcmp(ss, s2, 32) != 0)                                          \
      bfail(nm, "decaps gives the encapsulated secret");                  \
  }

#define DSA(nm, l)                                                        \
  if (bwant(nm)) {                                                        \
    static uint8_t pk[MLDSA##l##_PUBLIC_KEY_BYTES],                       \
        sg[MLDSA##l##_SIGNATURE_BYTES], seed[MLDSA_SEED_BYTES];           \
    static struct MLDSA##l##_private_key sk;                              \
    static struct MLDSA##l##_public_key pub;                              \
    BT(nm, "keygen", MLDSA##l##_generate_key(pk, seed, &sk));             \
    MLDSA##l##_public_from_private(&pub, &sk);                            \
    BT(nm, "sign", MLDSA##l##_sign(sg, &sk, msg, BMSG, NULL, 0));         \
    BT(nm, "verify",                                                      \
       MLDSA##l##_verify(&pub, sg, sizeof sg, msg, BMSG, NULL, 0));       \
  }

int main(void) {
  binit("BoringSSL", BSSLVER);
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  KEM("ML-KEM-768", 768)
  KEM("ML-KEM-1024", 1024)
  DSA("ML-DSA-44", 44)
  DSA("ML-DSA-65", 65)
  DSA("ML-DSA-87", 87)
  if (bwant("SLH-DSA-SHA2-128s")) {
    static uint8_t pk[SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES],
        sk[SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES],
        sg[SLHDSA_SHA2_128S_SIGNATURE_BYTES];
    BT("SLH-DSA-SHA2-128s", "keygen",
       (SLHDSA_SHA2_128S_generate_key(pk, sk), 1));
    BT("SLH-DSA-SHA2-128s", "sign",
       SLHDSA_SHA2_128S_sign(sg, sk, msg, BMSG, NULL, 0));
    BT("SLH-DSA-SHA2-128s", "verify",
       SLHDSA_SHA2_128S_verify(sg, sizeof sg, pk, msg, BMSG, NULL, 0));
  }
  if (bwant("Ed25519")) {
    uint8_t pk[32], sk[64], sg[64];
    BT("Ed25519", "keygen", (ED25519_keypair(pk, sk), 1));
    BT("Ed25519", "sign", ED25519_sign(sg, msg, BMSG, sk));
    BT("Ed25519", "verify", ED25519_verify(msg, BMSG, sg, pk));
  }
  if (bwant("X25519")) {
    uint8_t pa[32], a[32], pb[32], b[32], s[32];
    X25519_keypair(pb, b);
    BT("X25519", "keygen", (X25519_keypair(pa, a), 1));
    BT("X25519", "derive", X25519(s, a, pb));
  }
  if (bwant("SHA-256")) {
    uint8_t d[32];
    BT("SHA-256", "hash", SHA256(buf, BHASH, d) != NULL);
  }
  if (bwant("SHA-512")) {
    uint8_t d[64];
    BT("SHA-512", "hash", SHA512(buf, BHASH, d) != NULL);
  }
  return bfails != 0;
}
