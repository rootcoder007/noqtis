/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* HACL* (hacl-packages, the C code F* extracts) in the peer benchmark:
 * FrodoKEM-640-SHAKE, -976-SHAKE and -1344-SHAKE (the round-3 KEM, the
 * same arithmetic as ISO FrodoKEM), Ed25519, X25519 (the 64-bit field
 * with its verified assembly, as EverCrypt picks on x86-64 with BMI2 and
 * ADX; the portable 51-bit field otherwise) and the SHA-2, SHA-3 and
 * SHAKE hashes. */
#include "../bench.h"

#include <sys/random.h>

#include <Hacl_Curve25519_51.h>
#include <Hacl_Curve25519_64.h>
#include <Hacl_Ed25519.h>
#include <Hacl_Frodo1344.h>
#include <Hacl_Frodo640.h>
#include <Hacl_Frodo976.h>
#include <Hacl_Hash_SHA2.h>
#include <Hacl_Hash_SHA3.h>

#ifndef HACLVER
#define HACLVER "?"
#endif

static uint8_t msg[BMSG], buf[BHASH], d[64];

#define FRODO(nm, n)                                                      \
  if (bwant(nm)) {                                                        \
    uint8_t *pk = malloc(Hacl_Frodo##n##_crypto_publickeybytes),          \
            *sk = malloc(Hacl_Frodo##n##_crypto_secretkeybytes),          \
            *ct = malloc(Hacl_Frodo##n##_crypto_ciphertextbytes);         \
    uint8_t ss[32], s2[32];                                               \
    BT(nm, "keygen", Hacl_Frodo##n##_crypto_kem_keypair(pk, sk) == 0);    \
    BT(nm, "encaps", Hacl_Frodo##n##_crypto_kem_enc(ct, ss, pk) == 0);    \
    BT(nm, "decaps", Hacl_Frodo##n##_crypto_kem_dec(s2, ct, sk) == 0);    \
    if (memcmp(ss, s2, Hacl_Frodo##n##_crypto_bytes) != 0)                \
      bfail(nm, "decaps gives the encapsulated secret");                  \
    free(pk);                                                             \
    free(sk);                                                             \
    free(ct);                                                             \
  }

int main(void) {
  uint8_t a[32], b[32], pa[32], pb[32], s[32], sg[64];
  int f64 = __builtin_cpu_supports("bmi2") && __builtin_cpu_supports("adx");
  binit("HACL*", HACLVER);
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  if (getrandom(a, 32, 0) != 32 || getrandom(b, 32, 0) != 32)
    return 2;
  FRODO("FrodoKEM-640-SHAKE", 640)
  FRODO("FrodoKEM-976-SHAKE", 976)
  FRODO("FrodoKEM-1344-SHAKE", 1344)
  if (bwant("Ed25519")) {
    BT("Ed25519", "keygen", (Hacl_Ed25519_secret_to_public(pa, a), 1));
    BT("Ed25519", "sign", (Hacl_Ed25519_sign(sg, a, BMSG, msg), 1));
    BT("Ed25519", "verify", Hacl_Ed25519_verify(pa, BMSG, msg, sg));
  }
  if (bwant("X25519") && f64) {
    Hacl_Curve25519_64_secret_to_public(pb, b);
    BT("X25519", "keygen", (Hacl_Curve25519_64_secret_to_public(pa, a), 1));
    BT("X25519", "derive", Hacl_Curve25519_64_ecdh(s, a, pb));
  } else if (bwant("X25519")) {
    Hacl_Curve25519_51_secret_to_public(pb, b);
    BT("X25519", "keygen", (Hacl_Curve25519_51_secret_to_public(pa, a), 1));
    BT("X25519", "derive", Hacl_Curve25519_51_ecdh(s, a, pb));
  }
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", (Hacl_Hash_SHA2_hash_256(d, buf, BHASH), 1));
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", (Hacl_Hash_SHA2_hash_512(d, buf, BHASH), 1));
  if (bwant("SHA3-256"))
    BT("SHA3-256", "hash", (Hacl_Hash_SHA3_sha3_256(d, buf, BHASH), 1));
  if (bwant("SHAKE128"))
    BT("SHAKE128", "hash", (Hacl_Hash_SHA3_shake128(d, 32, buf, BHASH), 1));
  if (bwant("SHAKE256"))
    BT("SHAKE256", "hash", (Hacl_Hash_SHA3_shake256(d, 64, buf, BHASH), 1));
  return bfails != 0;
}
