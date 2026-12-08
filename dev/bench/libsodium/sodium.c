/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libsodium in the peer benchmark: Ed25519 (crypto_sign), X25519
 * (crypto_scalarmult), SHA-256 and SHA-512, and its ML-KEM-768 and
 * X-Wing (crypto_kem) where the version has them. */
#include "../bench.h"

#include <sodium.h>

static unsigned char msg[BMSG], buf[BHASH];

int main(void) {
  unsigned char pk[64], sk[64], sg[64], a[32], b[32], pb[32], s[32];
  unsigned char d[64];
  if (sodium_init() < 0)
    return 2;
  binit("libsodium", sodium_version_string());
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
#ifdef crypto_kem_mlkem768_PUBLICKEYBYTES
  if (bwant("ML-KEM-768")) {
    static unsigned char kp[crypto_kem_mlkem768_PUBLICKEYBYTES],
        ks[crypto_kem_mlkem768_SECRETKEYBYTES],
        ct[crypto_kem_mlkem768_CIPHERTEXTBYTES];
    unsigned char s1[32], s2[32];
    BT("ML-KEM-768", "keygen", crypto_kem_mlkem768_keypair(kp, ks) == 0);
    BT("ML-KEM-768", "encaps", crypto_kem_mlkem768_enc(ct, s1, kp) == 0);
    BT("ML-KEM-768", "decaps", crypto_kem_mlkem768_dec(s2, ct, ks) == 0);
    if (memcmp(s1, s2, 32) != 0)
      bfail("ML-KEM-768", "decaps gives the encapsulated secret");
  }
#endif
#ifdef crypto_kem_xwing_PUBLICKEYBYTES
  if (bwant("X-Wing")) {
    static unsigned char kp[crypto_kem_xwing_PUBLICKEYBYTES],
        ks[crypto_kem_xwing_SECRETKEYBYTES],
        ct[crypto_kem_xwing_CIPHERTEXTBYTES];
    unsigned char s1[32], s2[32];
    BT("X-Wing", "keygen", crypto_kem_xwing_keypair(kp, ks) == 0);
    BT("X-Wing", "encaps", crypto_kem_xwing_enc(ct, s1, kp) == 0);
    BT("X-Wing", "decaps", crypto_kem_xwing_dec(s2, ct, ks) == 0);
    if (memcmp(s1, s2, 32) != 0)
      bfail("X-Wing", "decaps gives the encapsulated secret");
  }
#endif
  if (bwant("Ed25519")) {
    BT("Ed25519", "keygen", crypto_sign_keypair(pk, sk) == 0);
    BT("Ed25519", "sign",
       crypto_sign_detached(sg, NULL, msg, BMSG, sk) == 0);
    BT("Ed25519", "verify",
       crypto_sign_verify_detached(sg, msg, BMSG, pk) == 0);
  }
  if (bwant("X25519")) {
    randombytes_buf(a, 32);
    randombytes_buf(b, 32);
    crypto_scalarmult_base(pb, b);
    BT("X25519", "keygen", crypto_scalarmult_base(s, a) == 0);
    BT("X25519", "derive", crypto_scalarmult(s, a, pb) == 0);
  }
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", crypto_hash_sha256(d, buf, BHASH) == 0);
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", crypto_hash_sha512(d, buf, BHASH) == 0);
  return bfails != 0;
}
