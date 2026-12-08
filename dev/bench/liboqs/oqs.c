/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* liboqs in the peer benchmark, through OQS_KEM and OQS_SIG by name
 * and its SHA-2 and SHA-3 functions. liboqs 0.16 names HQC by NIST
 * level (HQC-1, -3, -5, the 2025 specification); they fill the HQC-128,
 * -192 and -256 rows. */
#include "../bench.h"

#include <oqs/oqs.h>

/* the hashes the library exports (src/common/sha2/sha2.h and
 * sha3/sha3.h of its sources; not installed as headers) */
void OQS_SHA2_sha256(uint8_t *out, const uint8_t *in, size_t n);
void OQS_SHA2_sha512(uint8_t *out, const uint8_t *in, size_t n);
void OQS_SHA3_sha3_256(uint8_t *out, const uint8_t *in, size_t n);
void OQS_SHA3_shake128(uint8_t *out, size_t on, const uint8_t *in, size_t n);
void OQS_SHA3_shake256(uint8_t *out, size_t on, const uint8_t *in, size_t n);

static uint8_t msg[BMSG], buf[BHASH];

static void kem(const char *nm, const char *on) {
  OQS_KEM *k;
  uint8_t *pk, *sk, *ct, ss[64], s2[64];
  if (!bwant(nm) || (k = OQS_KEM_new(on)) == NULL)
    return;
  pk = malloc(k->length_public_key);
  sk = malloc(k->length_secret_key);
  ct = malloc(k->length_ciphertext);
  BT(nm, "keygen", OQS_KEM_keypair(k, pk, sk) == OQS_SUCCESS);
  OQS_KEM_encaps(k, ct, ss, pk);
  BT(nm, "encaps", OQS_KEM_encaps(k, ct, ss, pk) == OQS_SUCCESS);
  BT(nm, "decaps", OQS_KEM_decaps(k, s2, ct, sk) == OQS_SUCCESS);
  if (memcmp(ss, s2, k->length_shared_secret) != 0)
    bfail(nm, "decaps gives the encapsulated secret");
  free(pk);
  free(sk);
  free(ct);
  OQS_KEM_free(k);
}

static void sig(const char *nm, const char *on) {
  OQS_SIG *s;
  uint8_t *pk, *sk, *sg;
  size_t n = 0;
  if (!bwant(nm) || (s = OQS_SIG_new(on)) == NULL)
    return;
  pk = malloc(s->length_public_key);
  sk = malloc(s->length_secret_key);
  sg = malloc(s->length_signature);
  BT(nm, "keygen", OQS_SIG_keypair(s, pk, sk) == OQS_SUCCESS);
  BT(nm, "sign", OQS_SIG_sign(s, sg, &n, msg, BMSG, sk) == OQS_SUCCESS);
  BT(nm, "verify", OQS_SIG_verify(s, msg, BMSG, sg, n, pk) == OQS_SUCCESS);
  free(pk);
  free(sk);
  free(sg);
  OQS_SIG_free(s);
}

int main(void) {
  uint8_t d[64];
  OQS_init();
  binit("liboqs", OQS_version());
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  kem("ML-KEM-512", "ML-KEM-512");
  kem("ML-KEM-768", "ML-KEM-768");
  kem("ML-KEM-1024", "ML-KEM-1024");
  kem("HQC-128", "HQC-1");
  kem("HQC-192", "HQC-3");
  kem("HQC-256", "HQC-5");
  kem("FrodoKEM-640-SHAKE", "FrodoKEM-640-SHAKE");
  kem("FrodoKEM-976-SHAKE", "FrodoKEM-976-SHAKE");
  kem("FrodoKEM-1344-SHAKE", "FrodoKEM-1344-SHAKE");
  kem("FrodoKEM-640-AES", "FrodoKEM-640-AES");
  sig("ML-DSA-44", "ML-DSA-44");
  sig("ML-DSA-65", "ML-DSA-65");
  sig("ML-DSA-87", "ML-DSA-87");
  sig("SLH-DSA-SHAKE-128f", "SLH_DSA_PURE_SHAKE_128F");
  sig("SLH-DSA-SHAKE-128s", "SLH_DSA_PURE_SHAKE_128S");
  sig("SLH-DSA-SHAKE-256s", "SLH_DSA_PURE_SHAKE_256S");
  sig("SLH-DSA-SHA2-128f", "SLH_DSA_PURE_SHA2_128F");
  sig("SLH-DSA-SHA2-128s", "SLH_DSA_PURE_SHA2_128S");
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", (OQS_SHA2_sha256(d, buf, BHASH), 1));
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", (OQS_SHA2_sha512(d, buf, BHASH), 1));
  if (bwant("SHA3-256"))
    BT("SHA3-256", "hash", (OQS_SHA3_sha3_256(d, buf, BHASH), 1));
  if (bwant("SHAKE128"))
    BT("SHAKE128", "hash", (OQS_SHA3_shake128(d, 32, buf, BHASH), 1));
  if (bwant("SHAKE256"))
    BT("SHAKE256", "hash", (OQS_SHA3_shake256(d, 64, buf, BHASH), 1));
  OQS_destroy();
  return bfails != 0;
}
