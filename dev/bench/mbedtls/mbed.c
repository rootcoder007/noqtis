/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Mbed TLS 4 (TF-PSA-Crypto) in the peer benchmark, through the PSA
 * Crypto API: X25519 and X448 key agreement and the SHA-2, SHA-3 and
 * SHAKE256 hashes. Its EdDSA is not implemented (the key type is
 * refused), and its ML-DSA is mldsa-native behind an option that is off
 * by default and has no PSA algorithm yet, so both are left out. */
#include "../bench.h"

#include <psa/crypto.h>
#include <tf-psa-crypto/build_info.h>

static uint8_t buf[BHASH];

static int kg(size_t bits, psa_key_id_t *id) {
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
  psa_set_key_bits(&a, bits);
  psa_set_key_usage_flags(&a, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
  psa_set_key_algorithm(&a, PSA_ALG_ECDH);
  return psa_generate_key(&a, id) == PSA_SUCCESS;
}

static int kgone(size_t bits) {
  psa_key_id_t id;
  if (!kg(bits, &id))
    return 0;
  psa_destroy_key(id);
  return 1;
}

static int der(psa_key_id_t a, const uint8_t *pb, size_t n) {
  uint8_t s[56];
  size_t sn;
  return psa_raw_key_agreement(PSA_ALG_ECDH, a, pb, n, s, sizeof s, &sn) ==
         PSA_SUCCESS;
}

static void dh(const char *nm, size_t bits, size_t n) {
  psa_key_id_t a, b;
  uint8_t pb[56];
  size_t pn;
  if (!bwant(nm) || !kg(bits, &a) || !kg(bits, &b))
    return;
  psa_export_public_key(b, pb, sizeof pb, &pn);
  BT(nm, "keygen", kgone(bits));
  BT(nm, "derive", der(a, pb, n));
  psa_destroy_key(a);
  psa_destroy_key(b);
}

static int hs(psa_algorithm_t alg) {
  uint8_t d[64];
  size_t n;
  return psa_hash_compute(alg, buf, BHASH, d, sizeof d, &n) == PSA_SUCCESS;
}

int main(void) {
  if (psa_crypto_init() != PSA_SUCCESS)
    return 2;
  binit("MbedTLS", TF_PSA_CRYPTO_VERSION_STRING);
  memset(buf, 0xa5, sizeof buf);
  dh("X25519", 255, 32);
  dh("X448", 448, 56);
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", hs(PSA_ALG_SHA_256));
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", hs(PSA_ALG_SHA_512));
  if (bwant("SHA3-256"))
    BT("SHA3-256", "hash", hs(PSA_ALG_SHA3_256));
  if (bwant("SHAKE256"))
    BT("SHAKE256", "hash", hs(PSA_ALG_SHAKE256_512));
  return bfails != 0;
}
