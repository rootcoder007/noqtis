/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Tests of oqslen.yml: ruleid marks a call the rule must find, ok one it
 * must not. */
#include <stddef.h>
#include <stdint.h>
#include <oqs/oqs.h>

/* rmorie before 1.5.5: the public key's length is never looked at */
int bad_encaps(OQS_KEM *k, const uint8_t *pk, size_t pkn, uint8_t *ct,
               uint8_t *ss) {
  (void)pkn;
  // ruleid: liboqs-length-unchecked
  return OQS_KEM_encaps(k, ct, ss, pk);
}

int bad_verify(OQS_SIG *s, const uint8_t *m, size_t mn, const uint8_t *sig,
               size_t sn, const uint8_t *pk) {
  // ruleid: liboqs-length-unchecked
  return OQS_SIG_verify(s, m, mn, sig, sn, pk);
}

int good_encaps(OQS_KEM *k, const uint8_t *pk, size_t pkn, uint8_t *ct,
                uint8_t *ss) {
  if (pkn != k->length_public_key) return -1;
  // ok: liboqs-length-unchecked
  return OQS_KEM_encaps(k, ct, ss, pk);
}

int good_fixed(const uint8_t *pk, size_t pkn, uint8_t *ct, uint8_t *ss) {
  if (pkn != OQS_KEM_ml_kem_768_length_public_key) return -1;
  // ok: liboqs-length-unchecked
  return OQS_KEM_ml_kem_768_encaps(ct, ss, pk);
}

int good_verify(OQS_SIG *s, const uint8_t *m, size_t mn, const uint8_t *sig,
                size_t sn, const uint8_t *pk, size_t pkn) {
  if (pkn != s->length_public_key || sn > s->length_signature) return -1;
  // ok: liboqs-length-unchecked
  return OQS_SIG_verify(s, m, mn, sig, sn, pk);
}
