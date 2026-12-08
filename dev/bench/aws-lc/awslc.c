/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* AWS-LC in the peer benchmark, through EVP: ML-KEM (EVP_PKEY_KEM),
 * ML-DSA (EVP_PKEY_PQDSA), Ed25519, X25519 and the SHA-2 and SHA-3
 * digests. */
#include "../bench.h"

#include <openssl/base.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/nid.h>

static uint8_t msg[BMSG], buf[BHASH];

static EVP_PKEY_CTX *kgctx(int id, int nid) {
  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(id, NULL);
  if (c == NULL)
    return NULL;
  if ((id == EVP_PKEY_KEM && !EVP_PKEY_CTX_kem_set_params(c, nid)) ||
      (id == EVP_PKEY_PQDSA && !EVP_PKEY_CTX_pqdsa_set_params(c, nid)) ||
      !EVP_PKEY_keygen_init(c)) {
    EVP_PKEY_CTX_free(c);
    return NULL;
  }
  return c;
}

static EVP_PKEY *kg(EVP_PKEY_CTX *c) {
  EVP_PKEY *p = NULL;
  return EVP_PKEY_keygen(c, &p) ? p : NULL;
}

static int kgone(EVP_PKEY_CTX *c) {
  EVP_PKEY *p = kg(c);
  EVP_PKEY_free(p);
  return p != NULL;
}

static int sg(EVP_MD_CTX *m, EVP_PKEY *k, uint8_t *s, size_t *n) {
  *n = 8192;
  EVP_MD_CTX_reset(m);
  return EVP_DigestSignInit(m, NULL, NULL, NULL, k) &&
         EVP_DigestSign(m, s, n, msg, BMSG);
}

static int vf(EVP_MD_CTX *m, EVP_PKEY *k, const uint8_t *s, size_t n) {
  EVP_MD_CTX_reset(m);
  return EVP_DigestVerifyInit(m, NULL, NULL, NULL, k) &&
         EVP_DigestVerify(m, s, n, msg, BMSG) == 1;
}

static void sig(const char *nm, int id, int nid) {
  EVP_PKEY_CTX *c;
  EVP_PKEY *k;
  EVP_MD_CTX *m;
  static uint8_t s[8192];
  size_t n = 0;
  if (!bwant(nm) || (c = kgctx(id, nid)) == NULL)
    return;
  m = EVP_MD_CTX_new();
  BT(nm, "keygen", kgone(c));
  k = kg(c);
  BT(nm, "sign", sg(m, k, s, &n));
  BT(nm, "verify", vf(m, k, s, n));
  EVP_PKEY_free(k);
  EVP_MD_CTX_free(m);
  EVP_PKEY_CTX_free(c);
}

static int enc(EVP_PKEY_CTX *e, uint8_t *ct, size_t *cn, uint8_t *ss) {
  size_t sn = 32;
  *cn = 2048;
  return EVP_PKEY_encapsulate(e, ct, cn, ss, &sn);
}

static int dec(EVP_PKEY_CTX *d, uint8_t *ss, const uint8_t *ct, size_t cn) {
  size_t sn = 32;
  return EVP_PKEY_decapsulate(d, ss, &sn, ct, cn);
}

static void kem(const char *nm, int nid) {
  EVP_PKEY_CTX *c, *e;
  EVP_PKEY *k;
  uint8_t ct[2048], ss[32], s2[32];
  size_t cn = 0;
  if (!bwant(nm) || (c = kgctx(EVP_PKEY_KEM, nid)) == NULL)
    return;
  BT(nm, "keygen", kgone(c));
  k = kg(c);
  e = EVP_PKEY_CTX_new(k, NULL);
  BT(nm, "encaps", enc(e, ct, &cn, ss));
  BT(nm, "decaps", dec(e, s2, ct, cn));
  if (memcmp(ss, s2, 32) != 0)
    bfail(nm, "decaps gives the encapsulated secret");
  EVP_PKEY_CTX_free(e);
  EVP_PKEY_free(k);
  EVP_PKEY_CTX_free(c);
}

static int der(EVP_PKEY_CTX *d) {
  uint8_t s[32];
  size_t n = sizeof s;
  return EVP_PKEY_derive(d, s, &n);
}

static int hs(EVP_MD_CTX *m, const EVP_MD *md, size_t xof) {
  uint8_t d[64];
  unsigned n;
  if (!EVP_DigestInit_ex(m, md, NULL) || !EVP_DigestUpdate(m, buf, BHASH))
    return 0;
  return xof ? EVP_DigestFinalXOF(m, d, xof) : EVP_DigestFinal_ex(m, d, &n);
}

int main(void) {
  EVP_MD_CTX *m = EVP_MD_CTX_new();
  binit("AWS-LC", awslc_version_string());
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  kem("ML-KEM-512", NID_MLKEM512);
  kem("ML-KEM-768", NID_MLKEM768);
  kem("ML-KEM-1024", NID_MLKEM1024);
  sig("ML-DSA-44", EVP_PKEY_PQDSA, NID_MLDSA44);
  sig("ML-DSA-65", EVP_PKEY_PQDSA, NID_MLDSA65);
  sig("ML-DSA-87", EVP_PKEY_PQDSA, NID_MLDSA87);
  sig("Ed25519", EVP_PKEY_ED25519, 0);
  if (bwant("X25519")) {
    EVP_PKEY_CTX *c = kgctx(EVP_PKEY_X25519, 0), *d;
    EVP_PKEY *a, *b;
    BT("X25519", "keygen", kgone(c));
    a = kg(c);
    b = kg(c);
    d = EVP_PKEY_CTX_new(a, NULL);
    if (EVP_PKEY_derive_init(d) && EVP_PKEY_derive_set_peer(d, b))
      BT("X25519", "derive", der(d));
    EVP_PKEY_CTX_free(d);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    EVP_PKEY_CTX_free(c);
  }
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", hs(m, EVP_sha256(), 0));
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", hs(m, EVP_sha512(), 0));
  if (bwant("SHA3-256"))
    BT("SHA3-256", "hash", hs(m, EVP_sha3_256(), 0));
  if (bwant("SHAKE128"))
    BT("SHAKE128", "hash", hs(m, EVP_shake128(), 32));
  if (bwant("SHAKE256"))
    BT("SHAKE256", "hash", hs(m, EVP_shake256(), 64));
  EVP_MD_CTX_free(m);
  return bfails != 0;
}
