/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* LibreSSL in the peer benchmark, through EVP: Ed25519, X25519 and the
 * SHA-2 and SHA-3 digests (its ML-KEM is internal to its TLS, with no
 * public interface). */
#include "../bench.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>

static unsigned char msg[BMSG], buf[BHASH];

static EVP_PKEY *kg(int id) {
  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(id, NULL);
  EVP_PKEY *p = NULL;
  if (c == NULL || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_keygen(c, &p) <= 0)
    p = NULL;
  EVP_PKEY_CTX_free(c);
  return p;
}

static int kgone(int id) {
  EVP_PKEY *p = kg(id);
  EVP_PKEY_free(p);
  return p != NULL;
}

static int sg(EVP_MD_CTX *m, EVP_PKEY *k, unsigned char *s, size_t *n) {
  *n = 64;
  EVP_MD_CTX_reset(m);
  return EVP_DigestSignInit(m, NULL, NULL, NULL, k) > 0 &&
         EVP_DigestSign(m, s, n, msg, BMSG) > 0;
}

static int vf(EVP_MD_CTX *m, EVP_PKEY *k, const unsigned char *s, size_t n) {
  EVP_MD_CTX_reset(m);
  return EVP_DigestVerifyInit(m, NULL, NULL, NULL, k) > 0 &&
         EVP_DigestVerify(m, s, n, msg, BMSG) == 1;
}

static int der(EVP_PKEY_CTX *d) {
  unsigned char s[32];
  size_t n = sizeof s;
  return EVP_PKEY_derive(d, s, &n) > 0;
}

static int hs(EVP_MD_CTX *m, const EVP_MD *md) {
  unsigned char d[64];
  unsigned n;
  return EVP_DigestInit_ex(m, md, NULL) > 0 &&
         EVP_DigestUpdate(m, buf, BHASH) > 0 &&
         EVP_DigestFinal_ex(m, d, &n) > 0;
}

int main(void) {
  EVP_MD_CTX *m = EVP_MD_CTX_new();
  unsigned char s[64];
  size_t n = 0;
  binit("LibreSSL", OpenSSL_version(OPENSSL_VERSION) + 9);
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  if (bwant("Ed25519")) {
    EVP_PKEY *k;
    BT("Ed25519", "keygen", kgone(EVP_PKEY_ED25519));
    k = kg(EVP_PKEY_ED25519);
    BT("Ed25519", "sign", sg(m, k, s, &n));
    BT("Ed25519", "verify", vf(m, k, s, n));
    EVP_PKEY_free(k);
  }
  if (bwant("X25519")) {
    EVP_PKEY *a, *b;
    EVP_PKEY_CTX *d;
    BT("X25519", "keygen", kgone(EVP_PKEY_X25519));
    a = kg(EVP_PKEY_X25519);
    b = kg(EVP_PKEY_X25519);
    d = EVP_PKEY_CTX_new(a, NULL);
    if (EVP_PKEY_derive_init(d) > 0 && EVP_PKEY_derive_set_peer(d, b) > 0)
      BT("X25519", "derive", der(d));
    EVP_PKEY_CTX_free(d);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
  }
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", hs(m, EVP_sha256()));
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", hs(m, EVP_sha512()));
#ifndef OPENSSL_NO_SHA3
  if (bwant("SHA3-256") && EVP_get_digestbyname("SHA3-256") != NULL)
    BT("SHA3-256", "hash", hs(m, EVP_get_digestbyname("SHA3-256")));
#endif
  EVP_MD_CTX_free(m);
  return bfails != 0;
}
