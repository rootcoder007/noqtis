/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* OpenSSL 3.5 and later in the peer benchmark, through EVP with the
 * default provider: each algorithm by its name, contexts made once
 * where EVP lets them be reused. */
#include "../bench.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

static unsigned char msg[BMSG], buf[BHASH];

static EVP_PKEY *kg(EVP_PKEY_CTX *c) {
  EVP_PKEY *p = NULL;
  return EVP_PKEY_generate(c, &p) > 0 ? p : NULL;
}

static int kgone(EVP_PKEY_CTX *c) {
  EVP_PKEY *p = kg(c);
  EVP_PKEY_free(p);
  return p != NULL;
}

static EVP_PKEY_CTX *kgctx(const char *nm) {
  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, nm, NULL);
  if (c == NULL || EVP_PKEY_keygen_init(c) <= 0) {
    EVP_PKEY_CTX_free(c);
    return NULL;
  }
  return c;
}

static int sg(EVP_MD_CTX *m, EVP_PKEY *k, unsigned char *s, size_t *n,
              size_t cap) {
  *n = cap;
  return EVP_DigestSignInit_ex(m, NULL, NULL, NULL, NULL, k, NULL) > 0 &&
         EVP_DigestSign(m, s, n, msg, BMSG) > 0;
}

static int vf(EVP_MD_CTX *m, EVP_PKEY *k, const unsigned char *s,
              size_t n) {
  return EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, k, NULL) > 0 &&
         EVP_DigestVerify(m, s, n, msg, BMSG) == 1;
}

static void sig(const char *nm, const char *on) {
  EVP_PKEY_CTX *c;
  EVP_PKEY *k;
  EVP_MD_CTX *m = EVP_MD_CTX_new();
  static unsigned char s[64 * 1024];
  size_t n = 0;
  if (!bwant(nm) || (c = kgctx(on)) == NULL) {
    EVP_MD_CTX_free(m);
    return;
  }
  BT(nm, "keygen", kgone(c));
  k = kg(c);
  BT(nm, "sign", sg(m, k, s, &n, sizeof s));
  BT(nm, "verify", vf(m, k, s, n));
  EVP_PKEY_free(k);
  EVP_PKEY_CTX_free(c);
  EVP_MD_CTX_free(m);
}

static int enc(EVP_PKEY_CTX *e, unsigned char *ct, size_t *cn,
               unsigned char *ss, size_t *sn) {
  *cn = 2048;
  *sn = 64;
  return EVP_PKEY_encapsulate(e, ct, cn, ss, sn) > 0;
}

static int dec(EVP_PKEY_CTX *d, unsigned char *ss, const unsigned char *ct,
               size_t cn) {
  size_t sn = 64;
  return EVP_PKEY_decapsulate(d, ss, &sn, ct, cn) > 0;
}

static void kem(const char *nm) {
  EVP_PKEY_CTX *c, *e, *d;
  EVP_PKEY *k;
  unsigned char ct[2048], ss[64], s2[64];
  size_t cn = 0, sn = 0;
  if (!bwant(nm) || (c = kgctx(nm)) == NULL)
    return;
  BT(nm, "keygen", kgone(c));
  k = kg(c);
  e = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
  d = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
  if (EVP_PKEY_encapsulate_init(e, NULL) > 0 &&
      EVP_PKEY_decapsulate_init(d, NULL) > 0) {
    BT(nm, "encaps", enc(e, ct, &cn, ss, &sn));
    BT(nm, "decaps", dec(d, s2, ct, cn));
    if (memcmp(ss, s2, sn) != 0)
      bfail(nm, "decaps gives the encapsulated secret");
  }
  EVP_PKEY_CTX_free(e);
  EVP_PKEY_CTX_free(d);
  EVP_PKEY_free(k);
  EVP_PKEY_CTX_free(c);
}

static int der(EVP_PKEY_CTX *d) {
  unsigned char s[64];
  size_t n = sizeof s;
  return EVP_PKEY_derive(d, s, &n) > 0;
}

static void dh(const char *nm) {
  EVP_PKEY_CTX *c, *d;
  EVP_PKEY *a, *b;
  if (!bwant(nm) || (c = kgctx(nm)) == NULL)
    return;
  BT(nm, "keygen", kgone(c));
  a = kg(c);
  b = kg(c);
  d = EVP_PKEY_CTX_new_from_pkey(NULL, a, NULL);
  if (EVP_PKEY_derive_init(d) > 0 && EVP_PKEY_derive_set_peer(d, b) > 0)
    BT(nm, "derive", der(d));
  EVP_PKEY_CTX_free(d);
  EVP_PKEY_free(a);
  EVP_PKEY_free(b);
  EVP_PKEY_CTX_free(c);
}

static int hs(EVP_MD_CTX *m, const EVP_MD *md, size_t out) {
  unsigned char d[64];
  unsigned int n;
  if (EVP_DigestInit_ex(m, md, NULL) <= 0 ||
      EVP_DigestUpdate(m, buf, BHASH) <= 0)
    return 0;
  if (out != 0)
    return EVP_DigestFinalXOF(m, d, out) > 0;
  return EVP_DigestFinal_ex(m, d, &n) > 0;
}

static void hash(const char *nm, const char *on, size_t xof) {
  EVP_MD *md;
  EVP_MD_CTX *m;
  if (!bwant(nm) || (md = EVP_MD_fetch(NULL, on, NULL)) == NULL)
    return;
  m = EVP_MD_CTX_new();
  BT(nm, "hash", hs(m, md, xof));
  EVP_MD_CTX_free(m);
  EVP_MD_free(md);
}

int main(void) {
  binit("OpenSSL", OpenSSL_version(OPENSSL_VERSION_STRING));
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  sig("ML-DSA-44", "ML-DSA-44");
  sig("ML-DSA-65", "ML-DSA-65");
  sig("ML-DSA-87", "ML-DSA-87");
  sig("SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-128f");
  sig("SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128s");
  sig("SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256s");
  sig("SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f");
  sig("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s");
  sig("Ed25519", "ED25519");
  sig("Ed448", "ED448");
  kem("ML-KEM-512");
  kem("ML-KEM-768");
  kem("ML-KEM-1024");
  dh("X25519");
  dh("X448");
  hash("SHA-256", "SHA2-256", 0);
  hash("SHA-512", "SHA2-512", 0);
  hash("SHA3-256", "SHA3-256", 0);
  hash("SHAKE128", "SHAKE-128", 32);
  hash("SHAKE256", "SHAKE-256", 64);
  return bfails != 0;
}
