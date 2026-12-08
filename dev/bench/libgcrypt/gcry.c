/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Libgcrypt in the peer benchmark: ML-KEM (gcry_kem_*), ML-DSA, Ed25519
 * and Ed448 (gcry_pk_* on S-expressions, as its callers use it), X25519
 * and X448 (gcry_ecc_mul_point) and the SHA-2, SHA-3 and SHAKE hashes. */
#include "../bench.h"

#include <gcrypt.h>

static unsigned char msg[BMSG], buf[BHASH];

static void kem(const char *nm, int a, size_t pn, size_t sn, size_t cn) {
  unsigned char *pk, *sk, *ct, ss[32], s2[32];
  if (!bwant(nm))
    return;
  pk = malloc(pn);
  sk = malloc(sn);
  ct = malloc(cn);
  BT(nm, "keygen", gcry_kem_keypair(a, pk, pn, sk, sn) == 0);
  BT(nm, "encaps", gcry_kem_encap(a, pk, pn, ct, cn, ss, 32, NULL, 0) == 0);
  BT(nm, "decaps", gcry_kem_decap(a, sk, sn, ct, cn, s2, 32, NULL, 0) == 0);
  if (memcmp(ss, s2, 32) != 0)
    bfail(nm, "decaps gives the encapsulated secret");
  free(pk);
  free(sk);
  free(ct);
}

static gcry_sexp_t gen(const char *spec) {
  gcry_sexp_t p = NULL, k = NULL;
  if (gcry_sexp_build(&p, NULL, spec) == 0)
    gcry_pk_genkey(&k, p);
  gcry_sexp_release(p);
  return k;
}

static int genone(const char *spec) {
  gcry_sexp_t k = gen(spec);
  gcry_sexp_release(k);
  return k != NULL;
}

static int sg(gcry_sexp_t *s, gcry_sexp_t d, gcry_sexp_t sk) {
  gcry_sexp_release(*s);
  *s = NULL;
  return gcry_pk_sign(s, d, sk) == 0;
}

static void sig(const char *nm, const char *spec, const char *data) {
  gcry_sexp_t k, sk, pk, d = NULL, s = NULL;
  if (!bwant(nm) || (k = gen(spec)) == NULL)
    return;
  sk = gcry_sexp_find_token(k, "private-key", 0);
  pk = gcry_sexp_find_token(k, "public-key", 0);
  gcry_sexp_build(&d, NULL, data, BMSG, msg);
  BT(nm, "keygen", genone(spec));
  BT(nm, "sign", sg(&s, d, sk));
  BT(nm, "verify", gcry_pk_verify(s, d, pk) == 0);
  gcry_sexp_release(s);
  gcry_sexp_release(d);
  gcry_sexp_release(sk);
  gcry_sexp_release(pk);
  gcry_sexp_release(k);
}

static int hs(int a, size_t xof) {
  gcry_md_hd_t h;
  unsigned char d[64];
  if (xof == 0) {
    gcry_md_hash_buffer(a, d, buf, BHASH);
    return 1;
  }
  if (gcry_md_open(&h, a, 0) != 0)
    return 0;
  gcry_md_write(h, buf, BHASH);
  gcry_md_extract(h, a, d, xof);
  gcry_md_close(h);
  return 1;
}

int main(void) {
  unsigned char a[56], b[56], pa[56], pb[56], s[56];
  static const unsigned char g25[32] = {9}, g448[56] = {5};
  binit("Libgcrypt", gcry_check_version(NULL));
  gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
  gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  kem("ML-KEM-512", GCRY_KEM_MLKEM512, GCRY_KEM_MLKEM512_PUBKEY_LEN,
      GCRY_KEM_MLKEM512_SECKEY_LEN, GCRY_KEM_MLKEM512_CIPHER_LEN);
  kem("ML-KEM-768", GCRY_KEM_MLKEM768, GCRY_KEM_MLKEM768_PUBKEY_LEN,
      GCRY_KEM_MLKEM768_SECKEY_LEN, GCRY_KEM_MLKEM768_CIPHER_LEN);
  kem("ML-KEM-1024", GCRY_KEM_MLKEM1024, GCRY_KEM_MLKEM1024_PUBKEY_LEN,
      GCRY_KEM_MLKEM1024_SECKEY_LEN, GCRY_KEM_MLKEM1024_CIPHER_LEN);
  sig("ML-DSA-44", "(genkey(dilithium2))", "(data(raw)(value%b))");
  sig("ML-DSA-65", "(genkey(dilithium3))", "(data(raw)(value%b))");
  sig("ML-DSA-87", "(genkey(dilithium5))", "(data(raw)(value%b))");
  sig("Ed25519", "(genkey(ecc(curve Ed25519)(flags eddsa)))",
      "(data(flags eddsa)(hash-algo sha512)(value%b))");
  sig("Ed448", "(genkey(ecc(curve Ed448)))", "(data(value%b))");
  gcry_randomize(a, sizeof a, GCRY_STRONG_RANDOM);
  gcry_randomize(b, sizeof b, GCRY_STRONG_RANDOM);
  if (bwant("X25519")) {
    gcry_ecc_mul_point(GCRY_ECC_CURVE25519, pb, b, g25);
    BT("X25519", "keygen",
       gcry_ecc_mul_point(GCRY_ECC_CURVE25519, pa, a, g25) == 0);
    BT("X25519", "derive",
       gcry_ecc_mul_point(GCRY_ECC_CURVE25519, s, a, pb) == 0);
  }
  if (bwant("X448")) {
    gcry_ecc_mul_point(GCRY_ECC_CURVE448, pb, b, g448);
    BT("X448", "keygen",
       gcry_ecc_mul_point(GCRY_ECC_CURVE448, pa, a, g448) == 0);
    BT("X448", "derive", gcry_ecc_mul_point(GCRY_ECC_CURVE448, s, a, pb) == 0);
  }
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", hs(GCRY_MD_SHA256, 0));
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", hs(GCRY_MD_SHA512, 0));
  if (bwant("SHA3-256"))
    BT("SHA3-256", "hash", hs(GCRY_MD_SHA3_256, 0));
  if (bwant("SHAKE128"))
    BT("SHAKE128", "hash", hs(GCRY_MD_SHAKE128, 32));
  if (bwant("SHAKE256"))
    BT("SHAKE256", "hash", hs(GCRY_MD_SHAKE256, 64));
  return bfails != 0;
}
