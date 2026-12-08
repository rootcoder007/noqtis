/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* wolfSSL (wolfCrypt) in the peer benchmark: ML-KEM, ML-DSA, SLH-DSA,
 * FrodoKEM where the build has it, Ed25519, Ed448, X25519, X448 and the
 * SHA-2, SHA-3 and SHAKE hashes, each through its wc_ interface. */
#include "../bench.h"

#include <wolfssl/options.h>

#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/curve448.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include <wolfssl/wolfcrypt/ed448.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/wc_slhdsa.h>
#ifdef WOLFSSL_HAVE_FRODOKEM
#include <wolfssl/wolfcrypt/wc_frodokem.h>
#endif

static WC_RNG rng;
static byte msg[BMSG], buf[BHASH];

static void kem(const char *nm, int t) {
  static MlKemKey k;
  static byte ct[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
  byte ss[32], s2[32];
  word32 cn = 0;
  if (!bwant(nm) || wc_MlKemKey_Init(&k, t, NULL, INVALID_DEVID) != 0)
    return;
  wc_MlKemKey_CipherTextSize(&k, &cn);
  BT(nm, "keygen", wc_MlKemKey_MakeKey(&k, &rng) == 0);
  BT(nm, "encaps", wc_MlKemKey_Encapsulate(&k, ct, ss, &rng) == 0);
  BT(nm, "decaps", wc_MlKemKey_Decapsulate(&k, s2, ct, cn) == 0);
  if (memcmp(ss, s2, 32) != 0)
    bfail(nm, "decaps gives the encapsulated secret");
  wc_MlKemKey_Free(&k);
}

static int dsasign(wc_MlDsaKey *k, byte *s, word32 *n) {
  *n = 4627;
  return wc_MlDsaKey_SignCtx(k, NULL, 0, s, n, msg, BMSG, &rng) == 0;
}

static int dsavf(wc_MlDsaKey *k, const byte *s, word32 n) {
  int r = 0;
  return wc_MlDsaKey_VerifyCtx(k, s, n, NULL, 0, msg, BMSG, &r) == 0 &&
         r == 1;
}

static void dsa(const char *nm, byte lv) {
  static wc_MlDsaKey k;
  static byte s[4627];
  word32 n = 0;
  if (!bwant(nm) || wc_MlDsaKey_Init(&k, NULL, INVALID_DEVID) != 0 ||
      wc_MlDsaKey_SetParams(&k, lv) != 0)
    return;
  BT(nm, "keygen", wc_MlDsaKey_MakeKey(&k, &rng) == 0);
  BT(nm, "sign", dsasign(&k, s, &n));
  BT(nm, "verify", dsavf(&k, s, n));
  wc_MlDsaKey_Free(&k);
}

static int slhsign(SlhDsaKey *k, byte *s, word32 *n) {
  *n = 49856;
  return wc_SlhDsaKey_Sign(k, NULL, 0, msg, BMSG, s, n, &rng) == 0;
}

static void slh(const char *nm, enum SlhDsaParam p) {
  static SlhDsaKey k;
  static byte s[49856];
  word32 n = 0;
  if (!bwant(nm) || wc_SlhDsaKey_Init(&k, p, NULL, INVALID_DEVID) != 0)
    return;
  BT(nm, "keygen", wc_SlhDsaKey_MakeKey(&k, &rng) == 0);
  BT(nm, "sign", slhsign(&k, s, &n));
  BT(nm, "verify", wc_SlhDsaKey_Verify(&k, NULL, 0, msg, BMSG, s, n) == 0);
  wc_SlhDsaKey_Free(&k);
}

#ifdef WOLFSSL_HAVE_FRODOKEM
static void frodo(const char *nm, int t) {
  static FrodoKemKey k;
  static byte ct[21696];
  byte ss[32], s2[32];
  word32 cn = 0, sn = 0;
  if (!bwant(nm) || wc_FrodoKemKey_Init(&k, t, NULL, INVALID_DEVID) != 0)
    return;
  wc_FrodoKemKey_CipherTextSize(&k, &cn);
  wc_FrodoKemKey_SharedSecretSize(&k, &sn);
  BT(nm, "keygen", wc_FrodoKemKey_MakeKey(&k, &rng) == 0);
  BT(nm, "encaps", wc_FrodoKemKey_Encapsulate(&k, ct, ss, &rng) == 0);
  BT(nm, "decaps", wc_FrodoKemKey_Decapsulate(&k, s2, ct, cn) == 0);
  if (memcmp(ss, s2, sn) != 0)
    bfail(nm, "decaps gives the encapsulated secret");
  wc_FrodoKemKey_Free(&k);
}
#endif

static int ed1(ed25519_key *k, byte *s) {
  word32 n = 64;
  return wc_ed25519_sign_msg(msg, BMSG, s, &n, k) == 0;
}

static int ed1v(ed25519_key *k, const byte *s) {
  int r = 0;
  return wc_ed25519_verify_msg(s, 64, msg, BMSG, &r, k) == 0 && r == 1;
}

static int ed4(ed448_key *k, byte *s) {
  word32 n = 114;
  return wc_ed448_sign_msg(msg, BMSG, s, &n, k, NULL, 0) == 0;
}

static int ed4v(ed448_key *k, const byte *s) {
  int r = 0;
  return wc_ed448_verify_msg(s, 114, msg, BMSG, &r, k, NULL, 0) == 0 &&
         r == 1;
}

static int x1(curve25519_key *a, curve25519_key *b) {
  byte s[32];
  word32 n = 32;
  return wc_curve25519_shared_secret(a, b, s, &n) == 0;
}

static int x4(curve448_key *a, curve448_key *b) {
  byte s[56];
  word32 n = 56;
  return wc_curve448_shared_secret(a, b, s, &n) == 0;
}

int main(void) {
  byte d[64];
  wolfCrypt_Init();
  if (wc_InitRng(&rng) != 0)
    return 2;
  binit("wolfSSL", LIBWOLFSSL_VERSION_STRING);
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  kem("ML-KEM-512", WC_ML_KEM_512);
  kem("ML-KEM-768", WC_ML_KEM_768);
  kem("ML-KEM-1024", WC_ML_KEM_1024);
#ifdef WOLFSSL_HAVE_FRODOKEM
  frodo("FrodoKEM-640-SHAKE", FRODOKEM_640_SHAKE);
  frodo("FrodoKEM-976-SHAKE", FRODOKEM_976_SHAKE);
  frodo("FrodoKEM-1344-SHAKE", FRODOKEM_1344_SHAKE);
#endif
  dsa("ML-DSA-44", WC_ML_DSA_44);
  dsa("ML-DSA-65", WC_ML_DSA_65);
  dsa("ML-DSA-87", WC_ML_DSA_87);
  slh("SLH-DSA-SHAKE-128f", SLHDSA_SHAKE128F);
  slh("SLH-DSA-SHAKE-128s", SLHDSA_SHAKE128S);
  slh("SLH-DSA-SHAKE-256s", SLHDSA_SHAKE256S);
#ifdef WOLFSSL_SLHDSA_SHA2
  slh("SLH-DSA-SHA2-128f", SLHDSA_SHA2_128F);
  slh("SLH-DSA-SHA2-128s", SLHDSA_SHA2_128S);
#endif
  if (bwant("Ed25519")) {
    static ed25519_key k;
    byte s[64];
    wc_ed25519_init(&k);
    BT("Ed25519", "keygen", wc_ed25519_make_key(&rng, 32, &k) == 0);
    BT("Ed25519", "sign", ed1(&k, s));
    BT("Ed25519", "verify", ed1v(&k, s));
    wc_ed25519_free(&k);
  }
  if (bwant("Ed448")) {
    static ed448_key k;
    byte s[114];
    wc_ed448_init(&k);
    BT("Ed448", "keygen", wc_ed448_make_key(&rng, 57, &k) == 0);
    BT("Ed448", "sign", ed4(&k, s));
    BT("Ed448", "verify", ed4v(&k, s));
    wc_ed448_free(&k);
  }
  if (bwant("X25519")) {
    static curve25519_key a, b;
    wc_curve25519_init(&a);
    wc_curve25519_init(&b);
    wc_curve25519_make_key(&rng, 32, &b);
    BT("X25519", "keygen", wc_curve25519_make_key(&rng, 32, &a) == 0);
    BT("X25519", "derive", x1(&a, &b));
  }
  if (bwant("X448")) {
    static curve448_key a, b;
    wc_curve448_init(&a);
    wc_curve448_init(&b);
    wc_curve448_make_key(&rng, 56, &b);
    BT("X448", "keygen", wc_curve448_make_key(&rng, 56, &a) == 0);
    BT("X448", "derive", x4(&a, &b));
  }
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", wc_Sha256Hash(buf, BHASH, d) == 0);
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", wc_Sha512Hash(buf, BHASH, d) == 0);
  if (bwant("SHA3-256"))
    BT("SHA3-256", "hash", wc_Sha3_256Hash(buf, BHASH, d) == 0);
  if (bwant("SHAKE128"))
    BT("SHAKE128", "hash", wc_Shake128Hash(buf, BHASH, d, 32) == 0);
  if (bwant("SHAKE256"))
    BT("SHAKE256", "hash", wc_Shake256Hash(buf, BHASH, d, 64) == 0);
  wc_FreeRng(&rng);
  wolfCrypt_Cleanup();
  return bfails != 0;
}
