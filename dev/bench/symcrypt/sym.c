/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* SymCrypt (its Linux module, libsymcrypt.so) in the peer benchmark:
 * ML-KEM, ML-DSA, X25519 (ECDH on its Curve25519) and the SHA-2, SHA-3
 * and SHAKE hashes. Key generation runs with flags 0, so it does the
 * checks SymCrypt makes for FIPS by default (SYMCRYPT_FLAG_KEY_NO_FIPS
 * would skip them). */
#include "../bench.h"

#include <symcrypt.h>

static BYTE msg[BMSG], buf[BHASH], d[64];

static void kem(const char *nm, SYMCRYPT_MLKEM_PARAMS p) {
  PSYMCRYPT_MLKEMKEY k;
  BYTE ct[1568], ss[32], s2[32];
  SIZE_T cn = 0;
  if (!bwant(nm) || (k = SymCryptMlKemkeyAllocate(p)) == NULL)
    return;
  SymCryptMlKemSizeofCiphertextFromParams(p, &cn);
  BT(nm, "keygen", SymCryptMlKemkeyGenerate(k, 0) == SYMCRYPT_NO_ERROR);
  BT(nm, "encaps",
     SymCryptMlKemEncapsulate(k, ss, 32, ct, cn) == SYMCRYPT_NO_ERROR);
  BT(nm, "decaps",
     SymCryptMlKemDecapsulate(k, ct, cn, s2, 32) == SYMCRYPT_NO_ERROR);
  if (memcmp(ss, s2, 32) != 0)
    bfail(nm, "decaps gives the encapsulated secret");
  SymCryptMlKemkeyFree(k);
}

static void dsa(const char *nm, SYMCRYPT_MLDSA_PARAMS p) {
  PSYMCRYPT_MLDSAKEY k;
  static BYTE sg[4627];
  SIZE_T n = 0;
  if (!bwant(nm) || (k = SymCryptMlDsakeyAllocate(p)) == NULL)
    return;
  SymCryptMlDsaSizeofSignatureFromParams(p, &n);
  BT(nm, "keygen", SymCryptMlDsakeyGenerate(k, 0) == SYMCRYPT_NO_ERROR);
  BT(nm, "sign", SymCryptMlDsaSign(k, msg, BMSG, NULL, 0, 0, sg, n) ==
                     SYMCRYPT_NO_ERROR);
  BT(nm, "verify", SymCryptMlDsaVerify(k, msg, BMSG, NULL, 0, sg, n, 0) ==
                       SYMCRYPT_NO_ERROR);
  SymCryptMlDsakeyFree(k);
}

static int der(PSYMCRYPT_ECKEY a, PSYMCRYPT_ECKEY b) {
  BYTE s[32];
  return SymCryptEcDhSecretAgreement(a, b, SYMCRYPT_NUMBER_FORMAT_LSB_FIRST,
                                     0, s, 32) == SYMCRYPT_NO_ERROR;
}

int main(void) {
  static char ver[32];
  SYMCRYPT_MODULE_INIT();
  snprintf(ver, sizeof ver, "%d.%d.%d", SYMCRYPT_CODE_VERSION_API,
           SYMCRYPT_CODE_VERSION_MINOR, SYMCRYPT_CODE_VERSION_PATCH);
  binit("SymCrypt", ver);
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  kem("ML-KEM-512", SYMCRYPT_MLKEM_PARAMS_MLKEM512);
  kem("ML-KEM-768", SYMCRYPT_MLKEM_PARAMS_MLKEM768);
  kem("ML-KEM-1024", SYMCRYPT_MLKEM_PARAMS_MLKEM1024);
  dsa("ML-DSA-44", SYMCRYPT_MLDSA_PARAMS_MLDSA44);
  dsa("ML-DSA-65", SYMCRYPT_MLDSA_PARAMS_MLDSA65);
  dsa("ML-DSA-87", SYMCRYPT_MLDSA_PARAMS_MLDSA87);
  if (bwant("X25519")) {
    PSYMCRYPT_ECURVE c =
        SymCryptEcurveAllocate(SymCryptEcurveParamsCurve25519, 0);
    PSYMCRYPT_ECKEY a = SymCryptEckeyAllocate(c), b = SymCryptEckeyAllocate(c);
    SymCryptEckeySetRandom(SYMCRYPT_FLAG_ECKEY_ECDH, b);
    BT("X25519", "keygen",
       SymCryptEckeySetRandom(SYMCRYPT_FLAG_ECKEY_ECDH, a) ==
           SYMCRYPT_NO_ERROR);
    BT("X25519", "derive", der(a, b));
  }
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", (SymCryptSha256(buf, BHASH, d), 1));
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", (SymCryptSha512(buf, BHASH, d), 1));
  if (bwant("SHA3-256"))
    BT("SHA3-256", "hash", (SymCryptSha3_256(buf, BHASH, d), 1));
  if (bwant("SHAKE128"))
    BT("SHAKE128", "hash", (SymCryptShake128(buf, BHASH, d, 32), 1));
  if (bwant("SHAKE256"))
    BT("SHAKE256", "hash", (SymCryptShake256(buf, BHASH, d, 64), 1));
  return bfails != 0;
}
