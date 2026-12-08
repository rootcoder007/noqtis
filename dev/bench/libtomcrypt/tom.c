/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* LibTomCrypt in the peer benchmark: the SHA-2, SHA-3 and SHAKE hashes
 * of its 1.18 release (Ed25519 and X25519 are only on its development
 * branch, not in a release). */
#include "../bench.h"

#include <tomcrypt.h>

static unsigned char buf[BHASH], d[64];

static int h2(int (*i)(hash_state *),
              int (*p)(hash_state *, const unsigned char *, unsigned long),
              int (*f)(hash_state *, unsigned char *)) {
  hash_state s;
  return i(&s) == CRYPT_OK && p(&s, buf, BHASH) == CRYPT_OK &&
         f(&s, d) == CRYPT_OK;
}

static int shk(int bits, unsigned long out) {
  hash_state s;
  return sha3_shake_init(&s, bits) == CRYPT_OK &&
         sha3_process(&s, buf, BHASH) == CRYPT_OK &&
         sha3_shake_done(&s, d, out) == CRYPT_OK;
}

int main(void) {
  binit("LibTomCrypt", SCRYPT);
  memset(buf, 0xa5, sizeof buf);
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", h2(sha256_init, sha256_process, sha256_done));
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", h2(sha512_init, sha512_process, sha512_done));
  if (bwant("SHA3-256"))
    BT("SHA3-256", "hash", h2(sha3_256_init, sha3_process, sha3_done));
  if (bwant("SHAKE128"))
    BT("SHAKE128", "hash", shk(128, 32));
  if (bwant("SHAKE256"))
    BT("SHAKE256", "hash", shk(256, 64));
  return bfails != 0;
}
