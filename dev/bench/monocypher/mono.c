/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Monocypher in the peer benchmark: Ed25519 (its optional
 * monocypher-ed25519, the RFC 8032 one; crypto_eddsa itself is over
 * BLAKE2b), X25519 and SHA-512. */
#include "../bench.h"

#include <sys/random.h>

#include <monocypher-ed25519.h>
#include <monocypher.h>

static uint8_t msg[BMSG], buf[BHASH];

static int kp(uint8_t sk[64], uint8_t pk[32]) {
  uint8_t seed[32];
  if (getrandom(seed, 32, 0) != 32)
    return 0;
  crypto_ed25519_key_pair(sk, pk, seed); /* wipes the seed */
  return 1;
}

int main(void) {
  uint8_t sk[64], pk[32], sg[64], a[32], b[32], pb[32], s[32], d[64];
  binit("Monocypher", MONOVER);
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  if (bwant("Ed25519")) {
    BT("Ed25519", "keygen", kp(sk, pk));
    BT("Ed25519", "sign", (crypto_ed25519_sign(sg, sk, msg, BMSG), 1));
    BT("Ed25519", "verify", crypto_ed25519_check(sg, pk, msg, BMSG) == 0);
  }
  if (bwant("X25519")) {
    if (getrandom(a, 32, 0) != 32 || getrandom(b, 32, 0) != 32)
      return 2;
    crypto_x25519_public_key(pb, b);
    BT("X25519", "keygen", (crypto_x25519_public_key(s, a), 1));
    BT("X25519", "derive", (crypto_x25519(s, a, pb), 1));
  }
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", (crypto_sha512(d, buf, BHASH), 1));
  return bfails != 0;
}
