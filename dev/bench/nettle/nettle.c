/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Nettle in the peer benchmark: Ed25519 and Ed448 (eddsa.h), X25519 and
 * X448 (curve25519_mul, curve448_mul) and the SHA-2, SHA-3 and SHAKE
 * hashes. Key generation is the public key from a random secret. */
#include "../bench.h"

#include <sys/random.h>

#include <nettle/curve25519.h>
#include <nettle/curve448.h>
#include <nettle/eddsa.h>
#include <nettle/sha2.h>
#include <nettle/sha3.h>
#include <nettle/version.h>

static uint8_t msg[BMSG], buf[BHASH], d[64];

static int s256(void) {
  struct sha256_ctx c;
  sha256_init(&c);
  sha256_update(&c, BHASH, buf);
  sha256_digest(&c, d);
  return 1;
}

static int s512(void) {
  struct sha512_ctx c;
  sha512_init(&c);
  sha512_update(&c, BHASH, buf);
  sha512_digest(&c, d);
  return 1;
}

static int s3(void) {
  struct sha3_ctx c;
  sha3_init(&c);
  sha3_256_update(&c, BHASH, buf);
  sha3_256_digest(&c, d);
  return 1;
}

static int k128(void) {
  struct sha3_ctx c;
  sha3_init(&c);
  sha3_128_update(&c, BHASH, buf);
  sha3_128_shake(&c, 32, d);
  return 1;
}

static int k256(void) {
  struct sha3_ctx c;
  sha3_init(&c);
  sha3_256_update(&c, BHASH, buf);
  sha3_256_shake(&c, 64, d);
  return 1;
}

int main(void) {
  static char ver[16];
  uint8_t a[57], b[57], pa[57], pb[57], s[57], sg[114];
  snprintf(ver, sizeof ver, "%d.%d", nettle_version_major(),
           nettle_version_minor());
  binit("Nettle", ver);
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  if (getrandom(a, sizeof a, 0) != sizeof a ||
      getrandom(b, sizeof b, 0) != sizeof b)
    return 2;
  if (bwant("Ed25519")) {
    BT("Ed25519", "keygen", (ed25519_sha512_public_key(pa, a), 1));
    BT("Ed25519", "sign", (ed25519_sha512_sign(pa, a, BMSG, msg, sg), 1));
    BT("Ed25519", "verify", ed25519_sha512_verify(pa, BMSG, msg, sg));
  }
  if (bwant("Ed448")) {
    BT("Ed448", "keygen", (ed448_shake256_public_key(pa, a), 1));
    BT("Ed448", "sign", (ed448_shake256_sign(pa, a, BMSG, msg, sg), 1));
    BT("Ed448", "verify", ed448_shake256_verify(pa, BMSG, msg, sg));
  }
  if (bwant("X25519")) {
    curve25519_mul_g(pb, b);
    BT("X25519", "keygen", (curve25519_mul_g(pa, a), 1));
    BT("X25519", "derive", (curve25519_mul(s, a, pb), 1));
  }
  if (bwant("X448")) {
    curve448_mul_g(pb, b);
    BT("X448", "keygen", (curve448_mul_g(pa, a), 1));
    BT("X448", "derive", (curve448_mul(s, a, pb), 1));
  }
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", s256());
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", s512());
  if (bwant("SHA3-256"))
    BT("SHA3-256", "hash", s3());
  if (bwant("SHAKE128"))
    BT("SHAKE128", "hash", k128());
  if (bwant("SHAKE256"))
    BT("SHAKE256", "hash", k256());
  return bfails != 0;
}
