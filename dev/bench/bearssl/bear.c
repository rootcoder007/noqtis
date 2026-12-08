/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* BearSSL in the peer benchmark: X25519 (br_ec_get_default's Curve25519,
 * the constant-time code BearSSL picks for this machine) and SHA-256 and
 * SHA-512. It has no Ed25519 and none of the post-quantum algorithms. */
#include "../bench.h"

#include <sys/random.h>

#include <bearssl.h>

static unsigned char buf[BHASH], d[64];

static int s256(void) {
  br_sha256_context c;
  br_sha256_init(&c);
  br_sha256_update(&c, buf, BHASH);
  br_sha256_out(&c, d);
  return 1;
}

static int s512(void) {
  br_sha512_context c;
  br_sha512_init(&c);
  br_sha512_update(&c, buf, BHASH);
  br_sha512_out(&c, d);
  return 1;
}

static int der(const br_ec_impl *e, const unsigned char *pb,
               const unsigned char *a) {
  unsigned char g[32];
  memcpy(g, pb, 32);
  return e->mul(g, 32, a, 32, BR_EC_curve25519) == 1;
}

int main(void) {
  const br_ec_impl *e = br_ec_get_default();
  unsigned char a[32], b[32], kb[BR_EC_KBUF_PUB_MAX_SIZE];
  br_ec_private_key ka = {BR_EC_curve25519, a, 32};
  br_ec_private_key kbk = {BR_EC_curve25519, b, 32};
  br_ec_public_key pa, pb;
  binit("BearSSL", BEARVER);
  memset(buf, 0xa5, sizeof buf);
  if (getrandom(a, 32, 0) != 32 || getrandom(b, 32, 0) != 32)
    return 2;
  if (bwant("X25519")) {
    unsigned char kp[BR_EC_KBUF_PUB_MAX_SIZE];
    br_ec_compute_pub(e, &pb, kb, &kbk);
    BT("X25519", "keygen", br_ec_compute_pub(e, &pa, kp, &ka) == 32);
    BT("X25519", "derive", der(e, pb.q, a));
  }
  if (bwant("SHA-256"))
    BT("SHA-256", "hash", s256());
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", s512());
  return bfails != 0;
}
