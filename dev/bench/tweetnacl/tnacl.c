/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* TweetNaCl in the peer benchmark: Ed25519 (crypto_sign, which signs
 * into a combined message), X25519 and SHA-512. TweetNaCl is written to
 * be audited, not to be fast; it is here because it implements three of
 * the algorithms. */
#include "../bench.h"

#include <sys/random.h>

#include <tweetnacl.h>

void randombytes(unsigned char *p, unsigned long long n);
void randombytes(unsigned char *p, unsigned long long n) {
  while (n > 0) {
    ssize_t r = getrandom(p, n > 256 ? 256 : (size_t)n, 0);
    if (r <= 0)
      abort();
    p += r;
    n -= (unsigned long long)r;
  }
}

static unsigned char msg[BMSG], buf[BHASH];

int main(void) {
  unsigned char pk[32], sk[64], sm[64 + BMSG], m2[64 + BMSG];
  unsigned char a[32], b[32], pb[32], s[32], d[64];
  unsigned long long n;
  binit("TweetNaCl", TNVER);
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  if (bwant("Ed25519")) {
    BT("Ed25519", "keygen", crypto_sign_keypair(pk, sk) == 0);
    BT("Ed25519", "sign", crypto_sign(sm, &n, msg, BMSG, sk) == 0);
    BT("Ed25519", "verify", crypto_sign_open(m2, &n, sm, 64 + BMSG, pk) == 0);
  }
  if (bwant("X25519")) {
    randombytes(a, 32);
    randombytes(b, 32);
    crypto_scalarmult_base(pb, b);
    BT("X25519", "keygen", crypto_scalarmult_base(s, a) == 0);
    BT("X25519", "derive", crypto_scalarmult(s, a, pb) == 0);
  }
  if (bwant("SHA-512"))
    BT("SHA-512", "hash", crypto_hash(d, buf, BHASH) == 0);
  return bfails != 0;
}
