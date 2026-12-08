// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
// Crypto++ in the peer benchmark: Ed25519 (ed25519Signer and
// ed25519Verifier), X25519 and the SHA-2, SHA-3 and SHAKE hashes. It
// has none of the post-quantum algorithms.
#include "../bench.h"

#include <cryptopp/config_ver.h>
#include <cryptopp/osrng.h>
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>
#include <cryptopp/shake.h>
#include <cryptopp/xed25519.h>

#include <string>

using namespace CryptoPP;

static AutoSeededRandomPool rng;
static byte msg[BMSG], buf[BHASH], d[64];

template <class H> static bool hs(H &h, size_t out) {
  h.Update(buf, BHASH);
  h.TruncatedFinal(d, out);
  return true;
}

int main() {
  static std::string v = std::to_string(CRYPTOPP_MAJOR) + "." +
                         std::to_string(CRYPTOPP_MINOR) + "." +
                         std::to_string(CRYPTOPP_REVISION);
  binit("Crypto++", v.c_str());
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  if (bwant("Ed25519")) {
    BT("Ed25519", "keygen", (ed25519Signer(rng), true));
    ed25519Signer s(rng);
    ed25519Verifier v(s);
    byte g[64];
    BT("Ed25519", "sign", s.SignMessage(rng, msg, BMSG, g) == 64);
    BT("Ed25519", "verify", v.VerifyMessage(msg, BMSG, g, 64));
  }
  if (bwant("X25519")) {
    x25519 a(rng), b(rng);
    byte pa[32], pb[32], sa[32], sb[32], s[32];
    b.GenerateKeyPair(rng, sb, pb);
    BT("X25519", "keygen", (a.GenerateKeyPair(rng, sa, pa), true));
    BT("X25519", "derive", a.Agree(s, sa, pb));
  }
  if (bwant("SHA-256")) {
    SHA256 h;
    BT("SHA-256", "hash", hs(h, 32));
  }
  if (bwant("SHA-512")) {
    SHA512 h;
    BT("SHA-512", "hash", hs(h, 64));
  }
  if (bwant("SHA3-256")) {
    SHA3_256 h;
    BT("SHA3-256", "hash", hs(h, 32));
  }
  if (bwant("SHAKE128")) {
    SHAKE128 h(32);
    BT("SHAKE128", "hash", hs(h, 32));
  }
  if (bwant("SHAKE256")) {
    SHAKE256 h(64);
    BT("SHAKE256", "hash", hs(h, 64));
  }
  return bfails != 0;
}
