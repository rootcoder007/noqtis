// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
// Botan 3 in the peer benchmark, through its public-key interfaces
// (PK_Signer, PK_Verifier, PK_KEM_Encryptor/Decryptor,
// PK_Key_Agreement) and HashFunction, every algorithm by name.
#include "../bench.h"

#include <botan/auto_rng.h>
#include <botan/hash.h>
#include <botan/pk_algs.h>
#include <botan/pubkey.h>
#include <botan/version.h>

#include <memory>
#include <string>
#include <vector>

static Botan::AutoSeeded_RNG rng;
static std::vector<uint8_t> msg(BMSG, 0x5a), buf(BHASH, 0xa5);

static std::unique_ptr<Botan::Private_Key> kg(const char *a, const char *p) {
  return Botan::create_private_key(a, rng, p);
}

static void sig(const char *nm, const char *a, const char *p,
                const char *pad) {
  if (!bwant(nm))
    return;
  std::unique_ptr<Botan::Private_Key> k;
  try {
    k = kg(a, p);
  } catch (...) {
    return;
  }
  if (!k)
    return;
  BT(nm, "keygen", kg(a, p) != nullptr);
  Botan::PK_Signer s(*k, rng, pad);
  Botan::PK_Verifier v(*k, pad);
  std::vector<uint8_t> g = s.sign_message(msg, rng);
  BT(nm, "sign", !(g = s.sign_message(msg, rng)).empty());
  BT(nm, "verify", v.verify_message(msg, g));
}

static void kem(const char *nm, const char *a, const char *p) {
  if (!bwant(nm))
    return;
  std::unique_ptr<Botan::Private_Key> k;
  try {
    k = kg(a, p);
  } catch (...) {
    return;
  }
  if (!k)
    return;
  BT(nm, "keygen", kg(a, p) != nullptr);
  Botan::PK_KEM_Encryptor e(*k, "Raw");
  Botan::PK_KEM_Decryptor d(*k, rng, "Raw");
  Botan::KEM_Encapsulation c = e.encrypt(rng);
  BT(nm, "encaps", e.encrypt(rng).encapsulated_shared_key().size() > 0);
  Botan::secure_vector<uint8_t> s2;
  BT(nm, "decaps",
     (s2 = d.decrypt(c.encapsulated_shared_key())).size() > 0);
  if (s2 != c.shared_key())
    bfail(nm, "decaps gives the encapsulated secret");
}

static void dh(const char *nm, const char *a) {
  if (!bwant(nm))
    return;
  BT(nm, "keygen", kg(a, "") != nullptr);
  auto x = kg(a, ""), y = kg(a, "");
  auto *ka = dynamic_cast<Botan::PK_Key_Agreement_Key *>(y.get());
  std::vector<uint8_t> pv = ka->public_value();
  Botan::PK_Key_Agreement g(*x, rng, "Raw");
  BT(nm, "derive", g.derive_key(0, pv).length() > 0);
}

static void hash(const char *nm, const char *a) {
  if (!bwant(nm))
    return;
  auto h = Botan::HashFunction::create(a);
  if (!h)
    return;
  BT(nm, "hash", h->process(buf).size() > 0);
}

int main() {
  static std::string v = std::to_string(Botan::version_major()) + "." +
                         std::to_string(Botan::version_minor()) + "." +
                         std::to_string(Botan::version_patch());
  binit("Botan", v.c_str());
  kem("ML-KEM-512", "ML-KEM", "ML-KEM-512");
  kem("ML-KEM-768", "ML-KEM", "ML-KEM-768");
  kem("ML-KEM-1024", "ML-KEM", "ML-KEM-1024");
  kem("FrodoKEM-640-SHAKE", "FrodoKEM", "FrodoKEM-640-SHAKE");
  kem("FrodoKEM-976-SHAKE", "FrodoKEM", "FrodoKEM-976-SHAKE");
  kem("FrodoKEM-1344-SHAKE", "FrodoKEM", "FrodoKEM-1344-SHAKE");
  kem("FrodoKEM-640-AES", "FrodoKEM", "FrodoKEM-640-AES");
  sig("ML-DSA-44", "ML-DSA", "ML-DSA-4x4", "");
  sig("ML-DSA-65", "ML-DSA", "ML-DSA-6x5", "");
  sig("ML-DSA-87", "ML-DSA", "ML-DSA-8x7", "");
  sig("SLH-DSA-SHAKE-128f", "SLH-DSA", "SLH-DSA-SHAKE-128f", "");
  sig("SLH-DSA-SHAKE-128s", "SLH-DSA", "SLH-DSA-SHAKE-128s", "");
  sig("SLH-DSA-SHAKE-256s", "SLH-DSA", "SLH-DSA-SHAKE-256s", "");
  sig("SLH-DSA-SHA2-128f", "SLH-DSA", "SLH-DSA-SHA2-128f", "");
  sig("SLH-DSA-SHA2-128s", "SLH-DSA", "SLH-DSA-SHA2-128s", "");
  sig("Ed25519", "Ed25519", "", "Pure");
  sig("Ed448", "Ed448", "", "Pure");
  dh("X25519", "X25519");
  dh("X448", "X448");
  hash("SHA-256", "SHA-256");
  hash("SHA-512", "SHA-512");
  hash("SHA3-256", "SHA-3(256)");
  hash("SHAKE128", "SHAKE-128(256)");
  hash("SHAKE256", "SHAKE-256(512)");
  return bfails != 0;
}
