/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis in the peer benchmark. "noqtis" is the public API with its
 * defaults: masked ML-KEM and HQC decapsulation, masked ML-DSA, Ed25519
 * and Ed448 signing, every signature checked before it is returned.
 * "noqtis-off" is the same code with the protections the library can
 * leave out reached through its internal functions (the static library
 * still links them; they are not API and no program should call them):
 * ML-KEM and HQC decapsulation unmasked (still constant time), ML-DSA
 * signing unmasked and without the check after signing. "noqtis-nomask"
 * is ML-DSA signing unmasked but checked, which splits the two costs.
 * X25519, X448 and Ed448 have no public function of their own (they are
 * parts of the hybrids): they are timed through the internal ones. */
#include "../bench.h"

#include <noqtis.h>

#ifndef NQREV
#define NQREV ""
#endif

/* the internal functions (src/mlkem/mlkem.h, src/hqc/hqc.h,
 * src/mldsa/mldsa.h and md.h, src/xdh/xdh.h, src/ed/ed.h) */
int nqmkdecp(int k, const uint8_t *dk, size_t dklen, const uint8_t *ct,
             size_t ctlen, uint8_t *ss, size_t sslen);
int nqhqdecp(nqkalg alg, const uint8_t *sk, size_t sklen,
             const uint8_t *ct, size_t ctlen, uint8_t *ss, size_t sslen);
const void *nqmdpar(int alg);
int nqmdspl(const void *p, const uint8_t *sk, const uint8_t mu[64],
            const uint8_t rnd[32], uint8_t *sig);
int nqmdsmu(int alg, const uint8_t *sk, size_t sklen, const uint8_t *mu,
            const uint8_t *rnd, size_t rndlen, int msk, uint8_t *sig,
            size_t siglen, size_t *outlen);
int nqx25519(uint8_t *out, const uint8_t *k, const uint8_t *u);
int nqx25519b(uint8_t *pk, const uint8_t *sk);
int nqx448(uint8_t *out, const uint8_t *k, const uint8_t *u);
int nqx448b(uint8_t *pk, const uint8_t *sk);
int nqe4kg(const uint8_t sk[57], uint8_t pk[57]);
int nqe4sign(const uint8_t sk[57], const uint8_t *msg, size_t n,
             const uint8_t *ctx, size_t cn, uint8_t sig[114]);
int nqe4vrfy(const uint8_t pk[57], const uint8_t *msg, size_t n,
             const uint8_t *ctx, size_t cn, const uint8_t sig[114]);

static const char *const sigs[] = {
  "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHAKE-128f",
  "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHA2-128f",
  "Ed25519", "ML-DSA-65+Ed25519", "SLH-DSA-SHAKE-128s+ML-DSA-65+Ed25519",
  "SLH-DSA-SHAKE-256s+ML-DSA-87+Ed448"};
static const char *const kems[] = {
  "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "HQC-128", "HQC-192",
  "HQC-256", "FrodoKEM-640-SHAKE", "FrodoKEM-976-SHAKE",
  "FrodoKEM-1344-SHAKE", "FrodoKEM-640-AES", "X-Wing",
  "X25519-FrodoKEM-640-SHAKE", "X25519+ML-KEM-768+FrodoKEM-976-SHAKE",
  "X448+ML-KEM-1024+FrodoKEM-1344-SHAKE"};
static const struct {
  const char *n;
  nqhalg h;
  size_t out;
} hs[] = {{"SHA-256", NQS256, 32}, {"SHA-512", NQS512, 64},
          {"SHA3-256", NQS3256, 32}, {"SHAKE128", NQSHK128, 32},
          {"SHAKE256", NQSHK256, 64}};

static uint8_t msg[BMSG], buf[BHASH], mu[64], rnd[32];

static void sig1(const char *nm, int off) {
  nqsalg a;
  nqssz z;
  uint8_t *pk, *sk, *sg;
  size_t sl = 0;
  int md;
  if (nqsfind(nm, &a) != NQOK || nqssize(a, &z) != NQOK)
    return;
  md = a == NQMLDSA44 || a == NQMLDSA65 || a == NQMLDSA87;
  if (off && !md)
    return;
  pk = malloc(z.pk);
  sk = malloc(z.sk);
  sg = malloc(z.sig);
  if (pk == NULL || sk == NULL || sg == NULL)
    exit(2);
  if (!off) {
    BT(nm, "keygen", nqskg(a, pk, z.pk, sk, z.sk) == NQOK);
    BT(nm, "sign", nqsign(a, sk, z.sk, msg, BMSG, NULL, 0, 0, sg, z.sig,
                          &sl) == NQOK);
    BT(nm, "verify", nqvrfy(a, pk, z.pk, msg, BMSG, NULL, 0, 0, sg, sl) ==
                         NQOK);
  } else {
    /* mu is part of signing: computed on every call, as nqsign does */
    nqskg(a, pk, z.pk, sk, z.sk);
    blib = "noqtis-off";
    BT(nm, "sign",
       nqsmu(a, pk, z.pk, msg, BMSG, NULL, 0, 0, mu, 64) == NQOK &&
           nqrand(rnd, 32) == NQOK &&
           nqmdspl(nqmdpar((int)a), sk, mu, rnd, sg) == NQOK);
    blib = "noqtis-nomask";
    BT(nm, "sign",
       nqsmu(a, pk, z.pk, msg, BMSG, NULL, 0, 0, mu, 64) == NQOK &&
           nqmdsmu((int)a, sk, z.sk, mu, NULL, 0, 0, sg, z.sig, &sl) ==
               NQOK);
    blib = "noqtis";
    if (nqvrfy(a, pk, z.pk, msg, BMSG, NULL, 0, 0, sg, sl) != NQOK)
      bfail(nm, "unmasked signature verifies");
  }
  nqwipe(sk, z.sk);
  free(pk);
  free(sk);
  free(sg);
}

static void kem1(const char *nm, int off) {
  nqkalg a;
  nqksz z;
  uint8_t *pk, *sk, *ct, ss[64], s2[64];
  int k;
  if (nqkfind(nm, &a) != NQOK || nqksize(a, &z) != NQOK)
    return;
  k = a == NQMLKEM512 ? 2 : a == NQMLKEM768 ? 3 : a == NQMLKEM1024 ? 4 : 0;
  if (off && k == 0 && a != NQHQC128 && a != NQHQC192 && a != NQHQC256)
    return;
  pk = malloc(z.pk);
  sk = malloc(z.sk);
  ct = malloc(z.ct);
  if (pk == NULL || sk == NULL || ct == NULL)
    exit(2);
  if (!off) {
    BT(nm, "keygen", nqkkg(a, pk, z.pk, sk, z.sk) == NQOK);
    BT(nm, "encaps", nqenc(a, pk, z.pk, ct, z.ct, ss, z.ss) == NQOK);
    BT(nm, "decaps", nqdec(a, sk, z.sk, ct, z.ct, s2, z.ss) == NQOK);
  } else {
    nqkkg(a, pk, z.pk, sk, z.sk);
    nqenc(a, pk, z.pk, ct, z.ct, ss, z.ss);
    blib = "noqtis-off";
    if (k != 0)
      BT(nm, "decaps", nqmkdecp(k, sk, z.sk, ct, z.ct, s2, z.ss) == NQOK);
    else
      BT(nm, "decaps", nqhqdecp(a, sk, z.sk, ct, z.ct, s2, z.ss) == NQOK);
    blib = "noqtis";
  }
  if (memcmp(ss, s2, z.ss) != 0)
    bfail(nm, "decaps gives the encapsulated secret");
  nqwipe(sk, z.sk);
  free(pk);
  free(sk);
  free(ct);
}

static void curves(void) {
  uint8_t a[57], b[57], pa[57], pb[57], s[57], sg[114];
  nqrand(a, sizeof a);
  nqrand(b, sizeof b);
  if (bwant("X25519")) {
    nqx25519b(pb, b);
    BT("X25519", "keygen", nqx25519b(pa, a) == NQOK);
    BT("X25519", "derive", nqx25519(s, a, pb) == NQOK);
  }
  if (bwant("X448")) {
    nqx448b(pb, b);
    BT("X448", "keygen", nqx448b(pa, a) == NQOK);
    BT("X448", "derive", nqx448(s, a, pb) == NQOK);
  }
  if (bwant("Ed448")) {
    BT("Ed448", "keygen", nqe4kg(a, pa) == NQOK);
    BT("Ed448", "sign", nqe4sign(a, msg, BMSG, NULL, 0, sg) == NQOK);
    BT("Ed448", "verify", nqe4vrfy(pa, msg, BMSG, NULL, 0, sg) == NQOK);
  }
}

int main(void) {
  static char ver[64];
  size_t i;
  int off;
  snprintf(ver, sizeof ver, "%s%s%s", nqver(), *NQREV ? "-" : "", NQREV);
  binit("noqtis", ver);
  memset(msg, 0x5a, sizeof msg);
  memset(buf, 0xa5, sizeof buf);
  for (off = 0; off < 2; off++) {
    for (i = 0; i < sizeof sigs / sizeof *sigs; i++)
      if (bwant(sigs[i]))
        sig1(sigs[i], off);
    for (i = 0; i < sizeof kems / sizeof *kems; i++)
      if (bwant(kems[i]))
        kem1(kems[i], off);
    if (!off)
      curves();
  }
  for (i = 0; i < sizeof hs / sizeof *hs; i++) {
    uint8_t d[64];
    if (bwant(hs[i].n))
      BT(hs[i].n, "hash", nqhash(hs[i].h, buf, BHASH, d, hs[i].out) == NQOK);
  }
  return bfails != 0;
}
