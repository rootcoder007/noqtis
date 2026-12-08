/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* X448 tests: the RFC 7748 vectors of sections 5.2 (1 and 1,000
 * iterations; 1,000,000 with NQSLOW=1) and 6.2, every Wycheproof X448
 * test (an all-zero shared secret must give NQEVRFY; the twelve invalid
 * ones are public keys of the wrong length, which the fixed-size API
 * cannot take), output aliasing and the API's errors. */
#include "xdh/xdh.h"
#include "nqt.h"
#include "tvec.h"

static void rfc(void) {
  static const struct {
    const char *k, *u, *o;
  } v[2] = {
      {"3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121"
       "700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
       "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9"
       "814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
       "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f"
       "e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f"},
      {"203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5"
       "38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f",
       "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b"
       "165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db",
       "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7"
       "ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d"}};
  uint8_t k[56], u[56], o[56], e[56], a[56], b[56], pa[56], pb[56];
  const char *slow = getenv("NQSLOW");
  long i, n;
  for (i = 0; i < 2; i++) {
    tvlit(v[i].k, k, 56);
    tvlit(v[i].u, u, 56);
    tvlit(v[i].o, e, 56);
    NQTEQI(nqx448(o, k, u), NQOK);
    NQTEQM(o, e, 56);
    memcpy(o, k, 56);
    NQTEQI(nqx448(o, o, u), NQOK);
    NQTEQM(o, e, 56);
    memcpy(o, u, 56);
    NQTEQI(nqx448(o, k, o), NQOK);
    NQTEQM(o, e, 56);
  }
  memset(k, 0, 56);
  k[0] = 5;
  memcpy(u, k, 56);
  n = slow != NULL && strcmp(slow, "1") == 0 ? 1000000 : 1000;
  for (i = 1; i <= n; i++) {
    NQTEQI(nqx448(o, k, u), NQOK);
    memcpy(u, k, 56);
    memcpy(k, o, 56);
    if (i == 1) {
      tvlit("3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a"
            "4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113",
            e, 56);
      NQTEQM(k, e, 56);
    } else if (i == 1000) {
      tvlit("aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4"
            "af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38",
            e, 56);
      NQTEQM(k, e, 56);
    } else if (i == 1000000) {
      tvlit("077f453681caca3693198420bbe515cae0002472519b3e67661a7e89"
            "cab94695c8f4bcd66e61b9b9c946da8d524de3d69bd9d9d66b997e37",
            e, 56);
      NQTEQM(k, e, 56);
    }
  }
  /* 6.2: Diffie-Hellman */
  tvlit("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d"
        "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
        a, 56);
  tvlit("1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d"
        "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
        b, 56);
  NQTEQI(nqx448b(pa, a), NQOK);
  tvlit("9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c"
        "22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0",
        e, 56);
  NQTEQM(pa, e, 56);
  NQTEQI(nqx448b(pb, b), NQOK);
  tvlit("3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430"
        "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609",
        e, 56);
  NQTEQM(pb, e, 56);
  tvlit("07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b"
        "b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d",
        e, 56);
  NQTEQI(nqx448(o, a, pb), NQOK);
  NQTEQM(o, e, 56);
  NQTEQI(nqx448(o, b, pa), NQOK);
  NQTEQM(o, e, 56);
  /* points of small order (0 and 1) give all zeros and NQEVRFY */
  memset(u, 0, 56);
  NQTEQI(nqx448(o, a, u), NQEVRFY);
  u[0] = 1;
  NQTEQI(nqx448(o, a, u), NQEVRFY);
  NQTEQI(nqx448(NULL, a, u), NQEARG);
  NQTEQI(nqx448(o, NULL, u), NQEARG);
  NQTEQI(nqx448(o, a, NULL), NQEARG);
  NQTEQI(nqx448b(NULL, a), NQEARG);
}

static long wfile(void) {
  nqjs *v = tvjs("vectors/wycheproof/x448_test.json");
  const nqjs *gs;
  size_t gi, ti;
  long run = 0, bad = 0;
  NQTCHK(v != NULL);
  if (v == NULL) return 0;
  gs = nqjget(v, "testGroups");
  for (gi = 0; gs != NULL && gi < gs->n; gi++) {
    const nqjs *ts = nqjget(nqjat(gs, gi), "tests");
    for (ti = 0; ts != NULL && ti < ts->n; ti++) {
      const nqjs *t = nqjat(ts, ti);
      const char *res = nqjstr(nqjget(t, "result"));
      size_t pl, kl, sl, i;
      uint8_t *pu = tvhex(nqjget(t, "public"), &pl),
              *pr = tvhex(nqjget(t, "private"), &kl),
              *sh = tvhex(nqjget(t, "shared"), &sl), o[56], z = 0;
      int rc;
      NQTCHK(pu != NULL && pr != NULL && sh != NULL && res != NULL);
      if (pu == NULL || pr == NULL || sh == NULL || res == NULL ||
          kl != 56) {
        NQTCHK(0);
        goto next;
      }
      if (strcmp(res, "invalid") == 0) {
        /* only keys of another length are invalid */
        NQTCHK(pl != 56);
        bad++;
        goto next;
      }
      NQTCHK(pl == 56 && sl == 56);
      if (pl != 56 || sl != 56) goto next;
      run++;
      rc = nqx448(o, pr, pu);
      for (i = 0; i < 56; i++) z |= sh[i];
      NQTEQI(rc, z == 0 ? NQEVRFY : NQOK);
      NQTEQM(o, sh, 56);
    next:
      free(pu);
      free(pr);
      free(sh);
    }
  }
  nqjfree(v);
  NQTEQI(bad, 12);
  return run;
}

/* the public key through the fixed-base comb equals the ladder from
 * the base point, for many scalars */
static void tbase(void) {
  uint8_t k[56], u[56], p1[56], p2[56];
  uint32_t x = 1;
  int i, j;
  memset(u, 0, sizeof u);
  u[0] = 5;
  for (i = 0; i < 256; i++) {
    for (j = 0; j < 56; j++) {
      x = x * 1103515245u + 12345u;
      k[j] = (uint8_t)(x >> 24);
    }
    NQTEQI(nqx448b(p1, k), NQOK);
    NQTEQI(nqx448(p2, k, u), NQOK);
    NQTEQM(p1, p2, 56);
  }
}

int main(void) {
  long n;
  rfc();
  tbase();
  n = wfile();
  printf("wycheproof X448: %ld tests\n", n);
  NQTEQI(n, 498);
  return nqtdone("tx448");
}
