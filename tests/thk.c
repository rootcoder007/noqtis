/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Hybrid KEM tests: the three X-Wing vectors of
 * draft-connolly-cfrg-xwing-kem-11 Appendix C (vectors/xwing), and for
 * the X25519 / X448 + FrodoKEM hybrids, which have no published vectors,
 * the construction rebuilt here from its parts (SHAKE256, nqkkgd,
 * nqencd, nqdec, X25519, X448) as hk.c documents it; round trips,
 * changed ciphertexts, a peer point of small order, and the API's
 * errors. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "core/json.h"
#include "hash/h.h"
#include "xdh/xdh.h"
#include "nqt.h"

static uint8_t pk[32000], sk[128], ct[32000], ct2[32000];
static uint8_t pq[32000], dq[48000];

/* vectors/xwing/xwing-draft11.txt: "sk pk eseed ct ss" in hex per line */
static void txwing(void) {
  char *buf = NULL, *line, *next;
  size_t len = 0;
  int n = 0;
  if (nqreadf("vectors/xwing/xwing-draft11.txt", 1u << 20, &buf, &len) !=
      NQOK) {
    fprintf(stderr, "vectors/xwing/xwing-draft11.txt is missing\n");
    NQTCHK(0);
    return;
  }
  for (line = buf; line != NULL && *line != '\0'; line = next) {
    char *f[5], *s;
    uint8_t ws[32], wp[1216], we[64], wc[1120], wss[32], ss[32];
    size_t k[5];
    int i;
    next = strchr(line, '\n');
    if (next != NULL) *next++ = '\0';
    if (line[0] == '#' || line[0] == '\0') continue;
    for (i = 0, s = line; i < 5; i++) {
      f[i] = s;
      s = strchr(s, ' ');
      if (s != NULL) *s++ = '\0';
      else s = line + strlen(line);
    }
    NQTEQI(nqunhex(f[0], strlen(f[0]), ws, 32, &k[0]), NQOK);
    NQTEQI(nqunhex(f[1], strlen(f[1]), wp, 1216, &k[1]), NQOK);
    NQTEQI(nqunhex(f[2], strlen(f[2]), we, 64, &k[2]), NQOK);
    NQTEQI(nqunhex(f[3], strlen(f[3]), wc, 1120, &k[3]), NQOK);
    NQTEQI(nqunhex(f[4], strlen(f[4]), wss, 32, &k[4]), NQOK);
    NQTCHK(k[0] == 32 && k[1] == 1216 && k[2] == 64 && k[3] == 1120 &&
           k[4] == 32);
    NQTEQI(nqkkgd(NQXWING, ws, 32, pk, 1216, sk, 32), NQOK);
    NQTEQM(pk, wp, 1216);
    NQTEQM(sk, ws, 32);
    NQTEQI(nqencd(NQXWING, pk, 1216, we, 64, ct, 1120, ss, 32), NQOK);
    NQTEQM(ct, wc, 1120);
    NQTEQM(ss, wss, 32);
    NQTEQI(nqdec(NQXWING, sk, 32, wc, 1120, ss, 32), NQOK);
    NQTEQM(ss, wss, 32);
    n++;
  }
  nqfree(buf, len + 1);
  printf("X-Wing vectors: %d\n", n);
  NQTEQI(n, 3);
}

/* the UG construction from its parts */
static void tug(nqkalg alg, nqkalg fr, size_t nx, size_t nseed, size_t ks,
                size_t es, size_t nss, const char *label) {
  uint8_t seed[112], full[112 + 56], eseed[96 + 56], x[56], xp[56], ssx[56];
  uint8_t ssq[32], want[32], ss[32];
  nqksz q, z;
  nqkctx k;
  size_t i;
  int rc;
  for (i = 0; i < sizeof seed; i++) seed[i] = (uint8_t)(3 * i + 1);
  for (i = 0; i < sizeof eseed; i++) eseed[i] = (uint8_t)(5 * i + 2);
  NQTEQI(nqksize(fr, &q), NQOK);
  NQTEQI(nqksize(alg, &z), NQOK);
  NQTEQI((long)z.sk, (long)nseed);
  NQTEQI((long)z.pk, (long)(q.pk + nx));
  NQTEQI((long)z.ct, (long)(q.ct + nx));
  NQTEQI((long)z.ss, (long)nss);
  /* key generation */
  nqshk(256, seed, nseed, full, ks + nx);
  NQTEQI(nqkkgd(fr, full, ks, pq, q.pk, dq, q.sk), NQOK);
  memcpy(x, full + ks, nx);
  NQTEQI(nx == 32 ? nqx25519b(xp, x) : nqx448b(xp, x), NQOK);
  NQTEQI(nqkkgd(alg, seed, nseed, pk, z.pk, sk, z.sk), NQOK);
  NQTEQM(pk, pq, q.pk);
  NQTEQM(pk + q.pk, xp, nx);
  NQTEQM(sk, seed, nseed);
  /* encapsulation */
  NQTEQI(nqencd(fr, pq, q.pk, eseed, es, ct2, q.ct, ssq, sizeof ssq), NQOK);
  NQTEQI(nx == 32 ? nqx25519b(ct2 + q.ct, eseed + es)
                  : nqx448b(ct2 + q.ct, eseed + es),
         NQOK);
  rc = nx == 32 ? nqx25519(ssx, eseed + es, xp) : nqx448(ssx, eseed + es, xp);
  NQTEQI(rc, NQOK);
  nqshkini(&k, 256);
  nqkabs(&k, ssq, q.ss);
  nqkabs(&k, ssx, nx);
  nqkabs(&k, ct2, q.ct + nx);
  nqkabs(&k, pk, q.pk + nx);
  nqkabs(&k, (const uint8_t *)label, strlen(label));
  nqksqz(&k, want, nss);
  NQTEQI(nqencd(alg, pk, z.pk, eseed, es + nx, ct, z.ct, ss, z.ss), NQOK);
  NQTEQM(ct, ct2, z.ct);
  NQTEQM(ss, want, nss);
  NQTEQI(nqdec(alg, sk, z.sk, ct, z.ct, ss, z.ss), NQOK);
  NQTEQM(ss, want, nss);
}

static void tround(void) {
  int a;
  for (a = NQXWING; a <= NQXFR1344; a++) {
    const nqkalg alg = (nqkalg)a;
    uint8_t ss[32], s2[32], s3[32];
    nqksz z;
    size_t at[3];
    int i;
    NQTEQI(nqksize(alg, &z), NQOK);
    at[0] = 3;
    at[1] = z.ct - z.ct / 3;
    at[2] = z.ct - 1; /* the X25519 or X448 point */
    NQTEQI(nqkkg(alg, pk, z.pk, sk, z.sk), NQOK);
    NQTEQI(nqenc(alg, pk, z.pk, ct, z.ct, ss, z.ss), NQOK);
    NQTEQI(nqdec(alg, sk, z.sk, ct, z.ct, s2, z.ss), NQOK);
    NQTEQM(s2, ss, z.ss);
    for (i = 0; i < 3; i++) {
      memcpy(ct2, ct, z.ct);
      ct2[at[i]] ^= 0x04;
      NQTEQI(nqdec(alg, sk, z.sk, ct2, z.ct, s2, z.ss), NQOK);
      NQTCHK(memcmp(s2, ss, z.ss) != 0);
      /* and deterministic */
      NQTEQI(nqdec(alg, sk, z.sk, ct2, z.ct, s3, z.ss), NQOK);
      NQTEQM(s3, s2, z.ss);
    }
    /* the point 0 (small order) decapsulates, to a value of its own */
    memcpy(ct2, ct, z.ct);
    memset(ct2 + z.ct - (alg == NQXWING || alg == NQXFR640 ? 32 : 56), 0,
           alg == NQXWING || alg == NQXFR640 ? 32 : 56);
    NQTEQI(nqdec(alg, sk, z.sk, ct2, z.ct, s2, z.ss), NQOK);
    NQTCHK(memcmp(s2, ss, z.ss) != 0);
    /* errors */
    NQTEQI(nqdec(alg, sk, z.sk - 1, ct, z.ct, s2, z.ss), NQEDEC);
    NQTEQI(nqdec(alg, sk, z.sk, ct, z.ct - 1, s2, z.ss), NQEDEC);
    NQTEQI(nqdec(alg, sk, z.sk, ct, z.ct, s2, z.ss - 1), NQEBUF);
    NQTEQI(nqenc(alg, pk, z.pk - 1, ct, z.ct, ss, z.ss), NQEDEC);
    NQTEQI(nqenc(alg, pk, z.pk, ct, z.ct - 1, ss, z.ss), NQEBUF);
    NQTEQI(nqkkgd(alg, sk, z.sk + 1, pk, z.pk, ct2, z.sk), NQEARG);
  }
}

static void tnames(void) {
  static const char *const n[4] = {"X-Wing", "X25519-FrodoKEM-640-SHAKE",
                                   "X448-FrodoKEM-976-SHAKE",
                                   "X448-FrodoKEM-1344-SHAKE"};
  int i;
  for (i = 0; i < 4; i++) {
    nqkalg a;
    NQTEQI(nqkfind(n[i], &a), NQOK);
    NQTEQI(a, NQXWING + i);
    NQTCHK(strcmp(nqkname(a), n[i]) == 0);
  }
}

int main(void) {
  tnames();
  txwing();
  tug(NQXFR640, NQFR640S, 32, 64, 64, 48, 16,
      "noqtis-UG-X25519-FrodoKEM-640-SHAKE");
  tug(NQXFR976, NQFR976S, 56, 96, 88, 72, 24,
      "noqtis-UG-X448-FrodoKEM-976-SHAKE");
  tug(NQXFR1344, NQFR1344S, 56, 112, 112, 96, 32,
      "noqtis-UG-X448-FrodoKEM-1344-SHAKE");
  tround();
  return nqtdone("thk");
}
