/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The profile KEMs (src/xdh/kc.c): the construction rebuilt here from
 * its parts (SHAKE256, nqkkgd, nqencd, nqdec, X25519, X448) as kc.c
 * documents it; fixed-seed known answers (vectors/kc/kc.txt, made by
 * `tkc gen` from this build and checked on every run, so any change to
 * the bytes is caught); round trips; a ciphertext with any one part
 * changed, or a wrong key, gives another secret (implicit rejection);
 * a change to any one part of the public key changes the secret
 * (binding); and the API's errors. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "core/json.h"
#include "hash/h.h"
#include "xdh/xdh.h"
#include "nqt.h"

typedef struct {
  nqkalg alg;
  const char *name;
  size_t nx;
  int n;
  nqkalg k[3];
  const char *label;
} prof;

static const prof profs[3] = {
    {NQKCSTD, "X25519+ML-KEM-768+FrodoKEM-976-SHAKE", 32, 2,
     {NQMLKEM768, NQFR976S, (nqkalg)0},
     "noqtis-KC-1 standard X25519+ML-KEM-768+FrodoKEM-976-SHAKE"},
    {NQKCMAX, "X448+ML-KEM-1024+FrodoKEM-1344-SHAKE", 56, 2,
     {NQMLKEM1024, NQFR1344S, (nqkalg)0},
     "noqtis-KC-1 max X448+ML-KEM-1024+FrodoKEM-1344-SHAKE"},
    {NQKCMAXH, "X448+ML-KEM-1024+FrodoKEM-1344-SHAKE+HQC-256", 56, 3,
     {NQMLKEM1024, NQFR1344S, NQHQC256},
     "noqtis-KC-1 max X448+ML-KEM-1024+FrodoKEM-1344-SHAKE+HQC-256"},
};

#define BIG 40000
static uint8_t pk[BIG], ct[BIG], ct2[BIG], ek[BIG], cr[BIG], dq[48000];

/* the parts' seed lengths, from the standards */
static size_t ks(nqkalg a) {
  return a == NQFR976S ? 88 : a == NQFR1344S ? 112 : a == NQHQC256 ? 32 : 64;
}
static size_t es(nqkalg a) {
  return a == NQFR976S ? 72 : a == NQFR1344S ? 96 : a == NQHQC256 ? 48 : 32;
}

/* the whole construction from its parts: pk, ct, ss of seed and e */
static void rebuild(const prof *p, const uint8_t seed[64], const uint8_t *e,
                    uint8_t *rpk, size_t *pkn, uint8_t *rct, size_t *ctn,
                    uint8_t rss[32]) {
  uint8_t x[300], sec[4][56], sx[56];
  size_t xo = 0, eo = 0, po = 0, co = 0;
  nqkctx k;
  nqksz q;
  int i;
  nqshkini(&k, 256);
  nqkabs(&k, seed, 64);
  nqkabs(&k, (const uint8_t *)p->label, strlen(p->label));
  nqksqz(&k, x, sizeof x);
  for (i = 0; i < p->n; i++) {
    NQTEQI(nqksize(p->k[i], &q), NQOK);
    NQTEQI(nqkkgd(p->k[i], x + xo, ks(p->k[i]), rpk + po, q.pk, dq, q.sk),
           NQOK);
    NQTEQI(nqencd(p->k[i], rpk + po, q.pk, e + eo, es(p->k[i]), rct + co,
                  q.ct, sec[i], q.ss),
           NQOK);
    /* and the part decapsulates to the same secret */
    NQTEQI(nqdec(p->k[i], dq, q.sk, rct + co, q.ct, sx, q.ss), NQOK);
    NQTEQM(sx, sec[i], q.ss);
    xo += ks(p->k[i]);
    eo += es(p->k[i]);
    po += q.pk;
    co += q.ct;
  }
  if (p->nx == 32) {
    nqx25519b(rpk + po, x + xo);
    nqx25519b(rct + co, e + eo);
    nqx25519(sec[p->n], e + eo, rpk + po);
  } else {
    nqx448b(rpk + po, x + xo);
    nqx448b(rct + co, e + eo);
    nqx448(sec[p->n], e + eo, rpk + po);
  }
  *pkn = po + p->nx;
  *ctn = co + p->nx;
  nqshkini(&k, 256);
  for (i = 0; i < p->n; i++) {
    (void)nqksize(p->k[i], &q);
    nqkabs(&k, sec[i], q.ss);
  }
  nqkabs(&k, sec[p->n], p->nx);
  nqkabs(&k, rct, *ctn);
  nqkabs(&k, rpk, *pkn);
  nqkabs(&k, (const uint8_t *)p->label, strlen(p->label));
  nqksqz(&k, rss, 32);
}

static void fixed(int v, uint8_t seed[64], uint8_t e[300]) {
  int i;
  for (i = 0; i < 64; i++) seed[i] = (uint8_t)(i + 17 * v);
  for (i = 0; i < 300; i++) e[i] = (uint8_t)(255 - i - 31 * v);
}

static void hexs(const uint8_t *b, size_t n, char *o) {
  static const char h[] = "0123456789abcdef";
  size_t i;
  for (i = 0; i < n; i++) {
    o[2 * i] = h[b[i] >> 4];
    o[2 * i + 1] = h[b[i] & 15];
  }
  o[2 * n] = '\0';
}

/* one known-answer line: name, vector number, SHA3-256 of pk and ct, ss */
static void kat(const prof *p, int v, char *line, size_t cap) {
  uint8_t seed[64], e[300], sk[64], ss[32], hp[32], hc[32];
  char a[65], b[65], c[65];
  nqksz z;
  fixed(v, seed, e);
  NQTEQI(nqksize(p->alg, &z), NQOK);
  NQTEQI(nqkkgd(p->alg, seed, 64, pk, z.pk, sk, z.sk), NQOK);
  NQTEQI(nqencd(p->alg, pk, z.pk, e, nqkces(p->alg), ct,
                z.ct, ss, 32),
         NQOK);
  nqs3(256, pk, z.pk, hp);
  nqs3(256, ct, z.ct, hc);
  hexs(hp, 32, a);
  hexs(hc, 32, b);
  hexs(ss, 32, c);
  snprintf(line, cap, "%s %d %s %s %s", p->name, v, a, b, c);
}

static void tbuild(void) {
  uint8_t seed[64], e[300], sk[64], ss[32], rss[32], d[32];
  size_t pn, cn;
  int i, v;
  for (i = 0; i < 3; i++) {
    const prof *p = &profs[i];
    nqksz z;
    NQTEQI(nqksize(p->alg, &z), NQOK);
    NQTCHK(strcmp(nqkname(p->alg), p->name) == 0);
    NQTCHK(z.sk == 64 && z.ss == 32);
    NQTEQI((long)nqkces(p->alg), (long)(es(p->k[0]) + es(p->k[1]) +
                                        (p->n == 3 ? es(p->k[2]) : 0) +
                                        p->nx));
    for (v = 0; v < 2; v++) {
      fixed(v, seed, e);
      NQTEQI(nqkkgd(p->alg, seed, 64, pk, z.pk, sk, z.sk), NQOK);
      NQTEQM(sk, seed, 64);
      NQTEQI(nqencd(p->alg, pk, z.pk, e, nqkces(p->alg), ct, z.ct, ss, 32),
             NQOK);
      rebuild(p, seed, e, ek, &pn, cr, &cn, rss);
      NQTEQI((long)pn, (long)z.pk);
      NQTEQI((long)cn, (long)z.ct);
      NQTEQM(pk, ek, z.pk);
      NQTEQM(ct, cr, z.ct);
      NQTEQM(ss, rss, 32);
      NQTEQI(nqdec(p->alg, sk, 64, ct, z.ct, d, 32), NQOK);
      NQTEQM(d, ss, 32);
    }
  }
}

/* vectors/kc/kc.txt */
static void tkat(void) {
  char *buf = NULL, *l, *next, line[400];
  size_t len = 0;
  int n = 0;
  if (nqreadf("vectors/kc/kc.txt", 1u << 16, &buf, &len) != NQOK) {
    fprintf(stderr, "vectors/kc/kc.txt is missing\n");
    NQTCHK(0);
    return;
  }
  for (l = buf; l != NULL && *l != '\0'; l = next) {
    char nm[64];
    int i, v;
    next = strchr(l, '\n');
    if (next != NULL) *next++ = '\0';
    if (l[0] == '#' || l[0] == '\0') continue;
    NQTCHK(sscanf(l, "%63s %d", nm, &v) == 2);
    for (i = 0; i < 3; i++) {
      if (strcmp(nm, profs[i].name) != 0) continue;
      kat(&profs[i], v, line, sizeof line);
      if (strcmp(line, l) != 0)
        fprintf(stderr, "tkc: known answer differs:\n  %s\n  %s\n", l, line);
      NQTCHK(strcmp(line, l) == 0);
      n++;
    }
  }
  NQTEQI(n, 6);
  nqfree(buf, len + 1);
}

/* any one part of the ciphertext changed, or another key: another secret;
 * any one part of the public key changed: another secret */
static void tparts(void) {
  uint8_t sk[64], sk2[64], ss[32], d[32], e[300];
  int i, j;
  for (i = 0; i < 3; i++) {
    const prof *p = &profs[i];
    size_t co = 0, po = 0;
    nqksz z, q;
    NQTEQI(nqksize(p->alg, &z), NQOK);
    NQTEQI(nqkkg(p->alg, pk, z.pk, sk, z.sk), NQOK);
    NQTEQI(nqenc(p->alg, pk, z.pk, ct, z.ct, ss, 32), NQOK);
    NQTEQI(nqdec(p->alg, sk, 64, ct, z.ct, d, 32), NQOK);
    NQTEQM(d, ss, 32);
    for (j = 0; j <= p->n; j++) {
      size_t cl = p->nx, pl = p->nx;
      if (j < p->n) {
        NQTEQI(nqksize(p->k[j], &q), NQOK);
        cl = q.ct;
        pl = q.pk;
      }
      memcpy(ct2, ct, z.ct);
      ct2[co + cl / 2] ^= 0x10;
      NQTEQI(nqdec(p->alg, sk, 64, ct2, z.ct, d, 32), NQOK);
      NQTCHK(memcmp(d, ss, 32) != 0);
      /* the same encapsulation seed to a public key with part j changed */
      NQTEQI(nqrand(e, sizeof e), NQOK);
      NQTEQI(nqencd(p->alg, pk, z.pk, e, nqkces(p->alg), ct, z.ct, ss, 32),
             NQOK);
      memcpy(ek, pk, z.pk);
      /* a public key byte that every decoder takes (the last of a
       * FrodoKEM or ML-KEM key may be refused, and X25519 masks a bit) */
      ek[po + 1] ^= 0x01;
      if (nqencd(p->alg, ek, z.pk, e, nqkces(p->alg), ct2, z.ct, d, 32) ==
          NQOK)
        NQTCHK(memcmp(d, ss, 32) != 0);
      co += cl;
      po += pl;
    }
    /* a wrong key */
    NQTEQI(nqkkg(p->alg, ek, z.pk, sk2, z.sk), NQOK);
    NQTEQI(nqdec(p->alg, sk2, 64, ct, z.ct, d, 32), NQOK);
    NQTCHK(memcmp(d, ss, 32) != 0);
  }
}

static void targs(void) {
  uint8_t sk[64], ss[32], e[300];
  nqksz z;
  memset(e, 0, sizeof e);
  NQTEQI(nqksize(NQKCMAX, &z), NQOK);
  NQTEQI(nqkkgd(NQKCMAX, e, 63, pk, z.pk, sk, 64), NQEARG);
  NQTEQI(nqkkgd(NQKCMAX, e, 64, pk, z.pk - 1, sk, 64), NQEBUF);
  NQTEQI(nqkkgd(NQKCMAX, e, 64, pk, z.pk, sk, 64), NQOK);
  NQTEQI(nqencd(NQKCMAX, pk, z.pk, e, nqkces(NQKCMAX) - 1, ct, z.ct, ss,
                32),
         NQEARG);
  NQTEQI(nqenc(NQKCMAX, pk, z.pk - 1, ct, z.ct, ss, 32), NQEDEC);
  NQTEQI(nqenc(NQKCMAX, pk, z.pk, ct, z.ct - 1, ss, 32), NQEBUF);
  NQTEQI(nqdec(NQKCMAX, sk, 64, ct, z.ct - 1, ss, 32), NQEDEC);
  NQTEQI(nqdec(NQKCMAX, sk, 63, ct, z.ct, ss, 32), NQEDEC);
  NQTEQI(nqdec(NQKCMAX, sk, 64, ct, z.ct, ss, 31), NQEBUF);
  NQTEQI((long)nqkces(NQXWING), 0);
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "gen") == 0) {
    char line[400];
    int i, v;
    printf("# noqtis profile KEMs, fixed seeds (tests/tkc.c fixed()):\n"
           "# name vector SHA3-256(pk) SHA3-256(ct) ss\n");
    for (i = 0; i < 3; i++) {
      for (v = 0; v < 2; v++) {
        kat(&profs[i], v, line, sizeof line);
        printf("%s\n", line);
      }
    }
    return 0;
  }
  tbuild();
  tkat();
  tparts();
  targs();
  return nqtdone("tkc");
}
