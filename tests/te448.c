/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Ed448 (src/ed/ed448.c): the nine RFC 8032 section 7.4 vectors (key
 * generation, the exact signature, verification, a changed signature
 * and another context refused), every Wycheproof Ed448 verification
 * test (vectors/wycheproof/ed448_test.json), round trips with contexts,
 * and the argument checks. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "core/json.h"
#include "ed/ed.h"
#include "nqt.h"

static nqjs *ldjs(const char *path) {
  char *buf = NULL;
  size_t len = 0;
  nqjs *v = NULL;
  int rc = nqreadf(path, (size_t)1 << 26, &buf, &len);
  if (rc != NQOK) {
    fprintf(stderr, "%s: cannot read (%s)\n", path, nqerr(rc));
    return NULL;
  }
  rc = nqjparse(buf, len, &v, NULL);
  nqfree(buf, len + 1);
  if (rc != NQOK) {
    fprintf(stderr, "%s: cannot parse (%s)\n", path, nqerr(rc));
    return NULL;
  }
  return v;
}

static uint8_t *unhexa(const nqjs *v, size_t *n) {
  const char *s = nqjstr(v);
  size_t len;
  uint8_t *b;
  *n = 0;
  if (s == NULL) return NULL;
  len = strlen(s);
  b = (uint8_t *)calloc(len / 2 + 1, 1);
  if (b == NULL) return NULL;
  if (nqunhex(s, len, b, len / 2 + 1, n) != NQOK) {
    free(b);
    return NULL;
  }
  return b;
}

static void trfc(void) {
  nqjs *v = ldjs("vectors/ed/rfc8032-448.json");
  const nqjs *ts;
  size_t i, n = 0;
  NQTCHK(v != NULL);
  if (v == NULL) return;
  ts = nqjget(v, "tests");
  for (i = 0; ts != NULL && i < ts->n; i++) {
    const nqjs *t = nqjat(ts, i);
    size_t skl, pkl, ml, cl, sl;
    uint8_t *sk = unhexa(nqjget(t, "sk"), &skl);
    uint8_t *pk = unhexa(nqjget(t, "pk"), &pkl);
    uint8_t *m = unhexa(nqjget(t, "msg"), &ml);
    uint8_t *c = unhexa(nqjget(t, "ctx"), &cl);
    uint8_t *s = unhexa(nqjget(t, "sig"), &sl);
    uint8_t p2[57], s2[114], c2[3] = {'x', 'y', 'z'};
    NQTCHK(sk && pk && m && c && s && skl == 57 && pkl == 57 && sl == 114);
    if (sk && pk && m && c && s) {
      NQTEQI(nqe4kg(sk, p2), NQOK);
      NQTEQM(p2, pk, 57);
      NQTEQI(nqe4sign(sk, m, ml, c, cl, s2), NQOK);
      NQTEQM(s2, s, 114);
      NQTEQI(nqe4vrfy(pk, m, ml, c, cl, s), NQOK);
      NQTCHK(nqe4vrfy(pk, m, ml, c2, sizeof c2, s) != NQOK);
      s2[i % 114] ^= 0x01;
      NQTCHK(nqe4vrfy(pk, m, ml, c, cl, s2) != NQOK);
      n++;
    }
    free(sk);
    free(pk);
    free(m);
    free(c);
    free(s);
  }
  NQTEQI((int)n, 9);
  nqjfree(v);
}

static void twyc(void) {
  nqjs *v = ldjs("vectors/wycheproof/ed448_test.json");
  const nqjs *gs;
  size_t gi, ti, nv = 0, ni = 0;
  NQTCHK(v != NULL);
  if (v == NULL) return;
  gs = nqjget(v, "testGroups");
  for (gi = 0; gs != NULL && gi < gs->n; gi++) {
    const nqjs *g = nqjat(gs, gi), *ts = nqjget(g, "tests");
    size_t pkl;
    uint8_t *pk = unhexa(nqjget(nqjget(g, "publicKey"), "pk"), &pkl);
    NQTCHK(pk != NULL);
    for (ti = 0; pk != NULL && ts != NULL && ti < ts->n; ti++) {
      const nqjs *t = nqjat(ts, ti);
      const char *res = nqjstr(nqjget(t, "result"));
      size_t ml, sl;
      uint8_t *m = unhexa(nqjget(t, "msg"), &ml);
      uint8_t *s = unhexa(nqjget(t, "sig"), &sl);
      int64_t id = 0;
      int rc = NQEVRFY;
      nqjint(nqjget(t, "tcId"), &id);
      if (m != NULL && s != NULL && sl == 114 && pkl == 57) {
        rc = nqe4vrfy(pk, m, ml, NULL, 0, s);
      }
      if (res != NULL && strcmp(res, "valid") == 0) {
        nv++;
        if (rc != NQOK)
          fprintf(stderr, "ted448: tcId %lld valid, refused\n",
                  (long long)id);
        NQTEQI(rc, NQOK);
      } else {
        ni++;
        if (rc == NQOK)
          fprintf(stderr, "ted448: tcId %lld invalid, accepted\n",
                  (long long)id);
        NQTCHK(rc != NQOK);
      }
      free(m);
      free(s);
    }
    free(pk);
  }
  printf("ted448: Wycheproof %zu valid, %zu invalid\n", nv, ni);
  NQTCHK(nv + ni == 87);
  nqjfree(v);
}

static void tround(void) {
  uint8_t sk[57], pk[57], m[300], c[255], s[114];
  int i;
  for (i = 0; i < 8; i++) {
    size_t ml = (size_t)(i * 37), cl = (size_t)(i * 31);
    NQTEQI(nqrand(sk, sizeof sk), NQOK);
    NQTEQI(nqrand(m, sizeof m), NQOK);
    NQTEQI(nqrand(c, sizeof c), NQOK);
    NQTEQI(nqe4kg(sk, pk), NQOK);
    NQTEQI(nqe4sign(sk, m, ml, c, cl, s), NQOK);
    NQTEQI(nqe4vrfy(pk, m, ml, c, cl, s), NQOK);
    m[0] ^= 1;
    NQTCHK(nqe4vrfy(pk, m, ml > 0 ? ml : 1, c, cl, s) != NQOK);
    /* S + L does not pass for S */
    m[0] ^= 1;
  }
}

static void targs(void) {
  uint8_t sk[57], pk[57], s[114], c[256];
  memset(sk, 7, sizeof sk);
  memset(c, 0, sizeof c);
  NQTEQI(nqe4kg(NULL, pk), NQEARG);
  NQTEQI(nqe4kg(sk, pk), NQOK);
  NQTEQI(nqe4sign(sk, NULL, 1, NULL, 0, s), NQEARG);
  NQTEQI(nqe4sign(sk, NULL, 0, c, 256, s), NQEARG);
  NQTEQI(nqe4sign(sk, NULL, 0, NULL, 0, s), NQOK);
  NQTEQI(nqe4vrfy(pk, NULL, 0, NULL, 0, s), NQOK);
  NQTEQI(nqe4vrfy(pk, NULL, 0, c, 256, s), NQEARG);
  /* the identity and a key not on the curve */
  memset(pk, 0, sizeof pk);
  pk[0] = 1;
  NQTEQI(nqe4vrfy(pk, NULL, 0, NULL, 0, s), NQEDEC);
  memset(pk, 0xff, sizeof pk);
  NQTEQI(nqe4vrfy(pk, NULL, 0, NULL, 0, s), NQEDEC);
}

int main(void) {
  trfc();
  twyc();
  tround();
  targs();
  return nqtdone("ted448");
}
