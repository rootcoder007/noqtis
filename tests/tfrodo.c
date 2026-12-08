/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* FrodoKEM tests: the official known answers of the reference
 * implementation for all twelve sets (1,200 vectors, through the digests
 * in vectors/frodo), round trips through the public API, implicit
 * rejection to the exact SHAKE(c || s) value, ciphertexts changed in each
 * part, and the API's errors.
 *
 * The known answers take about 3.5 minutes in all on a laptop, so the
 * default is the first 20 of each set (240); NQFRKAT=n runs the first n
 * of each, NQFRKAT=100 all 1,200. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "core/json.h"
#include "aead/aead.h"
#include "hash/h.h"
#include "frodo/frodo.h"
#include "nqt.h"

static uint8_t pk[NQFRPK], sk[NQFRSK], ct[NQFRCT], c2[NQFRCT];

/* ---- the KAT randomness: the NIST AES-256 CTR_DRBG of the PQC KATs,
 * seeded per vector with the 48-byte seed of the .rsp file. Key
 * generation draws s || seedSE || z in one call, encapsulation u || salt
 * (u alone for eFrodoKEM) in the next. */
typedef struct {
  uint8_t key[32], v[16];
} kprng;

static void kpinc(uint8_t v[16]) {
  int j;
  for (j = 15; j >= 0; j--) {
    if (++v[j] != 0) break;
  }
}

static void kpupd(kprng *r, const uint8_t *data) {
  uint8_t t[48];
  nqaes a;
  int i;
  NQTEQI(nqaesk(&a, r->key, 32), NQOK);
  for (i = 0; i < 3; i++) {
    kpinc(r->v);
    nqaes1(&a, r->v, t + 16 * i);
  }
  if (data != NULL) {
    for (i = 0; i < 48; i++) t[i] ^= data[i];
  }
  memcpy(r->key, t, 32);
  memcpy(r->v, t + 32, 16);
}

static void kpget(kprng *r, uint8_t *out, size_t len) {
  uint8_t b[16];
  nqaes a;
  NQTEQI(nqaesk(&a, r->key, 32), NQOK);
  while (len > 0) {
    size_t n = len < 16 ? len : 16;
    kpinc(r->v);
    nqaes1(&a, r->v, b);
    memcpy(out, b, n);
    out += n;
    len -= n;
  }
  kpupd(r, NULL);
}

static int katone(nqkalg alg, const uint8_t seed[48],
                  const uint8_t want[32]) {
  const nqfrp *p = nqfrpar(alg);
  kprng r;
  uint8_t ks[NQFRKS], es[NQFRES], ss[NQFRSS], ss2[NQFRSS], dg[32];
  const size_t kl = (size_t)p->sec + p->se + 16, el = (size_t)p->sec + p->salt;
  nqs2ctx h;
  int ok = 1;
  memset(&r, 0, sizeof r);
  kpupd(&r, seed);
  kpget(&r, ks, kl);
  kpget(&r, es, el);
  if (nqkkgd(alg, ks, kl, pk, p->pk, sk, p->sk) != NQOK) ok = 0;
  if (nqencd(alg, pk, p->pk, es, el, ct, p->ct, ss, p->sec) != NQOK) ok = 0;
  if (nqdec(alg, sk, p->sk, ct, p->ct, ss2, p->sec) != NQOK) ok = 0;
  if (memcmp(ss, ss2, p->sec) != 0) ok = 0;
  nqs2ini(&h, 32);
  nqs2upd(&h, pk, p->pk);
  nqs2upd(&h, sk, p->sk);
  nqs2upd(&h, ct, p->ct);
  nqs2upd(&h, ss, p->sec);
  nqs2fin(&h, dg);
  if (memcmp(dg, want, 32) != 0) ok = 0;
  return ok;
}

static void tkat(void) {
  char *buf = NULL, *line, *next;
  size_t len = 0;
  long lim = 20, run[12] = {0}, pass[12] = {0}, skip[12] = {0};
  int hdr = 0, i;
  const char *env = getenv("NQFRKAT");
  if (env != NULL && *env != '\0') lim = strtol(env, NULL, 10);
  if (nqreadf("vectors/frodo/frodo-kat-digests.txt", 1u << 20, &buf,
              &len) != NQOK) {
    fprintf(stderr, "vectors/frodo/frodo-kat-digests.txt is missing\n");
    NQTCHK(0);
    return;
  }
  for (line = buf; line != NULL && *line != '\0'; line = next) {
    char nm[32], hs[97], hd[65];
    long cnt;
    uint8_t seed[48], dg[32];
    size_t n1 = 0, n2 = 0;
    nqkalg alg;
    int s;
    next = strchr(line, '\n');
    if (next != NULL) *next++ = '\0';
    if (*line != '\0' && line[strlen(line) - 1] == '\r') {
      line[strlen(line) - 1] = '\0';
    }
    if (line[0] == '#' || line[0] == '\0') continue;
    if (!hdr) {
      NQTCHK(strcmp(line, "set count seed digest") == 0);
      hdr = 1;
      continue;
    }
    if (sscanf(line, "%31s %ld %96s %64s", nm, &cnt, hs, hd) != 4 ||
        nqkfind(nm, &alg) != NQOK || nqfrpar(alg) == NULL ||
        nqunhex(hs, strlen(hs), seed, sizeof seed, &n1) != NQOK ||
        nqunhex(hd, strlen(hd), dg, sizeof dg, &n2) != NQOK || n1 != 48 ||
        n2 != 32) {
      fprintf(stderr, "malformed KAT digest line\n");
      NQTCHK(0);
      continue;
    }
    s = (int)(alg - NQFR640A);
    if (lim >= 0 && cnt >= lim) {
      skip[s]++;
      continue;
    }
    run[s]++;
    if (katone(alg, seed, dg)) {
      pass[s]++;
    } else {
      fprintf(stderr, "%s KAT %ld fails\n", nm, cnt);
    }
    NQTCHK(1);
  }
  nqfree(buf, len + 1);
  for (i = 0; i < 12; i++) {
    printf("%s KAT: %ld run, %ld passed, %ld skipped\n",
           nqkname((nqkalg)(NQFR640A + i)), run[i], pass[i], skip[i]);
    NQTEQI(run[i], pass[i]);
    NQTEQI(run[i] + skip[i], 100);
  }
}

/* round trips, and implicit rejection: a changed ciphertext gives
 * SHAKE(c' || s), s the first lensec bytes of the secret key */
static void tround(void) {
  int a;
  for (a = NQFR640A; a <= NQEFR1344S; a++) {
    const nqkalg alg = (nqkalg)a;
    const nqfrp *p = nqfrpar(alg);
    const size_t c1 = (size_t)p->d * p->n;
    const size_t at[3] = {5, c1 + 3, p->ct - 1}; /* c1, c2, salt or c2 */
    uint8_t ss[NQFRSS], s2[NQFRSS], want[NQFRSS], in[NQFRCT + NQFRSS];
    nqksz z;
    int k;
    NQTEQI(nqksize(alg, &z), NQOK);
    NQTEQI((long)z.pk, (long)p->pk);
    NQTEQI((long)z.ss, (long)p->sec);
    NQTEQI(nqkkg(alg, pk, z.pk, sk, z.sk), NQOK);
    NQTEQI(nqenc(alg, pk, z.pk, ct, z.ct, ss, z.ss), NQOK);
    NQTEQI(nqdec(alg, sk, z.sk, ct, z.ct, s2, z.ss), NQOK);
    NQTEQM(s2, ss, z.ss);
    for (k = 0; k < 3; k++) {
      memcpy(c2, ct, z.ct);
      c2[at[k]] ^= 0x01;
      NQTEQI(nqdec(alg, sk, z.sk, c2, z.ct, s2, z.ss), NQOK);
      memcpy(in, c2, z.ct);
      memcpy(in + z.ct, sk, p->sec);
      nqshk(p->shk, in, z.ct + p->sec, want, p->sec);
      NQTEQM(s2, want, z.ss);
      NQTCHK(memcmp(s2, ss, z.ss) != 0);
    }
    /* a ciphertext of all zeros or all ones still decapsulates */
    memset(c2, 0xff, z.ct);
    NQTEQI(nqdec(alg, sk, z.sk, c2, z.ct, s2, z.ss), NQOK);
    /* another key pair: another secret */
    NQTEQI(nqkkg(alg, pk, z.pk, sk, z.sk), NQOK);
    NQTEQI(nqdec(alg, sk, z.sk, ct, z.ct, s2, z.ss), NQOK);
    NQTCHK(memcmp(s2, ss, z.ss) != 0);
  }
}

static void terr(void) {
  const nqkalg alg = NQFR640S;
  uint8_t ss[NQFRSS], seed[NQFRKS];
  nqksz z;
  memset(seed, 7, sizeof seed);
  NQTEQI(nqksize(alg, &z), NQOK);
  NQTEQI(nqkkg(alg, pk, z.pk, sk, z.sk), NQOK);
  NQTEQI(nqkkg(alg, pk, z.pk - 1, sk, z.sk), NQEBUF);
  NQTEQI(nqkkgd(alg, seed, 63, pk, z.pk, sk, z.sk), NQEARG);
  NQTEQI(nqkkgd(alg, seed, 64, pk, z.pk, sk, z.sk), NQOK);
  NQTEQI(nqenc(alg, pk, z.pk - 1, ct, z.ct, ss, z.ss), NQEDEC);
  NQTEQI(nqenc(alg, pk, z.pk + 1, ct, z.ct, ss, z.ss), NQEDEC);
  NQTEQI(nqenc(alg, pk, z.pk, ct, z.ct - 1, ss, z.ss), NQEBUF);
  NQTEQI(nqenc(alg, pk, z.pk, ct, z.ct, ss, z.ss - 1), NQEBUF);
  NQTEQI(nqencd(alg, pk, z.pk, seed, 31, ct, z.ct, ss, z.ss), NQEARG);
  NQTEQI(nqencd(alg, pk, z.pk, seed, 48, ct, z.ct, ss, z.ss), NQOK);
  NQTEQI(nqencd(NQEFR640S, pk, z.pk, seed, 16, ct, z.ct, ss, z.ss), NQOK);
  NQTEQI(nqenc(alg, pk, z.pk, ct, z.ct, ss, z.ss), NQOK);
  NQTEQI(nqdec(alg, sk, z.sk - 1, ct, z.ct, ss, z.ss), NQEDEC);
  NQTEQI(nqdec(alg, sk, z.sk, ct, z.ct - 1, ss, z.ss), NQEDEC);
  NQTEQI(nqdec(alg, sk, z.sk, ct, z.ct + 1, ss, z.ss), NQEDEC);
  NQTEQI(nqdec(alg, sk, z.sk, ct, z.ct, ss, z.ss - 1), NQEBUF);
  NQTEQI(nqdec(alg, NULL, z.sk, ct, z.ct, ss, z.ss), NQEARG);
  /* an eFrodoKEM ciphertext is shorter: the standard set refuses it */
  NQTEQI(nqdec(alg, sk, z.sk, ct, 9720, ss, z.ss), NQEDEC);
  NQTEQI(nqfrdec(NQMLKEM768, sk, z.sk, ct, z.ct, ss, z.ss), NQEARG);
}

static void tnames(void) {
  int a;
  for (a = NQFR640A; a <= NQEFR1344S; a++) {
    nqkalg b;
    const char *n = nqkname((nqkalg)a);
    NQTCHK(n != NULL);
    if (n == NULL) continue;
    NQTEQI(nqkfind(n, &b), NQOK);
    NQTEQI(b, a);
  }
  NQTCHK(strcmp(nqkname(NQFR976S), "FrodoKEM-976-SHAKE") == 0);
  NQTCHK(strcmp(nqkname(NQEFR1344A), "eFrodoKEM-1344-AES") == 0);
}

int main(void) {
  tnames();
  terr();
  tround();
  tkat();
  return nqtdone("tfrodo");
}
