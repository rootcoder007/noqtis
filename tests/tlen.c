/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Wrong lengths and empty input, for every algorithm: keys, signatures,
 * ciphertexts and sealed records of length 0, 1, one short, one long and
 * twice the right size, each copied into a heap buffer of exactly that
 * size, so that AddressSanitizer and Valgrind (which CI runs this under)
 * catch any read past it. Every such call must fail, never succeed and
 * never read outside what it was given; the right sizes still work, also
 * with an empty message. This is the class of bug a key whose length was
 * never checked before its pointer was handed on (rmorie 1.5.4) belongs
 * to. With NQFAST the slow SLH-DSA "s" sets are left out. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "nqt.h"

/* a heap buffer of exactly n bytes (n may be 0): the first of the have
 * bytes of b, then filler */
static uint8_t *exact(const uint8_t *b, size_t have, size_t n) {
  uint8_t *p = (uint8_t *)malloc(n ? n : 1);
  size_t i;
  if (p == NULL) return NULL;
  for (i = 0; i < n; i++) p[i] = i < have ? b[i] : 0x5a;
  return p;
}

/* the wrong lengths of a field whose right length is n */
static size_t wrong(size_t n, int i) {
  switch (i) {
  case 0: return 0;
  case 1: return 1;
  case 2: return n - 1;
  case 3: return n + 1;
  default: return 2 * n;
  }
}

/* the SLH-DSA "s" sets, alone or in a profile composite */
static int slow(const char *name) {
  size_t l = strlen(name);
  return getenv("NQFAST") != NULL && strstr(name, "SLH") != NULL &&
         (name[l - 1] == 's' || strstr(name, "s+") != NULL);
}

static void tsig(void) {
  static const uint8_t msg[] = "a message";
  int a, i, n = 0;
  for (a = 1; a < 64; a++) {
    const char *name = nqsname((nqsalg)a);
    nqssz z;
    uint8_t *pk, *sk, *sig, *w;
    size_t sl = 0, bl = 0, j;
    if (name == NULL || nqssize((nqsalg)a, &z) != NQOK) continue;
    if (slow(name)) continue;
    pk = (uint8_t *)malloc(z.pk);
    sk = (uint8_t *)malloc(z.sk);
    sig = (uint8_t *)malloc(z.sig);
    NQTCHK(pk != NULL && sk != NULL && sig != NULL);
    if (pk == NULL || sk == NULL || sig == NULL) return;
    NQTEQI(nqskg((nqsalg)a, pk, z.pk, sk, z.sk), NQOK);
    /* the right sizes, an empty message too */
    NQTEQI(nqsign((nqsalg)a, sk, z.sk, msg, 0, NULL, 0, 0, sig, z.sig, &sl),
           NQOK);
    NQTEQI(nqvrfy((nqsalg)a, pk, z.pk, msg, 0, NULL, 0, 0, sig, sl), NQOK);
    for (i = 0; i < 5; i++) {
      /* the public key */
      j = wrong(z.pk, i);
      w = exact(pk, z.pk, j);
      NQTCHK(nqvrfy((nqsalg)a, w, j, msg, 0, NULL, 0, 0, sig, sl) != NQOK);
      free(w);
      /* the signature */
      j = wrong(sl, i);
      w = exact(sig, sl, j);
      NQTCHK(nqvrfy((nqsalg)a, pk, z.pk, msg, 0, NULL, 0, 0, w, j) != NQOK);
      free(w);
      /* the secret key; only its right size, or the version 2 container,
       * may sign */
      j = wrong(z.sk, i);
      w = exact(sk, z.sk, j);
      NQTCHK(nqsign((nqsalg)a, w, j, msg, sizeof msg - 1, NULL, 0, 0, sig,
                    z.sig, &bl) != NQOK);
      free(w);
    }
    /* NULL with a length, and a signature buffer too small */
    NQTCHK(nqvrfy((nqsalg)a, NULL, z.pk, msg, 0, NULL, 0, 0, sig, z.sig) !=
           NQOK);
    NQTCHK(nqvrfy((nqsalg)a, pk, z.pk, NULL, 5, NULL, 0, 0, sig, z.sig) !=
           NQOK);
    NQTCHK(nqsign((nqsalg)a, sk, z.sk, msg, 1, NULL, 0, 0, sig, z.sig - 1,
                  &bl) != NQOK);
    free(pk);
    free(sk);
    free(sig);
    n++;
  }
  NQTCHK(n >= 10);
}

static void tkem(void) {
  int a, i, n = 0;
  for (a = 1; a < 64; a++) {
    const char *name = nqkname((nqkalg)a);
    nqksz z;
    uint8_t *pk, *sk, *ct, *ss, *ss2, *w;
    size_t j;
    if (name == NULL || nqksize((nqkalg)a, &z) != NQOK) continue;
    pk = (uint8_t *)malloc(z.pk);
    sk = (uint8_t *)malloc(z.sk);
    ct = (uint8_t *)malloc(z.ct);
    ss = (uint8_t *)malloc(z.ss);
    ss2 = (uint8_t *)malloc(z.ss);
    NQTCHK(pk && sk && ct && ss && ss2);
    if (!(pk && sk && ct && ss && ss2)) return;
    NQTEQI(nqkkg((nqkalg)a, pk, z.pk, sk, z.sk), NQOK);
    NQTEQI(nqenc((nqkalg)a, pk, z.pk, ct, z.ct, ss, z.ss), NQOK);
    NQTEQI(nqdec((nqkalg)a, sk, z.sk, ct, z.ct, ss2, z.ss), NQOK);
    NQTEQM(ss, ss2, z.ss);
    for (i = 0; i < 5; i++) {
      j = wrong(z.pk, i);
      w = exact(pk, z.pk, j);
      NQTCHK(nqenc((nqkalg)a, w, j, ct, z.ct, ss, z.ss) != NQOK);
      free(w);
      j = wrong(z.sk, i);
      w = exact(sk, z.sk, j);
      NQTCHK(nqdec((nqkalg)a, w, j, ct, z.ct, ss2, z.ss) != NQOK);
      free(w);
      j = wrong(z.ct, i);
      w = exact(ct, z.ct, j);
      NQTCHK(nqdec((nqkalg)a, sk, z.sk, w, j, ss2, z.ss) != NQOK);
      free(w);
    }
    NQTCHK(nqenc((nqkalg)a, pk, z.pk, ct, z.ct, ss, z.ss - 1) != NQOK);
    NQTCHK(nqdec((nqkalg)a, NULL, z.sk, ct, z.ct, ss2, z.ss) != NQOK);
    /* a sealed message cut at every length up to the whole, and grown */
    {
      static const uint8_t m[] = "sealed";
      uint8_t *sm = NULL, out[64];
      size_t sn = 0, on = 0, k;
      if (nqkseal((nqkalg)a, pk, z.pk, NULL, 0, m, sizeof m - 1, NULL, 0,
                  &sn) == NQOK &&
          (sm = (uint8_t *)malloc(sn + 1)) != NULL &&
          nqkseal((nqkalg)a, pk, z.pk, NULL, 0, m, sizeof m - 1, sm, sn,
                  &sn) == NQOK) {
        NQTEQI(nqkopen((nqkalg)a, sk, z.sk, NULL, 0, sm, sn, out, sizeof out,
                       &on),
               NQOK);
        for (k = 0; k < sn; k += k < 64 ? 1 : (sn / 32) + 1) {
          w = exact(sm, sn, k);
          NQTCHK(nqkopen((nqkalg)a, sk, z.sk, NULL, 0, w, k, out, sizeof out,
                         &on) != NQOK);
          free(w);
        }
        w = exact(sm, sn, sn + 1);
        NQTCHK(nqkopen((nqkalg)a, sk, z.sk, NULL, 0, w, sn + 1, out,
                       sizeof out, &on) != NQOK);
        free(w);
      }
      free(sm);
    }
    free(pk);
    free(sk);
    free(ct);
    free(ss);
    free(ss2);
    n++;
  }
  NQTCHK(n >= 3);
}

/* the readers of records from others: empty, one byte, and every cut of
 * a real one, each in a buffer of exactly its size */
static void trecords(void) {
  static uint8_t sec[1 << 16], pub[1 << 16], sig[1 << 16], out[1 << 16];
  size_t sn = 0, pn = 0, gn = 0, on = 0, k;
  int64_t at = 0;
  nqpgpk info, full;
  uint8_t *w;
  static const uint8_t msg[] = "text";
  NQTEQI(nqpgpgen(NQPGPED25519, 0, "T <t@t>", 1700000000, NULL, 0, sec,
                  sizeof sec, &sn, pub, sizeof pub, &pn),
         NQOK);
  NQTEQI(nqpgpsign(sec, sn, NULL, 0, msg, 4, NQPGPDETACHED, 1700000001, sig,
                   sizeof sig, &gn),
         NQOK);
  NQTEQI(nqpgpinfo(pub, pn, &full), NQOK);
  for (k = 0; k < pn; k++) {
    /* a cut at a packet boundary can be a shorter certificate that still
     * holds; then it must be the same key, else it must be refused */
    w = exact(pub, pn, k);
    if (nqpgpinfo(w, k, &info) == NQOK)
      NQTEQM(info.fp, full.fp, 32);
    else
      NQTCHK(nqpgpvrfy(w, k, sig, gn, msg, 4, out, sizeof out, &on, &at) !=
             NQOK);
    free(w);
  }
  for (k = 0; k < gn; k++) {
    w = exact(sig, gn, k);
    NQTCHK(nqpgpvrfy(pub, pn, w, k, msg, 4, out, sizeof out, &on, &at) !=
           NQOK);
    free(w);
  }
  for (k = 0; k < sn; k += 3) {
    w = exact(sec, sn, k);
    NQTCHK(nqpgpstrip(w, k, out, sizeof out, &on) != NQOK);
    /* a cut that still holds the whole secret-key packet joins to the
     * whole key again, and then it must be exactly the original */
    if (nqpgpjoin(w, k, pub, pn, out, sizeof out, &on) == NQOK)
      NQTCHK(on == sn && memcmp(out, sec, sn) == 0);
    free(w);
  }
  /* a passphrase file cut short */
  {
    static uint8_t pf[4096];
    uint8_t key[64];
    size_t fn = 0, kn = 0;
    static const uint8_t k32[32] = {1, 2, 3};
    if (nqpwenc((const uint8_t *)"pw", 2, NULL, 0, 1024, 1, 1, k32, 32, pf,
                sizeof pf, &fn) == NQOK) {
      for (k = 0; k < fn; k++) {
        w = exact(pf, fn, k);
        NQTCHK(nqpwdec((const uint8_t *)"pw", 2, NULL, 0, w, k, key,
                       sizeof key, &kn) != NQOK);
        free(w);
      }
      NQTEQI(nqpwdec((const uint8_t *)"pw", 2, NULL, 0, pf, fn, key,
                     sizeof key, &kn),
             NQOK);
    }
  }
}

int main(void) {
  nqsetprog(NULL, NULL);
  tsig();
  tkem();
  trecords();
  return nqtdone("tlen");
}
