/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The sealed formats with the KEMs added in 0.3.0: a message (kseal), a
 * stream (kstream-1) and a stream to several keys of mixed KEMs
 * (kstream-2), for each FrodoKEM set, X-Wing and the FrodoKEM hybrids:
 * round trips, another context, a changed KEM ciphertext; the refusal
 * of eFrodoKEM and HQC (NQENOSUP), in every format. The ML-KEM bytes of
 * these formats are unchanged: tks, tkf and tkm keep checking them. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "nqt.h"

#define PKX 21576
#define SKX 43088
#define CTX 21752
#define CH 1024u
#define MSG 2500u

static uint8_t pk[PKX], sk[SKX], pk2[PKX], sk2[SKX];
static uint8_t buf[CTX + 4 * MSG + 4096], back[4 * MSG], pt[MSG];
static const uint8_t ctx[] = "tksx";

static const nqkalg algs[] = {NQFR640A,  NQFR640S, NQFR976A, NQFR976S,
                              NQFR1344A, NQFR1344S, NQXWING, NQXFR640,
                              NQXFR976,  NQXFR1344};

static void tks1(nqkalg a, const nqksz *z) {
  size_t on = 0, bn = 0;
  NQTEQI(nqkseal(a, pk, z->pk, ctx, sizeof ctx - 1, pt, MSG, buf,
                 sizeof buf, &on),
         NQOK);
  NQTEQI((long)on, (long)(NQKSOVH + z->ct + MSG));
  NQTEQI(buf[5], a);
  NQTEQI(nqkopen(a, sk, z->sk, ctx, sizeof ctx - 1, buf, on, back,
                 sizeof back, &bn),
         NQOK);
  NQTEQI((long)bn, (long)MSG);
  NQTEQM(back, pt, MSG);
  NQTEQI(nqkopen(a, sk, z->sk, NULL, 0, buf, on, back, sizeof back, &bn),
         NQEVRFY);
  buf[6 + z->ct / 2] ^= 1;
  NQTEQI(nqkopen(a, sk, z->sk, ctx, sizeof ctx - 1, buf, on, back,
                 sizeof back, &bn),
         NQEVRFY);
}

static void tkf1(nqkalg a, const nqksz *z) {
  nqkfctx c;
  size_t hl = 0, w, k = 0, at = 0;
  uint32_t ch = 0;
  NQTEQI(nqkfeini(&c, a, pk, z->pk, ctx, sizeof ctx - 1, CH, buf,
                  sizeof buf, &hl),
         NQOK);
  NQTEQI((long)hl, (long)(NQKFHDR + z->ct));
  w = hl;
  NQTEQI(nqkfeupd(&c, pt, CH, buf + w, sizeof buf - w, &k), NQOK);
  w += k;
  NQTEQI(nqkfefin(&c, pt + CH, 100, buf + w, sizeof buf - w, &k), NQOK);
  w += k;
  NQTEQI(nqkfdini(&c, a, sk, z->sk, ctx, sizeof ctx - 1, buf, hl, &ch),
         NQOK);
  NQTEQI(ch, CH);
  NQTEQI(nqkfdupd(&c, buf + hl, CH + 16, back, sizeof back, &k), NQOK);
  at = k;
  NQTEQI(nqkfdfin(&c, buf + hl + CH + 16, w - hl - CH - 16, back + at,
                  sizeof back - at, &k),
         NQOK);
  NQTEQI((long)(at + k), (long)(CH + 100));
  NQTEQM(back, pt, CH + 100);
  /* another key derives another key: the first chunk fails */
  NQTEQI(nqkfdini(&c, a, sk2, z->sk, ctx, sizeof ctx - 1, buf, hl, &ch),
         NQOK);
  NQTEQI(nqkfdupd(&c, buf + hl, CH + 16, back, sizeof back, &k), NQEVRFY);
}

/* two recipients: a, and ML-KEM-768 */
static void tkm1(nqkalg a, const nqksz *z) {
  static uint8_t mpk[1184], msk[2400];
  nqkmctx c;
  nqkrcp r[2];
  size_t hl = 0, w, k = 0, at;
  uint32_t ch = 0;
  nqsalg sg;
  NQTEQI(nqkkg(NQMLKEM768, mpk, sizeof mpk, msk, sizeof msk), NQOK);
  r[0].alg = a;
  r[0].pk = pk;
  r[0].pklen = z->pk;
  r[1].alg = NQMLKEM768;
  r[1].pk = mpk;
  r[1].pklen = sizeof mpk;
  NQTEQI(nqkmeini(&c, r, 2, (nqsalg)0, ctx, sizeof ctx - 1, CH, buf,
                  sizeof buf, &hl),
         NQOK);
  w = hl;
  NQTEQI(nqkmefin(&c, pt, 300, NULL, 0, buf + w, sizeof buf - w, &k), NQOK);
  w += k;
  NQTEQI(nqkmdini(&c, a, sk, z->sk, ctx, sizeof ctx - 1, buf, hl, &ch, &sg),
         NQOK);
  NQTEQI(nqkmdfin(&c, buf + hl, w - hl, NULL, 0, back, sizeof back, &at),
         NQOK);
  NQTEQI((long)at, 300);
  NQTEQM(back, pt, 300);
  NQTEQI(nqkmdini(&c, NQMLKEM768, msk, sizeof msk, ctx, sizeof ctx - 1, buf,
                  hl, &ch, &sg),
         NQOK);
  NQTEQI(nqkmdfin(&c, buf + hl, w - hl, NULL, 0, back, sizeof back, &at),
         NQOK);
  NQTEQM(back, pt, 300);
  /* not a recipient */
  NQTEQI(nqkmdini(&c, a, sk2, z->sk, ctx, sizeof ctx - 1, buf, hl, &ch, &sg),
         NQEVRFY);
}

static void trefuse(void) {
  static const nqkalg no[] = {NQEFR640A,  NQEFR640S, NQEFR976A, NQEFR976S,
                              NQEFR1344A, NQEFR1344S, NQHQC128};
  size_t i, on = 0, hl = 0;
  for (i = 0; i < sizeof no / sizeof no[0]; i++) {
    nqksz z;
    nqkfctx c;
    nqkmctx m;
    nqkrcp r;
    uint32_t ch;
    nqsalg sg;
    NQTEQI(nqksize(no[i], &z), NQOK);
    NQTEQI(nqkkg(no[i], pk, z.pk, sk, z.sk), NQOK);
    NQTEQI(nqkseal(no[i], pk, z.pk, NULL, 0, pt, 10, buf, sizeof buf, &on),
           NQENOSUP);
    NQTEQI(nqkopen(no[i], sk, z.sk, NULL, 0, buf, 200, back, sizeof back,
                   &on),
           NQENOSUP);
    NQTEQI(nqkfeini(&c, no[i], pk, z.pk, NULL, 0, 0, buf, sizeof buf, &hl),
           NQENOSUP);
    NQTEQI(nqkfdini(&c, no[i], sk, z.sk, NULL, 0, buf, 200, &ch), NQENOSUP);
    r.alg = no[i];
    r.pk = pk;
    r.pklen = z.pk;
    NQTEQI(nqkmhlen(&r, 1, &hl), NQENOSUP);
    NQTEQI(nqkmeini(&m, &r, 1, (nqsalg)0, NULL, 0, 0, buf, sizeof buf, &hl),
           NQENOSUP);
    NQTEQI(nqkmdini(&m, no[i], sk, z.sk, NULL, 0, buf, 200, &ch, &sg),
           NQENOSUP);
  }
}

int main(void) {
  size_t i;
  for (i = 0; i < MSG; i++) pt[i] = (uint8_t)(i * 7 + 1);
  for (i = 0; i < sizeof algs / sizeof algs[0]; i++) {
    nqksz z;
    NQTEQI(nqksize(algs[i], &z), NQOK);
    NQTEQI(nqkkg(algs[i], pk, z.pk, sk, z.sk), NQOK);
    NQTEQI(nqkkg(algs[i], pk2, z.pk, sk2, z.sk), NQOK);
    tks1(algs[i], &z);
    tkf1(algs[i], &z);
    tkm1(algs[i], &z);
  }
  trefuse();
  return nqtdone("tksx");
}
