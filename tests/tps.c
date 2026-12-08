/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The profile signatures (src/api/sig.c): SLH-DSA-SHAKE-128s+ML-DSA-65+
 * Ed25519 and SLH-DSA-SHAKE-256s+ML-DSA-87+Ed448. A deterministic
 * signature from a fixed seed is rebuilt from its three parts (each
 * checked alone under the profile's context prefix) and pinned by its
 * SHA3-256 (vectors/kc/ps.txt, made by `tps gen`); round trips; a change
 * to any one part of the signature, a wrong key, another message or
 * context all fail; a part alone is not a plain signature; the version 2
 * key container; and the errors (pre-hash, streaming, long contexts). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "core/json.h"
#include "ed/ed.h"
#include "hash/h.h"
#include "nqt.h"

typedef struct {
  nqsalg alg, slh, md;
  size_t n, es; /* SLH-DSA's n, the EdDSA key's bytes */
  const char *pre;
} prof;

static const prof profs[2] = {
    {NQPSTD, NQSLHK128S, NQMLDSA65, 16, 32, "noqtis-profile-std:"},
    {NQPMAX, NQSLHK256S, NQMLDSA87, 32, 57, "noqtis-profile-max:"},
};

static uint8_t pk[8000], sk[8000], x[9000], sig[40000], s2[40000];
static uint8_t ppk[8000], psk[8000], psig[40000];
static const uint8_t msg[] = "the profile test message";

static void fixed(const prof *p, uint8_t *seed, size_t *sl, uint8_t *rnd,
                  size_t *rl) {
  size_t i;
  *sl = 3 * p->n + 32 + p->es;
  *rl = p->n + 32;
  for (i = 0; i < *sl; i++) seed[i] = (uint8_t)(3 * i + 1);
  for (i = 0; i < *rl; i++) rnd[i] = (uint8_t)(200 - i);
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

/* the fixed-seed signature, checked against its parts; its known-answer
 * line into line */
static void kat(const prof *p, char *line, size_t cap) {
  uint8_t seed[200], rnd[64], hp[32], hs[32], ctx[40];
  char a[65], b[65];
  size_t sl, rl, n = 0, o, pn, q = 0;
  nqssz z, za, zb;
  fixed(p, seed, &sl, rnd, &rl);
  NQTEQI(nqssize(p->alg, &z), NQOK);
  NQTEQI(nqssize(p->slh, &za), NQOK);
  NQTEQI(nqssize(p->md, &zb), NQOK);
  NQTEQI(nqskgd(p->alg, seed, sl, pk, z.pk, sk, z.sk), NQOK);
  NQTEQI(nqsignd(p->alg, sk, z.sk, msg, sizeof msg, NULL, 0, 0, rnd, rl, sig,
                 z.sig, &n),
         NQOK);
  NQTEQI((long)n, (long)z.sig);
  NQTEQI(nqvrfy(p->alg, pk, z.pk, msg, sizeof msg, NULL, 0, 0, sig, n), NQOK);
  /* the parts, each alone */
  memcpy(ctx, p->pre, 19);
  NQTEQI(nqskgd(p->slh, seed, 3 * p->n, ppk, za.pk, psk, za.sk), NQOK);
  NQTEQM(pk, ppk, za.pk);
  /* SLH-DSA is slow to sign (tens of seconds at 256s): its part is
   * checked as a plain SLH-DSA signature under the prefix instead */
  NQTEQI(nqvrfy(p->slh, ppk, za.pk, msg, sizeof msg, ctx, 19, 0, sig, za.sig),
         NQOK);
  NQTEQI(nqskgd(p->md, seed + 3 * p->n, 32, ppk, zb.pk, psk, zb.sk), NQOK);
  NQTEQM(pk + za.pk, ppk, zb.pk);
  NQTEQI(nqsignd(p->md, psk, zb.sk, msg, sizeof msg, ctx, 19, 0,
                 rnd + p->n, 32, psig, zb.sig, &q),
         NQOK);
  NQTEQM(sig + za.sig, psig, zb.sig);
  o = za.sig + zb.sig;
  pn = za.pk + zb.pk;
  if (p->alg == NQPMAX) {
    NQTEQI(nqe4kg(seed + 3 * p->n + 32, ppk), NQOK);
    NQTEQM(pk + pn, ppk, NQE4PK);
    NQTEQI(nqe4sign(seed + 3 * p->n + 32, msg, sizeof msg, ctx, 19, psig),
           NQOK);
    NQTEQM(sig + o, psig, NQE4SIG);
  } else {
    NQTEQI(nqedkg(seed + 3 * p->n + 32, ppk), NQOK);
    NQTEQM(pk + pn, ppk, NQEDPK);
    NQTEQI(nqedsign(seed + 3 * p->n + 32, msg, sizeof msg, ctx, 19, 0, psig),
           NQOK);
    NQTEQM(sig + o, psig, NQEDSIG);
  }
  nqs3(256, pk, z.pk, hp);
  nqs3(256, sig, z.sig, hs);
  hexs(hp, 32, a);
  hexs(hs, 32, b);
  snprintf(line, cap, "%s %s %s", nqsname(p->alg), a, b);
}

/* vectors/kc/ps.txt */
static void tkat(void) {
  char *buf = NULL, *l, *next, line[300];
  size_t len = 0;
  int n = 0, i;
  if (nqreadf("vectors/kc/ps.txt", 1u << 16, &buf, &len) != NQOK) {
    fprintf(stderr, "vectors/kc/ps.txt is missing\n");
    NQTCHK(0);
    return;
  }
  for (l = buf; l != NULL && *l != '\0'; l = next) {
    next = strchr(l, '\n');
    if (next != NULL) *next++ = '\0';
    if (l[0] == '#' || l[0] == '\0') continue;
    for (i = 0; i < 2; i++) {
      const char *nm = nqsname(profs[i].alg);
      if (strncmp(l, nm, strlen(nm)) != 0 || l[strlen(nm)] != ' ') continue;
      kat(&profs[i], line, sizeof line);
      if (strcmp(line, l) != 0)
        fprintf(stderr, "tps: known answer differs:\n  %s\n  %s\n", l, line);
      NQTCHK(strcmp(line, l) == 0);
      n++;
    }
  }
  NQTEQI(n, 2);
  nqfree(buf, len + 1);
}

static void tparts(void) {
  uint8_t ctx[237], pk2[8000];
  int i, j;
  memset(ctx, 'c', sizeof ctx);
  for (i = 0; i < 2; i++) {
    const prof *p = &profs[i];
    nqssz z, za, zb;
    size_t n = 0, xn = 0, at[3];
    NQTEQI(nqssize(p->alg, &z), NQOK);
    NQTEQI(nqssize(p->slh, &za), NQOK);
    NQTEQI(nqssize(p->md, &zb), NQOK);
    NQTEQI(nqskg(p->alg, pk, z.pk, sk, z.sk), NQOK);
    NQTEQI(nqsign(p->alg, sk, z.sk, msg, sizeof msg, ctx, 5, 0, sig, z.sig,
                  &n),
           NQOK);
    NQTEQI(nqvrfy(p->alg, pk, z.pk, msg, sizeof msg, ctx, 5, 0, sig, n),
           NQOK);
    /* another context, another message */
    NQTCHK(nqvrfy(p->alg, pk, z.pk, msg, sizeof msg, ctx, 4, 0, sig, n) !=
           NQOK);
    NQTCHK(nqvrfy(p->alg, pk, z.pk, msg, sizeof msg - 1, ctx, 5, 0, sig, n) !=
           NQOK);
    /* any one part changed: refused */
    at[0] = za.sig / 2;
    at[1] = za.sig + zb.sig / 2;
    at[2] = za.sig + zb.sig + 3;
    for (j = 0; j < 3; j++) {
      memcpy(s2, sig, n);
      s2[at[j]] ^= 0x04;
      NQTCHK(nqvrfy(p->alg, pk, z.pk, msg, sizeof msg, ctx, 5, 0, s2, n) !=
             NQOK);
    }
    /* a part alone is not a plain signature (the context prefix) */
    NQTCHK(nqvrfy(p->md, pk + za.pk, zb.pk, msg, sizeof msg, ctx, 5, 0,
                  sig + za.sig, zb.sig) != NQOK);
    NQTCHK(nqvrfy(p->slh, pk, za.pk, msg, sizeof msg, ctx, 5, 0, sig,
                  za.sig) != NQOK);
    /* a wrong key */
    NQTEQI(nqskg(p->alg, pk2, z.pk, x, z.sk), NQOK);
    NQTCHK(nqvrfy(p->alg, pk2, z.pk, msg, sizeof msg, ctx, 5, 0, sig, n) !=
           NQOK);
    /* the version 2 container signs, and checks the EdDSA key */
    NQTEQI(nqsxsz(p->alg, &xn), NQOK);
    NQTEQI((long)xn, (long)(z.sk + (p->alg == NQPMAX ? 57 : 32) + 32));
    NQTEQI(nqsxmk(p->alg, sk, z.sk, x, xn), NQOK);
    NQTEQI(nqsxchk(p->alg, x, xn), NQOK);
    x[z.sk + 1] ^= 1; /* P */
    NQTEQI(nqsxchk(p->alg, x, xn), NQEDEC);
    /* errors */
    NQTEQI(nqsign(p->alg, sk, z.sk, msg, sizeof msg, NULL, 0, (int)NQS512, s2,
                  z.sig, &n),
           NQENOSUP);
    NQTEQI(nqsign(p->alg, sk, z.sk, msg, sizeof msg, ctx, 237, 0, s2, z.sig,
                  &n),
           NQEARG);
    NQTEQI(nqsign(p->alg, sk, z.sk, msg, sizeof msg, NULL, 0, 0, s2,
                  z.sig - 1, &n),
           NQEBUF);
    NQTEQI(nqvrfy(p->alg, pk, z.pk - 1, msg, sizeof msg, NULL, 0, 0, sig,
                  z.sig),
           NQEDEC);
    {
      nqsctx c;
      NQTEQI(nqsini(&c, p->alg, sk, z.sk, NULL, 0, 0), NQENOSUP);
      NQTEQI(nqvini(&c, p->alg, pk, z.pk, NULL, 0, (int)NQS512), NQENOSUP);
    }
  }
  {
    nqsalg a;
    NQTEQI(nqsfind("SLH-DSA-SHAKE-256s+ML-DSA-87+Ed448", &a), NQOK);
    NQTEQI(a, NQPMAX);
    NQTEQI(nqsfind("SLH-DSA-SHAKE-128s+ML-DSA-65+Ed25519", &a), NQOK);
    NQTEQI(a, NQPSTD);
  }
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "gen") == 0) {
    char line[300];
    int i;
    printf("# noqtis profile signatures, nqsignd from fixed seed and rnd "
           "(tests/tps.c fixed())\n# name SHA3-256(pk) SHA3-256(sig)\n");
    for (i = 0; i < 2; i++) {
      kat(&profs[i], line, sizeof line);
      printf("%s\n", line);
    }
    return nqtfail != 0;
  }
  tkat();
  tparts();
  return nqtdone("tps");
}
