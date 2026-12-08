/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Composite ML-DSA (RFC 10073) through the X.509 code, against the RFC's
 * own test vectors (vectors/comp/rfc10073.txt): each self-signed x5c
 * parses, its signature checks against its own key, the sample signature
 * s checks over m, and a changed message, ML-DSA half or traditional half
 * is refused. The three plain ML-DSA certificates of the same appendix
 * (RFC 9881) go the same way. The brainpool and P-521 composites are not
 * supported and must say so (NQENOSUP), not fail. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cap/cap.h"
#include "der/x509.h"
#include "nqt.h"

static const char m[] = "The quick brown fox jumps over the lazy dog.";

static size_t unhex(const char *h, uint8_t *o) {
  size_t n = 0;
  unsigned v;
  while (h[0] && h[1] && sscanf(h, "%2x", &v) == 1) {
    o[n++] = (uint8_t)v;
    h += 2;
  }
  return n;
}

/* the next word of *q, ended in place, or NULL (strtok is deprecated on
 * Android, and warnings are errors) */
static char *word(char **q) {
  char *w = *q;
  while (*w == ' ' || *w == '\n') w++;
  if (*w == '\0') return NULL;
  *q = w;
  while (**q != '\0' && **q != ' ' && **q != '\n') (*q)++;
  if (**q != '\0') *(*q)++ = '\0';
  return w;
}

int main(void) {
  FILE *f = fopen("vectors/comp/rfc10073.txt", "r");
  static char line[1 << 17];
  static uint8_t crt[1 << 15], pk[1 << 13], sig[1 << 14];
  int ncomp = 0, nml = 0, nsk = 0;
  NQTCHK(f != NULL);
  if (f == NULL) return nqtdone("tcomp");
  while (fgets(line, sizeof line, f) != NULL) {
    char *q = line;
    char *id = word(&q), *x = word(&q), *p = word(&q), *s = word(&q);
    size_t cn, sn;
    nqcert c;
    nqspan msg, sg;
    int comp, rc;
    if (id == NULL || id[0] == '#' || s == NULL) continue;
    cn = unhex(x, crt);
    (void)unhex(p, pk);
    sn = unhex(s, sig);
    comp = strncmp(id, "id-MLDSA", 8) == 0;
    rc = nqcprs(crt, cn, &c);
    if (comp && (strstr(id, "brainpool") || strstr(id, "P521"))) {
      /* not supported: the signature algorithm is unknown */
      NQTCHK(rc == NQENOSUP || c.salg.kind != NQXCOMP);
      nsk++;
      continue;
    }
    NQTEQI(rc, NQOK);
    if (rc != NQOK) {
      fprintf(stderr, "tcomp: %s does not parse (%d)\n", id, rc);
      continue;
    }
    NQTEQI(c.salg.kind, comp ? NQXCOMP : NQXPQ);
    NQTEQI(c.key.type, comp ? NQXKCOMP : NQXKPQ);
    /* the self-signature */
    rc = nqxvrfy(nqcxops(), &c.key, &c.salg, c.tbs, c.sig);
    NQTEQI(rc, NQOK);
    if (rc != NQOK) fprintf(stderr, "tcomp: %s: x5c does not verify\n", id);
    /* s over m */
    msg.p = (const uint8_t *)m;
    msg.n = sizeof m - 1;
    sg.p = sig;
    sg.n = sn;
    rc = nqxvrfy(nqcxops(), &c.key, &c.salg, msg, sg);
    NQTEQI(rc, NQOK);
    if (rc != NQOK) fprintf(stderr, "tcomp: %s: s does not verify\n", id);
    /* a changed message */
    msg.n--;
    NQTEQI(nqxvrfy(nqcxops(), &c.key, &c.salg, msg, sg), NQEVRFY);
    msg.n++;
    /* a changed first byte (ML-DSA's half), then last (the other's) */
    sig[0] ^= 1;
    NQTEQI(nqxvrfy(nqcxops(), &c.key, &c.salg, msg, sg), NQEVRFY);
    sig[0] ^= 1;
    sig[sn - 2] ^= 1;
    NQTEQI(nqxvrfy(nqcxops(), &c.key, &c.salg, msg, sg), NQEVRFY);
    sig[sn - 2] ^= 1;
    if (comp) ncomp++; else nml++;
  }
  fclose(f);
  printf("tcomp: %d composite, %d ML-DSA, %d not supported\n", ncomp, nml,
         nsk);
  NQTEQI(ncomp, 15);
  NQTEQI(nml, 3);
  NQTEQI(nsk, 3);
  return nqtdone("tcomp");
}
