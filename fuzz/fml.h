/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Shared by the group messaging targets (fuzz/fml*.c): a fixed random
 * source, so that a crash reproduces; a group of alice, bob and carol
 * made at start, bob's view of it; the plaintexts inside a Welcome and a
 * saved state, which the targets fuzz behind their encryption (the hooks
 * of src/mls/mls.h, with signatures stubbed by nqlfzsig). With
 * NQFZSEED=<dir> set, the set-up also writes seed inputs to <dir>. */
#ifndef NQFML_H
#define NQFML_H

#include "fz.h"
#include "hash/h.h"
#include "mls/mls.h"

#define FMLNOW ((uint64_t)1796000000)

/* a counter through SHAKE256: the same bytes on every run */
static uint64_t fmlctr;

static inline int fmlrng(uint8_t *b, size_t n, void *u) {
  uint8_t c[8];
  (void)u;
  for (int i = 0; i < 8; i++) c[i] = (uint8_t)(fmlctr >> (8 * i));
  fmlctr++;
  nqshk(256, c, 8, b, n);
  return 0;
}

typedef struct {
  uint16_t cs;
  uint8_t ida[8192], idb[8192], idc[8192];
  size_t idan, idbn, idcn;
  uint8_t *bsec, *gs, *gi; /* bob's KeyPackage secret; the Welcome's */
  size_t bsecn, gsn, gin;
  uint8_t *st;             /* bob's saved state, and its plaintext */
  size_t stn;
  uint8_t *stp;
  size_t stpn;
  nqgr *a, *b;             /* alice's and bob's views, epoch 1 */
} fmlg;

static const uint8_t fmlkey[32] = {7};

/* the GroupSecrets and GroupInfo of the Welcome w for KeyPackage secret
 * sec (its init key) */
static inline int fmlopen(const nqlcs *c, const uint8_t *sec, size_t secn,
                   const uint8_t *w, size_t wn, fmlg *f) {
  nqlr r = {w, wn, NQOK}, br = {sec, secn, NQOK}, isk, ss, egi;
  nqlw gs = {0};
  nqlep e;
  uint8_t wk[NQLKMAX], nn[NQLNN];
  int rc = NQEVRFY;
  (void)nqlrn(&br, 7);
  isk = nqlrv(&br);
  (void)nqlrn(&r, 6);
  ss = nqlrv(&r);
  egi = nqlrv(&r);
  while (ss.n > 0 && ss.err == NQOK && rc != NQOK) {
    nqlr ref = nqlrv(&ss), k = nqlrv(&ss), t = nqlrv(&ss);
    (void)ref;
    rc = nqldwl(c, isk.p, "Welcome", egi.p, egi.n, k.p, k.n, t.p, t.n, &gs);
  }
  if (rc != NQOK || egi.n < NQLTAG) return NQEVRFY;
  r.p = gs.p, r.n = gs.n, r.err = NQOK;
  {
    nqlr js = nqlrv(&r);
    rc = nqlksj(c, js.p, NULL, NULL, 0, &e);
  }
  if (rc == NQOK) rc = nqlxwl(c, e.welc, c->nh, "key", NULL, 0, wk, c->nk);
  if (rc == NQOK) rc = nqlxwl(c, e.welc, c->nh, "nonce", NULL, 0, nn, NQLNN);
  f->gi = (uint8_t *)malloc(egi.n);
  if (rc == NQOK && f->gi != NULL)
    rc = nqlopen(c, wk, nn, NULL, 0, egi.p, egi.n, f->gi);
  f->gin = egi.n - NQLTAG;
  f->gs = fzdup(gs.p, gs.n);
  f->gsn = gs.n;
  nqlwfree(&gs);
  return rc;
}

/* a saved state's plaintext */
static inline int fmlplain(const uint8_t *st, size_t n, uint8_t **p, size_t *pn) {
  const nqlcs *a = nqlcs_(0x0022);
  if (n < 5 + NQLNN + NQLTAG) return NQEDEC;
  *pn = n - 5 - NQLNN - NQLTAG;
  *p = (uint8_t *)malloc(*pn + 1);
  return nqlopen(a, fmlkey, st + 5, st, 5, st + 5 + NQLNN, n - 5 - NQLNN,
                 *p);
}

static inline void fmlseed(const char *t, const char *name, const void *b,
                    size_t n) {
  const char *d = getenv("NQFZSEED");
  char p[700];
  if (d == NULL || *d == 0) return;
  snprintf(p, sizeof p, "%s/%s", d, t);
  (void)fzput(p, name, b, n);
}

/* the group of alice, bob and carol in suite cs */
static inline int fmlmk(uint16_t cs, fmlg *f) {
  uint8_t kb[70000], kc[70000], *sc = NULL, *w = NULL;
  size_t kbn = sizeof kb, kcn = sizeof kc, scn = 0, wn = 0;
  const uint8_t *kp[2] = {kb, kc};
  size_t kpn[2];
  int rc;
  memset(f, 0, sizeof *f);
  f->cs = cs;
  nqsetrng(fmlrng, NULL);
  rc = nqidkg(cs, (const uint8_t *)"alice", 5, f->ida, sizeof f->ida,
              &f->idan);
  if (rc == NQOK)
    rc = nqidkg(cs, (const uint8_t *)"bob", 3, f->idb, sizeof f->idb,
                &f->idbn);
  if (rc == NQOK)
    rc = nqidkg(cs, (const uint8_t *)"carol", 5, f->idc, sizeof f->idc,
                &f->idcn);
  f->bsecn = scn = 80000;
  f->bsec = (uint8_t *)malloc(f->bsecn);
  sc = (uint8_t *)malloc(scn);
  if (rc == NQOK)
    rc = nqidkp(f->idb, f->idbn, FMLNOW, 28, kb, kbn, &kbn, f->bsec,
                f->bsecn, &f->bsecn);
  if (rc == NQOK)
    rc = nqidkp(f->idc, f->idcn, FMLNOW, 28, kc, kcn, &kcn, sc, scn, &scn);
  kpn[0] = kbn, kpn[1] = kcn;
  if (rc == NQOK) rc = nqgrnew(&f->a, f->ida, f->idan, (const uint8_t *)"g", 1);
  if (rc == NQOK) rc = nqgrcmt(f->a, kp, kpn, 2, NULL, 0, FMLNOW);
  if (rc == NQOK) rc = nqgrout(f->a, NQGRWELCOME, NULL, 0, &wn);
  if (rc == NQEARG) {
    w = (uint8_t *)malloc(wn);
    rc = nqgrout(f->a, NQGRWELCOME, w, wn, &wn);
  }
  if (rc == NQOK) rc = nqgrmerge(f->a);
  if (rc == NQOK)
    rc = nqgrjoin(&f->b, f->idb, f->idbn, f->bsec, f->bsecn, w, wn);
  if (rc == NQOK) rc = fmlopen(nqlcs_(cs), f->bsec, f->bsecn, w, wn, f);
  if (rc == NQOK) rc = nqgrsave(f->b, fmlkey, NULL, 0, &f->stn);
  if (rc == NQEARG) {
    f->st = (uint8_t *)malloc(f->stn);
    rc = nqgrsave(f->b, fmlkey, f->st, f->stn, &f->stn);
  }
  if (rc == NQOK) rc = fmlplain(f->st, f->stn, &f->stp, &f->stpn);
  free(sc);
  free(w);
  if (rc != NQOK) fprintf(stderr, "fml: set-up for 0x%04x: %s\n", cs,
                          nqerr(rc));
  return rc;
}

#endif /* NQFML_H */
