/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over joining a group (nqgrjoin, RFC 9420 section
 * 12.4.3.1) past the Welcome's encryption: bob, whose KeyPackage was
 * added to a group of alice, bob and carol, reads a GroupSecrets and a
 * GroupInfo from the input as if decrypted (the hook nqlfzj), with
 * signatures stubbed so that every check after them is reached. Input:
 * a byte (bit 0: suite 0x0022, else 0x0001; bit 1: the whole input is a
 * Welcome, through nqgrjoin itself), then the GroupSecrets as a piece
 * (fz.h), then the GroupInfo. A group that is joined is used: a
 * message, an update Commit, a save and a load. */
#include "fml.h"

static fmlg fg[2];
static int ready = 0;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  if (fmlmk(0x0001, &fg[0]) != NQOK || fmlmk(0x0022, &fg[1]) != NQOK)
    return 0;
  for (int i = 0; i < 2; i++) {
    uint8_t *s = (uint8_t *)malloc(3 + fg[i].gsn + fg[i].gin);
    char nm[16];
    s[0] = (uint8_t)i;
    s[1] = (uint8_t)(fg[i].gsn >> 8), s[2] = (uint8_t)fg[i].gsn;
    memcpy(s + 3, fg[i].gs, fg[i].gsn);
    memcpy(s + 3 + fg[i].gsn, fg[i].gi, fg[i].gin);
    snprintf(nm, sizeof nm, "join%d", i);
    fmlseed("fmlw", nm, s, 3 + fg[i].gsn + fg[i].gin);
    free(s);
  }
  ready = 1;
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  fzin in = {data, size};
  unsigned m = fzbyte(&in);
  fmlg *f = &fg[m & 1];
  nqgr *g = NULL;
  uint8_t *gs, *gi;
  size_t gsn;
  const uint8_t *p;
  int rc;
  fzready(ready, "fmlw");
  nqlfzsig = 1;
  if (m & 2) {
    gi = fzdup(in.p, in.n);
    rc = gi == NULL ? NQEMEM
                    : nqgrjoin(&g, f->idb, f->idbn, f->bsec, f->bsecn, gi,
                               in.n);
    free(gi);
  } else {
    p = fzpart(&in, &gsn);
    gs = fzdup(p, gsn);
    gi = fzdup(in.p, in.n);
    rc = gs == NULL || gi == NULL
             ? NQEMEM
             : nqlfzj(&g, f->idb, f->idbn, f->bsec, f->bsecn, gs, gsn, gi,
                      in.n);
    free(gs);
    free(gi);
  }
  if (rc == NQOK) {
    uint8_t o[16384];
    size_t on = 0, sn = 0;
    nqgrinf i;
    nqgr *h = NULL;
    uint8_t *sv;
    if (nqgrinfo(g, &i) != NQOK || i.leaves == 0 || i.me >= i.leaves)
      abort();
    (void)nqgrenc(g, (const uint8_t *)"x", 1, o, sizeof o, &on);
    if (nqgrcmt(g, NULL, NULL, 0, NULL, 0, FMLNOW) == NQOK) nqgrdrop(g);
    (void)nqgrsave(g, fmlkey, NULL, 0, &sn);
    sv = (uint8_t *)malloc(sn + 1);
    if (sv != NULL && nqgrsave(g, fmlkey, sv, sn, &sn) == NQOK) {
      if (nqgrload(&h, fmlkey, sv, sn) != NQOK) abort();
      nqgrfree(h);
    }
    free(sv);
  }
  nqgrfree(g);
  nqlfzsig = 0;
  return 0;
}
