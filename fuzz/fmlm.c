/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over the messages of a group (nqgrdec, RFC 9420
 * sections 6.3 and 12.4.2), as bob in a group of alice, bob and carol,
 * from the state saved at start. Input: a byte (bit 0: suite 0x0022,
 * else 0x0001; bit 1: the rest is a whole PrivateMessage, through
 * nqgrdec; else bits 2-3 the content type (1 application, 2 proposal,
 * 3 Commit) and bit 4 the sender, alice or carol), a byte of generation,
 * then the PrivateMessageContent as if decrypted (the hook nqlfzm),
 * signatures stubbed. A message that moves the group on is followed by
 * one of bob's own, a save and a load. Seeds (NQFZSEED): the contents
 * of alice's application message, of her update Commit, and of her
 * Commits adding dave and removing carol. */
#include "fml.h"

static fmlg fg[2];
static int ready = 0;

/* the plaintext of a's message msg (nqlfzp's job: the hook of grp.c that
 * opens a message without acting on it) */
static void seed(int i, const char *nm, nqgr *b, const uint8_t *msg,
                 size_t n) {
  uint8_t *pt = (uint8_t *)malloc(n + 2), ct = 0;
  uint32_t s = 0;
  size_t ptn = 0;
  if (pt != NULL && nqlfzp(b, msg, n, pt + 2, n, &ptn, &ct, &s) == NQOK) {
    pt[0] = (uint8_t)(i | (ct << 2) | (s == 2 ? 16 : 0));
    pt[1] = 0;
    fmlseed("fmlm", nm, pt, ptn + 2);
  }
  free(pt);
}

static void seeds(int i) {
  fmlg *f = &fg[i];
  nqgr *a = NULL, *b = NULL;
  uint8_t o[70000], kd[70000], sd[80000], idd[8192];
  size_t on = 0, kdn = sizeof kd, sdn = sizeof sd, iddn = 0;
  char nm[32];
  uint32_t rm = 2;
  const uint8_t *kp[1] = {kd};
  if (getenv("NQFZSEED") == NULL) return;
  if (nqgrload(&b, fmlkey, f->st, f->stn) != NQOK) return;
  if (nqgrenc(f->a, (const uint8_t *)"hello", 5, o, sizeof o, &on) == NQOK) {
    snprintf(nm, sizeof nm, "app%d", i);
    seed(i, nm, b, o, on);
  }
  /* Commits from alice's state as it is (a copy each: save and load) */
  for (int k = 0; k < 3; k++) {
    size_t sn = 0;
    uint8_t *sv;
    (void)nqgrsave(f->a, fmlkey, NULL, 0, &sn);
    sv = (uint8_t *)malloc(sn);
    if (sv == NULL || nqgrsave(f->a, fmlkey, sv, sn, &sn) != NQOK ||
        nqgrload(&a, fmlkey, sv, sn) != NQOK) {
      free(sv);
      continue;
    }
    free(sv);
    if (k == 1) {
      (void)nqidkg(f->cs, (const uint8_t *)"dave", 4, idd, sizeof idd,
                   &iddn);
      (void)nqidkp(idd, iddn, FMLNOW, 28, kd, kdn, &kdn, sd, sdn, &sdn);
    }
    if ((k == 0 && nqgrcmt(a, NULL, NULL, 0, NULL, 0, FMLNOW) == NQOK) ||
        (k == 1 && nqgrcmt(a, kp, &kdn, 1, NULL, 0, FMLNOW) == NQOK) ||
        (k == 2 && nqgrcmt(a, NULL, NULL, 0, &rm, 1, FMLNOW) == NQOK)) {
      if (nqgrout(a, NQGRCOMMIT, o, sizeof o, &on) == NQOK) {
        snprintf(nm, sizeof nm, "commit%d-%d", i, k);
        seed(i, nm, b, o, on);
      }
    }
    nqgrfree(a);
    a = NULL;
  }
  nqgrfree(b);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  if (fmlmk(0x0001, &fg[0]) != NQOK || fmlmk(0x0022, &fg[1]) != NQOK)
    return 0;
  seeds(0);
  seeds(1);
  ready = 1;
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  fzin in = {data, size};
  unsigned m = fzbyte(&in), gen = fzbyte(&in);
  fmlg *f = &fg[m & 1];
  nqgr *g = NULL;
  uint8_t *pt, *o;
  size_t on = 0;
  uint32_t s = 0;
  int rc, kind = 0;
  fzready(ready, "fmlm");
  if (nqgrload(&g, fmlkey, f->st, f->stn) != NQOK) abort();
  nqlfzsig = 1;
  pt = fzdup(in.p, in.n);
  o = (uint8_t *)malloc(in.n + 1);
  if (pt == NULL || o == NULL) {
    rc = NQEMEM;
  } else if (m & 2) {
    rc = nqgrdec(g, pt, in.n, &kind, &s, o, in.n, &on);
  } else {
    s = m & 16 ? 2 : 0;
    rc = nqlfzm(g, s, gen, (uint8_t)((m >> 2) & 3), pt, in.n, &kind, o,
                in.n, &on);
  }
  if (rc == NQOK && kind == NQGRAPP && on > in.n) abort();
  if (rc == NQOK && kind == NQGREPOCH) {
    uint8_t e[16384], *sv;
    size_t en = 0, sn = 0;
    nqgr *h = NULL;
    if (nqgrenc(g, (const uint8_t *)"x", 1, e, sizeof e, &en) != NQOK)
      abort();
    (void)nqgrsave(g, fmlkey, NULL, 0, &sn);
    sv = (uint8_t *)malloc(sn + 1);
    if (sv != NULL && nqgrsave(g, fmlkey, sv, sn, &sn) == NQOK) {
      if (nqgrload(&h, fmlkey, sv, sn) != NQOK) abort();
      nqgrfree(h);
    }
    free(sv);
  }
  nqlfzsig = 0;
  free(pt);
  free(o);
  nqgrfree(g);
  return 0;
}
