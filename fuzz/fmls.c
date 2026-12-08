/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over the other group messaging decoders: a saved
 * state past its encryption (the hook nqlfzs; a state that reads must
 * save and read again), a saved state as nqgrload reads it, a KeyPackage
 * (nqidkpi; one that verifies must have the suite and a name of 1 to
 * 255 bytes), and an identity (nqidfp, then nqidkp with it). The first
 * byte's low two bits choose; signatures are real here. Seeds
 * (NQFZSEED): bob's saved state, its plaintext, his identity and a
 * KeyPackage. */
#include "fml.h"

static fmlg fg;
static int ready = 0;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  uint8_t *b;
  (void)argc;
  (void)argv;
  if (fmlmk(0x0001, &fg) != NQOK) return 0;
  if ((b = (uint8_t *)malloc(1 + fg.stpn + fg.stn + fg.idbn + 80000)) ==
      NULL)
    return 0;
  b[0] = 0;
  memcpy(b + 1, fg.stp, fg.stpn);
  fmlseed("fmls", "state", b, 1 + fg.stpn);
  b[0] = 1;
  memcpy(b + 1, fg.st, fg.stn);
  fmlseed("fmls", "saved", b, 1 + fg.stn);
  b[0] = 3;
  memcpy(b + 1, fg.idb, fg.idbn);
  fmlseed("fmls", "id", b, 1 + fg.idbn);
  {
    size_t kn = 70000, sn = 80000;
    uint8_t *sec = (uint8_t *)malloc(sn);
    b[0] = 2;
    if (sec != NULL && nqidkp(fg.idb, fg.idbn, FMLNOW, 28, b + 1, kn, &kn,
                              sec, sn, &sn) == NQOK)
      fmlseed("fmls", "kp", b, 1 + kn);
    free(sec);
  }
  free(b);
  ready = 1;
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint8_t *in, name[300];
  size_t n, len = 0;
  nqgr *g = NULL;
  int rc;
  fzready(ready, "fmls");
  if (size < 1) return 0;
  n = size - 1;
  if ((in = fzdup(data + 1, n)) == NULL) return 0;
  switch (data[0] & 3) {
  case 0:
  case 1:
    rc = data[0] & 1 ? nqgrload(&g, fmlkey, in, n) : nqlfzs(&g, in, n);
    if (rc == NQOK) {
      nqgrinf i;
      size_t sn = 0;
      uint8_t *sv;
      nqgr *h = NULL;
      if (nqgrinfo(g, &i) != NQOK || i.me >= i.leaves) abort();
      for (uint32_t l = 0; l < i.leaves; l++)
        (void)nqgrmem(g, l, name, sizeof name, &len, NULL);
      (void)nqgrsave(g, fmlkey, NULL, 0, &sn);
      sv = (uint8_t *)malloc(sn + 1);
      if (sv != NULL && nqgrsave(g, fmlkey, sv, sn, &sn) == NQOK) {
        if (nqgrload(&h, fmlkey, sv, sn) != NQOK) abort();
        nqgrfree(h);
      }
      free(sv);
      nqgrfree(g);
    }
    break;
  case 2: {
    uint16_t cs = 0;
    char fp[NQFPLEN];
    rc = nqidkpi(in, n, &cs, name, sizeof name, &len, fp);
    if (rc == NQOK && (len == 0 || len > 255 || nqlcs_(cs) == NULL))
      abort();
    break;
  }
  default: {
    char fp[NQFPLEN];
    if (nqidfp(in, n, fp) == NQOK) {
      size_t kn = 0, sn = 0;
      rc = nqidkp(in, n, FMLNOW, 1, NULL, 0, &kn, NULL, 0, &sn);
      if (rc != NQEARG) abort();
    }
    break;
  }
  }
  free(in);
  return 0;
}
