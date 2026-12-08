/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over the ratchet tree of RFC 9420 (src/mls/tree.c):
 * the first byte picks the suite (0x0001 or 0x0022), the rest is the
 * ratchet_tree extension's encoding. A tree that reads is hashed,
 * checked for parent-hash validity, resolved at every node into an
 * array of the tree's width, and must encode to the bytes it came
 * from. */
#include "fml.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const nqlcs *c;
  nqltree t;
  nqlr r;
  nqlw w = {0};
  uint8_t h[NQLHMAX], *in;
  uint32_t *res, fdp[32];
  size_t used;
  if (size < 1) return 0;
  c = nqlcs_(data[0] & 1 ? 0x0022 : 0x0001);
  in = fzdup(data + 1, size - 1);
  if (in == NULL) return 0;
  r.p = in, r.n = size - 1, r.err = NQOK;
  if (nqltdec(&t, &r) != NQOK) {
    free(in);
    return 0;
  }
  used = size - 1 - r.n;
  if (t.nl == 0 || t.nl > NQLMAXL) abort();
  (void)nqlthash(c, &t, nqltroot(t.nl), NULL, 0, h);
  (void)nqltphok(c, &t);
  res = (uint32_t *)malloc(nqltwid(t.nl) * sizeof *res);
  for (uint32_t x = 0; res != NULL && x < nqltwid(t.nl); x++) {
    size_t n = 0;
    nqltres(&t, x, res, &n);
    if (n > nqltwid(t.nl)) abort();
  }
  for (uint32_t l = 0; l < t.nl; l++) {
    size_t n = 0;
    nqltfdp(&t, l, fdp, &n);
  }
  free(res);
  if (nqltenc(&t, &w) != NQOK || w.n != used || memcmp(w.p, in, used) != 0)
    abort();
  nqlwfree(&w);
  nqltfree(&t);
  free(in);
  return 0;
}
