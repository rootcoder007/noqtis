/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over the LUKS2 token's JSON (luks/tj.c, nqlkparse):
 * what the token plugin reads from a volume's header before anything
 * else, and its unlock record (nqukinfo, nqukfac) when the JSON parses. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../luks/tj.c"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  nqlktok t;
  nqukf f;
  nqukinf in;
  size_t i;
  if (nqlkparse((const char *)data, size, &t) != NQOK) return 0;
  if (nqukinfo(t.rec, t.recn, &in) == NQOK) {
    for (i = 0; i < in.nf; i++) (void)nqukfac(t.rec, t.recn, i, &f);
  }
  nqlkfree(&t);
  return 0;
}
