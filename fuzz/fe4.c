/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target: the fast paths of Ed448 and X448 against the
 * portable ones, aborting on any difference. This file builds
 * src/ed/ed448.c and src/xdh/x448.c a second time with the 28-bit
 * limbs of xdh/f448.h (NQF448P), their functions renamed nq* -> pq*,
 * beside the library's 56-bit ones. The first byte picks the test:
 *   0  a field or point operation (nqe4op) on 114 bytes, malformed and
 *      non-canonical encodings included, and its verdict
 *   1  key generation, signing and verification
 *   2  verification of any 171 bytes as a key and a signature: both
 *      verdicts equal, and an accepted key canonical and of order L, S
 *      below L (RFC 8032 5.2.7)
 *   3  X448 with any scalar and point, and the base-point shortcut */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "ed/ed.h"
#include "xdh/xdh.h"

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define NQF448P 1
#define nqe4kg pqe4kg
#define nqe4sign pqe4sign
#define nqe4vrfy pqe4vrfy
#define nqe4bu pqe4bu
#define nqe4tck pqe4tck
#define nqe4op pqe4op
#define nqx448 pqx448
#define nqx448b pqx448b
#undef NQED_H
#include "ed/ed.h"
#undef NQXDH_H
#include "xdh/xdh.h"
#include "../src/ed/ed448.c"
#include "../src/xdh/x448.c"
#undef nqe4kg
#undef nqe4sign
#undef nqe4vrfy
#undef nqe4bu
#undef nqe4tck
#undef nqe4op
#undef nqx448
#undef nqx448b

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

static void same(const void *a, const void *b, size_t n) {
  if (memcmp(a, b, n) != 0) abort();
}

static void tsig(const uint8_t *d, size_t n) {
  uint8_t sk[57], p1[57], p2[57], s1[114], s2[114], ctx[8];
  size_t cl;
  if (n < 58) return;
  memcpy(sk, d, 57);
  cl = d[57] % 9;
  if (n - 58 < cl) return;
  memcpy(ctx, d + 58, cl);
  d += 58 + cl;
  n -= 58 + cl;
  if (nqe4kg(sk, p1) != NQOK || pqe4kg(sk, p2) != NQOK) abort();
  same(p1, p2, 57);
  if (nqe4sign(sk, d, n, ctx, cl, s1) != NQOK) abort();
  if (pqe4sign(sk, d, n, ctx, cl, s2) != NQOK) abort();
  same(s1, s2, 114);
  if (nqe4vrfy(p1, d, n, ctx, cl, s1) != NQOK) abort();
  if (pqe4vrfy(p1, d, n, ctx, cl, s1) != NQOK) abort();
  s1[sk[0] % 114] ^= (uint8_t)(1u << (n % 8));
  if (nqe4vrfy(p1, d, n, ctx, cl, s1) == NQOK) abort();
  if (pqe4vrfy(p1, d, n, ctx, cl, s1) == NQOK) abort();
}

static void tvfy(const uint8_t *d, size_t n) {
  uint8_t o[57];
  int r1, r2, i;
  if (n < 171) return;
  r1 = nqe4vrfy(d, d + 171, n - 171, NULL, 0, d + 57);
  r2 = pqe4vrfy(d, d + 171, n - 171, NULL, 0, d + 57);
  if (r1 != r2) abort();
  if (r1 != NQOK) return;
  {
    uint8_t in[114];
    memcpy(in, d, 57);
    memset(in + 57, 0, 57);
    if (nqe4op(10, in, o) != 0 || o[0] != 1) abort();
  }
  /* S below L (lb: L's bytes, from ed448.c) */
  for (i = 56; i >= 0 && d[114 + i] == lb[i]; i--) {
  }
  if (i < 0 || d[114 + i] > lb[i]) abort();
}

static void tx(const uint8_t *d, size_t n) {
  uint8_t a[56], b[56], u[56];
  int r1, r2;
  if (n < 112) return;
  r1 = nqx448(a, d, d + 56);
  r2 = pqx448(b, d, d + 56);
  if (r1 != r2) abort();
  same(a, b, 56);
  r1 = nqx448b(a, d);
  r2 = pqx448b(b, d);
  if (r1 != r2) abort();
  same(a, b, 56);
  memset(u, 0, sizeof u);
  u[0] = 5;
  (void)pqx448(b, d, u); /* the ladder, from the base point */
  same(a, b, 56);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint8_t o1[57], o2[57];
  if (size < 2) return 0;
  switch (data[0] % 4) {
  case 0:
    if (size >= 116) {
      int r1 = nqe4op(data[1], data + 2, o1);
      int r2 = pqe4op(data[1], data + 2, o2);
      if (r1 != r2 || r1 == 1) abort();
      same(o1, o2, 57);
    }
    break;
  case 1: tsig(data + 1, size - 1); break;
  case 2: tvfy(data + 1, size - 1); break;
  default: tx(data + 1, size - 1); break;
  }
  return 0;
}
