/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target: the fast paths of Ed25519, X25519, SHA-2 and
 * SLH-DSA's hashing against the portable ones, aborting on any
 * difference. This file builds src/ed/ed.c and src/xdh/x25519.c a second
 * time with the ten-limb field of xdh/f25519.h (NQF25519P), their
 * functions renamed nq* -> pq*, beside the library's 51-bit ones; SHA-256
 * and SHA-512 run with the vector units on and off (nqcpuoff). The first
 * byte picks the test:
 *   0  a field or point operation (nqedop) on 64 bytes, malformed and
 *      non-canonical encodings included, and its verdict
 *   1  key generation, signing (Ed25519, ctx, ph) and verification
 *   2  verification of any 96 bytes as a key and a signature: both
 *      verdicts equal, and an accepted key canonical, of order L (no
 *      small-order part), S below L (RFC 8032 5.1.7, cofactorless)
 *   3  X25519 with any scalar and point, and the base-point shortcut
 *   4  SHA-256, SHA-512 and eight-lane compressions, vector against
 *      portable
 *   5  SLH-DSA's batched F against one call at a time (SHA-2 and
 *      SHAKE sets) */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "core/cpu.h"
#include "core/int.h"
#include "ed/ed.h"
#include "hash/h.h"
#include "slh/in.h"
#include "xdh/xdh.h"

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* the portable build of the same files */
#define NQF25519P 1
#define nqedkg pqedkg
#define nqedsign pqedsign
#define nqedsignz pqedsignz
#define nqedvrfy pqedvrfy
#define nqedbu pqedbu
#define nqedtck pqedtck
#define nqedop pqedop
#define nqx25519 pqx25519
#define nqx25519b pqx25519b
#undef NQED_H
#include "ed/ed.h"
#undef NQXDH_H
#include "xdh/xdh.h"
#include "../src/ed/ed.c"
#include "../src/xdh/x25519.c"
#undef nqedkg
#undef nqedsign
#undef nqedsignz
#undef nqedvrfy
#undef nqedbu
#undef nqedtck
#undef nqedop
#undef nqx25519
#undef nqx25519b

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

static void same(const void *a, const void *b, size_t n) {
  if (memcmp(a, b, n) != 0) abort();
}

static void tsig(const uint8_t *d, size_t n) {
  uint8_t sk[32], p1[32], p2[32], s1[64], s2[64], ctx[8];
  int ph, r1, r2;
  size_t cl;
  if (n < 34) return;
  memcpy(sk, d, 32);
  ph = d[32] % 3;
  cl = d[33] % 9;
  if (n - 34 < cl) return;
  memcpy(ctx, d + 34, cl);
  d += 34 + cl;
  n -= 34 + cl;
  if (ph == 2 && n < NQEDPH) return;
  if (ph == 2) n = NQEDPH;
  r1 = nqedkg(sk, p1);
  r2 = pqedkg(sk, p2);
  if (r1 != r2 || r1 != NQOK) abort();
  same(p1, p2, 32);
  r1 = nqedsign(sk, d, n, ctx, cl, ph, s1);
  r2 = pqedsign(sk, d, n, ctx, cl, ph, s2);
  if (r1 != r2 || r1 != NQOK) abort();
  same(s1, s2, 64);
  if (nqedvrfy(p1, d, n, ctx, cl, ph, s1) != NQOK) abort();
  if (pqedvrfy(p1, d, n, ctx, cl, ph, s1) != NQOK) abort();
  s1[sk[0] % 64] ^= (uint8_t)(1u << (n % 8));
  if (nqedvrfy(p1, d, n, ctx, cl, ph, s1) == NQOK) abort();
  if (pqedvrfy(p1, d, n, ctx, cl, ph, s1) == NQOK) abort();
}

/* any 96 bytes as pk || sig over the rest */
static void tvfy(const uint8_t *d, size_t n) {
  int r1, r2, i;
  uint8_t o[32];
  if (n < 96) return;
  r1 = nqedvrfy(d, d + 96, n - 96, NULL, 0, 0, d + 32);
  r2 = pqedvrfy(d, d + 96, n - 96, NULL, 0, 0, d + 32);
  if (r1 != r2) abort();
  if (r1 != NQOK) return;
  /* accepted: the key decodes, has no small-order part, S < L (lb:
   * L's bytes, from ed.c) */
  if (nqedop(11, d, o) != 0 || o[0] != 1) abort();
  for (i = 31; i >= 0 && d[64 + i] == lb[i]; i--) {
  }
  if (i < 0 || d[64 + i] > lb[i]) abort();
}

static void tx(const uint8_t *d, size_t n) {
  uint8_t a[32], b[32];
  int r1, r2;
  if (n < 64) return;
  r1 = nqx25519(a, d, d + 32);
  r2 = pqx25519(b, d, d + 32);
  if (r1 != r2) abort();
  same(a, b, 32);
  r1 = nqx25519b(a, d);
  r2 = pqx25519b(b, d);
  if (r1 != r2) abort();
  same(a, b, 32);
  {
    static const uint8_t nine[32] = {9};
    (void)pqx25519(b, d, nine); /* the ladder, from the base point */
    same(a, b, 32);
  }
}

static void tsha(const uint8_t *d, size_t n) {
  uint8_t a[64], b[64];
  uint32_t h0[8][8], h1[8][8];
  const uint8_t *bl[8];
  unsigned i, k;
  nqcpuoff(1);
  nqs256(d, n, a);
  nqs512(d, n, b);
  nqcpuoff(0);
  nqs256(d, n, a + 32);
  same(a, a + 32, 32);
  nqs512(d, n, a);
  same(a, b, 64);
  if (n < 64 + 32) return;
  k = d[0] % 8 + 1;
  for (i = 0; i < k; i++) {
    memcpy(h0[i], d + 64, 32);
    memcpy(h1[i], d + 64, 32);
    bl[i] = d + (i * 7) % (n - 63);
  }
  nqcpuoff(1);
  nqs2cn(h0, bl, k);
  nqcpuoff(0);
  nqs2cn(h1, bl, k);
  same(h0, h1, sizeof(uint32_t) * 8 * k);
}

static void tslh(const uint8_t *d, size_t n) {
  const nqslp *p;
  static nqslc c;
  uint8_t x0[8][NQSLNMX], x1[8][NQSLNMX], ad[8][32], *xp[8];
  const uint8_t *ap[8];
  unsigned i, k;
  if (n < 2) return;
  p = &nqsltab[d[0] % NQSLNSET];
  k = d[1] % 8 + 1;
  if (n < 2 + p->n + 8 * (32 + (size_t)p->n)) return;
  (void)nqslini(&c, p, d + 2, NULL);
  d += 2 + p->n;
  for (i = 0; i < k; i++) {
    memcpy(ad[i], d, 32);
    memcpy(x0[i], d + 32, p->n);
    memcpy(x1[i], d + 32, p->n);
    d += 32 + p->n;
    ap[i] = ad[i];
    xp[i] = x0[i];
  }
  nqslfp(&c, ap, xp, k);
  for (i = 0; i < k; i++) nqslth(&c, ad[i], x1[i], 1, x1[i]);
  for (i = 0; i < k; i++) same(x0[i], x1[i], p->n);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint8_t o1[32], o2[32];
  if (size < 2) return 0;
  switch (data[0] % 6) {
  case 0:
    if (size >= 66) {
      int r1 = nqedop(data[1], data + 2, o1);
      int r2 = pqedop(data[1], data + 2, o2);
      if (r1 != r2 || r1 == 1) abort();
      same(o1, o2, 32);
    }
    break;
  case 1: tsig(data + 1, size - 1); break;
  case 2: tvfy(data + 1, size - 1); break;
  case 3: tx(data + 1, size - 1); break;
  case 4: tsha(data + 1, size - 1); break;
  default: tslh(data + 1, size - 1); break;
  }
  return 0;
}
