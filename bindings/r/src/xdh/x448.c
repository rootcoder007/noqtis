/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* X448 (RFC 7748 section 5), for the X448 + FrodoKEM hybrids, over the
 * field of xdh/f448.h. The ladder swaps under a mask and inverts
 * with the fixed exponent p - 2: time depends on neither the scalar nor
 * the point. A public key, the multiple of u = 5, goes through Ed448's
 * fixed-base comb instead (nqe4bu). */
#include <string.h>

#include "core/int.h"
#include "ed/ed.h"
#include "xdh/f448.h"
#include "xdh/xdh.h"

/* the ladder's state, from the allocator in the kernel build (NQWK):
 * the inlined field arithmetic over it made a stack frame of almost
 * 2 KiB, and a kernel stack has 8 to 16 */
typedef struct {
  uint8_t e[56];
  fe x1, x2, z2, x3, z3, a, b, c, d;
} lad;

/* nine field elements: each product lands in a temporary that is dead
 * by then; the swap still owed is returned */
static uint32_t ladder(lad *w, const uint8_t *k, const uint8_t *u) {
  /* DA, CB, AA, BB in this order (a is read before it is squared),
   * from one call site: eleven inlined copies of mul made the frame */
  f4w *const pr[4] = {w->d, w->c, w->a, w->b};
  const f4w *const py[4] = {w->a, w->b, w->a, w->b};
  uint32_t swap = 0, kt;
  int t, j;
  memcpy(w->e, k, 56);
  w->e[0] &= 252;
  w->e[55] |= 128;
  unpack(w->x1, u);
  memset(w->x2, 0, sizeof w->x2);
  w->x2[0] = 1;
  memset(w->z2, 0, sizeof w->z2);
  memcpy(w->x3, w->x1, sizeof w->x3);
  memset(w->z3, 0, sizeof w->z3);
  w->z3[0] = 1;
  for (t = 447; t >= 0; t--) {
    kt = (uint32_t)(w->e[t >> 3] >> (t & 7)) & 1u;
    swap ^= kt;
    cswap(w->x2, w->x3, swap);
    cswap(w->z2, w->z3, swap);
    swap = kt;
    add(w->a, w->x2, w->z2);
    sub(w->b, w->x2, w->z2);
    add(w->c, w->x3, w->z3);
    sub(w->d, w->x3, w->z3);
    for (j = 0; j < 4; j++) mul(pr[j], pr[j], py[j]);
    add(w->x3, w->d, w->c);
    sqr(w->x3, w->x3);
    sub(w->z3, w->d, w->c);
    sqr(w->z3, w->z3);
    mul(w->z3, w->z3, w->x1);
    sub(w->z2, w->a, w->b); /* E */
    mul(w->x2, w->a, w->b);
    mul1(w->b, w->z2, 39081);
    add(w->b, w->b, w->a);
    mul(w->z2, w->b, w->z2);
  }
  return swap;
}

/* x2 / z2, encoded into e (its own frame: inv's, apart from the
 * ladder's) */
static void fin(lad *w, uint32_t swap) {
  cswap(w->x2, w->x3, swap);
  cswap(w->z2, w->z3, swap);
  inv(w->z2, w->z2);
  mul(w->x2, w->x2, w->z2);
  pack(w->e, w->x2);
}

int nqx448(uint8_t *out, const uint8_t *k, const uint8_t *u) {
  uint8_t z = 0;
  int i;
  if (out == NULL || k == NULL || u == NULL) return NQEARG;
  {
    NQWK(lad, w);
    if (NQWKNO(w)) return NQEMEM;
    fin(w, ladder(w, k, u));
    for (i = 0; i < 56; i++) z |= w->e[i];
    memcpy(out, w->e, 56);
    NQWKEND(w);
  }
  /* whether the shared secret is zero is public: the peer chose u */
  NQXPUB(&z, 1);
  return z == 0 ? NQEVRFY : NQOK;
}

int nqx448b(uint8_t *pk, const uint8_t *sk) {
  uint8_t z = 0;
  int i;
  if (pk == NULL || sk == NULL) return NQEARG;
  /* through Ed448's fixed-base comb (ed/ed448.c) */
  nqe4bu(pk, sk);
  for (i = 0; i < 56; i++) z |= pk[i];
  NQXPUB(&z, 1);
  return z == 0 ? NQEVRFY : NQOK;
}
