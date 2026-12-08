/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* First-order Boolean masking for the masked SLH-DSA PRF (internal): a
 * mask generator, masked Keccak-f[1600] with SHAKE256 on top, and a
 * masked SHA-256 compression.
 *
 * A masked value x is two shares x0, x1 with x = x0 ^ x1, each uniform
 * on its own. Linear steps act share by share. AND is Trichina's gadget
 * with a fresh random word, its second operand refreshed first, so the
 * two operands' sharings are independent even when they come from the
 * same value. SHA-256's additions use the Kogge-Stone carry chain on
 * shares (Coron, Grossschaedl, Tibouchi and Vadnan, FSE 2015): the
 * carries are generate and propagate words combined by masked ANDs, and
 * every carry bit is a XOR of disjoint terms, so the OR of the plain
 * algorithm is a XOR on shares.
 *
 * The bitsliced SHA-256 (nqms2bx) runs 64 compressions at once, one bit
 * of each lane's word per 64-bit plane: rotations and shifts rename
 * planes, and an addition is a ripple carry of masked ANDs shared by the
 * 64 lanes, which is what makes masking every SLH-DSA PRF affordable.
 *
 * The masks come from ChaCha12 (RFC 8439's block function, 12 rounds) keyed
 * from nqrand: they must
 * be unpredictable, and they are drawn by the hundred per hash, so the
 * generator is the fast cipher rather than a SHAKE. In the TVLA
 * control (NQLKZM) every mask is zero. Opaque volatile copies keep the
 * compiler from recombining shares; in a TVLA build they pass each share
 * word to the leakage hook. */
#ifndef NQMSK_H
#define NQMSK_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "core/cpu.h"
#include "core/int.h"
#include "core/lk.h"

/* key stream blocks per refill: eight for the AVX2 refill (eight blocks
 * at once), else one, which keeps the generator small enough for a
 * kernel's stack frames */
#ifdef NQX64
#define NQMRBL 8
#else
#define NQMRBL 1
#endif

typedef struct {
  uint8_t k[32];          /* ChaCha12 key */
  uint8_t b[64 * NQMRBL]; /* the current key stream blocks */
  uint32_t ctr;
  unsigned pos;
} nqmrg;

/* Keys g from nqrand; NQOK or the error of nqrand. */
int nqmrini(nqmrg *g);
/* The next NQMRBL blocks into b (pos back to 0). */
void nqmrfil(nqmrg *g);

/* The masks are drawn a word at a time, millions of them a signature:
 * inline, with the refill out of line. Zero only in the TVLA control. */
static inline uint32_t nqmr32(nqmrg *g) {
  uint32_t v;
  if (g->pos + 4 > sizeof g->b) nqmrfil(g);
  memcpy(&v, g->b + g->pos, sizeof v); /* any byte order will do */
  g->pos += 4;
  return NQLKZM(v);
}

static inline uint64_t nqmr64(nqmrg *g) {
  uint64_t v;
  if (g->pos + 8 > sizeof g->b) nqmrfil(g);
  memcpy(&v, g->b + g->pos, sizeof v);
  g->pos += 8;
  return NQLKZM(v);
}

/* Random bytes for a share (zero in the TVLA control). */
void nqmrb(nqmrg *g, uint8_t *out, size_t n);

/* Bitslices 32 values, one share at a time (linear): o[b] gets bit b of
 * v[j] as its bit j, for b < bits (bits at most 32). nqmub is the
 * inverse: v[j] gets bit j of o[b] as its bit b, the bits above zero.
 * With AVX2 a byte-wise movemask per plane, else a 32 x 32 bit
 * transpose; the same words either way. */
void nqmbs(uint32_t *o, const uint32_t v[32], int bits);
void nqmub(uint32_t v[32], const uint32_t *o, int bits);

/* A Keccak sponge on shares: rate in bytes, dom the padding byte (0x06
 * for SHA-3, 0x1f for SHAKE); share 1 of the input is in1's first in1len
 * bytes and zero after them (a masked prefix, a public rest); otherwise
 * as nqmshk. */
void nqmkec(uint8_t *out0, uint8_t *out1, size_t outlen,
            const uint8_t *in0, const uint8_t *in1, size_t inlen,
            size_t in1len, size_t rate, uint8_t dom, nqmrg *g);

/* SHAKE256 of in0 ^ in1 (in1 NULL: share 1 all zero, a public input)
 * into out0 ^ out1. */
void nqmshk(uint8_t *out0, uint8_t *out1, size_t outlen,
            const uint8_t *in0, const uint8_t *in1, size_t inlen,
            nqmrg *g);

/* One SHA-256 compression: the chaining value h (public) with the block
 * b0 ^ b1 (64 bytes) gives o0 ^ o1 (the new chaining value, masked). */
void nqms2(const uint32_t h[8], const uint8_t b0[64], const uint8_t b1[64],
           uint32_t o0[8], uint32_t o1[8], nqmrg *g);

/* The same for cnt (at most NQMSBL) lanes at once, bitsliced: lane l's
 * block is b0 + 64 l (and b1 + 64 l), its result o0 + 8 l, o1 + 8 l.
 * Its working state m (about 15 KB) comes from the caller, which keeps
 * it off the stack (see NQWK); it is wiped on return. */
#define NQMSBL 64
typedef struct {
  uint64_t w[16][2][32], st[8][2][32];
  uint64_t t1[2][32], t2[2][32], u[2][32], v[2][32], k[2][32];
} nqms2bw;
/* pre (at most 16): how many leading message words are public in every
 * lane (share 1 zero there); those rounds run in the clear. */
void nqms2bx(const uint32_t h[8], const uint8_t *b0, const uint8_t *b1,
             unsigned cnt, unsigned pre, uint32_t *o0, uint32_t *o1,
             nqms2bw *m, nqmrg *g);

/* For the tests: z0 ^ z1 = (x0 ^ x1) + (y0 ^ y1) mod 2^32. */
void nqmsadd(uint32_t z[2], const uint32_t x[2], const uint32_t y[2],
             nqmrg *g);

#endif /* NQMSK_H */
