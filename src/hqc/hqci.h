/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* HQC internals shared by the files of the module (and its tests). */
#ifndef NQHQI_H
#define NQHQI_H

#include <stddef.h>
#include <stdint.h>

#include "noqtis.h"

/* bounds over the three parameter sets (HQC-256 is the largest) */
#define NQHQNW 901   /* 64-bit words of a vector of length n */
#define NQHQNB 7205  /* bytes of a vector of length n */
#define NQHQN1 90    /* Reed-Solomon length */
#define NQHQK 32     /* message bytes */
#define NQHQD 29     /* Reed-Solomon correcting capacity */
#define NQHQWM 150   /* the largest of w, we, wr */
#define NQHQCTM 14421
#define NQHQPKM 7237

typedef struct {
  uint32_t n;      /* ambient length, a prime */
  uint32_t n1;     /* Reed-Solomon length */
  uint32_t n2;     /* duplicated Reed-Muller length */
  uint32_t w;      /* weight of x and y */
  uint32_t we;     /* weight of e */
  uint32_t wr;     /* weight of r1 and r2 */
  uint32_t k;      /* message bytes, the RS dimension */
  uint32_t dl;     /* RS correcting capacity delta */
  uint32_t mu;     /* floor(2^32 / n), for Barrett */
  uint32_t thr;    /* rejection threshold of the 24-bit samples */
  size_t nw;       /* words of a vector of length n */
  size_t nb;       /* bytes of a vector of length n */
  size_t vw;       /* words of v (n1 n2 bits, whole words) */
  size_t vb;       /* bytes of v */
  size_t pk, sk, ct;
  uint64_t top;    /* the valid bits of the last word */
} nqhqp;

/* the parameters of alg; NULL when alg is not an HQC set */
const nqhqp *nqhqpar(nqkalg alg);

/* Keeps a helper out of line: inlined into its caller, the locals of
 * the decoders would add up to more than a kernel stack frame (1 KiB)
 * should hold. */
#if defined(__GNUC__) || defined(__clang__)
#define NQHQNI __attribute__((__noinline__))
#elif defined(_MSC_VER)
#define NQHQNI __declspec(noinline)
#else
#define NQHQNI
#endif

/* Tells a constant-time checker that a secret-derived value may be
 * public. Used only where the specification accepts it: whether a draw of
 * the key-generation sampler is kept (it was below the rejection threshold
 * and did not repeat an earlier position). */
#ifndef NQHQDCL
#define NQHQDCL(ptr, len) ((void)(ptr), (void)(len))
#endif

/* kem.c, for the masked decapsulation: the public h of ek's seed, H(ek),
 * and the key pair again from the 32-byte decapsulation key (seed_kem):
 * ek (public), y and sigma (secret), unmasked but constant time. The
 * scratch t of nqhqexp is NQHQXT words: nqhqmul's, then three vectors. */
#define NQHQXT (NQHQMT + 3 * NQHQNW)
void nqhqpubh(const nqhqp *p, uint64_t *h, const uint8_t *seed);
void nqhqhek(const nqhqp *p, uint8_t hek[32], const uint8_t *ek);
void nqhqexp(const nqhqp *p, const uint8_t *dk, uint8_t *ek, uint64_t *y,
             uint8_t *sig, uint64_t *t);
/* mdec.c: the masked decapsulation of a checked sk and ct; NQOK, or the
 * random source's error */
int nqhqmdec(const nqhqp *p, const uint8_t *sk, const uint8_t *ct,
             uint8_t *ss);

/* o = a * b mod (x^n - 1); o may be a or b. Constant time. t is the
 * scratch, NQHQMT words (about 130 KB: off the stack, see NQWK), wiped
 * on return. */
#define NQHQMT (2 * NQHQNW + 16 * NQHQNW + 256)
void nqhqmul(const nqhqp *p, uint64_t *o, const uint64_t *a,
             const uint64_t *b, uint64_t *t);

/* Reed-Solomon over GF(256): k message bytes to n1 codeword bytes, and
 * back, correcting up to dl byte errors. */
void nqhqrse(const nqhqp *p, uint8_t *cw, const uint8_t *msg);
void nqhqrsd(const nqhqp *p, uint8_t *msg, const uint8_t *cw);

/* duplicated Reed-Muller RM(1,7): n1 bytes to vw words, and back */
void nqhqrme(const nqhqp *p, uint64_t *cw, const uint8_t *msg);
void nqhqrmd(const nqhqp *p, uint8_t *msg, const uint64_t *cw);

#endif /* NQHQI_H */
