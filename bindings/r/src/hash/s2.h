/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The vector SHA-256 compressions sha2.c dispatches to (s2x.c on
 * x86-64, s2a.c on aarch64); internal. */
#ifndef NQS2_H
#define NQS2_H

#include <stddef.h>
#include <stdint.h>

#include "core/cpu.h"

/* the files with vector code, with GCC and clang (their target
 * attributes) */
#if defined(NQX64) && (defined(__GNUC__) || defined(__clang__))
#define NQS2X 1
#elif defined(NQS2A) && (defined(__GNUC__) || defined(__clang__))
#define NQS2A 1
#endif

/* the round constants, FIPS 180-4 4.2.2 */
extern const uint32_t nqs2k[64];

#if defined(NQS2X)
/* nb blocks of p into h, with the SHA extensions (NQCSHA) */
void nqs2ni(uint32_t h[8], const uint8_t *p, size_t nb);
/* lane i: h[i] with the block b[i], eight at once (NQCAVX2) */
void nqs2v8(uint32_t h[8][8], const uint8_t *const b[8]);
#elif defined(NQS2A)
/* nb blocks of p into h, with the SHA-256 instructions (NQCA64S2) */
void nqs2ar(uint32_t h[8], const uint8_t *p, size_t nb);
#endif

#endif /* NQS2_H */
