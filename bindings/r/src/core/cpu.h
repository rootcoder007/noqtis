/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Which vector units the code may use, decided at run time (internal).
 *
 * x86-64: the AVX2 paths compile into every build (GCC and clang mark
 * those functions NQAVX2, so the rest of the library stays baseline
 * x86-64), and run only when CPUID reports AVX2 and XGETBV says the
 * operating system saves the YMM registers. AArch64: NEON is part of
 * the architecture. A freestanding build (NQFREE, NQKERN) has none of
 * this: the vector headers need a C library, and a kernel has its own
 * rules for vector registers; the portable C runs there.
 *
 * NOQTIS_NOSIMD=1 in the environment, read once, or nqcpuoff(1) (the
 * tests) forces the portable C everywhere; every result is the same
 * either way. */
#ifndef NQCPU_H
#define NQCPU_H

/* MemorySanitizer cannot see what CPUID, XGETBV or the vector code
 * write, and would flag their results: its builds, and any build with
 * -DNQNOVEC, have the portable C alone */
#if defined(__has_feature)
#if __has_feature(memory_sanitizer)
#define NQNOVEC 1
#endif
#endif

#if !defined(NQFREE) && !defined(NQNOVEC) && \
    (defined(__x86_64__) || defined(_M_X64)) && !defined(_M_ARM64EC)
#define NQX64 1
#if defined(__GNUC__) || defined(__clang__)
#define NQAVX2 __attribute__((__target__("avx2")))
#else
#define NQAVX2
#endif
#endif

#if !defined(NQFREE) && !defined(NQNOVEC) && \
    (defined(__aarch64__) || defined(_M_ARM64)) && \
    (defined(__ARM_NEON) || defined(_M_ARM64))
#define NQA64 1
#endif

/* The vector forms of the ML-KEM and ML-DSA transforms and of the four
 * SHAKE sponges (NQVX): AVX2 on x86-64 (mlkem/avx.c, mldsa/avx.c), NEON
 * on AArch64 with GCC or clang (mlkem/neon.c, mldsa/neon.c); NQCVX is the
 * feature bit that lets them run. MSVC on arm64 keeps the portable C:
 * its NEON types are not the ones the code is written for. */
#if defined(NQX64)
#define NQVX 1
#define NQCVX NQCAVX2
#elif defined(NQA64) && (defined(__GNUC__) || defined(__clang__))
#define NQVX 1
#define NQNEON 1
#define NQCVX NQCNEON
#endif

#define NQCAVX2 1u  /* AVX2 usable */
#define NQCNEON 2u  /* NEON (always, on AArch64) */
#define NQCSHA 4u   /* x86-64: the SHA extensions, with SSSE3 and SSE4.1 */
#define NQCA64S2 8u /* AArch64: the SHA-256 instructions */

/* The units above that this process may use; 0 when forced off. */
unsigned nqcpu(void);
/* Test hook: 1 forces the portable C, 0 goes back to what nqcpu found. */
void nqcpuoff(int off);

#endif /* NQCPU_H */
