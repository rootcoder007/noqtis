/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Run-time CPU feature detection: see cpu.h. */
#include <string.h>

#include "core/cpu.h"
#include "core/int.h"

#if defined(NQX64) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
#elif defined(NQX64)
#include <intrin.h>
#elif defined(NQA64) && defined(__linux__)
#include <sys/auxv.h>
#endif

#ifdef NQX64
static unsigned probe(void) {
  unsigned b, c, f = 0;
  unsigned long long x = 0;
#if defined(__GNUC__) || defined(__clang__)
  unsigned a, d, c7;
  if (__get_cpuid_max(0, NULL) < 7) return 0;
  __cpuid(1, a, b, c, d);
#else
  int r[4];
  __cpuid(r, 0);
  if (r[0] < 7) return 0;
  __cpuid(r, 1);
  c = (unsigned)r[2];
#endif
  /* OSXSAVE and AVX; then XCR0: the OS saves the XMM and YMM state */
  if ((c & (1u << 27)) != 0 && (c & (1u << 28)) != 0) {
#if defined(__GNUC__) || defined(__clang__)
    unsigned lo, hi;
    __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    x = ((unsigned long long)hi << 32) | lo;
#else
    x = _xgetbv(0);
#endif
  }
  /* the SHA extensions need SSSE3 and SSE4.1 beside them (CPUID.1:ECX
   * bits 9 and 19), not the YMM state */
  if ((c & (1u << 9)) == 0 || (c & (1u << 19)) == 0) c = 0;
#if defined(__GNUC__) || defined(__clang__)
  __cpuid_count(7, 0, a, b, c7, d);
  (void)c7;
#else
  __cpuidex(r, 7, 0);
  b = (unsigned)r[1];
#endif
  /* GCC for MinGW does not align the stack to 32 bytes for the AVX2
   * values it keeps there (GCC bug 54412): an aligned store to one
   * faults on Windows, so that compiler keeps to the portable C */
#if !(defined(__MINGW32__) && !defined(__clang__))
  if ((x & 6u) == 6u && (b & (1u << 5))) f |= NQCAVX2; /* EBX 5: AVX2 */
#else
  (void)x;
#endif
  if (c != 0 && (b & (1u << 29))) f |= NQCSHA;         /* EBX 29: SHA */
  return f;
}
#elif defined(NQA64)
static unsigned probe(void) {
  unsigned f = NQCNEON;
#if defined(__APPLE__)
  f |= NQCA64S2; /* every Apple arm64 processor */
#elif defined(__linux__)
  if (getauxval(AT_HWCAP) & (1ul << 6)) f |= NQCA64S2; /* HWCAP_SHA2 */
#endif
  return f;
}
#else
static unsigned probe(void) {
  return 0;
}
#endif

/* -1 until the first call; threads that race to fill it in all store
 * the same value */
static volatile int found = -1;
static volatile int off = 0;

unsigned nqcpu(void) {
  int f = found;
  if (f < 0) {
    f = (int)probe();
#ifndef NQFREE
    {
      char b[8];
      const char *e = nqenv("NOQTIS_NOSIMD", b, sizeof b);
      if (e != NULL && e[0] != '\0' && strcmp(e, "0") != 0) f = 0;
    }
#endif
    found = f;
  }
  return off ? 0u : (unsigned)f;
}

void nqcpuoff(int o) {
  off = o != 0;
}
