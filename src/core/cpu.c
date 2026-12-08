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
#endif

#ifdef NQX64
static unsigned probe(void) {
  unsigned b, c;
  unsigned long long x;
#if defined(__GNUC__) || defined(__clang__)
  unsigned a, d;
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
  if ((c & (1u << 27)) == 0 || (c & (1u << 28)) == 0) return 0;
#if defined(__GNUC__) || defined(__clang__)
  {
    unsigned lo, hi;
    __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    x = ((unsigned long long)hi << 32) | lo;
  }
  __cpuid_count(7, 0, a, b, c, d);
#else
  x = _xgetbv(0);
  __cpuidex(r, 7, 0);
  b = (unsigned)r[1];
#endif
  if ((x & 6u) != 6u) return 0;
  return (b & (1u << 5)) ? NQCAVX2 : 0; /* CPUID.7.0:EBX bit 5, AVX2 */
}
#elif defined(NQA64)
static unsigned probe(void) {
  return NQCNEON;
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
