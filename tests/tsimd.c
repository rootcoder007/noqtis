/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The vector paths against the portable C (src/core/cpu.h): the checks
 * of the differential fuzz target fuzz/fsimd.c, on a fixed set of
 * inputs, every operation and parameter set at several lengths.
 *
 * NQSIMDWANT=avx2 fails the test unless the AVX2 paths are the ones the
 * library chose (with sha: the SHA extensions too; a64s2: the ARMv8
 * SHA-256 instructions; neon: the NEON transforms and sponges), and
 * NQSIMDWANT=none unless it chose the portable C:
 * CI's canary that a vector leg really ran the vector code, and that a
 * CPU without AVX2 (an emulator's) gets the fallback. */
#include "../fuzz/fsimd.c"

int main(void) {
  static uint8_t in[1200];
  uint64_t x = 0x9e3779b97f4a7c15u;
  unsigned n, i;
  const char *want = getenv("NQSIMDWANT");
  printf("tsimd: vector units %s\n",
         nqcpu() ? "in use" : "absent or off (portable C only)");
  if (want != NULL && strstr(want, "avx2") != NULL &&
      (nqcpu() & NQCAVX2) == 0) {
    puts("tsimd: AVX2 wanted, the portable C chosen");
    return 1;
  }
  if (want != NULL && strstr(want, "sha") != NULL &&
      (nqcpu() & NQCSHA) == 0) {
    puts("tsimd: the SHA extensions wanted, not chosen");
    return 1;
  }
  if (want != NULL && strstr(want, "a64s2") != NULL &&
      (nqcpu() & NQCA64S2) == 0) {
    puts("tsimd: the ARMv8 SHA-256 instructions wanted, not chosen");
    return 1;
  }
  if (want != NULL && strstr(want, "neon") != NULL) {
#ifdef NQNEON
    if ((nqcpu() & NQCNEON) == 0) {
      puts("tsimd: NEON wanted, the portable C chosen");
      return 1;
    }
#else
    puts("tsimd: NEON wanted, not compiled in");
    return 1;
#endif
  }
  if (want != NULL && strcmp(want, "none") == 0 && nqcpu() != 0) {
    puts("tsimd: the portable C wanted, a vector path chosen");
    return 1;
  }
  for (n = 0; n < 96; n++) {
    size_t len = 1 + (size_t)(n * 37) % sizeof in;
    for (i = 0; i < len; i++) {
      x ^= x << 13;
      x ^= x >> 7;
      x ^= x << 17;
      in[i] = (uint8_t)x;
    }
    in[0] = (uint8_t)n; /* every operation and set in turn */
    LLVMFuzzerTestOneInput(in, len);
  }
  puts("tsimd: ok");
  return 0;
}
