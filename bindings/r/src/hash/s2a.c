/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* SHA-256 with the ARMv8 SHA-256 instructions, chosen at run time by
 * sha2.c (core/cpu.h). Built with a per-function target attribute; an
 * empty file elsewhere. */
#include "core/cpu.h"
#include "hash/s2.h"

#if defined(NQS2A)
#include <arm_neon.h>

#if defined(__clang__)
#define NQSHA2T __attribute__((target("sha2")))
#else
#define NQSHA2T __attribute__((target("+sha2")))
#endif

NQSHA2T void nqs2ar(uint32_t h[8], const uint8_t *p, size_t nb) {
  uint32x4_t s0 = vld1q_u32(h), s1 = vld1q_u32(h + 4), s0k, s1k, t, s2;
  uint32x4_t m[4];
  int i;
  while (nb-- > 0) {
    s0k = s0;
    s1k = s1;
    for (i = 0; i < 16; i++) {
      if (i < 4) {
        m[i] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16 * i)));
      } else {
        m[i & 3] = vsha256su1q_u32(vsha256su0q_u32(m[i & 3], m[(i + 1) & 3]),
                                   m[(i + 2) & 3], m[(i + 3) & 3]);
      }
      t = vaddq_u32(m[i & 3], vld1q_u32(nqs2k + 4 * i));
      s2 = s0;
      s0 = vsha256hq_u32(s0, s1, t);
      s1 = vsha256h2q_u32(s1, s2, t);
    }
    s0 = vaddq_u32(s0, s0k);
    s1 = vaddq_u32(s1, s1k);
    p += 64;
  }
  vst1q_u32(h, s0);
  vst1q_u32(h + 4, s1);
}

#else
/* ISO C wants something in a translation unit */
typedef int nqs2anone;
#endif
