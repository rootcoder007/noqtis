/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* randombytes() from the system for the PQClean, mlkem-native and
 * mldsa-native drivers, in place of their test-only generators */
#include <stddef.h>
#include <stdint.h>
#include <sys/random.h>

int randombytes(uint8_t *p, size_t n);
void randombytes_reset(void);

int randombytes(uint8_t *p, size_t n) {
  while (n > 0) {
    ssize_t r = getrandom(p, n, 0);
    if (r <= 0)
      return -1;
    p += r;
    n -= (size_t)r;
  }
  return 0;
}

void randombytes_reset(void) {}
