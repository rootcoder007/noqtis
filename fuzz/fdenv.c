/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Environment snapshots: the config reader (nqdenvcfg) and the snapshot
 * reader of nqdenvdiff and nqdenvlike, on any bytes. The first byte picks
 * which: 0 a config, which once accepted must also be taken by nqdenv;
 * 1 a snapshot, which once read must show no difference from itself;
 * 2 a recorded snapshot for nqdenvlike. Every file is read under a root
 * folder that is not there, so the machine running the fuzzer is never
 * read. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "nqd.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define ROOT "/nonexistent/noqtis-fuzz-root"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static char out[1 << 20];
  const char *s = (const char *)data + 1;
  char why[512];
  size_t n, k = 0;
  int rc;
  if (size < 1)
    return 0;
  n = size - 1;
  switch (data[0] % 3) {
  case 0:
    rc = nqdenvcfg(s, n, why, sizeof why);
    if (rc == NQOK &&
        nqdenv(ROOT, s, n, 0, out, sizeof out, &k, why, sizeof why) != NQOK)
      abort();
    break;
  case 1:
    rc = nqdenvdiff(s, n, s, n, out, sizeof out, &k, why, sizeof why);
    if (rc == NQOK && strcmp(out, "[]") != 0)
      abort();
    break;
  default:
    (void)nqdenvlike(s, n, ROOT, out, sizeof out, &k, why, sizeof why);
    break;
  }
  return 0;
}
