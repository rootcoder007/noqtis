/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over the relay of `noqtis chat` (cli/chat.c,
 * docs/spec/msg.md section 5.10): the input is a run of requests, each
 * an op byte, a two-byte length and a body, served in order by one relay
 * that is emptied after the input. An answer never exceeds what a client
 * reads (16 MiB and 4 KiB). */
#include "fz.h"
#include "cli.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  fzin in = {data, size};
  while (in.n > 0) {
    unsigned op = fzbyte(&in);
    size_t n, an = 0;
    const uint8_t *p = fzpart(&in, &n);
    uint8_t *b = fzdup(p, n);
    if (b == NULL) break;
    (void)ncrone((uint8_t)op, b, n, &an);
    if (an > ((size_t)16 << 20) + 4096) abort();
    free(b);
  }
  ncrfree();
  return 0;
}
