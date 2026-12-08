/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over the vault's parsers (cli/vlt.c, noqtis-vault(1)):
 * the first byte picks the input: 3 mod 4 a vault-state file (~/.noqtis/
 * vault-state, read before its MACs are checked), else odd the index's
 * plaintext, even the header. What a vault holds is under a key, so a fuzzer
 * reaches past these only with the key; these are what reads bytes
 * before any tag is checked. Built with the tool's sources (fuzz/build.sh). */
#include <stddef.h>
#include <stdint.h>

int ncvfz(const uint8_t *b, size_t n);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)ncvfz(data, size);
  return 0;
}
