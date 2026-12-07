/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over the vault's parsers (cli/vlt.c, noqtis-vault(1)):
 * the first byte picks the index's plaintext (odd) or the header (even),
 * the rest is the input. What a vault holds is under a key, so a fuzzer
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
