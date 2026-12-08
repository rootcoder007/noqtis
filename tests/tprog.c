/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* nqprogline (src/core/bar.c), the line every binding draws: the ASCII
 * and the UTF-8 forms of each stage, the done line, a label, a buffer too
 * small, and nqprogtty off with NOQTIS_PROGRESS=0. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "nqt.h"

static int is(const char *got, const char *want) {
  if (strcmp(got, want) == 0) return 1;
  fprintf(stderr, "tprog: got  [%s]\n       want [%s]\n", got, want);
  return 0;
}

int main(void) {
  char b[400];
  size_t n;
  /* ASCII: a signature at tree 4 of 9, 8 s in */
  n = nqprogline(b, sizeof b, NQPSIGN, 3, 9, 8000, 0, NULL);
  NQTCHK(n == strlen(b));
  NQTCHK(is(b, "noqtis: | Signing with SLH-DSA  [######..............]  "
               "33%  4 of 9 trees  0:08, about 0:16 left"));
  /* UTF-8, with a label: 3 eighths into the 8th cell */
  n = nqprogline(b, sizeof b, NQPSIGN, 3, 9, 8000, NQPUTF8, "Making the key");
  NQTCHK(n != 0);
  NQTCHK(is(b, "\xe2\xa0\x8b Making the key  \xe2\x96\x95"
               "\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88\xe2\x96\x88"
               "\xe2\x96\x88\xe2\x96\x8b             \xe2\x96\x8f  33%  "
               "tree 4 of 9 \xc2\xb7 0:08 \xc2\xb7 about 0:16 left"));
  /* bytes, and a stream of unknown length */
  nqprogline(b, sizeof b, NQPHASH, 3 * 1048576 + 512 * 1024,
             10 * 1048576, 61000, 0, NULL);
  NQTCHK(is(b, "noqtis: - Hashing  [#######.............]  35%  3.5 MiB "
               "of 10.0 MiB  1:01, about 1:53 left"));
  nqprogline(b, sizeof b, NQPDATA, 2048, 0, 1500, 0, "Encrypting");
  NQTCHK(is(b, "noqtis: \\ Encrypting  2.0 KiB  0:01"));
  /* Argon2id: percent and times only */
  nqprogline(b, sizeof b, NQPKDF, 2, 12, 400, 0, NULL);
  NQTCHK(is(b, "noqtis: | Deriving the key (Argon2id)  [###.................]"
               "  16%  0:00, about 0:02 left"));
  /* the end of a stage */
  nqprogline(b, sizeof b, NQPKDF, 12, 12, 1250, NQPUTF8, NULL);
  NQTCHK(is(b, "\xe2\x9c\x93 Deriving the key (Argon2id): done in 0:01"));
  nqprogline(b, sizeof b, NQPSIGN, 9, 9, 71000, 0, NULL);
  NQTCHK(is(b, "noqtis: Signing with SLH-DSA: done in 1:11"));
  /* too small: 0, and the buffer stays a string */
  NQTCHK(nqprogline(b, 10, NQPSIGN, 3, 9, 8000, 0, NULL) == 0);
  NQTCHK(strlen(b) < 10);
  NQTCHK(nqprogline(NULL, 0, NQPSIGN, 0, 9, 0, 0, NULL) == 0);
  /* NOQTIS_PROGRESS=0 turns the default bar off, =1 on */
#ifdef _WIN32
  _putenv("NOQTIS_PROGRESS=0");
#else
  setenv("NOQTIS_PROGRESS", "0", 1);
#endif
  NQTCHK(nqprogtty() == 0);
#ifdef _WIN32
  _putenv("NOQTIS_PROGRESS=1");
#else
  setenv("NOQTIS_PROGRESS", "1", 1);
#endif
#if !defined(NQFREE) && !defined(NQNOTTY)
  NQTCHK(nqprogtty() == 1);
#endif
  return nqtdone("tprog");
}
