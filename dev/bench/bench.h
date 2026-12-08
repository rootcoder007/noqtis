/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The peer benchmark's timing loop, shared by every C and C++ driver
 * (dev/bench/run.sh). Each operation runs for BENCH_SECS seconds
 * (default 1, at least once) and prints one line of JSON:
 *   {"lib":..,"version":..,"alg":..,"op":..,"ops_per_s":..}
 * Signatures are over BMSG bytes, hashes digest BHASH bytes per call;
 * the names are noqtis's (ML-KEM-768, SLH-DSA-SHAKE-128f, SHA3-256). */
#ifndef BENCH_H
#define BENCH_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BMSG 32
#define BHASH 16384

static const char *blib = "?", *bver = "?";
static double bsecs = 1.0;
static int bfails;

static double bnow(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void binit(const char *lib, const char *ver) {
  const char *s = getenv("BENCH_SECS"), *l = getenv("BENCH_LIB");
  /* BENCH_LIB names the column when two builds of one library run */
  blib = l != NULL && *l != '\0' ? l : lib;
  bver = ver;
  if (s != NULL && atof(s) > 0)
    bsecs = atof(s);
}

/* only the algorithms named in BENCH_ALGS (blank-separated), if set */
static int bwant(const char *alg) {
  const char *s = getenv("BENCH_ALGS"), *p;
  size_t n = strlen(alg);
  if (s == NULL || *s == '\0')
    return 1;
  for (p = s; (p = strstr(p, alg)) != NULL; p += n)
    if ((p == s || p[-1] == ' ') && (p[n] == ' ' || p[n] == '\0'))
      return 1;
  return 0;
}

static void bput(const char *alg, const char *op, double ops) {
  printf("{\"lib\":\"%s\",\"version\":\"%s\",\"alg\":\"%s\",\"op\":\"%s\","
         "\"ops_per_s\":%.2f}\n", blib, bver, alg, op, ops);
  fflush(stdout);
}

static void bfail(const char *alg, const char *op) {
  fprintf(stderr, "%s: %s %s failed\n", blib, alg, op);
  bfails++;
}

/* times ok, an expression that is true when one operation succeeded */
#define BT(alg, op, ok)                                                   \
  do {                                                                    \
    long bn_ = 0;                                                         \
    int bbad_ = !(ok); /* once untimed: first-use set-up */              \
    double bt0_ = bnow(), bt_ = 0;                                        \
    if (!bbad_)                                                           \
    do {                                                                  \
      if (!(ok)) {                                                        \
        bbad_ = 1;                                                        \
        break;                                                            \
      }                                                                   \
      bn_++;                                                              \
      bt_ = bnow() - bt0_;                                                \
    } while (bt_ < bsecs);                                                \
    if (bbad_)                                                            \
      bfail(alg, op);                                                     \
    else                                                                  \
      bput(alg, op, (double)bn_ / bt_);                                   \
  } while (0)

#endif
