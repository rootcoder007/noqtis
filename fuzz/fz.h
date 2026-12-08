/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Shared by the libFuzzer targets in fuzz/: where the fixture files are,
 * a signature stub that accepts everything (so a target reaches every
 * check after a signature), and a reader that cuts an input into
 * length-prefixed pieces.
 *
 * Fixtures are read from $NQFIX, else from fix/ beside the target (where
 * fuzz/build.sh copies them), else from tests/vectors/der/local. */
#ifndef NQFZ_H
#define NQFZ_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "core/json.h"
#include "der/x509.h"

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static char fzdir[512];

/* Sets fzdir from $NQFIX or argv[0]. */
static inline void fzinit(char ***argv) {
  const char *e = getenv("NQFIX");
  const char *a = argv != NULL && *argv != NULL ? (*argv)[0] : NULL;
  const char *s;
  char probe[600];
  FILE *f;
  if (e != NULL && *e != 0) {
    snprintf(fzdir, sizeof fzdir, "%s", e);
    return;
  }
  snprintf(fzdir, sizeof fzdir, "tests/vectors/der/local");
  if (a == NULL || (s = strrchr(a, '/')) == NULL ||
      (size_t)(s - a) + 5 >= sizeof fzdir) {
    return;
  }
  snprintf(probe, sizeof probe, "%.*s/fix/rsa_root.der", (int)(s - a), a);
  f = fopen(probe, "rb");
  if (f != NULL) {
    fclose(f);
    snprintf(fzdir, sizeof fzdir, "%.*s/fix", (int)(s - a), a);
  }
}

/* A fixture as a fresh buffer (free with nqfree(p, *n + 1)); NULL when it
 * cannot be read. */
static inline uint8_t *fzread(const char *name, size_t *n) {
  char path[700], *b = NULL;
  snprintf(path, sizeof path, "%s/%s", fzdir, name);
  if (nqreadf(path, (size_t)1 << 22, &b, n) != NQOK) {
    fprintf(stderr, "fuzz: no fixture %s\n", path);
    return NULL;
  }
  return (uint8_t *)b;
}

/* Writes n bytes to dir/name with stdio: fixture files in subfolders,
 * which nqcwrite (one name, no '/') does not write. 1 on success. */
static inline int fzput(const char *dir, const char *name, const void *b,
                        size_t n) {
  char path[800];
  FILE *f;
  int ok;
  snprintf(path, sizeof path, "%s/%s", dir, name);
  f = fopen(path, "wb");
  if (f == NULL) {
    fprintf(stderr, "fuzz: cannot write %s\n", path);
    return 0;
  }
  ok = fwrite(b, 1, n, f) == n;
  ok = fclose(f) == 0 && ok;
  if (!ok) fprintf(stderr, "fuzz: cannot write %s\n", path);
  return ok;
}

/* A target whose set-up failed would only ever return at once and look
 * like a clean run: stop instead, so the failure is seen. */
static inline void fzready(int ready, const char *target) {
  if (!ready) {
    fprintf(stderr, "%s: set-up failed (see above); not fuzzing\n",
            target);
    abort();
  }
}

/* A fixture certificate, parsed; its bytes stay allocated for the life
 * of the process (the parse points into them). 0 when it is missing. */
static inline int fzcert(const char *name, nqcert *c) {
  size_t n = 0;
  uint8_t *b = fzread(name, &n);
  if (b == NULL) return 0;
  if (nqcprs(b, n, c) != NQOK) {
    fprintf(stderr, "fuzz: %s does not parse\n", name);
    nqfree(b, n + 1);
    return 0;
  }
  return 1;
}

static inline int fzyes(void *user, const nqxvreq *r) {
  (void)user;
  /* touch what the callback is given */
  return r->msg.n > 0 && r->sig.n > 0 && r->key->spki.n > 0 ? NQOK
                                                              : NQEVRFY;
}

static inline int fzsha1(void *user, const uint8_t *in, size_t len,
                         uint8_t out[20]) {
  /* not SHA-1: any 20 bytes do for the parsers */
  uint8_t d[32];
  (void)user;
  nqhash(NQS256, in, len, d, 32);
  memcpy(out, d, 20);
  return NQOK;
}

/* the stub: every signature verifies */
static const nqxops fzops = {fzyes, fzsha1, NULL};

/* The seed nqencd takes for alg: m (ML-KEM), m || salt (HQC), u || salt
 * (FrodoKEM; u for eFrodoKEM), the post-quantum part's then the scalar
 * (the hybrids). */
static inline size_t fzeseed(int alg) {
  switch (alg) {
  case NQHQC128: return 32;
  case NQHQC192: return 40;
  case NQHQC256: return 48;
  case NQFR640A: case NQFR640S: return 48;
  case NQFR976A: case NQFR976S: return 72;
  case NQFR1344A: case NQFR1344S: return 96;
  case NQEFR640A: case NQEFR640S: return 16;
  case NQEFR976A: case NQEFR976S: return 24;
  case NQEFR1344A: case NQEFR1344S: return 32;
  case NQXWING: return 64;
  case NQXFR640: return 48 + 32;
  case NQXFR976: return 72 + 56;
  case NQXFR1344: return 96 + 56;
  default: return 32;
  }
}

/* The seed nqkkgd takes for alg: d || z (ML-KEM), seed_kem (HQC),
 * s || seedSE || z (FrodoKEM), the seed (the hybrids). */
static inline size_t fzkseed(int alg) {
  switch (alg) {
  case NQHQC128: case NQHQC192: case NQHQC256: return 32;
  case NQFR640A: case NQFR640S: return 64;
  case NQFR976A: case NQFR976S: return 88;
  case NQFR1344A: case NQFR1344S: return 112;
  case NQEFR640A: case NQEFR640S: return 48;
  case NQEFR976A: case NQEFR976S: return 64;
  case NQEFR1344A: case NQEFR1344S: return 80;
  case NQXWING: return 32;
  case NQXFR640: return 64;
  case NQXFR976: return 96;
  case NQXFR1344: return 112;
  default: return 64;
  }
}

/* ---- cutting an input ---- */

typedef struct {
  const uint8_t *p;
  size_t n;
} fzin;

/* One byte (0 when the input is used up). */
static inline unsigned fzbyte(fzin *in) {
  unsigned b;
  if (in->n == 0) return 0;
  b = in->p[0];
  in->p++;
  in->n--;
  return b;
}

/* The next piece: a two-byte big-endian length, then that many bytes
 * (fewer when the input ends first). */
static inline const uint8_t *fzpart(fzin *in, size_t *n) {
  size_t k = (size_t)fzbyte(in) << 8;
  const uint8_t *p;
  k |= fzbyte(in);
  if (k > in->n) k = in->n;
  p = in->p;
  in->p += k;
  in->n -= k;
  *n = k;
  return p;
}

/* A fresh copy of exactly n bytes (one for n 0), so that ASan sees a
 * read past the end of each piece; free() it. NULL only when out of
 * memory. */
static inline uint8_t *fzdup(const uint8_t *p, size_t n) {
  uint8_t *b = (uint8_t *)malloc(n != 0 ? n : 1);
  if (b != NULL && n != 0) memcpy(b, p, n);
  return b;
}

#endif /* NQFZ_H */
