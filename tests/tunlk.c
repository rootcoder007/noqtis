/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The unlock module (nqukseal, nqukopen, nqukinfo, nqukfac, nqukcal,
 * nqukkey, nqukp11, nqukp11at, nqukfido, nqukfidopin): round trips with the
 * passphrase alone and with one, two and three factors; every factor
 * required (left out, a wrong secret, another public part); a wrong
 * passphrase; every byte of a record changed; cut and lengthened
 * records; the parameter limits and the caller's floor, refused before
 * Argon2id runs; the arguments refused; calibration; and, against the
 * software token of tests/p11/tok.c, an ML-KEM and an Ed25519 key of a
 * PKCS #11 token as the factor (with its PIN wrong, and another key).
 * FIDO2 needs an authenticator and a touch: here only its refusal
 * without one (or without libfido2); the combination it goes through
 * is the one the other kinds test. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L /* setenv, symlink */
/* NetBSD declares symlink only for X/Open 500 or _NETBSD_SOURCE */
#if defined(__NetBSD__)
#define _NETBSD_SOURCE 1
#endif
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h> /* symlink */
#endif

#include "noqtis.h"
#include "nqt.h"

#define M 8192u /* the smallest record: 8 MiB, so the tests run fast */

static const uint8_t pw[] = "correct horse battery staple";
static uint8_t key[64], out[64], rec[8192], rec2[8192];

/* a factor of kind k with a public part and a secret from the seed s */
static void fake(nqukf *f, int k, uint8_t s, size_t publen) {
  size_t i;
  memset(f, 0, sizeof *f);
  f->kind = k;
  f->has = 1;
  f->publen = publen;
  for (i = 0; i < publen; i++) f->pub[i] = (uint8_t)(s + i);
  for (i = 0; i < 32; i++) f->sec[i] = (uint8_t)(s * 3 + i);
}

static int opens(const nqukf *f, size_t nf, const uint8_t *r, size_t n) {
  size_t kl = 0;
  memset(out, 0xa5, sizeof out);
  return nqukopen(pw, sizeof pw - 1, f, nf, M, r, n, out, sizeof out, &kl);
}

static void basic(void) {
  size_t n = 0, kl = 0, i;
  nqukinf in;
  nqukf f;
  int zero;
  for (i = 0; i < sizeof key; i++) key[i] = (uint8_t)(i * 11 + 1);
  NQTEQI(nqukseal(pw, sizeof pw - 1, M, 1, 1, NULL, 0, key, 32, rec,
                  sizeof rec, &n),
         NQOK);
  NQTEQI(n, NQUKFIX + 32 + 16);
  NQTEQI(nqukopen(pw, sizeof pw - 1, NULL, 0, M, rec, n, out, sizeof out,
                  &kl),
         NQOK);
  NQTEQI(kl, 32);
  NQTEQM(out, key, 32);
  NQTEQI(nqukinfo(rec, n, &in), NQOK);
  NQTCHK(in.m == M && in.t == 1 && in.p == 1 && in.klen == 32 && in.nf == 0);
  NQTEQI(nqukfac(rec, n, 0, &f), NQEARG);
  /* the size first, with NQEBUF */
  NQTEQI(nqukseal(pw, sizeof pw - 1, M, 1, 1, NULL, 0, key, 64, rec,
                  10, &n),
         NQEBUF);
  NQTEQI(n, NQUKFIX + 64 + 16);
  NQTEQI(nqukseal(pw, sizeof pw - 1, M, 1, 0, NULL, 0, key, 64, rec,
                  sizeof rec, &n),
         NQOK);
  NQTEQI(nqukinfo(rec, n, &in), NQOK);
  NQTEQI(in.p, NQUKP);
  NQTEQI(nqukopen(pw, sizeof pw - 1, NULL, 0, M, rec, n, out, 63, &kl),
         NQEBUF);
  NQTEQI(kl, 64);
  NQTEQI(nqukopen(pw, sizeof pw - 1, NULL, 0, M, rec, n, out, 64, &kl),
         NQOK);
  NQTEQM(out, key, 64);
  /* a wrong passphrase: NQEVRFY and nothing of the key left */
  memset(out, 0xa5, sizeof out);
  NQTEQI(nqukopen((const uint8_t *)"correct horse battery stapl", 27, NULL,
                  0, M, rec, n, out, sizeof out, &kl),
         NQEVRFY);
  for (zero = 1, i = 0; i < sizeof out; i++) zero &= out[i] == 0;
  NQTCHK(zero && kl == 0);
  /* the caller's floor: refused before Argon2id */
  NQTEQI(nqukopen(pw, sizeof pw - 1, NULL, 0, NQUKMPOL, rec, n, out,
                  sizeof out, &kl),
         NQELIM);
  NQTEQI(nqukopen(pw, sizeof pw - 1, NULL, 0, M + 1, rec, n, out,
                  sizeof out, &kl),
         NQELIM);
  /* two records of one key differ (a fresh salt) */
  NQTEQI(nqukseal(pw, sizeof pw - 1, M, 1, 0, NULL, 0, key, 64, rec2,
                  sizeof rec2, &n),
         NQOK);
  NQTCHK(memcmp(rec, rec2, n) != 0);
}

static void args(void) {
  size_t n = 0, kl = 0;
  nqukf f[4];
  fake(&f[0], NQUKKEY, 1, 0);
  fake(&f[1], NQUKKEY, 2, 0);
  NQTEQI(nqukseal(NULL, 1, M, 1, 1, NULL, 0, key, 32, rec, sizeof rec, &n),
         NQEARG);
  NQTEQI(nqukseal(pw, 0, M, 1, 1, NULL, 0, key, 32, rec, sizeof rec, &n),
         NQEARG);
  NQTEQI(nqukseal(pw, NQPWLEN + 1, M, 1, 1, NULL, 0, key, 32, rec,
                  sizeof rec, &n),
         NQEARG);
  NQTEQI(nqukseal(pw, 3, M, 1, 1, NULL, 0, key, 15, rec, sizeof rec, &n),
         NQEARG);
  NQTEQI(nqukseal(pw, 3, M, 1, 1, NULL, 0, key, 65, rec, sizeof rec, &n),
         NQEARG);
  NQTEQI(nqukseal(pw, 3, M - 1, 1, 1, NULL, 0, key, 32, rec, sizeof rec,
                  &n),
         NQEARG);
  NQTEQI(nqukseal(pw, 3, NQUKMMAX + 1, 1, 1, NULL, 0, key, 32, rec,
                  sizeof rec, &n),
         NQEARG);
  NQTEQI(nqukseal(pw, 3, M, 0, 1, NULL, 0, key, 32, rec, sizeof rec, &n),
         NQEARG);
  NQTEQI(nqukseal(pw, 3, M, NQUKTMAX + 1, 1, NULL, 0, key, 32, rec,
                  sizeof rec, &n),
         NQEARG);
  NQTEQI(nqukseal(pw, 3, NQUKMMAX, 5, 1, NULL, 0, key, 32, rec, sizeof rec,
                  &n),
         NQEARG); /* over NQUKWORK */
  NQTEQI(nqukseal(pw, 3, M, 1, 1, NULL, 1, key, 32, rec, sizeof rec, &n),
         NQEARG);
  /* two of a kind, an unknown kind, one without its secret, too many */
  NQTEQI(nqukseal(pw, 3, M, 1, 1, f, 2, key, 32, rec, sizeof rec, &n),
         NQEARG);
  f[1].kind = 9;
  NQTEQI(nqukseal(pw, 3, M, 1, 1, f, 2, key, 32, rec, sizeof rec, &n),
         NQEARG);
  f[1].kind = NQUKP11;
  f[1].has = 0;
  NQTEQI(nqukseal(pw, 3, M, 1, 1, f, 2, key, 32, rec, sizeof rec, &n),
         NQEARG);
  NQTEQI(nqukseal(pw, 3, M, 1, 1, f, 4, key, 32, rec, sizeof rec, &n),
         NQEARG);
  f[1].has = 1;
  f[1].publen = NQUKPUB + 1;
  NQTEQI(nqukseal(pw, 3, M, 1, 1, f, 2, key, 32, rec, sizeof rec, &n),
         NQEARG);
  NQTEQI(nqukopen(NULL, 1, NULL, 0, M, rec, 10, out, sizeof out, &kl),
         NQEARG);
  NQTEQI(nqukopen(pw, 3, NULL, 0, M, NULL, 10, out, sizeof out, &kl),
         NQEDEC);
  NQTEQI(nqukinfo(NULL, 0, NULL), NQEARG);
  NQTEQI(nqukkey(key, 31, &f[0]), NQEARG);
  NQTEQI(nqukkey(NULL, 32, &f[0]), NQEARG);
  NQTEQI(nqukkey(key, 32, NULL), NQEARG);
  NQTEQI(nqukp11(NULL, NULL, NULL, &f[0]), NQEARG);
  NQTEQI(nqukp11at(NULL, 0, NULL), NQEARG);
  NQTEQI(nqukfido(NULL, NULL, NULL), NQEARG);
  NQTEQI(nqukfidopin(NULL, NULL), NQEARG);
}

/* the header's fields out of their limits: refused before Argon2id */
static void limits(void) {
  size_t n = 0;
  nqukinf in;
  NQTEQI(nqukseal(pw, sizeof pw - 1, M, 1, 1, NULL, 0, key, 32, rec,
                  sizeof rec, &n),
         NQOK);
  memcpy(rec2, rec, n);
  rec2[7] = 0x00, rec2[8] = 0x41, rec2[9] = 0, rec2[10] = 1; /* > max */
  NQTEQI(nqukinfo(rec2, n, &in), NQELIM);
  NQTEQI(opens(NULL, 0, rec2, n), NQELIM);
  memcpy(rec2, rec, n);
  rec2[14] = 0; /* t 0 */
  NQTEQI(opens(NULL, 0, rec2, n), NQELIM);
  memcpy(rec2, rec, n);
  rec2[13] = 1; /* t 257 */
  NQTEQI(opens(NULL, 0, rec2, n), NQELIM);
  memcpy(rec2, rec, n);
  rec2[18] = 0; /* p 0 */
  NQTEQI(opens(NULL, 0, rec2, n), NQELIM);
  memcpy(rec2, rec, n);
  rec2[5] = 15; /* key length */
  NQTEQI(opens(NULL, 0, rec2, n), NQEDEC);
  memcpy(rec2, rec, n);
  rec2[6] = 4; /* factors */
  NQTEQI(opens(NULL, 0, rec2, n), NQEDEC);
  memcpy(rec2, rec, n);
  rec2[4] = 2; /* version */
  NQTEQI(opens(NULL, 0, rec2, n), NQEDEC);
  /* cut and lengthened */
  NQTEQI(opens(NULL, 0, rec, n - 1), NQEDEC);
  NQTEQI(opens(NULL, 0, rec, NQUKFIX - 1), NQEDEC);
  memcpy(rec2, rec, n);
  rec2[n] = 0;
  NQTEQI(opens(NULL, 0, rec2, n + 1), NQEDEC);
  NQTEQI(opens(NULL, 0, rec, n), NQOK);
}

/* factors: each required, by kind, public part and secret */
static void factors(void) {
  nqukf f[3], g[3], h;
  size_t n = 0, i;
  int rc, ok;
  uint8_t kf[40];
  for (i = 0; i < sizeof kf; i++) kf[i] = (uint8_t)(200 - i);
  NQTEQI(nqukkey(kf, sizeof kf, &f[0]), NQOK);
  NQTCHK(f[0].kind == NQUKKEY && f[0].has && f[0].publen == 0);
  fake(&f[1], NQUKP11, 7, 100);
  fake(&f[2], NQUKFIDO, 9, 80);
  NQTEQI(nqukseal(pw, sizeof pw - 1, M, 1, 1, f, 3, key, 32, rec,
                  sizeof rec, &n),
         NQOK);
  NQTEQI(n, NQUKFIX + 3 * 3 + 100 + 80 + 32 + 16);
  /* given in any order */
  g[0] = f[2];
  g[1] = f[0];
  g[2] = f[1];
  NQTEQI(opens(g, 3, rec, n), NQOK);
  NQTEQM(out, key, 32);
  /* the public parts read back */
  for (i = 0; i < 3; i++) {
    NQTEQI(nqukfac(rec, n, i, &h), NQOK);
    NQTCHK(h.kind == f[i].kind && h.publen == f[i].publen && !h.has);
    NQTEQM(h.pub, f[i].pub, h.publen);
  }
  NQTEQI(nqukfac(rec, n, 3, &h), NQEARG);
  /* every factor alone left out: refused before Argon2id */
  for (i = 0; i < 3; i++) {
    size_t j, k = 0;
    for (j = 0; j < 3; j++) {
      if (j != i) g[k++] = f[j];
    }
    NQTEQI(opens(g, 2, rec, n), NQEARG);
  }
  NQTEQI(opens(NULL, 0, rec, n), NQEARG);
  /* one given without its secret */
  memcpy(g, f, sizeof g);
  g[1].has = 0;
  NQTEQI(opens(g, 3, rec, n), NQEARG);
  /* another public part: not the factor enrolled */
  memcpy(g, f, sizeof g);
  g[2].pub[5] ^= 1;
  NQTEQI(opens(g, 3, rec, n), NQEARG);
  /* a wrong secret of any one: the tag fails */
  for (i = 0; i < 3; i++) {
    memcpy(g, f, sizeof g);
    g[i].sec[31] ^= 0x80;
    NQTEQI(opens(g, 3, rec, n), NQEVRFY);
  }
  /* another key file */
  memcpy(g, f, sizeof g);
  kf[0] ^= 1;
  NQTEQI(nqukkey(kf, sizeof kf, &g[0]), NQOK);
  NQTEQI(opens(g, 3, rec, n), NQEVRFY);
  /* extra factors given are fine */
  NQTEQI(nqukseal(pw, sizeof pw - 1, M, 1, 1, f, 1, key, 32, rec2,
                  sizeof rec2, &n),
         NQOK);
  NQTEQI(opens(f, 3, rec2, n), NQOK);
  NQTEQM(out, key, 32);
  /* every byte of the three-factor record changed: never NQOK */
  NQTEQI(nqukseal(pw, sizeof pw - 1, M, 1, 1, f, 3, key, 32, rec,
                  sizeof rec, &n),
         NQOK);
  ok = 1;
  for (i = 0; i < n; i++) {
    memcpy(rec2, rec, n);
    rec2[i] ^= 0x01;
    memcpy(g, f, sizeof g);
    /* a changed public part: the factor given with it, so that the
     * tag is what refuses */
    {
      size_t j, at = NQUKFIX;
      for (j = 0; j < 3; j++) {
        if (i >= at + 3 && i < at + 3 + f[j].publen) {
          g[j].pub[i - at - 3] ^= 0x01;
        }
        at += 3 + f[j].publen;
      }
    }
    rc = opens(g, 3, rec2, n);
    if (rc == NQOK) {
      ok = 0;
      fprintf(stderr, "byte %lu changed and still opened\n",
              (unsigned long)i);
    }
  }
  NQTCHK(ok);
}

static void cal(void) {
  uint32_t t = 0, est = 0;
  NQTEQI(nqukcal(200, M * 8, &t, &est), NQOK);
  NQTCHK(t >= 1 && t <= NQUKTMAX && est > 0);
  NQTEQI(nqukcal(1, NQUKMPOL, &t, &est), NQOK);
  NQTEQI(t, 1); /* never under one pass */
  NQTEQI(nqukcal(0, M - 1, &t, &est), NQEARG);
  NQTEQI(nqukcal(0, 0, NULL, &est), NQEARG);
}

static void fido(void) {
  nqukf f;
  int rc;
  memset(&f, 0, sizeof f);
  /* no authenticator here (or no libfido2): refused, nothing made */
  rc = nqukfido("/nonexistent/fido", NULL, &f);
  NQTCHK(rc == NQENOSUP || rc == NQEIO);
  NQTCHK(!f.has);
  {
    int t = 5;
    rc = nqukfidopin("/nonexistent/fido", &t);
    NQTCHK((rc == NQENOSUP || rc == NQEIO) && t == -1);
  }
}

#ifdef NQTOKPATH
static void env(const char *name, const char *v) {
#ifdef _WIN32
  _putenv_s(name, v != NULL ? v : "");
#else
  if (v != NULL)
    setenv(name, v, 1);
  else
    unsetenv(name);
#endif
}

/* g's public part naming the module m instead */
static void remod(nqukf *g, const char *m) {
  static uint8_t b[NQUKPUB];
  size_t il = g->pub[18], at = 19 + il, nl = strlen(m), ml, rest;
  ml = (size_t)g->pub[at] << 8 | g->pub[at + 1];
  rest = g->publen - at - 2 - ml;
  memcpy(b, g->pub, at);
  b[at] = (uint8_t)(nl >> 8);
  b[at + 1] = (uint8_t)nl;
  memcpy(b + at + 2, m, nl);
  memcpy(b + at + 2 + nl, g->pub + at + 2 + ml, rest);
  g->publen = at + 2 + nl + rest;
  memcpy(g->pub, b, g->publen);
}

#ifndef _WIN32
/* a copy of the file a to b: 1 when made */
static int copy(const char *a, const char *b) {
  FILE *i = fopen(a, "rb"), *o = i != NULL ? fopen(b, "wb") : NULL;
  char buf[4096];
  size_t k;
  int ok = o != NULL;
  while (ok && (k = fread(buf, 1, sizeof buf, i)) > 0)
    ok = fwrite(buf, 1, k, o) == k;
  if (i != NULL) fclose(i);
  if (o != NULL && fclose(o) != 0) ok = 0;
  return ok;
}
#endif

static void p11(void) {
  char tok[1024], mod[1100];
  nqp11 *p = NULL;
  nqp11k kk, ke, ko;
  nqukf f, g, h;
  size_t n = 0, nk = 0;
  const char *d = getenv("TMPDIR");
  if (d == NULL || d[0] == '\0') d = getenv("TEMP");
  if (d == NULL || d[0] == '\0') d = "/tmp";
  snprintf(tok, sizeof tok, "%s/tunlk.%ld.tok", d, (long)time(NULL));
  remove(tok);
  env("NQTOKFILE", tok);
  /* the module the records name: a copy in the temporary folder, owned
   * by whoever runs the test and writable by no one else, as the loader
   * wants (as root, a build tree another user owns is refused, rightly) */
  snprintf(mod, sizeof mod, "%s.mod.so", tok);
#ifndef _WIN32
  remove(mod);
  NQTCHK(copy(NQTOKPATH, mod));
  NQTEQI(chmod(mod, 0700), 0);
#else
  snprintf(mod, sizeof mod, "%s", NQTOKPATH);
#endif
  NQTEQI(nqp11open(mod, &p), NQOK);
  if (p == NULL) return;
  NQTEQI(nqp11login(p, 0, "1234", 4), NQOK);
  NQTEQI(nqp11gen(p, 1, NQMLKEM768, "unlock-kem", &kk), NQOK);
  NQTEQI(nqp11gen(p, 0, NQED25519, "unlock-ed", &ke), NQOK);
  NQTEQI(nqp11gen(p, 1, NQMLKEM768, "other", &ko), NQOK);
  /* an ML-KEM key: enrol, then the record opens with it alone */
  memset(&f, 0, sizeof f);
  NQTEQI(nqukp11(p, &kk, NULL, &f), NQEARG); /* no module named */
  NQTEQI(nqukp11(p, &kk, mod, &f), NQOK);
  NQTCHK(f.kind == NQUKP11 && f.has && f.publen > 1088);
  NQTEQI(nqukseal(pw, sizeof pw - 1, M, 1, 1, &f, 1, key, 32, rec,
                  sizeof rec, &n),
         NQOK);
  nk = n;
  NQTEQI(nqukfac(rec, n, 0, &g), NQOK);
  NQTEQI(nqukp11(p, &kk, NULL, &g), NQOK);
  NQTEQM(g.sec, f.sec, 32);
  NQTEQI(opens(&g, 1, rec, n), NQOK);
  NQTEQM(out, key, 32);
  /* another key of the token is not the factor */
  NQTEQI(nqukfac(rec, n, 0, &h), NQOK);
  NQTEQI(nqukp11(p, &ko, NULL, &h), NQEARG);
  NQTCHK(!h.has);
  /* an Ed25519 key: the test token hedges its signatures (nqsign
   * does), so two differ and the key is refused as a factor, which
   * would not open again; a token that signs as RFC 8032 does (SoftHSM2,
   * tests/cli/luks.sh) is taken */
  memset(&f, 0, sizeof f);
  NQTEQI(nqukp11(p, &ke, mod, &f), NQENOSUP);
  NQTCHK(!f.has && f.publen == 0);
  nqp11close(p);
  /* the whole way from the record: the module named there, the token
   * by its serial, the key by its ID; the PIN wrong, then right */
  n = nk;
  NQTEQI(nqukfac(rec, n, 0, &g), NQOK);
  NQTEQI(nqukp11at("0000", 4, &g), NQEVRFY);
  NQTCHK(!g.has);
  NQTEQI(nqukp11at("1234", 4, &g), NQOK);
  NQTEQI(opens(&g, 1, rec, n), NQOK);
  NQTEQM(out, key, 32);
  /* the module the record names is loaded only from an absolute path,
   * and on POSIX only a file no one else may write: the record is read
   * before anything authenticates it */
  NQTEQI(nqukfac(rec, n, 0, &g), NQOK);
  remod(&g, "tok.so");
  NQTEQI(nqukp11at("1234", 4, &g), NQELIM);
  NQTEQI(nqukfac(rec, n, 0, &g), NQOK);
  remod(&g, "./tok.so");
  NQTEQI(nqukp11at("1234", 4, &g), NQELIM);
#ifndef _WIN32
  {
    char cp[1100];
    snprintf(cp, sizeof cp, "%s.so", tok);
    NQTCHK(copy(NQTOKPATH, cp));
    NQTEQI(chmod(cp, 0666), 0);
    NQTEQI(nqukfac(rec, n, 0, &g), NQOK);
    remod(&g, cp);
    NQTEQI(nqukp11at("1234", 4, &g), NQELIM);
    NQTCHK(!g.has);
    NQTEQI(chmod(cp, 0600), 0);
    NQTEQI(nqukp11at("1234", 4, &g), NQOK);
    /* named through a link: the file it leads to is checked, and that
     * file, not the link (which may be pointed elsewhere between the
     * check and the load), is loaded; a link to a file others may
     * write, or to nothing, is refused */
    {
      char ln[1100];
      snprintf(ln, sizeof ln, "%s.lnk.so", tok);
      remove(ln);
      NQTEQI(symlink(cp, ln), 0);
      NQTEQI(nqukfac(rec, n, 0, &g), NQOK);
      remod(&g, ln);
      NQTEQI(nqukp11at("1234", 4, &g), NQOK);
      NQTEQI(chmod(cp, 0666), 0);
      NQTEQI(nqukfac(rec, n, 0, &g), NQOK);
      remod(&g, ln);
      NQTEQI(nqukp11at("1234", 4, &g), NQELIM);
      remove(cp);
      NQTEQI(nqukp11at("1234", 4, &g), NQELIM);
      remove(ln);
    }
  }
#endif
  /* the key gone from the token (another token file): refused */
  env("NQTOKFILE", NULL);
  NQTEQI(nqukfac(rec, n, 0, &g), NQOK);
  NQTCHK(nqukp11at("1234", 4, &g) != NQOK);
  NQTCHK(!g.has);
  /* a public part that is not one: NQEDEC */
  g.pub[0] = 9;
  NQTEQI(nqukp11at("1234", 4, &g), NQEDEC);
  remove(tok);
#ifndef _WIN32
  remove(mod);
#endif
}
#endif

int main(void) {
  basic();
  args();
  limits();
  factors();
  cal();
  fido();
#ifdef NQTOKPATH
  p11();
#endif
  return nqtdone("tunlk");
}
