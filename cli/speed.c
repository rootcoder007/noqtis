/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis speed: operations per second of each algorithm, on one thread,
 * through the public API with every protection as it is by default
 * (masked decapsulation and signing, the check after signing). */
/* clock_gettime under -std=c11 */
#define _POSIX_C_SOURCE 200809L
#include "cli.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#include <intrin.h>
#endif

#define NCSMSG 32    /* bytes signed: a digest's worth */
#define NCSHB 16384  /* bytes hashed per call */

/* the hashes timed when no algorithm is named */
static const char *const dhash[] = {"sha256", "sha512", "sha3-256",
                                    "shake128", "shake256"};

static double now(void) {
#ifdef _WIN32
  LARGE_INTEGER f, c;
  QueryPerformanceFrequency(&f);
  QueryPerformanceCounter(&c);
  return (double)c.QuadPart / (double)f.QuadPart;
#else
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
#endif
}

/* the time-stamp counter on x86, 64- and 32-bit (ticks at the nominal clock, as
 * SUPERCOP and liboqs count "cycles"); 0 elsewhere: no column */
static uint64_t tsc(void) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
  return __rdtsc();
#elif (defined(__GNUC__) || defined(__clang__)) && \
    (defined(__x86_64__) || defined(__i386__))
  return __builtin_ia32_rdtsc();
#else
  return 0;
#endif
}

typedef struct {
  int alg;
  nqhalg h;
  uint8_t *pk, *sk, *sig, *ct, *ss, *ss2, *buf;
  size_t pkn, skn, sgn, ctn, ssn, hn, siglen;
} ncsp;

static int json, nres;
static double secs = 1.0;

static void put(const char *alg, const char *op, long n, double t,
                uint64_t c, size_t bytes) {
  double ops = (double)n / t, ns = t * 1e9 / (double)n;
  double cy = c != 0 ? (double)c / (double)n : 0;
  if (json) {
    fputs(nres++ ? ",{\"alg\":" : "{\"alg\":", stdout);
    ncjs(stdout, alg);
    printf(",\"op\":\"%s\",\"ops_per_s\":%.1f,\"ns_per_op\":%.0f", op, ops,
           ns);
    if (c != 0)
      printf(",\"cycles_per_op\":%.0f", cy);
    if (bytes != 0)
      printf(",\"mb_per_s\":%.1f", (double)bytes * ops / 1e6);
    putchar('}');
    return;
  }
  printf("%-36s %-7s %12.1f %12.2f", alg, op, ops, ns / 1e3);
  if (c != 0)
    printf(" %12.0f", cy);
  else
    printf(" %12s", "-");
  if (bytes != 0)
    printf(" %9.1f\n", (double)bytes * ops / 1e6);
  else
    printf(" %9s\n", "-");
  fflush(stdout);
}

typedef int (*ncsop)(ncsp *s);

/* runs f until secs have passed (at least once) */
static int timed(ncsp *s, ncsop f, const char *alg, const char *op,
                 size_t bytes) {
  long n = 0;
  double t0 = now(), t;
  uint64_t c0 = tsc();
  int rc;
  do {
    rc = f(s);
#ifdef NQTEST
    /* NQTESTFAIL=speed:<n>: the n-th operation fails (tests/cli/speed.sh) */
    if (nctfail("speed"))
      rc = NQERNG;
#endif
    if (rc != NQOK)
      return rc;
    n++;
    t = now() - t0;
  } while (t < secs);
  put(alg, op, n, t, tsc() - c0, bytes);
  return NQOK;
}

static int skg(ncsp *s) {
  return nqskg((nqsalg)s->alg, s->pk, s->pkn, s->sk, s->skn);
}

static int ssg(ncsp *s) {
  return nqsign((nqsalg)s->alg, s->sk, s->skn, s->buf, NCSMSG, NULL, 0, 0,
                s->sig, s->sgn, &s->siglen);
}

static int svf(ncsp *s) {
  return nqvrfy((nqsalg)s->alg, s->pk, s->pkn, s->buf, NCSMSG, NULL, 0, 0,
                s->sig, s->siglen);
}

static int kkg(ncsp *s) {
  return nqkkg((nqkalg)s->alg, s->pk, s->pkn, s->sk, s->skn);
}

static int ken(ncsp *s) {
  return nqenc((nqkalg)s->alg, s->pk, s->pkn, s->ct, s->ctn, s->ss, s->ssn);
}

static int kde(ncsp *s) {
  return nqdec((nqkalg)s->alg, s->sk, s->skn, s->ct, s->ctn, s->ss2, s->ssn);
}

static int hsh(ncsp *s) {
  return nqhash(s->h, s->buf, NCSHB, s->ss, s->hn);
}

static int one(const char *nm, ncsp *s) {
  nqssz ss;
  nqksz ks;
  nqsalg sa;
  nqkalg ka;
  int rc;
  memset(s->buf, 0xa5, NCSHB);
  if (nqsfind(nm, &sa) == NQOK && nqssize(sa, &ss) == NQOK) {
    s->alg = (int)sa;
    s->pkn = ss.pk;
    s->skn = ss.sk;
    s->sgn = ss.sig;
    s->pk = (uint8_t *)malloc(ss.pk);
    s->sk = (uint8_t *)malloc(ss.sk);
    s->sig = (uint8_t *)malloc(ss.sig);
    if (s->pk == NULL || s->sk == NULL || s->sig == NULL)
      return NQEMEM;
    if ((rc = timed(s, skg, nm, "keygen", 0)) != NQOK ||
        (rc = timed(s, ssg, nm, "sign", 0)) != NQOK)
      return rc;
    return timed(s, svf, nm, "verify", 0);
  }
  if (nqkfind(nm, &ka) == NQOK && nqksize(ka, &ks) == NQOK) {
    s->alg = (int)ka;
    s->pkn = ks.pk;
    s->skn = ks.sk;
    s->ctn = ks.ct;
    s->ssn = ks.ss;
    s->pk = (uint8_t *)malloc(ks.pk);
    s->sk = (uint8_t *)malloc(ks.sk);
    s->ct = (uint8_t *)malloc(ks.ct);
    s->ss = (uint8_t *)malloc(ks.ss);
    s->ss2 = (uint8_t *)malloc(ks.ss);
    if (s->pk == NULL || s->sk == NULL || s->ct == NULL || s->ss == NULL ||
        s->ss2 == NULL)
      return NQEMEM;
    if ((rc = timed(s, kkg, nm, "keygen", 0)) != NQOK ||
        (rc = timed(s, ken, nm, "encaps", 0)) != NQOK ||
        (rc = timed(s, kde, nm, "decaps", 0)) != NQOK)
      return rc;
    /* the last decapsulation must give the encapsulated secret */
    return nqcteq(s->ss, s->ss2, ks.ss) ? NQOK : NQEVRFY;
  }
  if (nchalg(nm, &s->h) == NQOK) {
    s->hn = nqhlen(s->h);
    if ((s->ss = (uint8_t *)malloc(s->hn)) == NULL)
      return NQEMEM;
    return timed(s, hsh, nm, "hash", NCSHB);
  }
  return NQENOSUP;
}

static int bench(const char *nm) {
  ncsp s;
  int rc;
  memset(&s, 0, sizeof s);
  if ((s.buf = (uint8_t *)malloc(NCSHB)) == NULL)
    return NQEMEM;
  rc = one(nm, &s);
  if (s.sk != NULL)
    nqwipe(s.sk, s.skn);
  free(s.pk);
  free(s.sk);
  free(s.sig);
  free(s.ct);
  free(s.ss);
  free(s.ss2);
  free(s.buf);
  return rc;
}

/* the i-th name timed when none is given (from 0): every signature,
 * every KEM, then dhash; NULL past the last */
static const char *dname(int i) {
  int n;
  for (n = 1; nqsname((nqsalg)n) != NULL; n++)
    ;
  if (i < n - 1)
    return nqsname((nqsalg)(i + 1));
  i -= n - 1;
  for (n = 1; nqkname((nqkalg)n) != NULL; n++)
    ;
  if (i < n - 1)
    return nqkname((nqkalg)(i + 1));
  i -= n - 1;
  return i < (int)(sizeof dhash / sizeof *dhash) ? dhash[i] : NULL;
}

int ncspeed(int argc, char **argv) {
  const char *sv = NULL, *nm;
  int np, help, i, rc;
  ncopt o[] = {{'\0', "seconds", 1, &sv, NULL},
               {'\0', "json", 0, NULL, &json}};
  nqhalg h;
  rc = ncargs("speed", argc, argv, o, 2, &np, &help);
  if (rc != NCOK)
    return rc;
  if (help) {
    ncuse(stdout, "speed");
    return NCOK;
  }
  if (sv != NULL) {
    char *e;
    secs = strtod(sv, &e);
    if (e == sv || *e != '\0' || !(secs > 0 && secs <= 3600)) {
      ncmsg("speed", "--seconds takes a number above 0, up to 3600");
      return NCUSE;
    }
  }
  /* every name is checked before anything runs */
  for (i = 0; i < np; i++) {
    nqsalg sa;
    nqkalg ka;
    if (nqsfind(argv[i], &sa) != NQOK && nqkfind(argv[i], &ka) != NQOK &&
        nchalg(argv[i], &h) != NQOK) {
      ncmsg("speed", "unknown algorithm %s (see `noqtis algs`)", argv[i]);
      return NCUSE;
    }
  }
  if (json) {
    fputs("{\"version\":", stdout);
    ncjs(stdout, nqver());
    printf(",\"seconds\":%g,\"message\":%d,\"hashed\":%d,\"results\":[",
           secs, NCSMSG, NCSHB);
  } else {
    printf("%-36s %-7s %12s %12s %12s %9s\n", "algorithm", "op", "ops/s",
           "us/op", "cycles/op", "MB/s");
  }
  rc = NQOK;
  for (i = 0; rc == NQOK && (nm = np > 0 ? (i < np ? argv[i] : NULL)
                                          : dname(i)) != NULL; i++) {
#ifdef NQTEST
    /* NQTESTNAMES: the names a run would time, one a line, none timed
     * (tests/cli/speed.sh) */
    if (getenv("NQTESTNAMES") != NULL) {
      puts(nm);
      continue;
    }
#endif
    if ((rc = bench(nm)) != NQOK)
      ncmsg("speed", "%s: %s", nm, nqerr(rc));
  }
  if (json)
    fputs("]}\n", stdout);
  return rc == NQOK ? NCOK : NCUSE;
}
