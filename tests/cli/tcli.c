/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/*
 * Black-box tests of the noqtis tool: runs it the way a user does (through
 * the shell, stdout and stderr to files) and checks exit codes, outputs
 * and the files it writes.
 *
 *   tcli <path to noqtis> [<path to tsad> <tests/ in the source tree>]
 *
 * With tsad (tests/cli/tsad.c, a local TSA) it also runs seal --tsa and
 * check --anchor, and makes every check nqchk reports fail (the names are
 * read from src/cap/chk.c) to see that check says what to do about it,
 * and checks the capsules and bundle rmoriebricklayer made
 * (vectors/interop/bl).
 * The live TSA uses openssl when it is on the PATH.
 *
 * NQCLIWRAP, when set, is put in front of every command (for example
 * "valgrind -q --error-exitcode=9 --leak-check=full"). NQCLIALL=1 runs
 * every SLH-DSA parameter set instead of a sample.
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
/* NetBSD hides POSIX 2008 calls (symlink, dirfd) under that alone */
#if defined(__NetBSD__)
#define _NETBSD_SOURCE 1
#endif
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <windows.h>
#ifdef _MSC_VER
#include <crtdbg.h>
#endif
#else
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/* snprintf that stops the test when the text does not fit: a cut command
 * or path would test something else (and GCC's -Wformat-truncation sees
 * every call checked) */
static void sn(char *o, size_t cap, const char *f, ...) {
  va_list ap;
  int n;
  va_start(ap, f);
  n = vsnprintf(o, cap, f, ap);
  va_end(ap);
  if (n < 0 || (size_t)n >= cap) {
    fprintf(stderr, "tcli: text too long for its buffer (%d >= %lu)\n", n,
            (unsigned long)cap);
    exit(2);
  }
}

static const char *exe;
static const char *wrap = "";
/* NQCLIV set: each command is named on standard error before it runs,
 * so that the log of a run that was stopped says where it was */
static int verbose;
static int nrun, nbad;

/* ---- files ---- */

static unsigned char *rd(const char *p, size_t *n) {
  FILE *f = fopen(p, "rb");
  unsigned char *b;
  long l;
  *n = 0;
  if (f == NULL)
    return NULL;
  if (fseek(f, 0, SEEK_END) != 0 || (l = ftell(f)) < 0 ||
      fseek(f, 0, SEEK_SET) != 0) {
    fclose(f);
    return NULL;
  }
  b = (unsigned char *)malloc((size_t)l + 1);
  if (b == NULL || fread(b, 1, (size_t)l, f) != (size_t)l) {
    free(b);
    fclose(f);
    return NULL;
  }
  fclose(f);
  b[l] = 0;
  *n = (size_t)l;
  return b;
}

static void wr(const char *p, const void *b, size_t n) {
  FILE *f = fopen(p, "wb");
  if (f == NULL || fwrite(b, 1, n, f) != n) {
    fprintf(stderr, "tcli: cannot write %s\n", p);
    exit(2);
  }
  fclose(f);
}

static void wrs(const char *p, const char *s) {
  wr(p, s, strlen(s));
}

/* Flips one bit of byte i of file p. */
static void flip(const char *p, size_t i) {
  size_t n;
  unsigned char *b = rd(p, &n);
  if (b == NULL || n == 0) {
    fprintf(stderr, "tcli: cannot read %s\n", p);
    exit(2);
  }
  b[i % n] ^= 0x01;
  wr(p, b, n);
  free(b);
}

/* flips a bit of the byte i before the end of p */
static void flipend(const char *p, size_t i) {
  size_t n;
  unsigned char *b = rd(p, &n);
  if (b == NULL || n <= i) {
    fprintf(stderr, "tcli: cannot read %s\n", p);
    exit(2);
  }
  b[n - 1 - i] ^= 0x01;
  wr(p, b, n);
  free(b);
}

static void cp(const char *from, const char *to) {
  size_t n;
  unsigned char *b = rd(from, &n);
  if (b == NULL) {
    fprintf(stderr, "tcli: cannot read %s\n", from);
    exit(2);
  }
  wr(to, b, n);
  free(b);
}

static int same(const char *a, const char *b) {
  size_t an, bn;
  unsigned char *x = rd(a, &an), *y = rd(b, &bn);
  int r = x != NULL && y != NULL && an == bn && memcmp(x, y, an) == 0;
  free(x);
  free(y);
  return r;
}

static int exists(const char *p) {
  FILE *f = fopen(p, "rb");
  if (f == NULL)
    return 0;
  fclose(f);
  return 1;
}

/* 1 when the n bytes at s occur in file p */
static int infile(const char *p, const void *s, size_t n) {
  size_t fn, i;
  unsigned char *b = rd(p, &fn);
  int r = 0;
  if (b == NULL)
    return 0;
  for (i = 0; n > 0 && i + n <= fn && !r; i++)
    r = memcmp(b + i, s, n) == 0;
  free(b);
  return r;
}

static int has(const char *p, const char *s) {
  return infile(p, s, strlen(s));
}

static void hex(const unsigned char *b, size_t n, char *out) {
  static const char d[] = "0123456789abcdef";
  size_t i;
  for (i = 0; i < n; i++) {
    out[2 * i] = d[b[i] >> 4];
    out[2 * i + 1] = d[b[i] & 15];
  }
  out[2 * n] = '\0';
}

/* ---- running the tool ---- */

static void shell(const char *cmd) {
  if (system(cmd) == -1) {
    fprintf(stderr, "tcli: cannot run %s\n", cmd);
    exit(2);
  }
}

static void rmdirs(const char *d) {
  char c[256];
#ifdef _WIN32
  sn(c, sizeof c, "if exist %s rmdir /s /q %s", d, d);
#else
  sn(c, sizeof c, "rm -rf %s", d);
#endif
  shell(c);
}

/* a folder, made directly: cmd's mkdir reads "a/b" as a switch */
static void mkd(const char *d) {
#ifdef _WIN32
  (void)_mkdir(d);
#else
  (void)mkdir(d, 0777);
#endif
}

/* p as an absolute path (in a static buffer per slot), so the tests can
 * run in their own folder */
static const char *absp(const char *p, int slot) {
  static char b[3][4096];
#ifdef _WIN32
  if (_fullpath(b[slot], p, sizeof b[slot]) == NULL) return p;
#else
  char cwd[2048];
  if (p[0] == '/' || getcwd(cwd, sizeof cwd) == NULL) return p;
  sn(b[slot], sizeof b[slot], "%s/%s", cwd, p);
#endif
  return b[slot];
}

/* Runs noqtis with args (stdin from in when not NULL); returns its exit
 * status, or -1 if it did not exit normally. Output: q.out, q.err. */
static int run(const char *args, const char *in) {
  static char c[8192];
  int st, n;
#ifdef _WIN32
  n = snprintf(c, sizeof c, "\"%s\"%s\" %s <%s >q.out 2>q.err\"", wrap,
               exe, args, in != NULL ? in : "NUL");
#else
  n = snprintf(c, sizeof c, "%s'%s' %s <%s >q.out 2>q.err", wrap, exe,
               args, in != NULL ? in : "/dev/null");
#endif
  if (n < 0 || (size_t)n >= sizeof c) {
    fprintf(stderr, "tcli: command too long\n");
    exit(2);
  }
  if (verbose) {
    fprintf(stderr, "tcli: %s\n", args);
    fflush(stderr);
  }
  st = system(c);
  /* a failed check of the C runtime (a debug build says so on standard
   * error and goes on) fails the test, whatever the command then did */
  if (has("q.err", "Debug Assertion Failed") ||
      has("q.err", "Run-Time Check Failure") ||
      has("q.err", "Invalid parameter passed to C runtime")) {
    size_t en;
    unsigned char *eb = rd("q.err", &en);
    nbad++;
    fprintf(stderr, "tcli: FAIL: a runtime check failed in: %s\n  %.*s\n",
            args, eb != NULL ? (int)(en > 2000 ? 2000 : en) : 0,
            eb != NULL ? (const char *)eb : "");
    free(eb);
  }
#ifndef _WIN32
  if (st == -1 || !WIFEXITED(st))
    return -1;
  st = WEXITSTATUS(st);
#endif
  return st;
}

static void dump(const char *p) {
  size_t n;
  unsigned char *b = rd(p, &n);
  if (b != NULL && n > 0)
    fprintf(stderr, "  %s: %.*s\n", p, (int)(n > 2000 ? 2000 : n),
            (const char *)b);
  free(b);
}

static void ok(int cond, const char *what) {
  nrun++;
  if (!cond) {
    nbad++;
    fprintf(stderr, "FAIL: %s\n", what);
  }
}

/* Runs and checks the exit status; a sanitizer or valgrind report in
 * stderr is a failure whatever the status. */
/* SOURCE_DATE_EPOCH for the next runs, or unset with NULL */
static void sde(const char *v) {
#ifdef _WIN32
  _putenv_s("SOURCE_DATE_EPOCH", v != NULL ? v : "");
#else
  if (v != NULL)
    setenv("SOURCE_DATE_EPOCH", v, 1);
  else
    unsetenv("SOURCE_DATE_EPOCH");
#endif
}

static void want(int code, const char *args, const char *in) {
  int st = run(args, in);
  int rep = has("q.err", "Sanitizer") || has("q.err", "runtime error:") ||
            has("q.err", "==ERROR") || has("q.err", "Invalid read") ||
            has("q.err", "Invalid write") || has("q.err", "uninitialised");
  nrun++;
  if (st != code || rep) {
    nbad++;
    fprintf(stderr, "FAIL: noqtis %s: exit %d, want %d%s\n", args, st,
            code, rep ? " (memory error report)" : "");
    dump("q.out");
    dump("q.err");
  }
}

/* ---- checks ---- */

static void tbasic(void) {
  want(0, "version", NULL);
  ok(has("q.out", "noqtis 0."), "version prints noqtis <version>");
  want(0, "--version", NULL);
  want(0, "algs", NULL);
  ok(has("q.out", "ML-DSA-65") && has("q.out", "SLH-DSA-SHAKE-128f") &&
     has("q.out", "ML-KEM-768") && has("q.out", "HQC"),
     "algs lists every family");
  want(0, "selftest", NULL);
  ok(has("q.out", "every known answer matches"), "selftest passes");
  want(0, "help", NULL);
  ok(has("q.out", "keygen") && has("q.out", "check"), "help lists commands");
  want(0, "help sign", NULL);
  ok(has("q.out", "usage: noqtis sign"), "help sign prints its usage");
  want(0, "sign --help", NULL);
  ok(has("q.out", "usage: noqtis sign"), "sign --help prints its usage");
  want(2, "", NULL);
  want(2, "help nosuch", NULL);
  want(2, "nosuch", NULL);
  want(2, "sign --nosuch q.k q.m", NULL);
  want(2, "sign", NULL);
  want(2, "keygen -a ML-DSA-44", NULL);
  want(2, "keygen -a NOPE-1 -o q.k", NULL);
  ok(!exists("q.k"), "a failed keygen writes nothing");
  want(2, "keygen -a ML-DSA-44 -o q.k extra", NULL);
  want(2, "verify -p q.k.pub q.m", NULL);
  want(2, "verify -p nosuch.pub -s nosuch.sig nosuch", NULL);
  want(2, "version extra", NULL);
  want(2, "keygen -a ML-DSA-44 -o", NULL);
  want(2, "keygen -a ML-DSA-44 --seed zz -o q.k", NULL);
  want(2, "keygen -a ML-DSA-44 --seed 0011 -o q.k", NULL);
  wrs("q.nk", "not a key\n");
  wrs("q.m", "hello\n");
  want(2, "sign -k q.nk q.m", NULL);
  wrs("q.nk", "noqtis-key-1 ML-DSA-44 sec\nAAAA\n");
  want(2, "sign -k q.nk q.m", NULL);
  wrs("q.nk", "noqtis-key-1 ML-DSA-44 sec\n!!!!\n");
  want(2, "sign -k q.nk q.m", NULL);
}

#ifndef _WIN32
static int priv(const char *p) {
  struct stat st;
  return stat(p, &st) == 0 && (st.st_mode & 077) == 0;
}
#endif

/* The secret key file's base64 lines must not appear in out or err. */
static void nosec(const char *key, const char *what) {
  size_t n, i, s;
  unsigned char *b = rd(key, &n);
  char m[200];
  int leak = 0;
  if (b == NULL) {
    ok(0, "secret key file readable");
    return;
  }
  for (i = 0; i < n && b[i] != '\n'; i++)
    ;
  /* every 24-character run of the body */
  for (s = i + 1; s + 24 <= n && !leak; s += 24) {
    if (memchr(b + s, '\n', 24) != NULL)
      continue;
    leak = infile("q.out", b + s, 24) || infile("q.err", b + s, 24);
  }
  free(b);
  sn(m, sizeof m, "%s: no secret key bytes on stdout/stderr", what);
  ok(!leak, m);
}

static void tsig(const char *alg, int full) {
  char a[512], m[256];
  sn(m, sizeof m, "%s round trip", alg);
  remove("q.k");
  remove("q.k.pub");
  remove("q.k2");
  remove("q.k2.pub");
  remove("q.sig");
  remove("q.m.sig");
  wrs("q.m", "the data an analysis used\n");
  sn(a, sizeof a, "keygen -a %s -o q.k", alg);
  want(0, a, NULL);
  nosec("q.k", alg);
  /* a signature secret key: the version 2 container */
  sn(m, sizeof m, "noqtis-key-2 %s sec\n", alg);
  ok(has("q.k", m), "secret key file header");
  sn(m, sizeof m, "noqtis-key-1 %s pub\n", alg);
  ok(has("q.k.pub", m), "public key file header");
#ifndef _WIN32
  ok(priv("q.k"), "secret key file is owner-only");
#endif
  want(0, "sign -k q.k q.m", NULL);
  ok(exists("q.m.sig"), "sign writes <file>.sig by default");
  ok(!has("q.out", "noqtis-key"), "sign prints no key");
  want(0, "verify -p q.k.pub -s q.m.sig q.m", NULL);
  ok(has("q.out", "OK"), "verify prints OK");
  want(0, "verify -q -p q.k.pub -s q.m.sig q.m", NULL);
  /* tampered message, signature, truncated signature */
  cp("q.m", "q.m2");
  flip("q.m2", 3);
  want(1, "verify -p q.k.pub -s q.m.sig q.m2", NULL);
  cp("q.m.sig", "q.bad");
  flip("q.bad", 100);
  want(1, "verify -p q.k.pub -s q.bad q.m", NULL);
  wrs("q.bad", "short");
  want(1, "verify -p q.k.pub -s q.bad q.m", NULL);
  /* the wrong kind of key file */
  want(2, "verify -p q.k -s q.m.sig q.m", NULL);
  want(2, "sign -k q.k.pub -o q.sig q.m", NULL);
  if (!full)
    return;
  /* refuses to overwrite */
  cp("q.m.sig", "q.keep");
  want(2, "sign -k q.k q.m", NULL);
  ok(same("q.m.sig", "q.keep"), "sign leaves an existing file alone");
  want(0, "sign --force -k q.k q.m", NULL);
  want(2, "keygen -a ML-DSA-44 -o q.k", NULL);
  want(0, "verify -p q.k.pub -s q.m.sig q.m", NULL);
  /* context */
  want(0, "sign -k q.k -c hello -o q.sig q.m", NULL);
  want(0, "verify -p q.k.pub -c hello -s q.sig q.m", NULL);
  want(1, "verify -p q.k.pub -s q.sig q.m", NULL);
  want(1, "verify -p q.k.pub -c other -s q.sig q.m", NULL);
  /* another key */
  sn(a, sizeof a, "keygen -a %s -o q.k2", alg);
  want(0, a, NULL);
  want(1, "verify -p q.k2.pub -s q.m.sig q.m", NULL);
  /* a signature is checked with <key>.pub before it is written */
  remove("q.sig3");
  cp("q.k", "q.k3");
  cp("q.k2.pub", "q.k3.pub");
  want(2, "sign -k q.k3 -o q.sig3 q.m", NULL);
  ok(has("q.err", "does not verify with q.k3.pub") && !exists("q.sig3"),
     "sign: a signature that does not verify is not written");
  remove("q.k3.pub");
  want(0, "sign -k q.k3 -o q.sig3 q.m", NULL);
  want(0, "verify -p q.k.pub -s q.sig3 q.m", NULL);
  /* stdin */
  want(0, "sign -k q.k -o q.sig --force -", "q.m");
  want(0, "verify -p q.k.pub -s q.sig q.m", NULL);
  want(0, "verify -p q.k.pub -s q.sig -", "q.m");
  want(2, "sign -k q.k -", "q.m");
}

static void tdet(void) {
  /* deterministic keys and signatures */
  static const char *xi =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
  char a[512];
  remove("q.d1");
  remove("q.d1.pub");
  remove("q.d2");
  remove("q.d2.pub");
  remove("q.s1");
  remove("q.s2");
  sn(a, sizeof a, "keygen -a ml-dsa-44 --seed %s -o q.d1", xi);
  want(0, a, NULL);
  sn(a, sizeof a, "keygen -a ML-DSA-44 --seed %s -o q.d2", xi);
  want(0, a, NULL);
  ok(same("q.d1.pub", "q.d2.pub") && same("q.d1", "q.d2"),
     "keygen --seed is deterministic");
  wr("q.seed", "0123456789abcdef0123456789abcdef", 32);
  want(0, "keygen -a ML-DSA-44 --seed q.seed -o q.d2 --force", NULL);
  ok(!same("q.d1.pub", "q.d2.pub"), "--seed file differs from hex seed");
  want(0, "sign -d -k q.d1 -o q.s1 q.m", NULL);
  want(0, "sign -d -k q.d1 -o q.s2 q.m", NULL);
  ok(same("q.s1", "q.s2"), "sign -d is deterministic");
  want(0, "sign -k q.d1 -o q.s2 --force q.m", NULL);
  ok(!same("q.s1", "q.s2"), "sign without -d is randomized");
  want(0, "verify -p q.d1.pub -s q.s2 q.m", NULL);
  /* pre-hash */
  want(0, "sign --ph sha512 -k q.d1 -o q.s1 --force q.m", NULL);
  want(0, "verify --ph sha512 -p q.d1.pub -s q.s1 q.m", NULL);
  want(1, "verify -p q.d1.pub -s q.s1 q.m", NULL);
  want(1, "verify --ph sha256 -p q.d1.pub -s q.s1 q.m", NULL);
  want(0, "verify --ph SHA-512 -p q.d1.pub -s q.s1 q.m", NULL);
  want(2, "sign --ph nosuch -k q.d1 -o q.s1 --force q.m", NULL);
  /* SLH-DSA seed: SK.seed || SK.prf || PK.seed, 3n = 48 bytes */
  remove("q.d3");
  remove("q.d3.pub");
  remove("q.d4");
  remove("q.d4.pub");
  sn(a, sizeof a, "keygen -a SLH-DSA-SHAKE-128f --seed %s%s -o q.d3",
           xi, "000102030405060708090a0b0c0d0e0f");
  want(0, a, NULL);
  sn(a, sizeof a, "keygen -a SLH-DSA-SHAKE-128f --seed %s%s -o q.d4",
           xi, "000102030405060708090a0b0c0d0e0f");
  want(0, a, NULL);
  ok(same("q.d3.pub", "q.d4.pub"), "SLH-DSA keygen --seed is deterministic");
  want(0, "sign -d -k q.d3 -o q.s1 --force q.m", NULL);
  want(0, "sign -d -k q.d3 -o q.s2 --force q.m", NULL);
  ok(same("q.s1", "q.s2"), "SLH-DSA sign -d is deterministic");
  want(0, "verify -p q.d3.pub -s q.s1 q.m", NULL);
}

static void penv(const char *name, const char *v);
static char *b64(const unsigned char *b, size_t n);

static void tkem(const char *alg) {
  char a[512], h[200], m[200];
  size_t n1, n2;
  unsigned char *s1, *s2;
  remove("q.e");
  remove("q.e.pub");
  remove("q.ct");
  remove("q.ss1");
  remove("q.ss2");
  remove("q.ss3");
  sn(a, sizeof a, "keygen -a %s -o q.e", alg);
  want(0, a, NULL);
  nosec("q.e", alg);
  want(0, "enc -p q.e.pub -o q.ct q.ss1", NULL);
  want(0, "dec -k q.e -o q.ss2 q.ct", NULL);
  s1 = rd("q.ss1", &n1);
  s2 = rd("q.ss2", &n2);
  sn(m, sizeof m, "%s: enc and dec agree", alg);
  /* 32 bytes, or 16 and 24 for FrodoKEM-640 and -976 and their hybrids */
  ok(s1 != NULL && s2 != NULL && n1 == n2 && (n1 == 16 || n1 == 24 ||
     n1 == 32) && memcmp(s1, s2, n1) == 0, m);
#ifndef _WIN32
  ok(priv("q.ss1") && priv("q.ss2"), "shared secret files are owner-only");
#endif
  if (s1 != NULL && n1 >= 16 && n1 <= 32) {
    hex(s1, n1, h);
    sn(m, sizeof m, "%s: no shared secret on stdout", alg);
    ok(!has("q.out", h) && !infile("q.out", s1, n1) && !has("q.err", h), m);
    want(0, "dec -k q.e --stdout q.ct", NULL);
    ok(has("q.out", h), "dec --stdout prints the secret in hex");
  }
  want(2, "dec -k q.e q.ct", NULL);
  want(2, "dec -k q.e -o q.ss2 q.ct", NULL);
  want(2, "dec -k q.e.pub -o q.ss3 q.ct", NULL);
  want(2, "enc -p q.e -o q.ct2 q.ss3", NULL);
  want(2, "enc -p q.k.pub -o q.ct2 q.ss3", NULL);
  wrs("q.bad", "short");
  want(2, "dec -k q.e -o q.ss3 q.bad", NULL);
  /* implicit rejection: a tampered ciphertext gives another secret */
  flip("q.ct", 7);
  want(0, "dec -k q.e -o q.ss3 q.ct", NULL);
  sn(m, sizeof m, "%s: a tampered ciphertext changes the secret", alg);
  ok(!same("q.ss1", "q.ss3"), m);
  want(0, "enc -p q.e.pub -o q.ct --force --stdout", NULL);
  ok(exists("q.ct"), "enc --stdout still writes the ciphertext");
  if (strncmp(alg, "HQC-", 4) == 0) {
    /* a secret key of HQC specification 5.0 (2321, 4602 or 7333 bytes),
     * plain and under a passphrase: refused by its length and named as
     * such, with what to do; a 5.1 key under a passphrase still works */
    size_t on = strcmp(alg, "HQC-128") == 0   ? 2321
                : strcmp(alg, "HQC-192") == 0 ? 4602
                                              : 7333, j, q;
    for (j = 0; j < 2; j++) {
      size_t n = on + (j ? 51 : 0), tl;
      unsigned char *k = (unsigned char *)calloc(n, 1);
      char *t, *f, *w;
      if (k == NULL)
        exit(2);
      if (j)
        memcpy(k, "NQPW", 4);
      t = b64(k, n);
      tl = strlen(t);
      f = (char *)malloc(tl + tl / 64 + 64);
      if (f == NULL)
        exit(2);
      sn(f, 64, "noqtis-key-1 %s sec\n", alg);
      w = f + strlen(f);
      for (q = 0; q < tl; q += 64) {
        size_t c = tl - q < 64 ? tl - q : 64;
        memcpy(w, t + q, c);
        w += c;
        *w++ = '\n';
      }
      *w = '\0';
      wrs("q.old", f);
      remove("q.ss3");
      want(2, "dec -k q.old -o q.ss3 q.ct", NULL);
      sn(m, sizeof m, "%s: a 5.0 secret key is refused and named", alg);
      ok(has("q.err", "made for HQC specification 5.0") &&
         has("q.err", "no longer reads") && has("q.err", "noqtis keygen -a") &&
         !exists("q.ss3"), m);
      free(k);
      free(t);
      free(f);
    }
    penv("NQTPWH", "a long pass phrase 1");
    sn(a, sizeof a, "keygen --weak -a %s -o q.eh --force --pass-env NQTPWH", alg);
    want(0, a, NULL);
    want(0, "enc -p q.eh.pub -o q.ect --force q.ess", NULL);
    want(0, "dec -k q.eh -o q.ess2 --force --pass-env NQTPWH q.ect", NULL);
    sn(m, sizeof m, "%s: a protected 5.1 key decapsulates", alg);
    ok(same("q.ess", "q.ess2"), m);
    penv("NQTPWH", NULL);
  }
  free(s1);
  free(s2);
}

static void thash(void) {
  wrs("q.h1", "abc");
  wr("q.h0", "", 0);
  want(0, "hash q.h1", NULL);
  ok(has("q.out", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61"
         "f20015ad  q.h1\n"), "sha256(abc), sha256sum format");
  want(0, "hash -a sha3-256 q.h1", NULL);
  ok(has("q.out", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe245"
         "11431532  q.h1\n"), "sha3-256(abc)");
  want(0, "hash -a sha512 q.h1", NULL);
  ok(has("q.out", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee6"
         "4b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94f"
         "a54ca49f  q.h1\n"), "sha512(abc)");
  /* the library's names, which the bindings list, are taken too */
  want(0, "hash -a SHA-512 q.h1", NULL);
  ok(has("q.out", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee6"),
     "sha512(abc) as SHA-512");
  want(0, "hash -a SHA3-256 q.h1", NULL);
  ok(has("q.out", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe245"),
     "sha3-256(abc) as SHA3-256");
  want(0, "hash -a SHA-512/256 q.h1", NULL);
  want(2, "hash -a SHA-513 q.h1", NULL);
  want(0, "hash -a sha224 q.h1", NULL);
  ok(has("q.out", "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
         "  q.h1\n"), "sha224(abc)");
  want(0, "hash -a shake128 q.h1", NULL);
  ok(has("q.out", "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351"
         "940f2cc8  q.h1\n"), "shake128(abc), 32 bytes");
  /* KangarooTwelve of an empty file: RFC 9861 section 5 */
  want(0, "hash -a kt128 q.h0", NULL);
  ok(has("q.out", "1ac2d450fc3b4205d19da7bfca1b37513c0803577ac7167f06fe2ce1"
         "f0ef39e5  q.h0\n"), "kt128 of an empty file");
  want(0, "hash -a kt256 q.h0", NULL);
  ok(has("q.out", "b23d2e9cea9f4904e02bec06817fc10ce38ce8e93ef4c89e6537076af8646404"
         "e3e8b68107b8833a5d30490aa33482353fd4adc7148ecb782855003aaebde4a9  q.h0\n"), "kt256 of an empty file");
  cp("q.out", "q.ksums");
  want(0, "hash -a kt256 -c q.ksums", NULL);
  want(1, "hash -a kt128 -c q.ksums", NULL);
  want(0, "hash q.h0 q.h1", NULL);
  ok(has("q.out", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b"
         "7852b855  q.h0\nba78"), "sha256 of an empty file, two files");
  cp("q.out", "q.sums");
  want(0, "hash", "q.h1");
  ok(has("q.out", "f20015ad  -\n"), "hash reads stdin");
  want(0, "hash --check q.sums", NULL);
  ok(has("q.out", "q.h1: OK"), "--check prints OK");
  wrs("q.h1", "abd");
  want(1, "hash -c q.sums", NULL);
  ok(has("q.out", "q.h1: FAILED"), "--check reports the changed file");
  wrs("q.h1", "abc");
  want(0, "hash -c q.sums", NULL);
  remove("q.h0");
  want(1, "hash -c q.sums", NULL);
  wrs("q.bad", "not a checksum line\n");
  want(1, "hash -c q.bad", NULL);
  want(1, "hash -a sha512 -c q.sums", NULL);
  mkd("q.dir");
  wrs("q.dsum", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b"
      "7852b855  q.dir\n");
  want(1, "hash -c q.dsum", NULL);
  ok(has("q.out", "q.dir: FAILED not a regular file"),
     "--check refuses a folder without reading it");
  want(2, "hash -c nosuch.sums", NULL);
  want(2, "hash -a nosuch q.h1", NULL);
  want(2, "hash nosuch", NULL);
}

static void tcap(void) {
  rmdirs("qcap");
  mkd("qcap");
  remove("q.c");
  remove("q.c.pub");
  remove("q.c2");
  remove("q.c2.pub");
  remove("q.ck");
  remove("q.ck.pub");
  wrs("qcap/a.txt", "first file\n");
  wrs("qcap/b.dat", "second file\n");
  wrs("q.meta", "{\"study\":\"tcli\"}");
  want(0, "keygen -a ML-DSA-65 -o q.c", NULL);
  want(0, "keygen -a ML-DSA-65 -o q.c2", NULL);
  want(0, "keygen -a ML-KEM-768 -o q.ck", NULL);
  want(2, "seal -k q.ck qcap", NULL);
  want(2, "seal -k q.c -p q.c2.pub qcap", NULL);
  want(0, "seal -k q.c --meta q.meta qcap", NULL);
  nosec("q.c", "seal");
  ok(exists("qcap/noqtis.json") && exists("qcap/noqtis.sig"),
     "seal writes noqtis.json and noqtis.sig");
  want(0, "check -p q.c.pub qcap", NULL);
  ok(has("q.out", "qcap: OK"), "check prints OK");
  want(0, "check qcap", NULL);
  want(0, "check --json -p q.c.pub qcap", NULL);
  ok(has("q.out", "\"ok\":true") && has("q.out", "\"checks\":["),
     "check --json");
  want(1, "check -p q.c2.pub qcap", NULL);
  /* a changed file */
  wrs("qcap/a.txt", "first file!\n");
  want(1, "check -p q.c.pub qcap", NULL);
  ok(has("q.out", "FAIL"), "check shows the failed row");
  want(1, "check --json -p q.c.pub qcap", NULL);
  ok(has("q.out", "\"ok\":false"), "check --json reports the failure");
  wrs("qcap/a.txt", "first file\n");
  want(0, "check -p q.c.pub qcap", NULL);
  /* an added file, a removed file, a changed manifest */
  wrs("qcap/c.txt", "extra\n");
  want(1, "check -p q.c.pub qcap", NULL);
  remove("qcap/c.txt");
  cp("qcap/b.dat", "q.b");
  remove("qcap/b.dat");
  want(1, "check -p q.c.pub qcap", NULL);
  cp("q.b", "qcap/b.dat");
  want(0, "check -p q.c.pub qcap", NULL);
  cp("qcap/noqtis.json", "q.j");
  flip("qcap/noqtis.json", 20);
  want(1, "check -p q.c.pub qcap", NULL);
  cp("q.j", "qcap/noqtis.json");
  cp("qcap/noqtis.sig", "q.j");
  flip("qcap/noqtis.sig", 200);
  want(1, "check -p q.c.pub qcap", NULL);
  cp("q.j", "qcap/noqtis.sig");
  want(0, "check -p q.c.pub qcap", NULL);
  want(2, "check -p q.ck.pub qcap", NULL);
  want(2, "check", NULL);
  rmdirs("qnone");
  want(2, "check -p q.c.pub qnone", NULL);
}

/* ---- timestamps (seal --tsa, check --anchor) through tsad ---- */

static const char *tsad;   /* tests/cli/tsad, the local TSA */
static const char *srcdir; /* tests/ in the source tree */

static void quoted(char *o, size_t cap, const char *p) {
#ifdef _WIN32
  sn(o, cap, "\"%s\"", p);
#else
  sn(o, cap, "'%s'", p);
#endif
}

/* Runs noqtis with args under tsad (mode, marg): the command goes to
 * q.cmd, tsad's own output to q.tsd. Returns noqtis's exit status. */
static int runts(const char *mode, const char *marg, const char *args) {
  static char c[8192], t[9000];
  char qm[1200];
  int st, n;
#ifdef _WIN32
  n = snprintf(c, sizeof c, "\"%s\"%s\" %s <NUL >q.out 2>q.err\"", wrap,
               exe, args);
#else
  n = snprintf(c, sizeof c, "%s'%s' %s </dev/null >q.out 2>q.err", wrap,
               exe, args);
#endif
  if (n < 0 || (size_t)n >= sizeof c) {
    fprintf(stderr, "tcli: command too long\n");
    exit(2);
  }
  wrs("q.cmd", c);
  if (verbose) {
    fprintf(stderr, "tcli: %s (under tsad %s)\n", args, mode);
    fflush(stderr);
  }
  quoted(qm, sizeof qm, marg);
#ifdef _WIN32
  sn(t, sizeof t, "\"\"%s\" q.cmd %s %s >q.tsd 2>&1\"", tsad, mode,
           qm);
#else
  sn(t, sizeof t, "'%s' q.cmd %s %s >q.tsd 2>&1", tsad, mode, qm);
#endif
  st = system(t);
#ifndef _WIN32
  if (st == -1 || !WIFEXITED(st))
    return -1;
  st = WEXITSTATUS(st);
#endif
  return st;
}

static void wantts(int code, const char *mode, const char *marg,
                   const char *args) {
  int st = runts(mode, marg, args);
  int rep = has("q.err", "Sanitizer") || has("q.err", "runtime error:") ||
            has("q.err", "==ERROR") || has("q.err", "Invalid read") ||
            has("q.err", "Invalid write") || has("q.err", "uninitialised");
  nrun++;
  if (st != code || rep) {
    nbad++;
    fprintf(stderr, "FAIL: tsad %s: noqtis %s: exit %d, want %d%s\n", mode,
            args, st, code, rep ? " (memory error report)" : "");
    dump("q.out");
    dump("q.err");
    dump("q.tsd");
  }
}

static void src(char *o, size_t cap, const char *rel) {
  sn(o, cap, "%s/%s", srcdir, rel);
}

/* base64 (RFC 4648, padded) of n bytes, NUL-terminated, new buffer */
static char *b64(const unsigned char *b, size_t n) {
  static const char a[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  char *o = (char *)malloc(n / 3 * 4 + 8), *p = o;
  size_t i;
  if (o == NULL)
    exit(2);
  for (i = 0; i + 2 < n; i += 3, p += 4) {
    unsigned long v = ((unsigned long)b[i] << 16) |
                      ((unsigned long)b[i + 1] << 8) | b[i + 2];
    p[0] = a[v >> 18];
    p[1] = a[(v >> 12) & 63];
    p[2] = a[(v >> 6) & 63];
    p[3] = a[v & 63];
  }
  if (n - i == 1) {
    p[0] = a[b[i] >> 2];
    p[1] = a[(b[i] & 3) << 4];
    p[2] = p[3] = '=';
    p += 4;
  } else if (n - i == 2) {
    p[0] = a[b[i] >> 2];
    p[1] = a[((b[i] & 3) << 4) | (b[i + 1] >> 4)];
    p[2] = a[(b[i + 1] & 15) << 2];
    p[3] = '=';
    p += 4;
  }
  *p = '\0';
  return o;
}

/* replaces the first from in file p with to; 0 when from is not there */
static int sub(const char *p, const char *from, const char *to) {
  size_t n, fl = strlen(from), tl = strlen(to);
  unsigned char *b = rd(p, &n), *o;
  char *at;
  if (b == NULL)
    return 0;
  at = strstr((char *)b, from);
  if (at == NULL) {
    free(b);
    return 0;
  }
  o = (unsigned char *)malloc(n - fl + tl + 1);
  if (o == NULL)
    exit(2);
  memcpy(o, b, (size_t)(at - (char *)b));
  memcpy(o + (at - (char *)b), to, tl);
  memcpy(o + (at - (char *)b) + tl, at + fl,
         n - (size_t)(at - (char *)b) - fl);
  wr(p, o, n - fl + tl);
  free(o);
  free(b);
  return 1;
}

/* puts token file tok into dir's noqtis.sig as its timestamp (by hand,
 * as a forger or a damaged copy would) */
static void addts(const char *dir, const char *tok) {
  char p[600], *e, *t;
  size_t n;
  unsigned char *b = rd(tok, &n);
  if (b == NULL) {
    fprintf(stderr, "tcli: cannot read %s\n", tok);
    exit(2);
  }
  e = b64(b, n);
  free(b);
  t = (char *)malloc(strlen(e) + 32);
  if (t == NULL)
    exit(2);
  sprintf(t, "\",\"timestamp\":\"%s\"}", e);
  sn(p, sizeof p, "%s/noqtis.sig", dir);
  ok(sub(p, "\"}", t), "the seal ends in a string field");
  free(t);
  free(e);
}

static int haveossl;
static int tsaok; /* tts reached the live TSA checks */

/* a throwaway CA and TSA (EC P-256), named n: q.<n>r.der (the root,
 * DER), q.<n>t.pem, q.<n>t.key and q.<n>.rcmd, the reply command tsad
 * runs; 0 when openssl cannot make them or answer a request with them */
static int mktsa(const char *n) {
  char c[2048], f[64];
  sn(f, sizeof f, "q.%s.cnf", n);
  sn(c, sizeof c,
           "[ req ]\ndistinguished_name = dn\nprompt = no\n"
           "[ dn ]\nO = noqtis tcli\nCN = tcli TSA %s\n"
           "[ root ]\nbasicConstraints = critical,CA:true\n"
           "keyUsage = critical,keyCertSign,cRLSign\n"
           "subjectKeyIdentifier = hash\n"
           "[ tsaext ]\nbasicConstraints = critical,CA:false\n"
           "keyUsage = critical,digitalSignature\n"
           "extendedKeyUsage = critical,timeStamping\n"
           "subjectKeyIdentifier = hash\n"
           "authorityKeyIdentifier = keyid\n"
           "[ tsa ]\ndefault_tsa = t\n"
           "[ t ]\nserial = q.%s.ser\nsigner_digest = sha256\n"
           "default_policy = 1.2.3.4.1\ndigests = sha256, sha384, sha512\n"
           "accuracy = secs:1\nordering = no\ntsa_name = no\n"
           "ess_cert_id_chain = no\n", n, n);
  wrs(f, c);
  sn(c, sizeof c, "q.%s.ser", n);
  wrs(c, "01\n");
  sn(c, sizeof c,
           "(openssl ecparam -name prime256v1 -genkey -noout -out q.%sr.key"
           " && openssl ecparam -name prime256v1 -genkey -noout "
           "-out q.%st.key"
           " && openssl req -x509 -new -key q.%sr.key -out q.%sr.pem -days 3"
           " -config q.%s.cnf -extensions root -sha256"
           " && openssl req -new -key q.%st.key -out q.%st.csr"
           " -config q.%s.cnf"
           " && openssl x509 -req -in q.%st.csr -CA q.%sr.pem"
           " -CAkey q.%sr.key -set_serial 7 -days 2 -extfile q.%s.cnf"
           " -extensions tsaext -out q.%st.pem -sha256"
           " && openssl x509 -in q.%sr.pem -outform DER -out q.%sr.der"
           ") >q.ossl 2>&1",
           n, n, n, n, n, n, n, n, n, n, n, n, n, n, n);
  if (system(c) != 0 || !exists(f))
    return 0;
  sn(c, sizeof c, "q.%sr.der", n);
  if (!exists(c))
    return 0;
  sn(c, sizeof c,
           "openssl ts -reply -config q.%s.cnf -section t -queryfile q.tsq "
           "-signer q.%st.pem -inkey q.%st.key -out q.tsr", n, n, n);
  sn(f, sizeof f, "q.%s.rcmd", n);
  wrs(f, c);
  /* the reply command must work here (LibreSSL's ts differs a little) */
  remove("q.tsr");
  memcpy(c + strlen(c), " >q.ossl 2>&1", sizeof " >q.ossl 2>&1");
  if (system("openssl ts -query -data q.c.pub -sha256 -cert -out q.tsq "
             ">q.ossl 2>&1") != 0 || system(c) != 0 || !exists("q.tsr"))
    return 0;
  return 1;
}

static void tts(void) {
  char tok[1200], a[2000], x[1200];
  int i;
  rmdirs("qts");
  mkd("qts");
  wrs("qts/a.txt", "stamped\n");
  src(tok, sizeof tok, "vectors/cap/tsa/sample.tok");
  /* refused before anything is sealed */
#ifndef NQTLSON
  want(2, "seal -k q.c --tsa https://tsa.example/ qts", NULL);
  ok(has("q.err", "https:// is not supported") &&
     has("q.err", "give an http:// URL"), "seal refuses https");
  /* the same refusal for a capsule's URL speaks of no TSA */
  want(2, "check https://127.0.0.1:1/x/", NULL);
  ok(has("q.err", "https:// is not supported") && !has("q.err", "TSA"),
     "check refuses an https capsule URL, with advice that fits it");
#else
  /* with the TLS client, https:// is a URL like any other */
  want(2, "seal -k q.c --tsa https://127.0.0.1:1/ qts", NULL);
  ok(has("q.err", "cannot connect") && !exists("qts/noqtis.sig"),
     "seal tries https, and seals nothing without its timestamp");
#endif
  want(2, "seal -k q.c --tsa ftp://tsa.example/ qts", NULL);
  ok(has("q.err", "not an http:// URL"), "seal refuses another scheme");
  want(2, "seal -k q.c --tsa http://tsa.example:99999/ qts", NULL);
  ok(has("q.err", "port"), "seal refuses a bad port");
  want(2, "seal -k q.c --anchor q.none qts", NULL);
  ok(has("q.err", "give --tsa <url> too"), "--anchor needs --tsa");
  memcpy(a, "seal -k q.c", sizeof "seal -k q.c");
  for (i = 0; i < 33; i++)
    memcpy(a + strlen(a), " --tsa http://127.0.0.1:1/", sizeof " --tsa http://127.0.0.1:1/");
  memcpy(a + strlen(a), " qts", sizeof " qts");
  want(2, a, NULL);
  ok(has("q.err", "at most 32 times"), "at most 32 --tsa");
  ok(!exists("qts/noqtis.sig"), "nothing sealed after a refused --tsa");
  /* timestamp: a --tsa, and a capsule that reads, are needed first */
  want(2, "timestamp qts", NULL);
#ifndef NQTLSON
  want(2, "timestamp --tsa https://tsa.example/ qts", NULL);
  ok(has("q.err", "https:// is not supported"), "timestamp refuses https");
#endif
  want(2, "timestamp --tsa http://127.0.0.1:1/ qts", NULL);
  ok(has("q.err", "is not a sealed capsule"), "timestamp needs a seal");
  want(2, "timestamp --tsa http://127.0.0.1:1/ no-such-folder", NULL);
  want(0, "help timestamp", NULL);
  /* the TSA answers, but not with a token over this seal: the seal is
   * removed, never left without its timestamp */
  wantts(2, "file", tok, "seal -k q.c --tsa http://127.0.0.1:@PORT@/ qts");
  ok(has("q.err", "imprint is not the hash of this seal's signature") &&
     has("q.err", "removed noqtis.json and noqtis.sig"),
     "seal refuses a token over another signature");
  ok(!exists("qts/noqtis.sig") && !exists("qts/noqtis.json"),
     "a failed --tsa leaves no seal");
  ok(exists("q.tsq") && infile("q.tsq", "\x30", 1),
     "seal sends a DER request");
  wantts(2, "chunk", tok, "seal -k q.c --tsa http://127.0.0.1:@PORT@/x qts");
  ok(has("q.err", "imprint is not"), "seal reads a chunked reply");
  wantts(2, "short", tok, "seal -k q.c --tsa http://127.0.0.1:@PORT@/ qts");
  ok(has("q.err", "shorter than its Content-Length"), "a cut reply");
  wantts(2, "type", tok, "seal -k q.c --tsa http://127.0.0.1:@PORT@/ qts");
  ok(has("q.err", "text/html, not application/timestamp-reply"),
     "a reply of another type");
  wantts(2, "http", "404", "seal -k q.c --tsa http://127.0.0.1:@PORT@/ qts");
  ok(has("q.err", "HTTP 404"), "an HTTP error");
  wantts(2, "http", "302", "seal -k q.c --tsa http://127.0.0.1:@PORT@/ qts");
  ok(has("q.err", "moved to http://tsa.example/new; give that URL"),
     "a redirect names the new URL");
  wantts(2, "junk", "", "seal -k q.c --tsa http://127.0.0.1:@PORT@/ qts");
  ok(has("q.err", "not HTTP/1.x"), "a reply that is not HTTP");
  wantts(2, "http", "200",
         "seal -k q.c --tsa http://127.0.0.1:@DEAD@/ qts");
  ok(has("q.err", "cannot connect to 127.0.0.1 port"), "a closed port");
  /* a live local TSA (openssl ts -reply), when openssl is there */
  haveossl = system("openssl version >q.ossl 2>&1") == 0 && mktsa("a") &&
             mktsa("b");
  if (!haveossl) {
    printf("tcli: no working openssl; the live TSA checks are skipped\n");
    return;
  }
  /* LibreSSL (macOS's /usr/bin/openssl) and OpenSSL 1.0 (CentOS 7)
   * ignore signer_digest and sign the reply with SHA-1, which noqtis
   * refuses: check that it does, then skip the checks that need a
   * SHA-256 reply */
  if (system("openssl version >q.over 2>&1") == 0 &&
      (has("q.over", "LibreSSL") || has("q.over", "OpenSSL 1.0") ||
       has("q.over", "OpenSSL 0."))) {
    wantts(2, "ossl", "q.a.rcmd",
           "seal -k q.c --tsa http://127.0.0.1:@PORT@/tsr qts");
    ok(has("q.err", "SHA-1"), "a SHA-1 signed reply is refused as such");
    printf("tcli: openssl signs replies with SHA-1; the live TSA checks "
           "are skipped\n");
    return;
  }
  tsaok = 1;
  wantts(0, "ossl", "q.a.rcmd",
         "seal -k q.c --tsa http://127.0.0.1:@DEAD@/ "
         "--tsa http://127.0.0.1:@PORT@/tsr qts");
  ok(has("q.err", "cannot connect") && has("q.out", "timestamp from "
     "http://127.0.0.1:") && has("q.out", "genTime 20"),
     "seal falls back to the next --tsa");
  ok(has("q.err", "no --anchor given"), "seal says the TSA was not checked");
  want(0, "check -p q.c.pub --anchor q.ar.der qts", NULL);
  ok(has("q.out", "verifies under a TSA anchor; genTime 20"),
     "check --anchor passes a live token");
  /* a revoked key: the verified genTime decides */
  want(0, "revoke -k q.c --at 2099-01-01T00:00:00Z -o q.rv1", NULL);
  want(0, "check -p q.c.pub --anchor q.ar.der --keys q.rv1 qts", NULL);
  ok(has("q.out", "before its key was revoked"),
     "check --keys: a timestamp from before the revocation");
  want(0, "revoke -k q.c --at 2000-01-01T00:00:00Z -o q.rv2", NULL);
  want(1, "check -p q.c.pub --anchor q.ar.der --keys q.rv2 qts", NULL);
  ok(has("q.out", "after its key was revoked"),
     "check --keys: a timestamp from after the revocation");
  /* a key that expires: the same, by the verified genTime */
  want(0, "expire -k q.c --at 2099-01-01T00:00:00Z -f -o q.rv1", NULL);
  want(0, "check -p q.c.pub --anchor q.ar.der --keys q.rv1 qts", NULL);
  ok(has("q.out", "before its key was to expire"),
     "check --keys: a timestamp from before the expiry");
  want(0, "expire -k q.c --at 2000-01-01T00:00:00Z -f -o q.rv2", NULL);
  want(1, "check -p q.c.pub --anchor q.ar.der --keys q.rv2 qts", NULL);
  ok(has("q.out", "after its key was to expire") &&
     has("q.err", "after its key expired"),
     "check --keys: a timestamp from after the expiry");
  remove("q.rv1");
  remove("q.rv2");
  want(0, "check -p q.c.pub --anchor q.br.der --anchor q.ar.der qts", NULL);
  want(1, "check -p q.c.pub --anchor q.br.der qts", NULL);
  ok(has("q.err", "noqtis check: timestamp: the token is not from a TSA "
     "under the anchors given"), "the other TSA's anchor fails");
  want(1, "check -p q.c.pub qts", NULL);
  ok(has("q.err", "--anchor <der-file>"), "no anchor: check says to give one");
  /* the second authority, verified at seal time */
  wantts(0, "osslc", "q.b.rcmd",
         "seal -k q.c --tsa http://127.0.0.1:@PORT@/ --anchor q.br.der qts");
  ok(has("q.out", "verified under a TSA anchor"), "seal --anchor");
  want(0, "check -p q.c.pub --anchor q.ar.der --anchor q.br.der qts", NULL);
  want(1, "check -p q.c.pub --anchor q.ar.der qts", NULL);
  wantts(2, "ossl", "q.a.rcmd",
         "seal -k q.c --tsa http://127.0.0.1:@PORT@/ --anchor q.br.der qts");
  /* refused, and the seal the folder had (under the second authority)
   * is put back: it still checks */
  ok(has("q.err", "no valid path to a given anchor") &&
     exists("qts/noqtis.sig"), "seal --anchor refuses another TSA");
  want(0, "check -p q.c.pub --anchor q.ar.der --anchor q.br.der qts", NULL);
  /* anchors that are not DER certificates */
  wantts(0, "ossl", "q.a.rcmd",
         "seal -k q.c --tsa http://127.0.0.1:@PORT@/ qts");
  want(2, "check -p q.c.pub --anchor q.ar.pem qts", NULL);
  ok(has("q.err", "is PEM; give the DER form"), "check refuses a PEM anchor");
  want(2, "check -p q.c.pub --anchor q.none qts", NULL);
  ok(has("q.err", "cannot read TSA anchor q.none"), "a missing anchor");
  want(2, "check -p q.c.pub --anchor q.a.cnf qts", NULL);
  ok(has("q.err", "not a DER certificate"), "an anchor that is not DER");
  sn(x, sizeof x, "check -p q.c.pub --anchor q.ar.der --json qts");
  want(0, x, NULL);
  ok(has("q.out", "\"ok\":true"), "check --anchor --json");
  /* noqtis timestamp on a capsule sealed before */
  want(2, "timestamp --tsa http://127.0.0.1:1/ qts", NULL);
  ok(has("q.err", "already has a timestamp"),
     "timestamp keeps a timestamp the seal has");
  wantts(0, "ossl", "q.a.rcmd",
         "timestamp --force --tsa http://127.0.0.1:@PORT@/tsr qts");
  ok(has("q.out", "timestamped qts (the old timestamp was replaced)"),
     "timestamp --force replaces it");
  want(0, "check -p q.c.pub --anchor q.ar.der qts", NULL);
  want(0, "seal -k q.c qts", NULL);
  want(0, "inspect qts", NULL);
  ok(has("q.out", "timestamp  none"), "a seal without a timestamp");
  wantts(0, "osslc", "q.b.rcmd",
         "timestamp --tsa http://127.0.0.1:@PORT@/ --anchor q.br.der qts");
  ok(has("q.out", "verified under a TSA anchor") &&
     has("q.out", "timestamped qts\n"), "timestamp --anchor");
  want(0, "check -p q.c.pub --anchor q.br.der qts", NULL);
  want(0, "inspect qts", NULL);
  ok(has("q.out", "timestamp  present"), "inspect sees the timestamp");
  /* a reply that does not check writes nothing */
  want(0, "seal -k q.c qts", NULL);
  wantts(2, "ossl", "q.a.rcmd",
         "timestamp --tsa http://127.0.0.1:@PORT@/ --anchor q.br.der qts");
  ok(has("q.err", "qts is unchanged"), "a refused reply: unchanged");
  want(0, "inspect qts", NULL);
  ok(has("q.out", "timestamp  none"), "still no timestamp");
  want(0, "check -p q.c.pub qts", NULL);
  /* a TSA that also sends a certificate not on its path (another
   * end-entity certificate of its CA): it is left out, and the token
   * verifies as it does without it */
  if (system("(openssl ecparam -name prime256v1 -genkey -noout "
             "-out q.ao.key && openssl req -new -key q.ao.key -out q.ao.csr "
             "-config q.a.cnf -subj /CN=other && openssl x509 -req "
             "-in q.ao.csr -CA q.ar.pem -CAkey q.ar.key -set_serial 9 "
             "-days 2 -out q.ao.pem -sha256) >q.ossl 2>&1") != 0) {
    ok(0, "openssl makes a second end-entity certificate");
    return;
  }
  wrs("q.ax.rcmd", "openssl ts -reply -config q.a.cnf -section t "
      "-queryfile q.tsq -signer q.at.pem -inkey q.at.key -chain q.ao.pem "
      "-out q.tsr");
  wantts(0, "ossl", "q.ax.rcmd",
         "timestamp --tsa http://127.0.0.1:@PORT@/ --anchor q.ar.der qts");
  ok(has("q.out", "verified under a TSA anchor"),
     "a token with a certificate off its path is taken");
  want(0, "check -p q.c.pub --anchor q.ar.der qts", NULL);
  want(1, "check -p q.c.pub --anchor q.br.der qts", NULL);
}

/* ---- RFC 4998 evidence records (noqtis ers, check --anchor) ---- */

/* hash alg ("sha256", "sha512") of n bytes into out (ol bytes), by
 * openssl dgst */
static void dg(const char *alg, const unsigned char *b, size_t n,
               unsigned char *out, size_t ol) {
  char c[200];
  unsigned char *r;
  size_t k = 0;
  wr("q.dgi", b, n);
  sn(c, sizeof c, "openssl dgst -%s -binary q.dgi >q.dgo 2>q.ossl", alg);
  r = system(c) == 0 ? rd("q.dgo", &k) : NULL;
  if (r == NULL || k != ol) {
    fprintf(stderr, "tcli: openssl dgst -%s failed\n", alg);
    exit(2);
  }
  memcpy(out, r, ol);
  free(r);
}

/* a token (ContentInfo) from the TSA of reply command rcmd over the
 * SHA-256 digest d; new buffer of *tn bytes */
static unsigned char *tokover(const char *rcmd, const unsigned char *d,
                              size_t *tn) {
  char h[65], c[400];
  unsigned char *cmd, *t;
  size_t k;
  hex(d, 32, h);
  sn(c, sizeof c, "openssl ts -query -digest %s -sha256 -cert -out q.tsq "
     ">q.ossl 2>&1", h);
  cmd = rd(rcmd, &k);
  if (cmd == NULL || system(c) != 0) exit(2);
  sn(c, sizeof c, "%s >q.ossl 2>&1", (char *)cmd);
  free(cmd);
  if (system(c) != 0 ||
      system("openssl ts -reply -in q.tsr -token_out -out q.tok "
             ">q.ossl 2>&1") != 0 ||
      (t = rd("q.tok", tn)) == NULL) {
    fprintf(stderr, "tcli: openssl ts could not make a token\n");
    exit(2);
  }
  return t;
}

/* a DER element of tag over n content bytes c, appended at o + *on */
static void del(unsigned char *o, size_t *on, unsigned tag,
                const unsigned char *c, size_t n) {
  o[(*on)++] = (unsigned char)tag;
  if (n < 0x80) {
    o[(*on)++] = (unsigned char)n;
  } else if (n < 0x100) {
    o[(*on)++] = 0x81;
    o[(*on)++] = (unsigned char)n;
  } else {
    o[(*on)++] = 0x82;
    o[(*on)++] = (unsigned char)(n >> 8);
    o[(*on)++] = (unsigned char)n;
  }
  memcpy(o + *on, c, n);
  *on += n;
}

/* the contents of the DER element at p: *cl bytes at the return value */
static const unsigned char *dcon(const unsigned char *p, size_t *cl) {
  size_t k, i, n = 0;
  if (p[1] < 0x80) {
    *cl = p[1];
    return p + 2;
  }
  k = p[1] & 0x7f;
  for (i = 0; i < k; i++) n = n << 8 | p[2 + i];
  *cl = n;
  return p + 2 + k;
}

/* the record EvidenceRecord { 1, {SHA-256}, seq } with seq's contents */
static void mkers(const char *path, const unsigned char *seq, size_t sn0) {
  static const unsigned char aid[] = {0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
                                      0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                                      0x01, 0x05, 0x00};
  static unsigned char body[40000], o[40000];
  size_t bn = 0, on = 0;
  body[bn++] = 0x02;
  body[bn++] = 0x01;
  body[bn++] = 0x01;
  del(body, &bn, 0x30, aid, sizeof aid);
  del(body, &bn, 0x30, seq, sn0);
  del(o, &on, 0x30, body, bn);
  wr(path, o, on);
}

/* the SHA-256 of the sorted concatenation of a and b (32 bytes each) */
static void hpair(const unsigned char *a, const unsigned char *b,
                  unsigned char *out) {
  unsigned char cat[64];
  int lo = memcmp(a, b, 32) < 0;
  memcpy(cat, lo ? a : b, 32);
  memcpy(cat + 32, lo ? b : a, 32);
  dg("sha256", cat, 64, out, 32);
}

static void ters(void) {
  static unsigned char at[20000], ch[20000], sq[20000], l1[200], l2[200],
      rt[8000];
  unsigned char *b, *t, h[32], x[32], y[32], r[32], hd[32], ha[32];
  const unsigned char *c, *s;
  size_t n = 0, tn = 0, an = 0, cn = 0, ln1 = 0, ln2 = 0, rn = 0, sl = 0, qn = 0;
  rmdirs("qers");
  mkd("qers");
  wrs("qers/a.txt", "kept for decades\n");
  want(0, "seal -k q.c qers", NULL);
  /* usage */
  want(2, "ers qers", NULL);
  want(2, "ers --tsa http://127.0.0.1:1/ --hash md5 qers", NULL);
  ok(has("q.err", "give sha256, sha384 or sha512"), "ers --hash names three");
  want(2, "ers --tsa http://127.0.0.1:1/ no-such-folder", NULL);
  want(0, "help ers", NULL);
  want(2, "ers --tsa http://127.0.0.1:1/ qers", NULL);
  ok(has("q.err", "qers is unchanged") && !exists("qers/noqtis.ers"),
     "ers: no TSA answered, nothing written");
  /* a new record */
  wantts(0, "ossl", "q.a.rcmd", "ers --tsa http://127.0.0.1:@PORT@/tsr qers");
  ok(has("q.out", "started an evidence record for qers: archive timestamp "
     "from http://127.0.0.1:") && exists("qers/noqtis.ers"),
     "ers starts a record");
  ok(has("q.err", "no --anchor given"), "ers says the TSA was not checked");
  want(1, "check -p q.c.pub qers", NULL);
  ok(has("q.out", "evidence record not checked: no TSA trust anchors"),
     "check passes no record without anchors");
  want(0, "check -p q.c.pub --anchor q.ar.der qers", NULL);
  ok(has("q.out", "evidence record verifies under a TSA anchor: the seal "
     "existed at 20") && has("q.out", "1 archive timestamps in 1 chains"),
     "check --anchor passes the record");
  want(1, "check -p q.c.pub --anchor q.br.der qers", NULL);
  /* the record is checked by the system clock: SOURCE_DATE_EPOCH sets
   * only times written, and decides no check */
  sde("4102444800"); /* 2100, after the TSA's certificate runs out */
  want(0, "check -p q.c.pub --anchor q.ar.der qers", NULL);
  ok(!has("q.out", "needed renewing"),
     "check: SOURCE_DATE_EPOCH does not move the record's now");
  sde("x");
  want(0, "check -p q.c.pub --anchor q.ar.der qers", NULL);
  ok(!has("q.out", "SOURCE_DATE_EPOCH"),
     "check: a bad SOURCE_DATE_EPOCH does not fail a record");
  sde(NULL);
  /* the seal it proves stays as it is */
  want(2, "seal -k q.c qers", NULL);
  ok(has("q.err", "has an evidence record (noqtis.ers)") &&
     exists("qers/noqtis.ers"), "seal refuses a folder with a record");
  wantts(2, "ossl", "q.a.rcmd",
         "timestamp --tsa http://127.0.0.1:@PORT@/ qers");
  ok(has("q.err", "evidence record (noqtis.ers)"),
     "timestamp refuses a folder with a record");
  ok(has("q.tsd", "served 0 requests") && has("q.err", "noqtis ers") &&
     !has("q.err", "no --tsa gave a timestamp"),
     "timestamp: a folder with a record is refused before any request");
  want(0, "check -p q.c.pub --anchor q.ar.der qers", NULL);
  /* timestamp renewal */
  wantts(0, "ossl", "q.a.rcmd",
         "ers --tsa http://127.0.0.1:@PORT@/ --anchor q.ar.der qers");
  ok(has("q.out", "renewed the evidence record's timestamp for qers") &&
     has("q.out", "verified under a TSA anchor"), "ers renews a timestamp");
  want(0, "check -p q.c.pub --anchor q.ar.der qers", NULL);
  ok(has("q.out", "2 archive timestamps in 1 chains"), "two timestamps");
  /* hash-tree renewal, from a TSA the given anchor does not trust */
  wantts(2, "osslc", "q.b.rcmd",
         "ers --tsa http://127.0.0.1:@PORT@/ --anchor q.ar.der "
         "--hash sha512 qers");
  ok(has("q.err", "does not verify under the TSA anchors") &&
     has("q.err", "qers is unchanged"), "ers refuses an untrusted TSA");
  wantts(0, "osslc", "q.b.rcmd",
         "ers --tsa http://127.0.0.1:@PORT@/ --anchor q.ar.der "
         "--anchor q.br.der --hash sha512 qers");
  ok(has("q.out", "renewed the evidence record with a new hash chain"),
     "ers --hash starts a new chain");
  want(0, "check -p q.c.pub --anchor q.ar.der --anchor q.br.der qers", NULL);
  ok(has("q.out", "3 archive timestamps in 2 chains"), "two chains");
  want(1, "check -p q.c.pub --anchor q.ar.der qers", NULL);
  ok(has("q.out", "under the TSA anchors"), "each chain's TSA is checked");
  /* the record's hash is now SHA-512 */
  wantts(0, "ossl", "q.b.rcmd",
         "ers --tsa http://127.0.0.1:@PORT@/ --anchor q.ar.der "
         "--anchor q.br.der qers");
  ok(has("q.out", "renewed the evidence record's timestamp"),
     "a renewal keeps the record's hash");
  want(0, "check -p q.c.pub --anchor q.ar.der --anchor q.br.der qers", NULL);
  ok(has("q.out", "4 archive timestamps in 2 chains"), "four timestamps");
  /* a damaged record checks and extends as nothing */
  b = rd("qers/noqtis.ers", &n);
  if (b == NULL) exit(2);
  wr("q.ers.bak", b, n);
  b[n - 3] ^= 0x01;
  wr("qers/noqtis.ers", b, n);
  want(1, "check -p q.c.pub --anchor q.ar.der --anchor q.br.der qers", NULL);
  ok(has("q.out", "RFC 4998 evidence record: "), "check fails a damaged one");
  want(1, "ers --tsa http://127.0.0.1:1/ qers", NULL);
  ok(has("q.err", "does not verify"), "ers does not extend a damaged one");
  wr("qers/noqtis.ers", b, n - 1);
  want(1, "check -p q.c.pub --anchor q.ar.der --anchor q.br.der qers", NULL);
  ok(has("q.out", "not a DER EvidenceRecord"), "a cut record");
  free(b);
  /* another capsule's record */
  rmdirs("qers2");
  mkd("qers2");
  wrs("qers2/a.txt", "another\n");
  want(0, "seal -k q.c qers2", NULL);
  b = rd("q.ers.bak", &n);
  wr("qers2/noqtis.ers", b, n);
  free(b);
  want(1, "check -p q.c.pub --anchor q.ar.der --anchor q.br.der qers2",
       NULL);
  ok(has("q.out", "the first archive timestamp is not over this seal"),
     "a record over another seal fails");
  rmdirs("qers2");
  /* a record made elsewhere: a reduced hash tree of two lists */
  rmdirs("qers3");
  mkd("qers3");
  wrs("qers3/a.txt", "a tree\n");
  want(0, "seal -k q.c qers3", NULL);
  b = rd("qers3/noqtis.sig", &n);
  dg("sha256", b, n, h, 32);
  free(b);
  memset(x, 0x5a, 32);
  memset(y, 0xa5, 32);
  hpair(h, x, r);
  hpair(r, y, r);
  t = tokover("q.a.rcmd", r, &tn);
  ln1 = ln2 = 0;
  del(l1, &ln1, 0x04, h, 32);
  del(l1, &ln1, 0x04, x, 32);
  del(l2, &ln2, 0x04, y, 32);
  rn = 0;
  del(rt, &rn, 0x30, l1, ln1);
  del(rt, &rn, 0x30, l2, ln2);
  an = 0;
  del(at, &an, 0xa2, rt, rn);
  memcpy(at + an, t, tn);
  an += tn;
  cn = 0;
  del(ch, &cn, 0x30, at, an);  /* the archive timestamp */
  qn = 0;
  del(sq, &qn, 0x30, ch, cn);  /* its chain */
  mkers("qers3/noqtis.ers", sq, qn);
  want(0, "check -p q.c.pub --anchor q.ar.der qers3", NULL);
  ok(has("q.out", "evidence record verifies"),
     "a record with a reduced hash tree");
  /* the same tree without this seal's hash in its first list */
  ln1 = 0;
  del(l1, &ln1, 0x04, y, 32);
  del(l1, &ln1, 0x04, x, 32);
  rn = 0;
  del(rt, &rn, 0x30, l1, ln1);
  del(rt, &rn, 0x30, l2, ln2);
  an = 0;
  del(at, &an, 0xa2, rt, rn);
  memcpy(at + an, t, tn);
  an += tn;
  cn = 0;
  del(ch, &cn, 0x30, at, an);
  qn = 0;
  del(sq, &qn, 0x30, ch, cn);
  mkers("qers3/noqtis.ers", sq, qn);
  want(1, "check -p q.c.pub --anchor q.ar.der qers3", NULL);
  ok(has("q.out", "not over this seal"), "a tree that leaves the seal out");
  free(t);
  /* a hash-tree renewal made elsewhere: H(h(d) + ha), in that order, with
   * ha over the chains without the SEQUENCE header */
  remove("qers3/noqtis.ers");
  wantts(0, "ossl", "q.a.rcmd",
         "ers --tsa http://127.0.0.1:@PORT@/ --anchor q.ar.der qers3");
  b = rd("qers3/noqtis.ers", &n);
  if (b == NULL) exit(2);
  /* EvidenceRecord { version, digestAlgorithms, seq }: seq is last */
  c = dcon(b, &cn);
  s = c + 3;
  s = dcon(s, &sl) + sl;           /* past digestAlgorithms */
  c = dcon(s, &sl);                /* seq's contents: the chains */
  {
    unsigned char *sg = rd("qers3/noqtis.sig", &rn), cat[64];
    dg("sha256", sg, rn, hd, 32);
    free(sg);
    dg("sha256", c, sl, ha, 32);
    memcpy(cat, hd, 32);
    memcpy(cat + 32, ha, 32);
    dg("sha256", cat, 64, r, 32);
  }
  t = tokover("q.a.rcmd", r, &tn);
  an = 0;
  del(at, &an, 0x30, t, tn);       /* the archive timestamp */
  cn = 0;
  del(ch, &cn, 0x30, at, an);      /* the new chain */
  memcpy(sq, c, sl);
  memcpy(sq + sl, ch, cn);
  mkers("qers3/noqtis.ers", sq, sl + cn);
  free(b);
  free(t);
  want(0, "check -p q.c.pub --anchor q.ar.der qers3", NULL);
  ok(has("q.out", "2 archive timestamps in 2 chains"),
     "a hash-tree renewal as other implementations read RFC 4998");
  rmdirs("qers3");
}

/* ---- rmoriebricklayer interop: its fixtures, checked by noqtis ----
 *
 * vectors/interop/bl (tests/interop/gen.sh): two capsules sealed by
 * rmoriebricklayer in the noqtis format, and one of its own bundles,
 * whose attestation signature and file digests noqtis checks. */

static void tbl(void) {
  static const char *caps[] = {"mldsa", "slh"};
  static const char *files[] = {"data/table.csv", "readme.txt",
                                "noqtis.json", "noqtis.sig"};
  char p[1200], k[1200], qp[1300], qk[1300], c[6000], f[1300];
  size_t i, j, n;
  unsigned char *b;
  for (i = 0; i < 2; i++) {
    sn(c, sizeof c, "vectors/interop/bl/%s", caps[i]);
    src(p, sizeof p, c);
    sn(c, sizeof c, "vectors/interop/bl/%s.pub", caps[i]);
    src(k, sizeof k, c);
    quoted(qp, sizeof qp, p);
    quoted(qk, sizeof qk, k);
    sn(c, sizeof c, "check -p %s %s", qk, qp);
    want(0, c, NULL);
    ok(has("q.out", "OK (") && has("q.out", "signature over noqtis.json "
       "is valid"), "a capsule sealed by rmoriebricklayer checks");
    sn(c, sizeof c, "check -p q.c.pub %s", qp);
    want(1, c, NULL);
    /* a copy with one file changed fails */
    rmdirs("qbl");
    mkd("qbl");
    mkd("qbl/data");
    for (j = 0; j < 4; j++) {
      char t[64];
      sn(f, sizeof f, "%s/%s", p, files[j]);
      sn(t, sizeof t, "qbl/%s", files[j]);
      cp(f, t);
    }
    sn(c, sizeof c, "check -p %s qbl", qk);
    want(0, c, NULL);
    wrs("qbl/readme.txt", "changed\n");
    want(1, c, NULL);
    ok(has("q.out", "FAIL  file") && has("q.out", "readme.txt"),
       "a changed file in rmoriebricklayer's capsule fails");
  }
  /* its own bundle: the attestation signature, under its context */
  src(p, sizeof p, "vectors/interop/bl/bundle/attest.ctx");
  b = rd(p, &n);
  ok(b != NULL && n > 0 && n < 200, "the bundle's context");
  if (b == NULL)
    return;
  src(p, sizeof p, "vectors/interop/bl/bundle");
#ifdef _WIN32
  sn(c, sizeof c, "verify -p \"%s/attest.pub\" -s \"%s/attest.sig\" "
           "-c %s \"%s/attest.msg\"", p, p, (char *)b, p);
#else
  sn(c, sizeof c, "verify -p '%s/attest.pub' -s '%s/attest.sig' "
           "-c %s '%s/attest.msg'", p, p, (char *)b, p);
#endif
  want(0, c, NULL);
  ok(has("q.out", "attest.msg: OK (ML-DSA-65)"),
     "noqtis verifies rmoriebricklayer's attestation signature");
  free(b);
  /* and the SHA-256 it recorded of each file */
  sn(f, sizeof f, "%s/files.sha256", p);
  b = rd(f, &n);
  ok(b != NULL, "the bundle's file digests");
  if (b != NULL) {
    FILE *o = fopen("q.blsums", "wb");
    char *l = (char *)b, *e;
    while (o != NULL && (e = strchr(l, '\n')) != NULL) {
      *e = '\0';
      if (strlen(l) > 66)
        fprintf(o, "%.64s  %s/files/%s\n", l, p, l + 66);
      l = e + 1;
    }
    if (o != NULL)
      fclose(o);
    free(b);
    want(0, "hash --check q.blsums", NULL);
    ok(has("q.out", "table.csv: OK") && has("q.out", "readme.txt: OK"),
       "the files match the digests rmoriebricklayer bundled");
  }
}

/* ---- every refusal of check says what failed and what to do ---- */

/* the check names nqchk can report, read from src/cap/chk.c */
static char names[64][32];
static int nnames, seen[64];

static void rdnames(void) {
  char p[1200];
  size_t n, i;
  unsigned char *b;
  src(p, sizeof p, "../src/cap/chk.c");
  b = rd(p, &n);
  ok(b != NULL, "tcli reads src/cap/chk.c");
  if (b == NULL)
    return;
  for (i = 0; i + 8 < n; i++) {
    size_t k = 0;
    int j, dup = 0;
    if (memcmp(b + i, "add(r, \"", 8) != 0)
      continue;
    i += 8;
    while (i < n && b[i] != '"' && k < 31)
      names[nnames][k++] = (char)b[i++];
    names[nnames][k] = '\0';
    if (strncmp(names[nnames], "info.", 5) == 0 ||
        strcmp(names[nnames], "partial") == 0)
      continue; /* nqinsp's facts, and what a partial check left out:
                   never a failing check */
    for (j = 0; j < nnames; j++)
      dup |= strcmp(names[j], names[nnames]) == 0;
    if (!dup && nnames < 63)
      nnames++;
  }
  free(b);
  ok(nnames >= 20, "chk.c names at least 20 checks");
}

/* checks the last run: every FAIL row has its advice on stderr, none is
 * the fallback, and want (a check name) failed */
static void advice(const char *want, const char *what) {
  size_t n, i;
  unsigned char *b = rd("q.out", &n);
  int got = 0, j;
  char line[64], pat[96], msg[200];
  ok(b != NULL, what);
  if (b == NULL)
    return;
  for (i = 0; i < n; i++) {
    size_t k = 0;
    if ((i == 0 || b[i - 1] == '\n') && n - i > 6 &&
        memcmp(b + i, "FAIL  ", 6) == 0) {
      i += 6;
      while (i < n && b[i] != ' ' && k < sizeof line - 16)
        line[k++] = (char)b[i++];
      line[k] = '\0';
      for (j = 0; j < nnames; j++) {
        if (strcmp(names[j], line) == 0)
          seen[j] = 1;
      }
      if (strcmp(line, want) == 0)
        got = 1;
      sn(pat, sizeof pat, "noqtis check: %s: ", line);
      sn(msg, sizeof msg, "%s: advice for a failed %s row", what,
               line);
      ok(has("q.err", pat), msg);
    }
  }
  free(b);
  sn(msg, sizeof msg, "%s: fails %s", what, want);
  ok(got, msg);
  sn(msg, sizeof msg, "%s: no row without advice", what);
  ok(!has("q.err", "no advice for this check"), msg);
}

/* one refusal: runs args (a check), which must fail chk with advice */
static void ref1(const char *chk, const char *what, int code,
                 const char *args) {
  want(code, args, NULL);
  advice(chk, what);
}

static void pristine(void) {
  rmdirs("qref");
  mkd("qref");
  mkd("qref/sub");
  wrs("qref/a.txt", "first\n");
  wrs("qref/b.txt", "second\n");
  wrs("qref/sub/c.txt", "third\n");
  /* format 1, whose seal and manifest the checks below change */
  want(0, "seal --format 1 -k q.c qref", NULL);
}

/* check <url>: the capsule served by tsad's www mode from this folder */
static void tremote(void) {
#define URL " http://127.0.0.1:@PORT@/qref"
  pristine();
  wantts(0, "www", ".", "check -p q.c.pub" URL);
  ok(has("q.out", "/qref: OK (") && has("q.tsd", "served 5 requests"),
     "check <url>: the seal, the manifest and three files fetched");
  wantts(1, "www", ".", "check -p q.c2.pub" URL);
  ok(has("q.err", "no file was fetched") &&
     has("q.tsd", "served 2 requests"),
     "check <url>: another key, so no file is fetched");
  want(0, "seal --format 2 -k q.c qref", NULL);
  wantts(0, "www", ".", "check -p q.c.pub --only sub/c.txt" URL "/");
  ok(has("q.out", "partial") && has("q.tsd", "served 3 requests"),
     "check --only <url>: one file fetched");
  wrs("qref/b.txt", "second!\n");
  wantts(1, "www", ".", "check -p q.c.pub" URL);
  ok(has("q.out", "FAIL  file"), "check <url>: a changed file");
  want(0, "seal --format 2 -k q.c qref", NULL);
  want(0, "prove -p q.c.pub -o q.pf qref a.txt", NULL);
  wantts(0, "www", ".",
         "check -p q.c.pub --proof http://127.0.0.1:@PORT@/q.pf");
  ok(has("q.out", "q.pf: PARTIAL OK ("), "check --proof <url>");
  remove("q.pf");
  wantts(1, "www", ".", "check -p q.c.pub http://127.0.0.1:@PORT@/none");
  ok(has("q.err", "HTTP 404"), "check <url>: nothing there");
  want(2, "check -p q.c.pub http://127.0.0.1:1/qref?x=1", NULL);
  ok(has("q.err", "without a query"), "check <url>: a query refused");
#undef URL
}

/* export: in-toto, DSSE (and verify --dsse), RO-Crate, BagIt */
static void texport(void) {
  pristine();
  want(0, "seal --format 2 -k q.c qref", NULL);
  want(0, "export --as intoto -o q.st qref", NULL);
  ok(has("q.st", "\"_type\":\"https://in-toto.io/Statement/v1\"") &&
     has("q.st", "\"name\":\"sub/c.txt\"") &&
     has("q.st", "\"predicateType\":\"https://noqtis.dev/spec/capsule/\""),
     "export --as intoto: a statement of the files");
  want(0, "export --as dsse -k q.c -o q.env qref", NULL);
  want(0, "verify -p q.c.pub --dsse -o q.pl q.env", NULL);
  ok(has("q.out", "payloadType application/vnd.in-toto+json") &&
     same("q.pl", "q.st"), "verify --dsse: the statement comes back");
  want(1, "verify -p q.c2.pub --dsse q.env", NULL);
  sub("q.env", "\"payload\":\"ey", "\"payload\":\"ex");
  want(1, "verify -p q.c.pub --dsse q.env", NULL);
  want(2, "verify -p q.c.pub --dsse -s q.st q.env", NULL);
  want(0, "export --as rocrate -o q.ro qref", NULL);
  ok(has("q.ro", "\"conformsTo\":{\"@id\":\"https://w3id.org/ro/crate/"
         "1.1\"}") && has("q.ro", "{\"@id\":\"sub/c.txt\",\"@type\":"
         "\"File\""), "export --as rocrate: every file, with its digest");
  rmdirs("q.bag");
  want(0, "export --as bagit -o q.bag qref", NULL);
  ok(has("q.out", "3 files, 19 bytes") &&
     has("q.bag/bagit.txt", "BagIt-Version: 1.0\nTag-File-Character-"
         "Encoding: UTF-8\n") &&
     has("q.bag/bag-info.txt", "Payload-Oxum: 19.3") &&
     has("q.bag/manifest-sha256.txt", "  data/sub/c.txt\n") &&
     same("q.bag/data/b.txt", "qref/b.txt") &&
     same("q.bag/noqtis.sig", "qref/noqtis.sig"),
     "export --as bagit: the bag, its data and its tags");
  want(2, "export --as bagit -o q.bag qref", NULL);
  ok(has("q.err", "exists"), "export --as bagit: an existing folder");
  rmdirs("q.bag");
  sde("1767225600");
  want(0, "export --as bagit -o q.bag qref", NULL);
  ok(has("q.bag/bag-info.txt", "Bagging-Date: 2026-01-01\n"),
     "export --as bagit: the Bagging-Date of SOURCE_DATE_EPOCH");
  rmdirs("q.bag");
  sde("x");
  want(2, "export --as bagit -o q.bag qref", NULL);
  ok(has("q.err", "SOURCE_DATE_EPOCH") && !exists("q.bag"),
     "export --as bagit: a bad SOURCE_DATE_EPOCH, no bag made");
  sde(NULL);
  /* refusals: a capsule that does not check, options that do not fit */
  wrs("qref/a.txt", "first!\n");
  want(1, "export --as intoto qref", NULL);
  ok(has("q.err", "does not check"), "export: a capsule that does not check");
  want(2, "export --as dsse qref", NULL);
  want(2, "export --as intoto -k q.c qref", NULL);
  want(2, "export --as bagit qref", NULL);
  want(2, "export --as zip qref", NULL);
  remove("q.st");
  remove("q.env");
  remove("q.pl");
  remove("q.ro");
}

static void trefuse(void) {
  char tok[1200], oth[1200], ctx[1400];
  int j;
  rdnames();
  src(tok, sizeof tok, "vectors/cap/tsa/sample.tok");
  src(oth, sizeof oth, "vectors/cap/tsa/other.der");
#define CHK "check -p q.c.pub qref"
  pristine();
  remove("qref/noqtis.sig");
  ref1("seal.read", "no seal", 1, CHK);
  wrs("qref/noqtis.sig", "not json");
  ref1("seal.parse", "seal not JSON", 1, CHK);
  pristine();
  sub("qref/noqtis.sig", "{\"alg\"", "{ \"alg\"");
  ref1("seal.canonical", "seal not canonical", 1, CHK);
  pristine();
  sub("qref/noqtis.sig", "\"format\"", "\"extra\":\"x\",\"format\"");
  ref1("seal.fields", "seal with an unknown field", 1, CHK);
  pristine();
  sub("qref/noqtis.sig", "noqtis-seal-1", "noqtis-seal-9");
  ref1("seal.format", "seal of another format", 1, CHK);
  pristine();
  sub("qref/noqtis.sig", "ML-DSA-65", "ML-DSA-99");
  ref1("seal.alg", "seal of an unknown algorithm", 1, CHK);
  pristine();
  memset(ctx, 'c', 300);
  ctx[300] = '\0';
  sub("qref/noqtis.sig", "noqtis-capsule-1", ctx);
  ref1("seal.context", "seal context over 255 bytes", 1, CHK);
  pristine();
  sub("qref/noqtis.sig", "\"public_key\":\"", "\"public_key\":\"AAAA");
  ref1("seal.key", "seal key damaged", 1, CHK);
  pristine();
  sub("qref/noqtis.sig", "\"signature\":\"", "\"signature\":\"AAAA");
  ref1("seal.signature", "seal signature damaged", 1, CHK);
  pristine();
  remove("qref/noqtis.json");
  ref1("manifest.read", "no manifest", 1, CHK);
  wrs("qref/noqtis.json", "not json");
  ref1("manifest.parse", "manifest not JSON", 1, CHK);
  pristine();
  sub("qref/noqtis.json", "first", "first");
  sub("qref/noqtis.json", "\"size\":6", "\"size\":7");
  ref1("manifest.digest", "manifest changed", 1, CHK);
  advice("signature", "manifest changed");
  pristine();
  sub("qref/noqtis.json", "{\"created\"", "{ \"created\"");
  ref1("manifest.canonical", "manifest not canonical", 1, CHK);
  pristine();
  sub("qref/noqtis.json", "\"noqtis-capsule-1\"",
      "\"noqtis-capsule-1\",\"zzz\":1");
  ref1("manifest.fields", "manifest with an unknown field", 1, CHK);
  pristine();
  sub("qref/noqtis.json", "noqtis-capsule-1", "noqtis-capsule-9");
  ref1("manifest.format", "manifest of another format", 1, CHK);
  pristine();
  sub("qref/noqtis.json", "\"created\":\"", "\"created\":\"x");
  ref1("manifest.created", "manifest created not RFC 3339", 1, CHK);
  pristine();
  sub("qref/noqtis.json", "\"a.txt\"", "\"c.txt\"");
  ref1("manifest.order", "manifest out of order", 1, CHK);
  advice("file", "manifest out of order");
  advice("extra", "manifest out of order");
  /* key statements: a rotation followed, a changed one, a revoked key */
  pristine();
  want(0, "rotate -k q.c -n q.c2 --at 2026-01-01T00:00:00Z -o q.rot", NULL);
  want(0, "seal -k q.c2 qref", NULL);
  want(0, "check -p q.c.pub --keys q.rot qref", NULL);
  ok(has("q.out", "successor by 1 rotation"),
     "check --keys: a rotation followed");
  want(1, "check -p q.c.pub qref", NULL);
  sub("q.rot", "\"reason\":\"\"", "\"reason\":\"x\"");
  ref1("keys", "a changed key statement", 1,
       "check -p q.c.pub --keys q.rot qref");
  pristine();
  /* the default --at is now by the clock of every command:
   * SOURCE_DATE_EPOCH when set */
  sde("1767225600");
  want(0, "revoke -k q.c -o q.rev2", NULL);
  ok(has("q.rev2", "\"at\":\"2026-01-01T00:00:00Z\""),
     "revoke: the default --at follows SOURCE_DATE_EPOCH");
  want(0, "rotate -k q.c -n q.c2 -o q.rot2", NULL);
  ok(has("q.rot2", "\"at\":\"2026-01-01T00:00:00Z\""),
     "rotate: the default --at follows SOURCE_DATE_EPOCH");
  sde("x");
  want(2, "revoke -k q.c -f -o q.rev2", NULL);
  ok(has("q.err", "SOURCE_DATE_EPOCH"), "revoke: a bad SOURCE_DATE_EPOCH");
  want(0, "revoke -k q.c --at 2026-01-01T00:00:00Z -f -o q.rev2", NULL);
  sde(NULL);
  remove("q.rev2");
  remove("q.rot2");
  want(0, "revoke -k q.c -o q.rev", NULL);
  ref1("key.time", "a revoked key, no timestamp", 1,
       "check -p q.c.pub --keys q.rev qref");
  want(2, "check --keys q.rev qref", NULL);
  ok(has("q.err", "give it with -p"), "check --keys needs -p");
  /* a key that expires: no timestamp is asked for until then */
  want(0, "expire -k q.c --at 2099-01-01T00:00:00Z --reason yearly -o q.exp",
       NULL);
  ok(has("q.exp", "\"kind\":\"expire\""), "expire writes an expire statement");
  want(0, "check -p q.c.pub --keys q.exp qref", NULL);
  ok(has("q.out", "expires at 2099-01-01T00:00:00Z, which has not come"),
     "check --keys: a key that has not expired");
  /* expiry is judged by the system clock: SOURCE_DATE_EPOCH, past or
   * future, moves nothing */
  sde("4102444800"); /* 2100 */
  want(0, "check -p q.c.pub --keys q.exp qref", NULL);
  ok(has("q.out", "which has not come"),
     "check --keys: SOURCE_DATE_EPOCH does not expire a key");
  sde(NULL);
  want(0, "expire -k q.c --at 2000-01-01T00:00:00Z -f -o q.exp", NULL);
  want(1, "check -p q.c.pub --keys q.exp qref", NULL);
  ok(has("q.out", "was to expire at 2000-01-01T00:00:00Z") &&
     has("q.err", "has expired"),
     "check --keys: an expired key, no timestamp");
  sde("915148800"); /* 1999, before the expiry */
  want(1, "check -p q.c.pub --keys q.exp qref", NULL);
  ok(has("q.err", "has expired"),
     "check --keys: an expired key stays refused under an earlier "
     "SOURCE_DATE_EPOCH");
  sde(NULL);
  want(2, "expire -k q.c -o q.exp -f", NULL);
  ok(has("q.err", "usage: noqtis expire"), "expire wants --at");
  want(2, "expire -k q.c --at 2099-01-01T00:00:00Z -n q.c2", NULL);
  want(2, "expire -k q.c --at tomorrow", NULL);
  want(0, "expire --help", NULL);
  remove("q.exp");
  want(2, "rotate -k q.c -n q.c2 --at 2026-13-01T00:00:00Z", NULL);
  ok(has("q.err", "YYYY-MM-DDTHH:MM:SSZ"), "rotate --at: a bad time");
  want(2, "revoke -k q.c -n q.c2", NULL);
  want(2, "rotate -k q.c -n q.c", NULL);
  remove("q.rot");
  remove("q.rev");
  /* format 2: the signature covers the head, the Merkle root the files;
   * a changed entry leaves the signature valid but not the root */
  pristine();
  want(0, "seal --format 2 -k q.c qref", NULL);
  sub("qref/noqtis.json", "\"size\":6", "\"size\":7");
  ref1("manifest.merkle", "a format 2 entry changed", 1, CHK);
  /* a proof of b.txt alone: it checks, names no other file, and each of
   * its rows can be refused */
  pristine();
  want(0, "seal --format 2 -k q.c qref", NULL);
  want(0, "prove -p q.c.pub -o q.pf qref b.txt", NULL);
  ok(!has("q.pf", "a.txt") && !has("q.pf", "c.txt"),
     "prove: the proof names no other file");
  want(0, "check -p q.c.pub --proof q.pf", NULL);
  ok(has("q.out", "proof.entry") && has("q.out", "q.pf: PARTIAL OK"),
     "check --proof: the proof alone checks, and no file: partial");
  want(0, "check -j -p q.c.pub --proof q.pf", NULL);
  ok(has("q.out", "\"ok\":true,\"partial\":true"),
     "check --proof -j: the proof alone is partial in JSON too");
  want(0, "check -p q.c.pub --proof q.pf qref", NULL);
  ok(has("q.out", "partial"), "check --proof <dir>: says it is partial");
  want(1, "check -p q.c2.pub --proof q.pf", NULL);
  cp("q.pf", "q.pf0");
  wrs("q.pf", "not json");
  ref1("proof.parse", "proof not JSON", 1, "check -p q.c.pub --proof q.pf");
  cp("q.pf0", "q.pf");
  sub("q.pf", "{\"entries\"", "{ \"entries\"");
  ref1("proof.canonical", "proof not canonical", 1,
       "check -p q.c.pub --proof q.pf");
  cp("q.pf0", "q.pf");
  sub("q.pf", "\"format\":\"noqtis-proof-1\"",
      "\"extra\":1,\"format\":\"noqtis-proof-1\"");
  ref1("proof.fields", "proof with an unknown field", 1,
       "check -p q.c.pub --proof q.pf");
  cp("q.pf0", "q.pf");
  sub("q.pf", "\"index\":1", "\"index\":2");
  ref1("proof.entry", "proof entry at another index", 1,
       "check -p q.c.pub --proof q.pf");
  cp("q.pf0", "q.pf");
  wrs("qref/b.txt", "second!\n");
  ref1("file", "a proven file changed", 1,
       "check -p q.c.pub --proof q.pf qref");
  /* a partial check reads only the files given */
  pristine();
  want(0, "seal --format 2 -k q.c qref", NULL);
  wrs("qref/a.txt", "first!\n");
  want(0, "check -p q.c.pub --only b.txt qref", NULL);
  ok(has("q.out", "partial"), "check --only: says it is partial");
  want(1, "check -p q.c.pub --only a.txt qref", NULL);
  /* lineage: an input found and checking, not found, changed */
  rmdirs("qin");
  mkd("qin");
  wrs("qin/x.txt", "input\n");
  want(0, "seal -k q.c qin", NULL);
  pristine();
  want(0, "seal -k q.c --input src=qin qref", NULL);
  want(0, "check -p q.c.pub --lineage qin qref", NULL);
  ok(has("q.out", "lineage") && has("q.out", "src"),
     "check --lineage: the input checks");
  ref1("lineage", "an input not found", 1,
       "check -p q.c.pub --lineage qref qref");
  wrs("qin/x.txt", "changed\n");
  ref1("lineage", "an input that does not check", 1,
       "check -p q.c.pub --lineage qin qref");
  want(2, "seal -k q.c --input qin qref", NULL);
  ok(has("q.err", "qin"), "seal --input: an input that does not check");
  rmdirs("qin");
  /* prove refuses a format 1 capsule, an unlisted path, a broken one */
  pristine();
  want(2, "prove qref a.txt", NULL);
  ok(has("q.err", "format 1"), "prove: a format 1 capsule");
  want(0, "seal --format 2 -k q.c qref", NULL);
  want(2, "prove qref nope.txt", NULL);
  ok(has("q.err", "not in the manifest"), "prove: an unlisted path");
  wrs("qref/a.txt", "first!\n");
  want(1, "prove qref b.txt", NULL);
  ok(has("q.err", "does not check"), "prove: a capsule that does not check");
  want(2, "check --proof q.pf --only a.txt qref", NULL);
  remove("q.pf");
  remove("q.pf0");
  pristine();
  sub("qref/noqtis.json", "\"a.txt\"", "\"../a.txt\"");
  ref1("path", "manifest path with ..", 1, CHK);
  pristine();
  ref1("key", "another key", 1, "check -p q.c2.pub qref");
  wrs("qref/a.txt", "first!\n");
  ref1("file", "a changed file", 1, CHK);
  pristine();
  remove("qref/a.txt");
  ref1("file", "a removed file", 1, CHK);
  pristine();
  wrs("qref/new.txt", "added\n");
  ref1("extra", "an added file", 1, CHK);
  ok(has("q.err", "a file was added after sealing") &&
     !has("q.err", "temporary files"),
     "an added file: the advice is to remove it or seal again");
  /* a file under a name of noqtis's temporary files fails like any other
   * unlisted file; the advice says what it most likely is */
  pristine();
  wrs("qref/sub/.noqtis.0123456789abcdef.tmp", "half\n");
  ref1("extra", "a leftover temporary file", 1, CHK);
  ok(has("q.out", "sub/.noqtis.0123456789abcdef.tmp: not in the manifest") &&
     has("q.err", "left from a run that was interrupted") &&
     !has("q.err", "a file was added after sealing"),
     "a leftover temporary file: fails as extra, with its own advice");
  wrs("qref/.noqtis.json.4242.0.tmp", "half\n");
  wrs("qref/notes.tmp", "added\n");
  ref1("extra", "a leftover of seal beside an added file", 1, CHK);
  ok(has("q.err", "left from a run that was interrupted") &&
     has("q.err", "a file was added after sealing"),
     "both kinds of unlisted file: both pieces of advice");
  /* timestamps */
  pristine();
  {
    char q[1200], c[1400];
    quoted(q, sizeof q, oth);
    sn(c, sizeof c, "check -p q.c.pub --anchor %s qref", q);
    ref1("timestamp", "anchor, no timestamp", 1, c);
  }
  addts("qref", tok);
  ref1("timestamp", "a token over another signature", 1, CHK);
  /* an evidence record that is not one */
  pristine();
  wr("qref/noqtis.ers", "\x30\x03\x02\x01\x01", 5);
  ref1("ers", "a damaged evidence record", 1, CHK);
  rmdirs("qgold");
  mkd("qgold");
  mkd("qgold/data");
  mkd("qgold/data/deep");
  {
    static const char *f[] = {"a.txt",       "empty",      "data/b.csv",
                              "noqtis.json", "noqtis.sig"};
    char a[1200], b[64];
    size_t k;
    for (k = 0; k < 5; k++) {
      sn(b, sizeof b, "vectors/cap/sample/%s", f[k]);
      src(a, sizeof a, b);
      sn(b, sizeof b, "qgold/%s", f[k]);
      cp(a, b);
    }
    src(a, sizeof a, "vectors/cap/sample/data/deep/c.bin");
    cp(a, "qgold/data/deep/c.bin");
  }
  want(0, "check qgold", NULL);
  ok(has("q.out", "qgold: OK"), "the golden capsule copied");
  addts("qgold", tok);
  want(1, "check qgold", NULL);
  advice("timestamp", "a token, no anchor");
  ok(has("q.err", "--anchor <der-file>"), "no anchor: give one");
  {
    char q[1200];
    quoted(q, sizeof q, oth);
    sn(ctx, sizeof ctx, "check --anchor %s qgold", q);
  }
  want(1, ctx, NULL);
  advice("timestamp", "a token, the wrong anchor");
  wr("q.notcert", "\x30\x03\x02\x01\x01", 5);
  want(1, "check --anchor q.notcert qgold", NULL);
  advice("timestamp", "an anchor that is not a certificate");
  ok(has("q.err", "DER X.509"), "say a DER certificate is needed");
  sub("qgold/noqtis.sig", "\"timestamp\":\"MI", "\"timestamp\":\"AA");
  want(1, "check qgold", NULL);
  advice("timestamp", "a damaged token");
#ifndef _WIN32
  /* a link, and a folder that cannot be listed (not as root) */
  pristine();
  shell("ln -s a.txt qref/l");
  ref1("unsafe", "a symbolic link", 1, CHK);
  pristine();
  shell("chmod 000 qref/sub");
  if (!exists("qref/sub/c.txt")) {
    ref1("folder", "a folder that cannot be listed", 1, CHK);
  } else {
    /* root lists it anyway */
    for (j = 0; j < nnames; j++) {
      if (strcmp(names[j], "folder") == 0)
        seen[j] = 1;
    }
  }
  shell("chmod 755 qref/sub");
#else
  for (j = 0; j < nnames; j++) {
    if (strcmp(names[j], "unsafe") == 0 || strcmp(names[j], "folder") == 0)
      seen[j] = 1; /* no links or unlistable folders made here */
  }
#endif
#undef CHK
  /* every check nqchk can fail was made to fail, with advice */
  for (j = 0; j < nnames; j++) {
    char m[96];
    sn(m, sizeof m, "check %s was refused and advised on", names[j]);
    ok(seen[j], m);
  }
  /* and the refusals of check itself */
  want(2, "check qnone", NULL);
  ok(has("q.err", "not a folder (give the folder that holds"),
     "check: a folder that is not there");
  want(2, "check -p q.none qref", NULL);
  /* with the system's reason, whose words differ between systems */
  ok(has("q.err", "cannot read key file q.none: ") &&
     has("q.err", " (give a key file `noqtis keygen` wrote)"),
     "check: a missing key");
  want(2, "check -p q.ck.pub qref", NULL);
  ok(has("q.err", "not a signature key; give the signer's .pub"),
     "check: a KEM key");
  wrs("q.badkey", "noqtis-key-1 ML-DSA-99 pub\nAAAA\n");
  want(2, "check -p q.badkey qref", NULL);
  ok(has("q.err", "`noqtis algs` lists"), "check: an unknown algorithm");
  wrs("q.badkey", "noqtis-key-1 ML-DSA-65 pub\nAAAA\n");
  want(2, "check -p q.badkey qref", NULL);
  ok(has("q.err", "use the file keygen wrote"), "check: a short key");
  wrs("q.badkey", "hello\n");
  want(2, "check -p q.badkey qref", NULL);
  ok(has("q.err", "not a noqtis key file (want a first line"),
     "check: not a key file");
  want(2, "check --nope qref", NULL);
  ok(has("q.err", "see `noqtis help check`"), "check: an unknown option");
  want(2, "check --anchor", NULL);
  ok(has("q.err", "needs a value"), "check: --anchor without a file");
  want(1, "check -p q.c.pub --json qgold", NULL);
  ok(has("q.out", "\"fix\":\""), "check --json gives the fix");
}

/* noqtis inspect: what a capsule says, nothing checked */
static void tinsp(void) {
  want(0, "keygen -a ML-DSA-44 -o q.ik --force", NULL);
  rmdirs("qins");
  mkd("qins");
  mkd("qins/sub");
  wrs("qins/a.txt", "first\n");
  wrs("qins/sub/b.txt", "second line\n");
  wrs("q.meta", "{\"project\":\"demo\",\"n\":2}");
  want(0, "seal -k q.ik --meta q.meta qins", NULL);
  want(0, "inspect qins", NULL);
  ok(has("q.out", "format     noqtis-capsule-3\n"), "inspect: format");
  ok(has("q.out", "alg        ML-DSA-44\n"), "inspect: alg");
  ok(has("q.out", "files      2\n"), "inspect: files");
  ok(has("q.out", "bytes      18\n"), "inspect: bytes");
  ok(has("q.out", "timestamp  none\n"), "inspect: no timestamp");
  ok(has("q.out", "meta       {\"n\":2,\"project\":\"demo\"}\n"),
     "inspect: canonical meta");
  /* any year: package builds seal under SOURCE_DATE_EPOCH (Nix: 1980) */
  ok(has("q.out", "\ncreated    ") && has("q.out", "Z\nfiles      2\n"),
     "inspect: created");
  ok(has("q.out", "not checked"), "inspect says nothing was checked");
  ok(!has("q.out", "OK"), "inspect never says OK");
  want(0, "inspect --json qins", NULL);
  ok(has("q.out", "\"checked\":false,\"format\":\"noqtis-capsule-3\","
         "\"alg\":\"ML-DSA-44\",\"key_sha256\":\""),
     "inspect --json: fields");
  ok(has("q.out", "\"files\":2,\"bytes\":18,\"timestamp\":false,"
         "\"meta\":{\"n\":2,\"project\":\"demo\"}}"),
     "inspect --json: counts, timestamp and meta");
  /* a changed file: inspect reads, check fails */
  wrs("qins/a.txt", "changed\n");
  want(0, "inspect qins", NULL);
  want(1, "check qins", NULL);
  /* a seal that does not parse */
  wrs("qins/noqtis.sig", "not json");
  want(1, "inspect qins", NULL);
  ok(has("q.out", "FAIL  seal.parse"), "inspect: a broken seal");
  ok(has("q.out", "cannot be read as a capsule"), "inspect: says so");
  want(1, "inspect --json qins", NULL);
  ok(has("q.out", "\"errors\":[{\"check\":\"seal.parse\""),
     "inspect --json: the failing rows");
  want(2, "inspect", NULL);
  want(2, "inspect no-such-folder", NULL);
  want(2, "inspect --bogus qins", NULL);
  want(0, "help inspect", NULL);
  rmdirs("qins");
}


/* review of a4eec67 (capsule, CLI and network): options given twice,
 * folders, the key file's algorithm, terminal escapes, secret keys in the
 * folder, hex seeds, file modes, input limits, signing a manifest */
static void treview(void) {
  rmdirs("qrv");
  mkd("qrv");
  wrs("qrv/a", "x\n");
  want(0, "keygen -a SLH-DSA-SHA2-128f -o q.rk", NULL);
  want(0, "seal -k q.rk qrv", NULL);
  want(0, "check -p q.rk.pub qrv", NULL);
  /* a second -p does not replace the first */
  want(2, "check -p q.rk.pub -p q.rk.pub qrv", NULL);
  ok(has("q.err", "is given more than once"), "check: -p twice is refused");
  want(2, "keygen -a ML-DSA-44 -o q.r1 -o q.r2", NULL);
  /* a file is not a folder (exit 2, as for no folder) */
  want(2, "check qrv/a", NULL);
  ok(has("q.err", "not a folder"), "check: a file given as the folder");
  want(2, "inspect qrv/a", NULL);
  /* -p pins the key file's algorithm too: SHAKE-128f has SHA2-128f's sizes */
  shell("cp q.rk.pub q.rk2.pub");
  ok(sub("q.rk2.pub", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"),
     "relabel the key file");
  want(1, "check -p q.rk2.pub qrv", NULL);
  ok(has("q.out", "key.alg") && has("q.out", "the seal says SLH-DSA-SHA2-128f"),
     "check: a key file of another algorithm with the same bytes fails");
  ok(has("q.err", "key.alg: the -p key file is for another algorithm"),
     "check: key.alg says what to do");
  want(1, "check -j -p q.rk2.pub qrv", NULL);
  ok(has("q.out", "\"check\":\"key.alg\",\"ok\":false"), "check -j: key.alg");
  ok(has("q.out", "the seal says SLH-DSA-SHA2-128f\",\"fix\":\"the -p key "
                  "file is for another algorithm"),
     "check -j: key.alg has its detail and fix");
#ifndef _WIN32
  /* terminal escapes in a name reach the terminal escaped */
  wrs("qrv/\x1b[2K\x1b[1Aesc", "y\n");
  want(1, "check -p q.rk.pub qrv", NULL);
  ok(has("q.out", "\\x1b[2K\\x1b[1Aesc") && !has("q.out", "\x1b"),
     "check: a name's escape characters are printed escaped");
  shell("rm -f 'qrv/'$(printf '\\033')'[2K'$(printf '\\033')'[1Aesc'");
  /* a right-to-left override (U+202E) in a name is printed as its bytes,
   * so the name cannot show its letters in another order */
  wrs("qrv/rlo\xe2\x80\xaetxt.exe", "y\n");
  want(1, "check -p q.rk.pub qrv", NULL);
  ok(has("q.out", "rlo\\xe2\\x80\\xaetxt.exe") && !has("q.out", "\xe2\x80\xae"),
     "check: a name's bidirectional override is printed escaped");
  shell("rm -f 'qrv/rlo'$(printf '\\342\\200\\256')'txt.exe'");
  /* the public key's mode does not follow a umask of 000 */
  {
    struct stat st;
    mode_t old = umask(0);
    want(0, "keygen -a ML-DSA-44 -o q.um", NULL);
    umask(old);
    ok(stat("q.um.pub", &st) == 0 && (st.st_mode & 0777) == 0644,
       "keygen: the .pub is 0644 under umask 000");
    ok(stat("q.um", &st) == 0 && (st.st_mode & 0777) == 0600,
       "keygen: the secret key is 0600 under umask 000");
  }
  /* /dev/zero as a seed file is refused, not read forever */
  want(2, "keygen -a ML-DSA-44 --seed /dev/zero -o q.z", NULL);
#endif
  /* a secret key in the folder is not sealed */
  rmdirs("qrv2");
  mkd("qrv2");
  wrs("qrv2/a", "x\n");
  want(0, "keygen -a ML-DSA-44 -o qrv2/me", NULL);
  want(2, "seal -k qrv2/me qrv2", NULL);
  ok(has("q.err", "qrv2/me starts like a noqtis secret key") ||
     has("q.err", "me starts like a noqtis secret key"),
     "seal: a secret key in the folder is refused, by name");
  ok(!exists("qrv2/noqtis.sig"), "seal: nothing written");
  /* the other refusals say what they are, not "a secret key" */
  remove("qrv2/me");
  remove("qrv2/me.pub");
  want(0, "keygen -a ML-DSA-44 -o q.sw", NULL);
  want(0, "keygen -a ML-DSA-44 -o q.sw2", NULL);
  want(2, "seal -k q.sw -p q.sw2.pub qrv2", NULL);
  ok(has("q.err", "are not one key pair") &&
     !has("q.err", "secret key (noqtis-key-1"),
     "seal: a key pair that is not one says so");
#ifndef _WIN32
  /* (Windows cannot make the name) */
  wrs("qrv2/a:b", "x\n");
  want(2, "seal -k q.sw qrv2", NULL);
  ok(has("q.err", "is one noqtis refuses") && has("q.err", "a:b"),
     "seal: a refused name is named");
  remove("qrv2/a:b");
#endif
  /* a seed in hex on the command line is warned about */
  want(0, "keygen -a ML-DSA-44 --seed "
          "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f "
          "-o q.sd", NULL);
  ok(has("q.err", "warning: a seed given as hex"), "keygen --seed hex warns");
  /* signing a manifest as a plain file is warned about */
  want(0, "sign -k q.rk -o q.ms qrv/noqtis.json", NULL);
  ok(has("q.err", "is a capsule manifest"), "sign: a manifest is warned about");
  rmdirs("qrv");
  rmdirs("qrv2");
}

/* noqtis idcard, and check --card */
static void tidc(void) {
  want(0, "keygen -a ML-DSA-44 -o q.idk", NULL);
  want(0, "keygen -a ML-DSA-65 -o q.idk2", NULL);
  want(0, "keygen -a Ed25519 -o q.ide", NULL);
  want(0, "idcard -k q.idk --name \"Ada Lovelace\" --orcid "
       "https://orcid.org/0000-0002-1694-233x --email ada@example.org "
       "--url https://example.org/ada --affil AES -o q.icard", NULL);
  ok(has("q.icard", "\"orcid\":\"0000-0002-1694-233X\"") &&
     !has("q.icard", "orcid.org"),
     "idcard: the bare ORCID iD, its X in upper case");
  ok(has("q.icard", "\"format\":\"noqtis-idcard-1\""), "idcard: the format");
  want(0, "idcard --verify q.icard", NULL);
  ok(has("q.out", "name     Ada Lovelace\n") &&
     has("q.out", "orcid    0000-0002-1694-233X\n") &&
     has("q.out", "email    ada@example.org\n") &&
     has("q.out", "url      https://example.org/ada\n") &&
     has("q.out", "affil    AES\n") && has("q.out", "alg      ML-DSA-44\n") &&
     has("q.out", "q.icard: OK (self-signed"),
     "idcard --verify: every field");
  want(0, "idcard --verify q.icard -p q.idk.pub", NULL);
  ok(has("q.out", "q.icard: OK (the -p key)"), "idcard --verify -p");
  want(1, "idcard --verify q.icard -p q.idk2.pub", NULL);
  ok(has("q.err", "another key"), "idcard --verify -p: another key");
  want(0, "idcard -k q.idk --name A", NULL);
  ok(has("q.out", "\"name\":\"A\"") && !has("q.out", "\"orcid\""),
     "idcard: to stdout, only the fields given");
  /* each field refused names its option */
  want(2, "idcard -k q.idk --name A --orcid 0000-0002-1825-0098", NULL);
  ok(has("q.err", "--orcid 0000-0002-1825-0098") &&
     has("q.err", "check digit"), "idcard: a wrong ORCID check digit");
  want(2, "idcard -k q.idk --name A --email ada", NULL);
  ok(has("q.err", "--email"), "idcard: a bad e-mail address");
  want(2, "idcard -k q.idk --name A --url http://example.org", NULL);
  ok(has("q.err", "--url"), "idcard: a page not on https://");
  want(2, "idcard -k q.idk --name \" A\"", NULL);
  ok(has("q.err", "--name"), "idcard: a name with a leading space");
  want(2, "idcard -k q.idk --name A --affil \"\"", NULL);
  ok(has("q.err", "--affil"), "idcard: an empty affiliation");
  want(2, "idcard -k q.ide --name A", NULL);
  ok(has("q.err", "not Ed25519"), "idcard: Ed25519 alone is refused");
  want(2, "idcard -k q.idk -p q.idk2.pub --name A", NULL);
  want(2, "idcard -k q.idk.pub --name A", NULL);
  want(2, "idcard --name A", NULL);
  want(2, "idcard -k q.idk", NULL);
  want(2, "idcard -k q.idk --name A extra", NULL);
  want(2, "idcard --verify q.icard -k q.idk", NULL);
  /* seal names a SOURCE_DATE_EPOCH it refuses, never the key pair */
  {
    static const char *const bad[] = {"1e9", "-1", "253402300800",
                                      "99999999999999999999"};
    size_t b;
    for (b = 0; b < sizeof bad / sizeof bad[0]; b++) {
      sde(bad[b]);
      want(2, "seal -k q.c qins", NULL);
      ok(has("q.err", "SOURCE_DATE_EPOCH") && !has("q.err", "key pair"),
         "seal: a SOURCE_DATE_EPOCH it refuses is named");
    }
  }
  /* a created time past the year 9999 is named as such */
  sde("253402300800");
  want(2, "idcard -k q.idk --name A", NULL);
  ok(has("q.err", "up to the year 9999") && !has("q.err", "key pair"),
     "idcard: SOURCE_DATE_EPOCH past 9999 is named");
  sde("253402300799");
  want(0, "idcard -k q.idk --name A", NULL);
  ok(has("q.out", "\"created\":\"9999-12-31T23:59:59Z\""),
     "idcard: the last second of 9999");
  sde(NULL);
  want(2, "idcard --verify q.icard --name A", NULL);
  want(2, "idcard -k q.idk --name A -o q.icard", NULL);
  ok(has("q.icard", "Ada Lovelace"), "idcard: an existing card is kept");
  want(0, "idcard -k q.idk --name A -o q.icard5", NULL);
  want(0, "idcard -k q.idk --name B -o q.icard5 -f", NULL);
  ok(has("q.icard5", "\"name\":\"B\""), "idcard -f replaces a card");
  /* changed cards */
  cp("q.icard", "q.icard3");
  sub("q.icard3", "Ada Lovelace", "Ada Lovelacf");
  want(1, "idcard --verify q.icard3", NULL);
  ok(has("q.err", "signature does not verify"), "idcard: a changed name");
  cp("q.icard", "q.icard6");
  sub("q.icard6", "{\"affil\"", "{ \"affil\"");
  want(1, "idcard --verify q.icard6", NULL);
  ok(has("q.err", "not a noqtis-idcard-1 card"),
     "idcard: a card not in canonical form");
  want(1, "idcard --verify q.idk.pub", NULL);
  want(2, "idcard --verify nosuch", NULL);
  /* check --card: who sealed the folder */
  rmdirs("qic");
  mkd("qic");
  wrs("qic/a.txt", "alpha\n");
  want(0, "seal -k q.idk qic", NULL);
  want(0, "check -p q.idk.pub --card q.icard qic", NULL);
  ok(has("q.out", "ok    card ") &&
     has("q.out", "sealed by Ada Lovelace (ORCID 0000-0002-1694-233X, "
                  "ada@example.org, https://example.org/ada, AES)"),
     "check --card: the sealer named");
  want(0, "check --json -p q.idk.pub --card q.icard qic", NULL);
  ok(has("q.out", "{\"check\":\"card\",\"ok\":true") &&
     has("q.out", "\"card\":{\"name\":\"Ada Lovelace\",\"orcid\":"
                  "\"0000-0002-1694-233X\""),
     "check --json --card");
  want(0, "check --card q.icard qic", NULL);
  ok(has("q.err", "the card is signed by the seal's own key"),
     "check --card without -p: the card is the seal key's word");
  want(0, "idcard -k q.idk2 --name B -o q.icard4", NULL);
  want(1, "check -p q.idk.pub --card q.icard4 qic", NULL);
  ok(has("q.out", "FAIL  card ") && has("q.out", "another key") &&
     has("q.err", "noqtis check: card: "),
     "check --card: a card of another key fails, with advice");
  want(1, "check --json -p q.idk.pub --card q.icard4 qic", NULL);
  ok(has("q.out", "{\"check\":\"card\",\"ok\":false") &&
     !has("q.out", "\"card\":{"), "check --json --card: another key");
  want(1, "check -p q.idk.pub --card q.icard3 qic", NULL);
  ok(has("q.out", "the card does not verify") &&
     has("q.err", "noqtis check: card: "),
     "check --card: a changed card fails, with advice");
  want(1, "check -p q.idk.pub --card q.icard6 qic", NULL);
  want(2, "check -p q.idk.pub --card nosuch qic", NULL);
  want(2, "check -p q.idk.pub --card q.icard --proof q.icard", NULL);
  ok(has("q.err", "--card apply to a capsule folder"),
     "check --card does not apply to --proof");
  /* a changed file fails the check with a good card */
  wrs("qic/a.txt", "beta\n");
  want(1, "check -p q.idk.pub --card q.icard qic", NULL);
  ok(has("q.out", "ok    card "), "check --card: the card row stands");
  /* a card is not a seal, nor a seal a card */
  cp("q.icard", "qic/noqtis.sig");
  want(1, "check -p q.idk.pub qic", NULL);
  want(1, "idcard --verify qic/noqtis.json", NULL);
  rmdirs("qic");
}

/* the passphrase in the environment, or unset with NULL */
static void penv(const char *name, const char *v) {
#ifdef _WIN32
  _putenv_s(name, v != NULL ? v : "");
#else
  if (v != NULL)
    setenv(name, v, 1);
  else
    unsetenv(name);
#endif
}

/* secret keys under a passphrase: keygen, sign and dec with --pass-env
 * and --pass-fd, the refusals, and the passphrase never printed */
/* sets the iteration count t of the PBKDF2 key file p (header bytes 11
 * to 14, big-endian; bytes 9 and 10 are m's low bytes, 0 under PBKDF2):
 * base64 characters 12 to 19 of the body are bytes 9 to 14 */
static void setit(const char *p, unsigned long t) {
  unsigned char h[6];
  size_t n = 0;
  unsigned char *b = rd(p, &n);
  char *e, *s = b != NULL ? strstr((char *)b, "sec\n") : NULL;
  if (s == NULL || (size_t)(s - (char *)b) + 24 > n) {
    fprintf(stderr, "tcli: %s is not a key file\n", p);
    exit(2);
  }
  h[0] = h[1] = 0;
  h[2] = (unsigned char)(t >> 24);
  h[3] = (unsigned char)(t >> 16);
  h[4] = (unsigned char)(t >> 8);
  h[5] = (unsigned char)t;
  e = b64(h, 6);
  memcpy(s + 4 + 12, e, 8);
  wr(p, b, n);
  free(e);
  free(b);
}

/* the bytes of the base64 body of a key file (b, n bytes: the first line
 * skipped, line ends ignored), in a new buffer of *on bytes */
static unsigned char *kbody(const unsigned char *b, size_t n, size_t *on) {
  static const char a[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  unsigned char *o = (unsigned char *)malloc(n);
  const unsigned char *nl;
  unsigned long v = 0;
  size_t i, k = 0, bits = 0;
  if (o == NULL || (nl = memchr(b, 10, n)) == NULL) exit(2);
  for (i = (size_t)(nl - b) + 1; i < n; i++) {
    const char *c = b[i] != 0 ? strchr(a, b[i]) : NULL;
    if (c == NULL) continue; /* line ends and padding */
    v = (v << 6) | (unsigned long)(c - a);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      o[k++] = (unsigned char)(v >> bits);
    }
  }
  *on = k;
  return o;
}

/* writes a key file: the first line hdr, then b in base64, 64 a line */
static void wkey(const char *p, const char *hdr, const unsigned char *b,
                 size_t n) {
  char *t = b64(b, n), *f, *w;
  size_t tl = strlen(t), q;
  f = (char *)malloc(strlen(hdr) + tl + tl / 64 + 8);
  if (f == NULL) exit(2);
  w = f + sprintf(f, "%s\n", hdr);
  for (q = 0; q < tl; q += 64) {
    size_t c = tl - q < 64 ? tl - q : 64;
    memcpy(w, t + q, c);
    w += c;
    *w++ = '\n';
  }
  *w = '\0';
  wrs(p, f);
  free(f);
  free(t);
}

/* the version 2 secret-key container (docs/spec/keyfile.md): a damaged
 * key is refused when read; a version 1 key still signs, with a note,
 * and passwd writes it again as version 2 */
static void tkeyv2(void) {
  size_t n, xn;
  unsigned char *b, *x;
  remove("q.v2");
  remove("q.v2.pub");
  remove("q.v1");
  remove("q.v2s");
  wrs("q.m", "hello\n");
  want(0, "keygen -a ML-DSA-65 -o q.v2", NULL);
  ok(has("q.v2", "noqtis-key-2 ML-DSA-65 sec\n"), "keygen writes version 2");
  want(0, "sign -k q.v2 -o q.v2s q.m", NULL);
  ok(!has("q.err", "note:"), "a version 2 key signs without a note");
  want(0, "verify -p q.v2.pub -s q.v2s q.m", NULL);
  /* X = S || T for ML-DSA-65: S is X without its last 32 bytes */
  b = rd("q.v2", &n);
  if (b == NULL) exit(2);
  x = kbody(b, n, &xn);
  free(b);
  ok(xn == 4032 + 32, "the container's length");
  wkey("q.v1", "noqtis-key-1 ML-DSA-65 sec", x, xn - 32);
  want(0, "sign -k q.v1 -o q.v2s --force q.m", NULL);
  ok(has("q.err", "note: q.v1 is a version 1 key file"),
     "a version 1 key signs, with a note");
  want(0, "verify -p q.v2.pub -s q.v2s q.m", NULL);
  want(0, "passwd -k q.v1 --no-pass", NULL);
  ok(has("q.v1", "noqtis-key-2 ML-DSA-65 sec\n") && same("q.v1", "q.v2"),
     "passwd writes a version 1 key again as version 2, the same file");
  /* a bit of K (bytes 32 to 63, which only feed the signer's randomness)
   * changed: a well-formed file whose key no longer matches its
   * integrity value */
  x[40] ^= 1;
  wkey("q.v2", "noqtis-key-2 ML-DSA-65 sec", x, xn);
  free(x);
  want(2, "sign -k q.v2 -o q.v2s --force q.m", NULL);
  ok(has("q.err", "integrity value does not match"),
     "a damaged version 2 key is refused when read");
  remove("q.v1");
  remove("q.v2");
  remove("q.v2.pub");
  remove("q.v2s");
}

static void tpass(void) {
  static const char *pw = "a long pass phrase 1";
  remove("q.pk");
  remove("q.pk.pub");
  remove("q.ek");
  remove("q.ek.pub");
  remove("q.psig");
  wrs("q.m", "hello\n");
  penv("NQTPW", pw);
  penv("NQTPW2", "another pass phrase");
  penv("NQTPWE", NULL);
  /* the test passphrase is weak: refused unless --weak keeps it */
  want(2, "keygen -a ML-DSA-44 -o q.pk --pass-env NQTPW", NULL);
  ok(has("q.err", "refused: under"), "keygen refuses a weak passphrase");
  ok(!exists("q.pk"), "nothing is written for a refused passphrase");
  want(0, "keygen --weak -a ML-DSA-44 -o q.pk --pass-env NQTPW", NULL);
  ok(has("q.out", "under the passphrase"), "keygen says the key is protected");
  ok(has("q.pk", "noqtis-key-2 ML-DSA-44 sec"),
     "a protected key keeps the key file's first line");
  want(2, "sign -k q.pk -o q.psig q.m", NULL);
  ok(has("q.err", "protected by a passphrase"),
     "sign without a passphrase says the key needs one");
  ok(!exists("q.psig"), "nothing signed without the passphrase");
  want(2, "sign -k q.pk -o q.psig --pass-env NQTPW2 q.m", NULL);
  ok(has("q.err", "wrong passphrase"), "a wrong passphrase is named");
  want(2, "sign -k q.pk -o q.psig --pass-env NQTPWE q.m", NULL);
  want(2, "sign -k q.pk -o q.psig --pass-env NQTPW --pass-fd 0 q.m", NULL);
  want(2, "sign -k q.pk -o q.psig --pass-fd 0 -", "q.m");
  want(2, "sign -k q.pk -o q.psig --pass-fd x q.m", NULL);
  want(2, "seal -k q.pk q.m", NULL);
  want(0, "sign -k q.pk -o q.psig --pass-env NQTPW q.m", NULL);
  ok(!has("q.out", pw) && !has("q.err", pw), "the passphrase is not printed");
  want(0, "verify -p q.pk.pub -s q.psig q.m", NULL);
#ifndef _WIN32
  wrs("q.pw", "a long pass phrase 1\n");
  want(0, "sign -k q.pk -o q.psig --force --pass-fd 3 q.m 3<q.pw", NULL);
  want(0, "verify -p q.pk.pub -s q.psig q.m", NULL);
  wrs("q.pw", "a long pass phrase 1\r\n");
  want(0, "sign -k q.pk -o q.psig --force --pass-fd 3 q.m 3<q.pw", NULL);
  wrs("q.pw", "\n");
  want(2, "sign -k q.pk -o q.psig --force --pass-fd 3 q.m 3<q.pw", NULL);
  want(2, "sign -k q.pk -o q.psig --force --pass-fd 9 q.m", NULL);
  remove("q.pw");
#endif
  /* a KEM key under a passphrase */
  want(0, "keygen --weak -a ML-KEM-512 -o q.ek --pass-env NQTPW", NULL);
  want(0, "enc -p q.ek.pub -o q.ect --force q.ess", NULL);
  want(2, "dec -k q.ek -o q.ess2 --force q.ect", NULL);
  want(0, "dec -k q.ek -o q.ess2 --force --pass-env NQTPW q.ect", NULL);
  ok(same("q.ess", "q.ess2"), "dec of a protected key gives the secret");
  /* passwd: another passphrase, none, one again; the key is the same */
  want(0, "sign -k q.pk -o q.psig --force --pass-env NQTPW q.m", NULL);
  want(2, "passwd -k q.pk --pass-env NQTPW", NULL);
  ok(has("q.err", "--no-pass"), "passwd wants a new passphrase or --no-pass");
  want(2, "passwd -k q.pk --pass-env NQTPW --new-pass-env NQTPW2 --no-pass",
       NULL);
  want(2, "passwd -k q.pk --pass-env NQTPW --new-pass-env NQTPW2 "
          "--new-pass-fd 0", NULL);
  want(2, "passwd -k q.pk --pass-fd 0 --new-pass-fd 0", NULL);
  ok(has("q.err", "the same descriptor"), "passwd: one descriptor for both");
  want(2, "passwd -k q.pk --pass-env NQTPW --new-pass-fd x", NULL);
  ok(has("q.err", "--new-pass-fd wants a descriptor number"),
     "passwd names the option that was wrong");
  want(2, "passwd --pass-env NQTPW --no-pass", NULL);
  want(2, "passwd -k q.pk --pass-env NQTPW --no-pass more", NULL);
  want(2, "passwd -k q.pk --pass-env NQTPW2 --no-pass", NULL);
  ok(has("q.err", "wrong passphrase"), "passwd: the old passphrase is checked");
  want(2, "passwd -k q.pk --pass-env NQTPW --pass-fd 0 --no-pass", NULL);
  want(2, "passwd -k q.pk --pass-env NQTPW --new-pass-env NQTPWE", NULL);
  want(2, "passwd -k q.pk.pub --no-pass", NULL);
  want(2, "passwd -k q.none --no-pass", NULL);
  want(0, "sign -k q.pk -o q.psig --force --pass-env NQTPW q.m", NULL);
  /* the new passphrase is checked: three words fall short of the floor
   * without --weak, and the file is left as it was */
  want(2, "passwd -k q.pk --pass-env NQTPW --new-pass-env NQTPW2", NULL);
  ok(has("q.err", "3 words") && has("q.err", "refused"),
     "passwd: a short new passphrase is estimated and refused");
  want(0, "passwd --weak -k q.pk --pass-env NQTPW --new-pass-env NQTPW2", NULL);
  ok(has("q.out", "the new passphrase"), "passwd says what it did");
#ifndef _WIN32
  ok(priv("q.pk"), "passwd writes the key owner-only");
#endif
  ok(!has("q.out", pw) && !has("q.err", pw), "passwd prints no passphrase");
  want(2, "sign -k q.pk -o q.psig --force --pass-env NQTPW q.m", NULL);
  want(0, "sign -k q.pk -o q.psig --force --pass-env NQTPW2 q.m", NULL);
  want(0, "verify -p q.pk.pub -s q.psig q.m", NULL);
  want(0, "passwd -k q.pk --pass-env NQTPW2 --no-pass", NULL);
  ok(has("q.out", "no passphrase"), "passwd --no-pass says so");
  want(0, "sign -k q.pk -o q.psig --force q.m", NULL);
  want(0, "verify -p q.pk.pub -s q.psig q.m", NULL);
  want(0, "passwd --weak -k q.pk --new-pass-env NQTPW", NULL);
  want(2, "sign -k q.pk -o q.psig --force q.m", NULL);
  want(0, "sign -k q.pk -o q.psig --force --pass-env NQTPW q.m", NULL);
  want(0, "verify -p q.pk.pub -s q.psig q.m", NULL);
  want(0, "passwd --help", NULL);
  ok(has("q.out", "usage: noqtis passwd"), "passwd --help");
  /* a KEM key too */
  want(0, "passwd --weak -k q.ek --pass-env NQTPW --new-pass-env NQTPW2", NULL);
  want(0, "dec -k q.ek -o q.ess2 --force --pass-env NQTPW2 q.ect", NULL);
  ok(same("q.ess", "q.ess2"), "dec after passwd gives the secret");
#ifndef _WIN32
  wrs("q.pw", "a long pass phrase 1\n");
  wrs("q.pw2", "a third pass phrase\n");
  want(0, "passwd --weak -k q.pk --pass-fd 3 --new-pass-fd 4 3<q.pw 4<q.pw2", NULL);
  want(0, "sign -k q.pk -o q.psig --force --pass-fd 3 q.m 3<q.pw2", NULL);
  remove("q.pw");
  remove("q.pw2");
#endif
  /* --kdf pbkdf2: such a key file signs and decrypts, read as any other;
   * the header's KDF byte (the sixth: "NQPW", version, KDF) is 2, so
   * its base64 starts TlFQVwEC (TlFQVwEB for Argon2id) */
  want(0, "keygen --weak -a ML-DSA-44 -o q.pb --force --pass-env NQTPW --kdf pbkdf2",
       NULL);
  ok(has("q.pb", "sec\nTlFQVwEC"), "keygen --kdf pbkdf2: the KDF byte is 2");
  want(0, "sign -k q.pb -o q.psig --force --pass-env NQTPW q.m", NULL);
  want(0, "verify -p q.pb.pub -s q.psig q.m", NULL);
  want(2, "sign -k q.pb -o q.psig --force --pass-env NQTPW2 q.m", NULL);
  ok(has("q.err", "wrong passphrase"), "a PBKDF2 key: a wrong passphrase");
  want(0, "keygen --weak -a ML-KEM-512 -o q.pbk --force --pass-env NQTPW "
          "--kdf pbkdf2", NULL);
  want(0, "enc -p q.pbk.pub -o q.pct --force q.pss", NULL);
  want(0, "dec -k q.pbk -o q.pss2 --force --pass-env NQTPW q.pct", NULL);
  ok(same("q.pss", "q.pss2"), "a PBKDF2 KEM key decrypts");
  want(0, "keygen --weak -a ML-DSA-44 -o q.pb2 --force --pass-env NQTPW "
          "--kdf argon2id", NULL);
  ok(has("q.pb2", "sec\nTlFQVwEB"), "keygen --kdf argon2id: the KDF byte is 1");
  want(2, "keygen --weak -a ML-DSA-44 -o q.pb2 --force --pass-env NQTPW --kdf scrypt",
       NULL);
  ok(has("q.err", "give argon2id or pbkdf2"), "keygen: an unknown --kdf");
  want(2, "keygen -a ML-DSA-44 -o q.pb2 --force --kdf pbkdf2", NULL);
  ok(has("q.err", "--pass-fd or --pass-env"),
     "keygen: --kdf without a passphrase");
  /* passwd without --kdf keeps the file's KDF; with it, the one named;
   * a key under none gets Argon2id */
  want(0, "passwd --weak -k q.pb --pass-env NQTPW --new-pass-env NQTPW2", NULL);
  ok(has("q.pb", "sec\nTlFQVwEC"), "passwd: a PBKDF2 key stays PBKDF2");
  ok(has("q.out", "(PBKDF2)"), "passwd says PBKDF2 protects it");
  want(0, "passwd --weak -k q.pb2 --pass-env NQTPW --new-pass-env NQTPW2", NULL);
  ok(has("q.pb2", "sec\nTlFQVwEB"), "passwd: an Argon2id key stays Argon2id");
  ok(has("q.out", "(Argon2id)"), "passwd says Argon2id protects it");
  want(0, "passwd --weak -k q.pb --pass-env NQTPW2 --new-pass-env NQTPW "
          "--kdf argon2id", NULL);
  ok(has("q.pb", "sec\nTlFQVwEB"), "passwd --kdf argon2id");
  ok(has("q.out", "(Argon2id)"), "passwd --kdf argon2id says so");
  want(0, "passwd -k q.pb2 --pass-env NQTPW2 --no-pass", NULL);
  ok(!has("q.pb2", "sec\nTlFQVw"), "passwd --no-pass: no header");
  want(0, "passwd --weak -k q.pb2 --new-pass-env NQTPW", NULL);
  ok(has("q.pb2", "sec\nTlFQVwEB"), "passwd: a plain key gets Argon2id");
  want(0, "passwd -k q.pb2 --pass-env NQTPW --no-pass", NULL);
  want(0, "passwd --weak -k q.pb2 --new-pass-env NQTPW --kdf pbkdf2", NULL);
  ok(has("q.pb2", "sec\nTlFQVwEC"), "passwd: a plain key, --kdf pbkdf2");
  want(0, "passwd --weak -k q.pb --pass-env NQTPW --new-pass-env NQTPW2 --kdf pbkdf2",
       NULL);
  ok(has("q.pb", "sec\nTlFQVwEC"), "passwd --kdf pbkdf2");
  ok(has("q.out", "(PBKDF2)"), "passwd --kdf pbkdf2 says so");
  want(0, "passwd --weak -k q.pb --pass-env NQTPW2 --new-pass-env NQTPW", NULL);
  ok(has("q.pb", "sec\nTlFQVwEC"), "passwd: still PBKDF2 after --kdf");
  want(0, "sign -k q.pb -o q.psig --force --pass-env NQTPW q.m", NULL);
  want(0, "verify -p q.pb.pub -s q.psig q.m", NULL);
  want(2, "passwd -k q.pb --pass-env NQTPW --new-pass-env NQTPW2 --kdf md5",
       NULL);
  ok(has("q.err", "give argon2id or pbkdf2"), "passwd: an unknown --kdf");
  want(2, "passwd -k q.pb --pass-env NQTPW --no-pass --kdf pbkdf2", NULL);
  /* an iteration count out of range: refused, naming PBKDF2 */
  cp("q.pb", "q.pbx");
  setit("q.pbx", 10000001ul);
  want(2, "sign -k q.pbx -o q.psig --force --pass-env NQTPW q.m", NULL);
  ok(has("q.err", "PBKDF2") && has("q.err", "100000 to 10000000") &&
     !has("q.err", "memory"), "a PBKDF2 count over the range: its message");
  cp("q.pb", "q.pbx");
  setit("q.pbx", 99999ul);
  want(2, "sign -k q.pbx -o q.psig --force --pass-env NQTPW q.m", NULL);
  ok(has("q.err", "PBKDF2") && has("q.err", "100000 to 10000000") &&
     !has("q.err", "asks for more"),
     "a PBKDF2 count under the range: its message");
  cp("q.pb", "q.pbx");
  setit("q.pbx", 600000ul);
  want(0, "sign -k q.pbx -o q.psig --force --pass-env NQTPW q.m", NULL);
  remove("q.pbx");
  remove("q.pb");
  remove("q.pb.pub");
  remove("q.pb2");
  remove("q.pb2.pub");
  remove("q.pbk");
  remove("q.pbk.pub");
  remove("q.pct");
  remove("q.pss");
  remove("q.pss2");
  /* a passphrase for an unprotected key: a warning */
  want(0, "keygen -a ML-DSA-44 -o q.pk --force", NULL);
  want(0, "sign -k q.pk -o q.psig --force --pass-env NQTPW q.m", NULL);
  ok(has("q.err", "not protected by a passphrase"),
     "a passphrase for a plain key is a warning");
  penv("NQTPW", NULL);
  penv("NQTPW2", NULL);
}

/* every command that reads a secret key takes --pass-fd and --pass-env,
 * and without them names them: seal (with -r, one descriptor read once
 * for every folder), rotate (--new-pass-* for -n), revoke, expire,
 * idcard, pack build (its inner seal), export --as dsse */
static void tpassk(void) {
  static const char *pw = "a long pass phrase 1";
  static const char *need = "--pass-fd <n> or --pass-env <name>";
  rmdirs("qpk");
  mkd("qpk");
  mkd("qpk/a");
  mkd("qpk/b");
  wrs("qpk/a/x.txt", "x\n");
  wrs("qpk/b/y.txt", "y\n");
  penv("NQTPW", pw);
  penv("NQTPW2", "another pass phrase");
  want(0, "keygen --weak -a ML-DSA-44 -o q.sk --force --pass-env NQTPW", NULL);
  want(0, "keygen --weak -a ML-DSA-44 -o q.sk2 --force --pass-env NQTPW2", NULL);
  want(0, "keygen --weak -a ML-DSA-44 -o q.sk3 --force --pass-env NQTPW", NULL);
  /* seal */
  want(2, "seal -k q.sk qpk/a", NULL);
  ok(has("q.err", need) && !has("q.err", "keygen, sign and dec"),
     "seal: a protected key names the options seal takes");
  ok(!exists("qpk/a/noqtis.sig"), "seal: nothing sealed without it");
  want(2, "seal -k q.sk --pass-env NQTPW2 qpk/a", NULL);
  ok(has("q.err", "wrong passphrase"), "seal: a wrong passphrase");
  want(0, "seal -k q.sk --pass-env NQTPW qpk/a", NULL);
  ok(!has("q.out", pw) && !has("q.err", pw), "seal prints no passphrase");
  want(0, "check -p q.sk.pub qpk/a", NULL);
  want(0, "seal -k q.sk --pass-env NQTPW qpk/b", NULL);
  want(2, "seal --token --label x --pass-env NQTPW qpk/a", NULL);
  ok(has("q.err", "--pin-fd"), "seal --token: --pass-env is refused");
  /* rotate, revoke, expire */
  want(2, "rotate -k q.sk -n q.sk2 --pass-env NQTPW -o q.rt", NULL);
  ok(has("q.err", "--new-pass-fd <n> or --new-pass-env <name>"),
     "rotate: the new key names --new-pass-*");
  want(0, "rotate -k q.sk -n q.sk2 --pass-env NQTPW --new-pass-env NQTPW2 "
          "--at 2026-01-01T00:00:00Z -o q.rt", NULL);
  ok(has("q.rt", "\"kind\":\"rotate\""), "rotate with protected keys");
  want(2, "revoke -k q.sk -o q.rv", NULL);
  ok(has("q.err", need), "revoke: a protected key names the options");
  want(2, "revoke -k q.sk --pass-env NQTPW --new-pass-env NQTPW2 -o q.rv",
       NULL);
  want(0, "revoke -k q.sk --pass-env NQTPW -o q.rv", NULL);
  want(2, "expire -k q.sk --at 2099-01-01T00:00:00Z -o q.ex", NULL);
  ok(has("q.err", need), "expire: a protected key names the options");
  want(0, "expire -k q.sk --pass-env NQTPW --at 2099-01-01T00:00:00Z "
          "-o q.ex", NULL);
  /* idcard */
  want(2, "idcard -k q.sk --name A -o q.idc", NULL);
  ok(has("q.err", need), "idcard: a protected key names the options");
  want(0, "idcard -k q.sk --name A --pass-env NQTPW -o q.idc", NULL);
  want(0, "idcard --verify q.idc -p q.sk.pub", NULL);
  want(2, "idcard --verify q.idc --pass-env NQTPW", NULL);
  /* export --as dsse */
  want(2, "export --as dsse -k q.sk -o q.env qpk/a", NULL);
  ok(has("q.err", need), "export: a protected key names the options");
  want(0, "export --as dsse -k q.sk --pass-env NQTPW -o q.env qpk/a", NULL);
  want(0, "verify -p q.sk.pub --dsse q.env", NULL);
  want(2, "export --as intoto --pass-env NQTPW qpk/a", NULL);
  /* pack build: its own check of the keys and its seal */
  want(0, "pack init qpk/p", NULL);
  want(2, "pack build -k q.sk qpk/p", NULL);
  ok(has("q.err", need), "pack build: a protected key names the options");
  want(0, "pack build -k q.sk --pass-env NQTPW qpk/p", NULL);
  want(0, "check -p q.sk.pub qpk/p", NULL);
#ifndef _WIN32
  /* a descriptor: read once, also where the key is read twice */
  wrs("q.pw", "a long pass phrase 1\n");
  wrs("q.pw2", "another pass phrase\n");
  want(0, "seal -r -k q.sk --pass-fd 3 qpk 3<q.pw", NULL);
  ok(has("q.err", "3 capsules, 3 sealed, 0 failed"),
     "seal -r: one descriptor's passphrase for every folder");
  want(0, "check -p q.sk.pub qpk/a", NULL);
  want(0, "check -p q.sk.pub qpk/b", NULL);
  want(0, "rotate -k q.sk -n q.sk2 --pass-fd 3 --new-pass-fd 4 "
          "--at 2026-01-01T00:00:00Z -f -o q.rt 3<q.pw 4<q.pw2", NULL);
  want(0, "rotate -k q.sk -n q.sk3 --pass-fd 3 --new-pass-fd 3 "
          "--at 2026-01-01T00:00:00Z -f -o q.rt 3<q.pw", NULL);
  want(0, "revoke -k q.sk --pass-fd 3 -f -o q.rv 3<q.pw", NULL);
  want(0, "expire -k q.sk --pass-fd 3 --at 2099-01-01T00:00:00Z -f "
          "-o q.ex 3<q.pw", NULL);
  want(0, "idcard -k q.sk --name A --pass-fd 3 -f -o q.idc 3<q.pw", NULL);
  want(0, "export --as dsse -k q.sk --pass-fd 3 -f -o q.env qpk/a 3<q.pw",
       NULL);
  want(0, "verify -p q.sk.pub --dsse q.env", NULL);
  want(0, "pack build -k q.sk --pass-fd 3 qpk/p 3<q.pw", NULL);
  want(0, "check -p q.sk.pub qpk/p", NULL);
  want(2, "seal -k q.sk --pass-fd 3 qpk/a 3<q.pw2", NULL);
  ok(has("q.err", "wrong passphrase"), "seal --pass-fd: a wrong one");
  remove("q.pw");
  remove("q.pw2");
#endif
  penv("NQTPW", NULL);
  penv("NQTPW2", NULL);
  rmdirs("qpk");
  remove("q.env");
  remove("q.rt");
  remove("q.rv");
  remove("q.ex");
  remove("q.idc");
}

/* pack build --to, pack check --key and pack unpack --key: a bundle
 * sealed and boxed to two keys in one step opens with either, is refused
 * without a key, with another key, with another sender pinned and after
 * a changed byte, and leaves no plaintext copy behind */
static void tpackbox(void) {
  mkd("pbx");
  mkd("pbx/p");
  wrs("pbx/p/a.txt", "the results\n");
  want(0, "keygen -a ML-DSA-44 -o pbx/s", NULL);
  want(0, "keygen -a ML-DSA-44 -o pbx/o", NULL);
  want(0, "keygen -a ML-KEM-768 -o pbx/r1", NULL);
  want(0, "keygen -a ML-KEM-768 -o pbx/r2", NULL);
  want(0, "keygen -a ML-KEM-768 -o pbx/r3", NULL);
  want(2, "pack build -k pbx/s --to pbx/r1.pub pbx/p", NULL);
  ok(has("q.err", "give it with -o"), "pack build --to: needs -o");
  want(0, "pack build -k pbx/s --to pbx/r1.pub --to pbx/r2.pub "
          "-o pbx/b.box pbx/p", NULL);
  ok(has("q.out", "encrypted to the keys given with --to"),
     "pack build --to: says it encrypted");
  ok(!infile("pbx/b.box", "the results", 11),
     "pack build --to: no plaintext in the file");
  /* without a key: said, not a parse error */
  want(2, "pack check pbx/b.box", NULL);
  ok(has("q.err", "is encrypted: give your key with --key"),
     "pack check: an encrypted bundle asks for --key");
  want(2, "pack unpack pbx/b.box pbx/u0", NULL);
  ok(has("q.err", "is encrypted: give your key with --key"),
     "pack unpack: an encrypted bundle asks for --key");
  /* either recipient; the sender pinned with -p */
  run("pack check --key pbx/r1 -p pbx/s.pub pbx/b.box", NULL);
  ok(has("q.out", "pbx/b.box"), "pack check --key: the first recipient");
  ok(!has("q.err", "not verify"), "pack check --key: seal verifies (r1)");
  run("pack check --key pbx/r2 pbx/b.box", NULL);
  ok(!has("q.err", "not verify"), "pack check --key: seal verifies (r2)");
  want(0, "pack unpack --key pbx/r2 pbx/b.box pbx/u", NULL);
  ok(infile("pbx/u/a.txt", "the results", 11), "pack unpack --key: the files");
  want(0, "check -p pbx/s.pub pbx/u", NULL);
  /* another key, another sender, a changed byte */
  ok(run("pack check --key pbx/r3 pbx/b.box", NULL) != 0,
     "pack check --key: a key it was not sealed to is refused");
  ok(run("pack check --key pbx/r1 -p pbx/o.pub pbx/b.box", NULL) != 0,
     "pack check --key -p: another sender is refused");
  cp("pbx/b.box", "pbx/c.box");
  flip("pbx/c.box", 600);
  ok(run("pack unpack --key pbx/r1 pbx/c.box pbx/u2", NULL) != 0,
     "pack unpack --key: a changed byte is refused");
  ok(!exists("pbx/u2"), "pack unpack --key: nothing unpacked when refused");
  /* no temporary plaintext left beside the files */
  shell("ls -a pbx > pbx.ls");
  ok(!has("pbx.ls", ".tmp") && !has("pbx.ls", "~"),
     "pack: no temporary file left");
  remove("pbx.ls");
  rmdirs("pbx");
}

/* the test-only cap on a message read whole, or unset with NULL */
static void tenv(const char *name, const char *v) {
#ifdef _WIN32
  _putenv_s(name, v != NULL ? v : "");
#else
  if (v != NULL)
    setenv(name, v, 1);
  else
    unsetenv(name);
#endif
}

/* sign and verify read the message in pieces where the algorithm can:
 * past a cap on messages read whole, from stdin too, and the same
 * signature as the whole-file path under -d. The cap and the switch to
 * the whole-file path are test hooks, in the tool built with NQTEST
 * alone, which $NQCLIT names (not on Windows: then this is skipped) */
static void tstream(void) {
  static char big[5000];
  const char *t = getenv("NQCLIT"), *rel = exe;
  size_t i;
  if (t == NULL || *t == '\0') {
    printf("tcli: no NQCLIT, the streaming checks are skipped\n");
    return;
  }
  exe = t;
  for (i = 0; i < sizeof big - 1; i++)
    big[i] = (char)('a' + i % 26);
  big[sizeof big - 1] = 0;
  wrs("q.big", big);
  remove("q.sk");
  remove("q.sk.pub");
  want(0, "keygen -a ML-DSA-44 -o q.sk", NULL);
  want(0, "sign -k q.sk -d -o q.whole q.big", NULL);
  tenv("NQTESTRDMAX", "1000");
  want(0, "sign -k q.sk -d -o q.part q.big", NULL);
  ok(same("q.whole", "q.part"), "ML-DSA streams past the cap, same bytes");
  want(0, "verify -p q.sk.pub -s q.part q.big", NULL);
  want(0, "sign -k q.sk -d -o q.pin -", "q.big");
  ok(same("q.whole", "q.pin"), "a message on stdin streams too");
  want(0, "sign -k q.sk -d --ph sha512 -c x -o q.ph q.big", NULL);
  want(0, "verify -p q.sk.pub -s q.ph --ph sha512 -c x q.big", NULL);
  want(1, "verify -p q.sk.pub -s q.ph --ph sha512 q.big", NULL);
  tenv("NQTESTSTREAM", "0");
  want(2, "sign -k q.sk -d -o q.no q.big", NULL);
  ok(has("q.err", "--ph"), "over the cap, the whole-file path names --ph");
  tenv("NQTESTRDMAX", NULL);
  want(0, "sign -k q.sk -d -o q.no --force q.big", NULL);
  ok(same("q.whole", "q.no"), "the whole-file path gives the same bytes");
  tenv("NQTESTSTREAM", NULL);
  /* SLH-DSA: pure is whole-file only, pre-hash streams */
  remove("q.sl");
  remove("q.sl.pub");
  want(0, "keygen -a SLH-DSA-SHAKE-128f -o q.sl", NULL);
  tenv("NQTESTRDMAX", "1000");
  want(2, "sign -k q.sl -o q.sls q.big", NULL);
  ok(has("q.err", "--ph sha256"), "pure SLH-DSA over the cap names --ph");
  want(0, "sign -k q.sl --ph sha256 -o q.sls --force q.big", NULL);
  want(0, "verify -p q.sl.pub -s q.sls --ph sha256 q.big", NULL);
  tenv("NQTESTRDMAX", NULL);
  want(0, "verify -p q.sl.pub -s q.sls --ph sha256 q.big", NULL);
  exe = rel;
  /* the release tool has no hooks: the cap does not reach it */
  tenv("NQTESTRDMAX", "1000");
  tenv("NQTESTSTREAM", "0");
  want(0, "sign -k q.sl -o q.sls --force q.big", NULL);
  want(0, "verify -p q.sl.pub -s q.sls q.big", NULL);
  tenv("NQTESTRDMAX", NULL);
  tenv("NQTESTSTREAM", NULL);
}

/* box and unbox: files and stdin, empty and chunk-multiple sizes, the
 * output removed when a stream does not verify */
static void tbox(void) {
  static char b[4097];
  size_t i;
  for (i = 0; i < sizeof b - 1; i++)
    b[i] = (char)('A' + i % 23);
  b[sizeof b - 1] = 0;
  remove("q.kk");
  remove("q.kk.pub");
  want(0, "keygen -a ML-KEM-768 -o q.kk", NULL);
  wrs("q.b0", "");
  wrs("q.b4", b);
  wrs("q.b1", "hello, stream\n");
  want(0, "box -p q.kk.pub -o q.x0 q.b0", NULL);
  want(0, "unbox -k q.kk -o q.y0 q.x0", NULL);
#ifndef _WIN32
  ok(priv("q.y0"), "unbox writes the content owner-only");
#endif
  ok(same("q.b0", "q.y0"), "an empty file round trip");
  want(0, "box -p q.kk.pub --chunk 1024 -c ctx -o q.x4 q.b4", NULL);
  want(0, "unbox -k q.kk -c ctx -o q.y4 q.x4", NULL);
  ok(same("q.b4", "q.y4"), "four full chunks round trip");
  want(0, "box -p q.kk.pub --chunk 1024 -o - -", "q.b1");
  ok(has("q.out", "NQKF"), "box writes the stream to stdout");
  cp("q.out", "q.x1");
  want(0, "unbox -k q.kk -o - q.x1", NULL);
  ok(same("q.out", "q.b1"), "unbox to stdout");
  want(2, "unbox -k q.kk -o q.y5 q.x4", NULL);
  ok(!exists("q.y5"), "another context: nothing kept");
  flip("q.x4", 3000);
  want(2, "unbox -k q.kk -c ctx -o q.y6 q.x4", NULL);
  ok(!exists("q.y6"), "a changed chunk: the output is removed");
  {
    static const char *const bk[] = {"FrodoKEM-640-AES", "X-Wing",
                                      "X448-FrodoKEM-976-SHAKE"};
    char a[200];
    size_t j;
    for (j = 0; j < sizeof bk / sizeof bk[0]; j++) {
      remove("q.kf");
      remove("q.kf.pub");
      remove("q.xf");
      sn(a, sizeof a, "keygen -a %s -o q.kf", bk[j]);
      want(0, a, NULL);
      want(0, "box -p q.kf.pub -p q.kk.pub --chunk 1024 -o q.xf q.b4", NULL);
      remove("q.yf");
      want(0, "unbox -k q.kf -o q.yf q.xf", NULL);
      sn(a, sizeof a, "%s: box to it and an ML-KEM key round trips", bk[j]);
      ok(same("q.b4", "q.yf"), a);
      want(0, "box -p q.kf.pub -o q.xf --force q.b1", NULL);
      remove("q.yf");
      want(0, "unbox -k q.kf -o q.yf q.xf", NULL);
      ok(same("q.b1", "q.yf"), "box to one new KEM key round trips");
    }
    remove("q.ke");
    remove("q.ke.pub");
    want(0, "keygen -a eFrodoKEM-976-SHAKE -o q.ke", NULL);
    want(2, "box -p q.ke.pub -o q.xe q.b1", NULL);
    ok(has("q.err", "fewer than 2^8") && !exists("q.xe"),
       "box refuses an eFrodoKEM key and says why");
  }
  want(2, "box -p q.kk.pub --chunk 10 -o q.x7 q.b1", NULL);
  want(2, "box -p q.kk -o q.x7 q.b1", NULL);
  want(2, "unbox -k q.kk.pub -o q.y7 q.x1", NULL);
  /* several recipients and a sender's signature (noqtis-kstream-2) */
  want(0, "keygen -a ML-KEM-512 -o q.k2 --force", NULL);
  want(0, "keygen -a ML-KEM-1024 -o q.k3 --force", NULL);
  want(0, "keygen -a ML-KEM-768 -o q.k4 --force", NULL);
  want(0, "keygen -a ML-DSA-44 -o q.sg --force", NULL);
  want(0, "keygen -a ML-DSA-44 -o q.sg2 --force", NULL);
  want(0, "box -p q.kk.pub -p q.k2.pub -p q.k3.pub --chunk 1024 -c ctx "
          "-o q.m4 --force q.b4", NULL);
  ok(has("q.m4", "NQKM"), "box to several keys writes the second format");
  want(0, "unbox -k q.kk -c ctx -o q.y8 --force q.m4", NULL);
  ok(same("q.b4", "q.y8"), "the first recipient opens it");
  want(0, "unbox -k q.k2 -c ctx -o q.y8 --force q.m4", NULL);
  ok(same("q.b4", "q.y8"), "the second recipient opens it");
  want(0, "unbox -k q.k3 -c ctx -o q.y8 --force q.m4", NULL);
  ok(same("q.b4", "q.y8"), "the third recipient opens it");
  remove("q.y8");
  want(2, "unbox -k q.k4 -c ctx -o q.y8 q.m4", NULL);
  ok(has("q.err", "not sealed to this key") && has("q.err", "3 recipients") &&
     !exists("q.y8"), "a key that is not a recipient is told so");
  want(2, "unbox -k q.kk -o q.y8 q.m4", NULL);
  ok(!exists("q.y8"), "several keys: another context opens nothing");
  want(2, "unbox -k q.kk -c ctx -s q.sg.pub -o q.y8 q.m4", NULL);
  ok(has("q.err", "is not signed") && !exists("q.y8"),
     "-s for a stream that is not signed is refused");
  want(2, "unbox -k q.kk -s q.sg.pub -o q.y8 q.x0", NULL);
  ok(has("q.err", "carries no signature"),
     "-s for a stream to one key is refused");
  flip("q.m4", 40); /* in the header: the first recipient's entry */
  want(2, "unbox -k q.k3 -c ctx -o q.y8 q.m4", NULL);
  ok(!exists("q.y8"), "a changed header fails for every recipient");
  /* signed: the sender's key, another key, none, --any-sender */
  want(0, "box -p q.kk.pub -p q.k2.pub -s q.sg --chunk 1024 -o q.s4 --force "
          "q.b4", NULL);
  want(0, "unbox -k q.k2 -s q.sg.pub -o q.y9 --force q.s4", NULL);
  ok(same("q.b4", "q.y9"), "a signed stream opens under its sender's key");
  remove("q.y9");
  want(2, "unbox -k q.k2 -s q.sg2.pub -o q.y9 q.s4", NULL);
  ok(has("q.err", "not signed by the holder") && !exists("q.y9"),
     "another sender's key: nothing kept");
  want(2, "unbox -k q.k2 -o q.y9 q.s4", NULL);
  ok(has("q.err", "is signed by its sender (ML-DSA-44)") && !exists("q.y9"),
     "a signed stream wants -s or --any-sender");
  want(0, "unbox -k q.k2 --any-sender -o q.y9 q.s4", NULL);
  ok(same("q.b4", "q.y9"), "--any-sender opens it");
  want(2, "unbox -k q.k2 -s q.sg.pub --any-sender -o q.y9 --force q.s4",
       NULL);
  want(2, "unbox -k q.k2 -s q.kk.pub -o q.y9 --force q.s4", NULL);
  ok(has("q.err", "is a ML-KEM-768 key"), "-s takes a signature key");
  want(2, "unbox -k q.k2 -s q.none -o q.y9 --force q.s4", NULL);
  /* one key and a signature is the second format too; stdin and stdout */
  want(0, "box -p q.kk.pub -s q.sg -o - -", "q.b1");
  ok(has("q.out", "NQKM"), "one recipient, signed: the second format");
  cp("q.out", "q.s1");
  want(0, "unbox -k q.kk -s q.sg.pub -o - -", "q.s1");
  ok(same("q.out", "q.b1"), "signed, stdin to stdout");
  want(0, "box -p q.kk.pub -s q.sg -o q.s0 --force q.b0", NULL);
  want(0, "unbox -k q.kk -s q.sg.pub -o q.y0 --force q.s0", NULL);
  ok(same("q.b0", "q.y0"), "an empty file, signed");
  /* the record changed or cut off */
  flipend("q.s4", 30);
  remove("q.y9");
  want(2, "unbox -k q.k2 -s q.sg.pub -o q.y9 q.s4", NULL);
  ok(!exists("q.y9"), "a changed signature record: nothing kept");
  want(2, "unbox -k q.k2 --any-sender -o q.y9 q.s4", NULL);
  ok(!exists("q.y9"), "a changed record fails without -s too");
  wrs("q.t", "NQKM");
  want(2, "unbox -k q.kk -o q.y9 q.t", NULL);
  /* a protected signing key, and the refusals */
  penv("NQTBP", "box pass phrase");
  want(0, "keygen --weak -a ML-DSA-44 -o q.sgp --force --pass-env NQTBP", NULL);
  want(2, "box -p q.kk.pub -s q.sgp -o q.s5 --force q.b1", NULL);
  ok(has("q.err", "protected by a passphrase"), "box --sign: a protected key");
  want(0, "box -p q.kk.pub -s q.sgp --pass-env NQTBP -o q.s5 --force q.b1",
       NULL);
  want(0, "unbox -k q.kk -s q.sgp.pub -o q.y9 --force q.s5", NULL);
  ok(same("q.b1", "q.y9"), "signed with a protected key");
  penv("NQTBP", NULL);
  want(2, "box -p q.kk.pub --pass-env NQTBP -o q.s5 --force q.b1", NULL);
  ok(has("q.err", "there is none"), "a passphrase without --sign");
  want(2, "box -p q.kk.pub -s q.sg --pass-fd 0 -o q.s5 --force -", "q.b1");
  want(2, "box -p q.kk.pub -s q.kk -o q.s5 --force q.b1", NULL);
  ok(has("q.err", "--sign takes a signature key"), "box --sign: a KEM key");
  want(2, "box -p q.kk.pub -p q.sg.pub -o q.s5 --force q.b1", NULL);
  want(2, "box -p q.kk.pub -p q.none -o q.s5 --force q.b1", NULL);
  want(2, "box -p q.kk.pub -p q.k2.pub -o q.s5 --force q.none", NULL);
}

/* ---- ASCII armor: sign -a, box -a, armor, dearmor ---- */

/* p without its last n bytes, as to */
static void cut(const char *p, const char *to, size_t n) {
  size_t k = 0;
  unsigned char *b = rd(p, &k);
  wr(to, b, k > n ? k - n : 0);
  free(b);
}

static void tarm(void) {
  size_t n = 0, i, o = 0;
  unsigned char *b, *c;
  /* a signature as text, and back */
  want(0, "sign -k q.sg -a -o q.as --force q.b4", NULL);
  ok(has("q.as", "-----BEGIN NOQTIS SIGNATURE-----\n") &&
     has("q.as", "\n-----END NOQTIS SIGNATURE-----\n"),
     "sign -a writes an armored signature");
  want(0, "verify -p q.sg.pub -s q.as q.b4", NULL);
  want(1, "verify -p q.sg.pub -s q.as q.b1", NULL);
  want(0, "dearmor -o q.rs --force q.as", NULL);
  want(0, "verify -p q.sg.pub -s q.rs q.b4", NULL);
  want(0, "sign -k q.sg -d -o q.r1 --force q.b4", NULL);
  want(0, "sign -k q.sg -d -a -o q.r2 --force q.b4", NULL);
  want(0, "dearmor -o q.r3 --force q.r2", NULL);
  ok(same("q.r1", "q.r3"), "the armor holds the signature sign writes");
  /* one character of it changed: still an armor, no longer the signature */
  b = rd("q.as", &n);
  b[40] = b[40] == 'A' ? 'B' : 'A';
  wr("q.ax", b, n);
  want(1, "verify -p q.sg.pub -s q.ax q.b4", NULL);
  free(b);
  /* CRLF line ends are read */
  b = rd("q.as", &n);
  c = (unsigned char *)malloc(2 * n);
  if (c == NULL) exit(2);
  for (i = 0; i < n; i++) {
    if (b[i] == '\n') c[o++] = '\r';
    c[o++] = b[i];
  }
  wr("q.ac", c, o);
  free(b);
  free(c);
  want(0, "verify -p q.sg.pub -s q.ac q.b4", NULL);
  /* another label, a cut one */
  want(0, "armor -o q.ad --force q.rs", NULL);
  ok(has("q.ad", "-----BEGIN NOQTIS DATA-----\n"), "armor: the default label");
  want(2, "verify -p q.sg.pub -s q.ad q.b4", NULL);
  ok(has("q.err", "is armored, but not as one whole signature"),
     "verify: an armor under another label");
  cut("q.as", "q.at", 12);
  want(2, "verify -p q.sg.pub -s q.at q.b4", NULL);
  /* a sealed stream as text: several keys and signed, one key, empty */
  want(0, "box -p q.kk.pub -p q.k2.pub -s q.sg -a --chunk 1024 -o q.ab "
          "--force q.b4", NULL);
  ok(has("q.ab", "-----BEGIN NOQTIS SEALED STREAM-----\n") &&
     has("q.ab", "\n-----END NOQTIS SEALED STREAM-----\n") &&
     !has("q.ab", "NQKM"), "box -a writes an armored stream");
  want(0, "unbox -k q.k2 -s q.sg.pub -o q.ya --force q.ab", NULL);
  ok(same("q.b4", "q.ya"), "an armored signed stream opens");
  want(0, "box -p q.kk.pub --armor -o q.a1 --force q.b1", NULL);
  want(0, "unbox -k q.kk -o q.ya --force q.a1", NULL);
  ok(same("q.b1", "q.ya"), "an armored stream to one key opens");
  want(0, "box -p q.kk.pub -a -o q.a0 --force q.b0", NULL);
  want(0, "unbox -k q.kk -o q.ya --force q.a0", NULL);
  ok(same("q.b0", "q.ya"), "an armored empty stream opens");
  want(0, "box -p q.kk.pub -a --chunk 1024 -o - -", "q.b4");
  cp("q.out", "q.a2");
  want(0, "unbox -k q.kk -o - -", "q.a2");
  ok(same("q.out", "q.b4"), "armored, stdin to stdout");
  /* the binary stream armored afterwards is the same thing */
  want(0, "box -p q.kk.pub --chunk 1024 -c ctx -o q.xa --force q.b4", NULL);
  want(0, "armor -l \"NOQTIS SEALED STREAM\" -o q.a3 --force q.xa", NULL);
  want(0, "unbox -k q.kk -c ctx -o q.ya --force q.a3", NULL);
  ok(same("q.b4", "q.ya"), "armor of a boxed file opens");
  want(0, "dearmor -o q.d3 --force q.a3", NULL);
  ok(same("q.d3", "q.xa"), "dearmor gives the boxed file back");
  /* what unbox refuses: another label, a cut armor, text after it */
  remove("q.ya");
  want(0, "armor -o q.a4 --force q.xa", NULL);
  want(2, "unbox -k q.kk -c ctx -o q.ya q.a4", NULL);
  ok(has("q.err", "is armored, but not as a sealed stream") &&
     !exists("q.ya"), "unbox: an armor under another label");
  cut("q.a3", "q.a5", 30);
  want(2, "unbox -k q.kk -c ctx -o q.ya q.a5", NULL);
  ok(!exists("q.ya"), "unbox: an armor cut short keeps nothing");
  cut("q.a3", "q.a5", 600);
  want(2, "unbox -k q.kk -c ctx -o q.ya q.a5", NULL);
  ok(!exists("q.ya"), "unbox: an armor cut in its base64 keeps nothing");
  b = rd("q.a3", &n);
  c = (unsigned char *)malloc(n + 5);
  if (c == NULL) exit(2);
  memcpy(c, b, n);
  memcpy(c + n, "more\n", 5);
  wr("q.a6", c, n + 5);
  free(b);
  free(c);
  want(2, "unbox -k q.kk -c ctx -o q.ya q.a6", NULL);
  ok(has("q.err", "the armor is not whole") && !exists("q.ya"),
     "unbox: text after the armor keeps nothing");
  wrs("q.a7", "-----BEGIN NOQTIS SEALED STREAM-----\n"
              "-----END NOQTIS SEALED STREAM-----\n");
  want(2, "unbox -k q.kk -o q.ya q.a7", NULL);
  wrs("q.a7", "-----BEGIN\n");
  want(2, "unbox -k q.kk -o q.ya q.a7", NULL);
  wrs("q.a7", "-");
  want(2, "unbox -k q.kk -o q.ya q.a7", NULL);
  /* armor and dearmor: any bytes, stdin and stdout, their refusals */
  want(0, "armor", "q.b4");
  cp("q.out", "q.a8");
  want(0, "dearmor", "q.a8");
  ok(same("q.out", "q.b4"), "armor and dearmor, stdin to stdout");
  want(0, "armor -o - -", "q.b0");
  cp("q.out", "q.a8");
  ok(has("q.a8", "-----BEGIN NOQTIS DATA-----\n"
                 "-----END NOQTIS DATA-----\n"),
     "armor of nothing is two lines");
  want(0, "dearmor -o q.d0 --force q.a8", NULL);
  ok(same("q.d0", "q.b0"), "dearmor of nothing");
  want(0, "armor -l X9 -o q.a9 --force q.b1", NULL);
  ok(has("q.a9", "-----BEGIN X9-----\naGVsbG8sIHN0cmVhbQo=\n"
                 "-----END X9-----\n"), "armor: the exact text");
  want(2, "armor -o q.a9 q.b1", NULL);
  want(2, "armor -l lower -o q.a9 --force q.b1", NULL);
  ok(has("q.err", "a label is capitals and digits"), "armor: a bad label");
  want(2, "armor -l \"A  B\" -o q.a9 --force q.b1", NULL);
  want(2, "armor q.b1 q.b4", NULL);
  want(2, "armor q.none", NULL);
  want(0, "armor --help", NULL);
  want(0, "dearmor --help", NULL);
  want(2, "dearmor -l X q.a8", NULL);
  remove("q.d1");
  want(2, "dearmor -o q.d1 q.b4", NULL);
  ok(has("q.err", "is not armored") && !exists("q.d1"),
     "dearmor: a file that is not armored");
  want(2, "dearmor -o q.d1 q.b0", NULL);
  cut("q.a3", "q.a5", 30);
  want(2, "dearmor -o q.d1 q.a5", NULL);
  ok(has("q.err", "is not one whole armor") && !exists("q.d1"),
     "dearmor: an armor cut short keeps nothing");
  want(2, "dearmor -o q.d1 q.a6", NULL);
  ok(!exists("q.d1"), "dearmor: text after the armor keeps nothing");
  want(2, "dearmor -o q.d0 q.a8", NULL);
  want(2, "dearmor q.a8 q.a8", NULL);
  want(2, "dearmor q.none", NULL);
}

/* ---- the key store: noqtis keys, and -p @name ---- */

static void tkeys(void) {
  size_t n = 0;
  unsigned char *b;
  rmdirs("q.ks");
  rmdirs("q.k2s");
  want(0, "keys --store q.ks list", NULL);
  want(2, "keys --store q.ks find nobody", NULL);
  want(0, "keys --store q.ks path", NULL);
  ok(has("q.out", "q.ks\n"), "keys path prints the folder");
  want(0, "keys --store q.ks add -n \"Sig One\" -e one@example.org "
          "q.sg.pub", NULL);
  ok(has("q.out", "Sig One <one@example.org>") && has("q.out", "ML-DSA-44") &&
     has("q.out", "unknown") && has("q.out", "not valid"),
     "keys add prints the new entry");
  want(0, "keys --store q.ks add -n \"Sig Two\" q.sg2.pub", NULL);
  want(0, "keys --store q.ks add -n \"Kem Key\" q.kk.pub", NULL);
  want(0, "keys --store q.ks add -n \"Kem Other\" q.k2.pub", NULL);
  want(0, "keys --store q.ks list", NULL);
  ok(has("q.out", "Sig One") && has("q.out", "Sig Two") &&
     has("q.out", "Kem Key") && has("q.out", "ML-KEM-768"),
     "keys list shows every key");
  want(0, "keys --store q.ks list TWO", NULL);
  ok(has("q.out", "Sig Two") && !has("q.out", "Sig One"),
     "keys list <name> shows the keys that answer");
  want(0, "keys --store q.ks find two", NULL);
  want(1, "keys --store q.ks find nobody", NULL);
  /* my own key, and what it certifies */
  want(0, "keys --store q.ks trust one ultimate", NULL);
  ok(has("q.out", "ultimate") && has("q.out", "  valid"),
     "an ultimately trusted key is valid");
  want(0, "keys --store q.ks certify -k q.sg -o q.ct --force two", NULL);
  ok(has("q.out", "  valid") && has("q.ct", "\"format\":\"noqtis-cert-1\""),
     "keys certify makes the key valid and writes the certification");
  want(0, "keys --store q.ks certify -k q.sg \"kem key\"", NULL);
  want(2, "keys --store q.ks certify -k q.sg kem", NULL);
  ok(has("q.err", "2 keys answer"), "certify wants one key to answer");
  want(2, "keys --store q.ks certify -k q.kk two", NULL);
  want(2, "keys --store q.ks certify two", NULL);
  want(2, "keys --store q.ks certify -k q.sg nobody", NULL);
  /* -p @name: a valid key of the store in place of a file */
  penv("NOQTIS_KEYS", "q.ks");
  want(0, "box -p \"@kem key\" -o q.kb --force q.b1", NULL);
  want(0, "unbox -k q.kk -o q.ky --force q.kb", NULL);
  ok(same("q.b1", "q.ky"), "box -p @name seals to the key of the store");
  want(0, "sign -k q.sg2 -o q.s2 --force q.b1", NULL);
  want(0, "verify -p @two -s q.s2 q.b1", NULL);
  want(1, "verify -p @one -s q.s2 q.b1", NULL);
  want(2, "box -p @other -o q.kb --force q.b1", NULL);
  ok(has("q.err", "does not know that this key belongs"),
     "@name refuses a key that is not valid");
  want(2, "box -p @kem -o q.kb --force q.b1", NULL);
  ok(has("q.err", "2 keys of the key store answer"),
     "@name wants one key to answer");
  want(2, "box -p @nobody -o q.kb --force q.b1", NULL);
  want(2, "box -p @ -o q.kb --force q.b1", NULL);
  want(0, "keys list one", NULL);
  ok(has("q.out", "Sig One"), "the store of NOQTIS_KEYS is the default");
  penv("NOQTIS_KEYS", NULL);
  /* the key comes back as the file it was */
  want(0, "keys --store q.ks export -o q.ex --force two", NULL);
  ok(same("q.ex", "q.sg2.pub"), "keys export writes the key file");
  want(0, "keys --store q.ks export two", NULL);
  ok(same("q.out", "q.sg2.pub"), "keys export to stdout");
  want(2, "keys --store q.ks export -o q.ex two", NULL);
  /* a certification carried to another store */
  want(2, "keys --store q.k2s addcert q.ct", NULL);
  want(0, "keys --store q.k2s add -n \"Sig One\" -e one@example.org "
          "q.sg.pub", NULL);
  want(2, "keys --store q.k2s addcert q.ct", NULL);
  ok(has("q.err", "must both be in the store first"),
     "addcert wants both keys in the store");
  want(0, "keys --store q.k2s add -n \"Somebody Else\" q.sg2.pub", NULL);
  want(1, "keys --store q.k2s addcert q.ct", NULL);
  ok(has("q.err", "another name or address"),
     "addcert refuses a certification of another name");
  want(0, "keys --store q.k2s add -n \"Sig Two\" q.sg2.pub", NULL);
  want(0, "keys --store q.k2s addcert q.ct", NULL);
  want(0, "keys --store q.k2s trust one ultimate", NULL);
  want(0, "keys --store q.k2s list two", NULL);
  ok(has("q.out", "  valid"), "a carried certification counts");
  b = rd("q.ct", &n);
  b[n / 2] = b[n / 2] == 'A' ? 'B' : 'A';
  wr("q.cx", b, n);
  free(b);
  run("keys --store q.k2s addcert q.cx", NULL);
  ok(!has("q.err", "Sanitizer"), "a changed certification is refused");
  want(2, "keys --store q.k2s addcert q.b1", NULL);
  want(2, "keys --store q.k2s addcert q.none", NULL);
  /* an identity card names the key */
  want(0, "idcard -k q.sg2 --name \"Card Holder\" --email card@example.org "
          "-o q.card -f", NULL);
  want(0, "keys --store q.k2s add --card q.card q.sg2.pub", NULL);
  ok(has("q.out", "Card Holder <card@example.org>") && has("q.out", "[card]"),
     "keys add --card takes the name of the card");
  want(2, "keys --store q.k2s add --card q.card q.sg.pub", NULL);
  ok(has("q.err", "is not an identity card of the key"),
     "a card of another key is refused");
  want(2, "keys --store q.k2s add --card q.card -n X q.sg2.pub", NULL);
  want(2, "keys --store q.k2s add q.sg2.pub", NULL);
  want(2, "keys --store q.k2s add -n \" bad\" q.sg2.pub", NULL);
  want(2, "keys --store q.k2s add -n X -e nowhere q.sg2.pub", NULL);
  want(2, "keys --store q.k2s add -n X q.sg", NULL);
  want(2, "keys --store q.k2s add -n X q.none", NULL);
  /* a bundle: the card key and the keys it certified as its own */
  rmdirs("q.k3s");
  want(0, "keys --store q.k3s add --card q.card q.sg2.pub", NULL);
  want(0, "keys --store q.k3s add -n \"Card Holder\" -e card@example.org "
          "q.kk.pub", NULL);
  want(0, "keys --store q.k3s add -n \"Not Mine\" q.k2.pub", NULL);
  want(0, "keys --store q.k3s certify -k q.sg2 \"ML-KEM-768\"", NULL);
  want(0, "keys --store q.k3s bundle -o q.bn --force card@", NULL);
  want(2, "keys --store q.k3s bundle -o q.bn card@", NULL);
  want(0, "keys --store q.k3s bundle card", NULL);
  ok(has("q.out", "-----BEGIN NOQTIS IDENTITY CARD-----\n"),
     "keys bundle to stdout");
  ok(has("q.bn", "-----BEGIN NOQTIS IDENTITY CARD-----\n") &&
     has("q.bn", "-----BEGIN NOQTIS PUBLIC KEY-----\n") &&
     has("q.bn", "-----BEGIN NOQTIS CERTIFICATION-----\n"),
     "keys bundle writes the card, the key and its certification");
  want(2, "keys --store q.k3s bundle \"not mine\"", NULL);
  ok(has("q.err", "a bundle starts with an identity card"),
     "a key without a card has no bundle");
  rmdirs("q.k4s");
  want(0, "keys --store q.k4s import q.bn", NULL);
  ok(has("q.out", "Card Holder <card@example.org>") &&
     has("q.err", "2 keys put in"), "keys import puts both keys in");
  want(0, "keys --store q.k4s list holder", NULL);
  ok(has("q.out", "ML-KEM-768") && has("q.out", "ML-DSA-44") &&
     !has("q.out", "  valid"), "imported keys are there, and not valid");
  want(0, "keys --store q.k4s trust \"ML-DSA\" ultimate", NULL);
  want(0, "keys --store q.k4s list \"ML-KEM\"", NULL);
  ok(has("q.out", "  valid"),
     "the card key's certification of its KEM key came along");
  b = rd("q.bn", &n);
  b[n - 60] = b[n - 60] == 'A' ? 'B' : 'A';
  wr("q.bx", b, n);
  free(b);
  rmdirs("q.k4s");
  run("keys --store q.k4s import q.bx", NULL);
  want(0, "keys --store q.k4s list \"ML-KEM\"", NULL);
  ok(!has("q.out", "ML-KEM-768"),
     "a key whose certification was changed is not put in");
  want(2, "keys --store q.k4s import q.b1", NULL);
  want(2, "keys --store q.k4s import q.none", NULL);
  /* the address a lookup goes to; nothing is fetched by --url */
  want(0, "keys --store q.k4s fetch --url Card@Example.ORG", NULL);
  ok(has("q.out", "https://example.org/.well-known/noqtis/") &&
     !has("q.out", "Card"), "keys fetch --url prints the lookup address");
  want(2, "keys --store q.k4s fetch --url nowhere", NULL);
  want(2, "keys --store q.k4s fetch --url a@b/c.d", NULL);
  rmdirs("q.k3s");
  rmdirs("q.k4s");
  /* trust levels, removal, usage */
  want(0, "keys --store q.ks trust two marginal", NULL);
  ok(has("q.out", "marginal"), "keys trust prints the entry");
  want(2, "keys --store q.ks trust two very", NULL);
  want(2, "keys --store q.ks trust nobody full", NULL);
  want(0, "keys --store q.ks rm two", NULL);
  want(1, "keys --store q.ks find two", NULL);
  want(2, "keys --store q.ks rm two", NULL);
  want(2, "keys --store q.ks", NULL);
  want(2, "keys --store q.ks bogus", NULL);
  want(2, "keys --store q.ks list a b", NULL);
  want(0, "keys --help", NULL);
  rmdirs("q.ks");
  rmdirs("q.k2s");
}

/* ---- certificates and S/MIME: noqtis cert, noqtis smime ---- */

/* noqtis token, against the software token of tests/p11/tok.c: keys
 * made there sign what verify accepts and open what enc wrote */
static void ttoken(void) {
#ifdef NQTOKPATH
  remove("q.tk");
  remove("q.tp.pub");
  remove("q.tkp.pub");
  penv("NQTOKFILE", "q.tk");
  penv("NQTPIN", "1234");
  penv("NQTPINX", "9999");
  penv("NOQTIS_PKCS11", NULL);
  want(2, "token list", NULL);
  ok(has("q.err", "NOQTIS_PKCS11"), "token asks which module");
  want(2, "token list -m nqtok", NULL);
  ok(has("q.err", "as a path"), "a bare module name is not searched for");
  want(2, "token list -m ./q.b1", NULL);
  want(0, "token list -m \"" NQTOKPATH "\"", NULL);
  ok(has("q.out", "slot 0  noqtis test token") && has("q.out", "PIN needed"),
     "token list prints the token");
  penv("NOQTIS_PKCS11", NQTOKPATH);
  want(0, "token keys", NULL);
  ok(has("q.out", "no private key"), "without the PIN no key is shown");
  want(2, "token keys --pin-env NQTPINX", NULL);
  ok(has("q.err", "PIN is wrong"), "a wrong PIN is said");
  want(2, "token keys --slot 5 --pin-env NQTPIN", NULL);
  want(2, "token keys --slot x --pin-env NQTPIN", NULL);
  want(0, "token keygen -a ML-DSA-44 -n sig -o q.tp.pub --pin-env NQTPIN",
       NULL);
  ok(has("q.out", "ML-DSA-44 key sig made on the token") &&
     has("q.tp.pub", "noqtis-key-1 ML-DSA-44 pub"),
     "token keygen makes a key and writes its public key");
  want(0, "token keygen -a ML-KEM-768 -n kem --pin-env NQTPIN", NULL);
  want(2, "token keygen -a ML-DSA-44 -n sig", NULL);
  want(2, "token keygen -a HQC-128 -n h --pin-env NQTPIN", NULL);
  ok(has("q.err", "no key type"), "an algorithm tokens have no type for");
  want(2, "token keygen -a nothing -n h --pin-env NQTPIN", NULL);
  want(2, "token keygen -n h --pin-env NQTPIN", NULL);
  want(0, "token keys --pin-env NQTPIN", NULL);
  ok(has("q.out", "ML-DSA-44") && has("q.out", "  sig\n") &&
     has("q.out", "ML-KEM-768") && has("q.out", "  kem\n"),
     "token keys lists both");
  /* the signature is the one verify checks */
  want(0, "token sign -n sig -o q.ts --force --pin-env NQTPIN q.b4", NULL);
  want(0, "verify -p q.tp.pub -s q.ts q.b4", NULL);
  want(1, "verify -p q.tp.pub -s q.ts q.b1", NULL);
  want(0, "token sign -n sig -c ctx -o q.ts --force --pin-env NQTPIN q.b4",
       NULL);
  want(0, "verify -p q.tp.pub -c ctx -s q.ts q.b4", NULL);
  want(1, "verify -p q.tp.pub -s q.ts q.b4", NULL);
  want(2, "token sign -n kem -o q.ts --force --pin-env NQTPIN q.b4", NULL);
  ok(has("q.err", "does not sign"), "a KEM key does not sign");
  want(2, "token sign -n none -o q.ts --force --pin-env NQTPIN q.b4", NULL);
  want(2, "token sign -o q.ts --force --pin-env NQTPIN q.b4", NULL);
  want(2, "token sign -n sig -o q.ts --force q.b4", NULL);
  want(2, "token sign -n sig -o q.ts --pin-env NQTPIN q.b4", NULL);
  /* what enc wrote, the token opens */
  want(0, "token pub -n kem -o q.tkp.pub --pin-env NQTPIN", NULL);
  ok(has("q.tkp.pub", "noqtis-key-1 ML-KEM-768 pub"), "token pub");
  want(0, "enc -p q.tkp.pub -o q.tct --force q.tss", NULL);
  want(0, "token dec -n kem -o q.tss2 --force --pin-env NQTPIN q.tct", NULL);
  ok(same("q.tss", "q.tss2"), "token dec gives the secret enc gave");
#ifndef _WIN32
  ok(priv("q.tss2"), "token dec writes the secret owner-only");
#endif
  want(2, "token dec -n sig -o q.tss2 --force --pin-env NQTPIN q.tct", NULL);
  want(2, "token dec -n kem -o q.tss2 --force --pin-env NQTPIN q.b1", NULL);
  want(2, "token dec -n kem --pin-env NQTPIN q.tct", NULL);
  /* a folder sealed with the key on the token checks under the
   * token's public key, in both formats; refusals leave the seal */
  mkd("qtk");
  wrs("qtk/a.txt", "sealed by a key on a token\n");
  want(0, "seal --token --label sig --pin-env NQTPIN qtk", NULL);
  ok(has("q.out", "sealed qtk with ML-DSA-44"),
     "seal --token names the algorithm of the token's key");
  want(0, "check -p q.tp.pub qtk", NULL);
  want(0, "seal --token --label sig --pin-env NQTPIN --format 2 qtk", NULL);
  want(0, "check -p q.tp.pub qtk", NULL);
  want(2, "seal --token --label kem --pin-env NQTPIN qtk", NULL);
  ok(has("q.err", "signature key"), "seal --token refuses a KEM key");
  want(0, "check -p q.tp.pub qtk", NULL);
  want(2, "seal --token --label sig qtk", NULL);
  want(2, "seal --token --label sig --pin-env NQTPINX qtk", NULL);
  ok(has("q.err", "PIN is wrong"), "seal --token says a wrong PIN");
  want(2, "seal --token --pin-env NQTPIN qtk", NULL);
  want(2, "seal --token -k q.c --label sig --pin-env NQTPIN qtk", NULL);
  ok(has("q.err", "leave out -k"), "seal --token takes no key file");
  want(2, "seal --label sig --pin-env NQTPIN qtk", NULL);
  ok(has("q.err", "give --token too"),
     "the token options need --token");
  want(2, "seal --token --label sig --pin-fd x qtk", NULL);
  ok(has("q.err", "--pin-fd wants a descriptor number"),
     "the PIN option is named as it was given");
  want(0, "check -p q.tp.pub qtk", NULL);
#ifndef _WIN32
  /* -r: the PIN of one descriptor, read once, for every folder (the
   * token file by its full path: each run works inside its folder) */
  mkd("qtk/in");
  wrs("qtk/in/b.txt", "inner\n");
  want(0, "seal --token --label sig --pin-env NQTPIN qtk/in", NULL);
  penv("NQTOKFILE", absp("q.tk", 0));
  wrs("q.pin", "1234\n");
  want(0, "seal -r --token --label sig --pin-fd 3 qtk 3<q.pin", NULL);
  ok(has("q.err", "2 capsules, 2 sealed, 0 failed"),
     "seal --token -r: one PIN descriptor for every folder");
  /* a wrong PIN is tried once, not once a folder: a token locks after
   * a few */
  want(2, "seal -r --token --label sig --pin-env NQTPINX qtk", NULL);
  ok(has("q.err", "the token did not open") &&
     has("q.err", "1 capsules, 0 sealed, 1 failed"),
     "seal --token -r: a wrong PIN stops the run");
  want(0, "check -p q.tp.pub qtk/in", NULL);
  penv("NQTOKFILE", "q.tk");
  remove("q.pin");
#endif
  want(2, "token", NULL);
  want(2, "token nothing", NULL);
  want(2, "token list extra", NULL);
  want(0, "token --help", NULL);
  penv("NOQTIS_PKCS11", NULL);
  penv("NQTOKFILE", NULL);
  remove("q.tk");
#endif
}

/* noqtis pgp: a key of each kind, the three signatures, encryption
 * to keys and to a passphrase, the refusals */
static void tpgp(void) {
  size_t n = 0;
  unsigned char *b;
  remove("q.g1");
  remove("q.g1.pub");
  remove("q.g2");
  remove("q.g2.pub");
  remove("q.g3");
  remove("q.g3.pub");
  penv("NQTPW", "a long pass phrase 1");
  penv("NQTPW2", "another pass phrase");
  wrs("q.gt", "- a list\nline two  \nthree\n");
  want(0, "pgp keygen -n \"Ada Example <ada@example.org>\" -o q.g1", NULL);
  ok(has("q.g1", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n") &&
     has("q.g1.pub", "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"),
     "pgp keygen writes the key and its certificate, armored");
  want(2, "pgp keygen -n X -o q.g1", NULL);
  want(0, "pgp keygen -n \"Bob <bob@example.org>\" -a ed25519 "
          "--pass-env NQTPW -o q.g2", NULL);
  want(0, "pgp keygen -n Sig -a slh-shake-128f --sign-only -o q.g3", NULL);
  want(2, "pgp keygen -n X -a rsa -o q.gx", NULL);
  ok(has("q.err", "mldsa65-ed25519"), "pgp keygen names its algorithms");
  want(2, "pgp keygen -o q.gx", NULL);
  want(0, "pgp show q.g1.pub", NULL);
  ok(has("q.out", "user ID      Ada Example <ada@example.org>") &&
     has("q.out", "key          mldsa65-ed25519") &&
     has("q.out", "encryption   mlkem768-x25519") &&
     has("q.out", "certificate (public)") && has("q.out", "expires      never"),
     "pgp show prints a certificate");
  want(0, "pgp show q.g2", NULL);
  ok(has("q.out", "secret key, under a passphrase") &&
     has("q.out", "encryption   x25519"), "pgp show of a locked key");
  want(0, "pgp show q.g3.pub", NULL);
  ok(has("q.out", "slh-shake-128f") && !has("q.out", "encryption"),
     "a key made with --sign-only has no subkey");
  want(2, "pgp show q.b1", NULL);
  want(2, "pgp show q.none", NULL);
  /* a signed message carries the data */
  want(0, "pgp sign -k q.g1 -o q.gs --force q.b4", NULL);
  ok(has("q.gs", "-----BEGIN PGP MESSAGE-----\n"), "pgp sign is armored");
  want(0, "pgp verify --cert q.g1.pub -o q.gv --force q.gs", NULL);
  ok(same("q.gv", "q.b4") &&
     has("q.out", "OK, signed by Ada Example <ada@example.org>"),
     "pgp verify gives the data back and names the signer");
  want(1, "pgp verify --cert q.g3.pub q.gs", NULL);
  ok(has("q.err", "does NOT verify"), "another certificate does not verify");
  /* detached, binary */
  want(0, "pgp sign -k q.g1 --detached --binary -o q.gd --force q.b4", NULL);
  want(0, "pgp verify --cert q.g1.pub --content q.b4 q.gd", NULL);
  want(1, "pgp verify --cert q.g1.pub --content q.b1 q.gd", NULL);
  want(2, "pgp verify --cert q.g1.pub q.gd", NULL);
  ok(has("q.err", "--content"), "a detached signature asks for the content");
  /* cleartext: the text stays readable, and a changed word fails */
  want(0, "pgp sign -k q.g3 --clear -o q.gc --force q.gt", NULL);
  ok(has("q.gc", "-----BEGIN PGP SIGNED MESSAGE-----\n") &&
     has("q.gc", "- - a list\n") && has("q.gc", "line two"),
     "a cleartext signature keeps the text, dash-escaped");
  want(0, "pgp verify --cert q.g3.pub -o - q.gc", NULL);
  ok(has("q.out", "- a list\nline two\nthree"), "the text comes back");
  b = rd("q.gc", &n);
  {
    char *h = strstr((char *)b, "three");
    if (h != NULL) h[0] = 'T';
  }
  wr("q.gc2", b, n);
  free(b);
  want(1, "pgp verify --cert q.g3.pub q.gc2", NULL);
  want(2, "pgp sign -k q.g1 --clear --detached q.gt", NULL);
  want(2, "pgp sign -k q.g1.pub -o q.gx --force q.gt", NULL);
  /* a key under a passphrase */
  want(0, "pgp sign -k q.g2 --pass-env NQTPW -o q.gs2 --force q.b1", NULL);
  want(0, "pgp verify --cert q.g2.pub q.gs2", NULL);
  want(2, "pgp sign -k q.g2 -o q.gx --force q.b1", NULL);
  want(2, "pgp sign -k q.g2 --pass-env NQTPW2 -o q.gx --force q.b1", NULL);
  ok(has("q.err", "passphrase does not open"), "a wrong passphrase is said");
  /* encrypted to two keys, signed: each opens it */
  want(0, "pgp encrypt --to q.g1.pub --to q.g2.pub -k q.g1 -o q.ge --force "
          "q.b4", NULL);
  ok(has("q.ge", "-----BEGIN PGP MESSAGE-----\n"), "pgp encrypt is armored");
  want(0, "pgp decrypt -k q.g1 --cert q.g1.pub -o q.gp --force q.ge", NULL);
  ok(same("q.gp", "q.b4") && has("q.err", "signed by"),
     "pgp decrypt opens it and checks the signer");
  want(0, "pgp decrypt -k q.g2 --pass-env NQTPW -o q.gp --force q.ge", NULL);
#ifndef _WIN32
  ok(priv("q.gp"), "pgp decrypt writes the message owner-only");
#endif
  ok(same("q.gp", "q.b4"), "the second recipient opens it as well");
  want(2, "pgp decrypt -k q.g1 --cert q.g3.pub -o q.gx --force q.ge", NULL);
  want(2, "pgp decrypt -k q.g3 -o q.gx --force q.ge", NULL);
  want(2, "pgp encrypt --to q.g3.pub -o q.gx --force q.b1", NULL);
  ok(has("q.err", "no encryption subkey"), "a signing key receives nothing");
  /* to one key: the other does not open it */
  want(0, "pgp encrypt --to q.g2.pub --binary -o q.ge2 --force q.b1", NULL);
  want(2, "pgp decrypt -k q.g1 -o q.gx --force q.ge2", NULL);
  ok(has("q.err", "does NOT open"), "not a recipient");
  /* to a passphrase */
  want(0, "pgp encrypt --symmetric --pass-env NQTPW -o q.ge3 --force q.b4",
       NULL);
  want(0, "pgp decrypt --symmetric --pass-env NQTPW -o q.gp --force q.ge3",
       NULL);
  ok(same("q.gp", "q.b4"), "a passphrase message round trips");
  want(2, "pgp decrypt --symmetric --pass-env NQTPW2 -o q.gx --force q.ge3",
       NULL);
  want(2, "pgp decrypt --symmetric -o q.gx --force q.ge3", NULL);
  want(2, "pgp encrypt --symmetric -o q.gx --force q.b1", NULL);
  want(2, "pgp encrypt -o q.gx --force q.b1", NULL);
  want(2, "pgp decrypt -k q.g1 --symmetric q.ge", NULL);
  want(2, "pgp decrypt -k q.g1 -o q.gx --force q.b1", NULL);
  want(2, "pgp", NULL);
  want(2, "pgp nothing q.b1", NULL);
  want(0, "pgp --help", NULL);
}

static void tsmime(void) {
  size_t n = 0;
  unsigned char *b;
  /* certificates are checked against the clock: one made at a package
   * build's SOURCE_DATE_EPOCH (Nix: 1980, melange: 0) has run out by
   * now, so these runs take the real time */
  sde(NULL);
  want(0, "cert -k q.sg -n \"Sig One\" -e one@example.org -o q.c1 --force",
       NULL);
  ok(has("q.c1", "-----BEGIN CERTIFICATE-----\n") &&
     has("q.out", "name         Sig One") &&
     has("q.out", "email        one@example.org") &&
     has("q.out", "ML-DSA-44 (a CA)"), "cert writes a certificate, and says "
                                       "what is in it");
  want(0, "cert --show q.c1", NULL);
  ok(has("q.out", "fingerprint  ") && has("q.out", "valid        20"),
     "cert --show prints a certificate");
  want(0, "cert -k q.sg2 -n \"Sig Two\" -o q.c2 --force", NULL);
  want(0, "cert -k q.sg --issuer q.c1 --kem q.kk.pub -o q.ck --force", NULL);
  ok(has("q.out", "ML-KEM-768") && has("q.out", "name         Sig One"),
     "cert --kem certifies a KEM key under the issuer's name");
  want(2, "cert -k q.sg -n X -o q.c1", NULL);
  want(2, "cert -k q.kk -n X -o q.cx --force", NULL);
  ok(has("q.err", "is for a signature key"), "cert: a KEM key alone");
  want(2, "cert -k q.sg2 --issuer q.c1 --kem q.kk.pub -o q.cx --force", NULL);
  want(2, "cert -k q.sg --issuer q.c1 --kem q.sg2.pub -o q.cx --force", NULL);
  want(2, "cert -k q.sg --issuer q.c1 -o q.cx --force", NULL);
  want(2, "cert -k q.sg -n X --days 0 -o q.cx --force", NULL);
  want(2, "cert -k q.sg -n X -e nowhere -o q.cx --force", NULL);
  want(2, "cert -k q.sg -o q.cx --force", NULL);
  want(2, "cert --show q.b1", NULL);
  want(2, "cert --show q.none", NULL);
  /* SOURCE_DATE_EPOCH is the time a certificate starts from (five
   * minutes before it), and one seal refuses is refused here */
  sde("1767225600");
  want(0, "cert -k q.sg -n \"Sig One\" -o q.cx --force", NULL);
  ok(has("q.out", "valid        2025-12-31T23:55:00Z to 2028-01-01T00:00:00Z"),
     "cert takes SOURCE_DATE_EPOCH");
  sde("0");
  want(0, "cert -k q.sg -n \"Sig One\" -o q.cx --force", NULL);
  ok(has("q.out", "valid        1970-01-01T00:00:00Z to "),
     "cert at SOURCE_DATE_EPOCH 0 starts at 0");
  sde("soon");
  want(2, "cert -k q.sg -n \"Sig One\" -o q.cx --force", NULL);
  ok(has("q.err", "SOURCE_DATE_EPOCH is not a number"),
     "cert names a SOURCE_DATE_EPOCH it refuses");
  sde(NULL);
  want(0, "cert --help", NULL);
  /* signed, the content inside: every byte comes back */
  want(0, "smime sign -k q.sg --cert q.c1 -o q.m1 --force q.b4", NULL);
  ok(has("q.m1", "smime-type=signed-data"), "smime sign writes signed-data");
  want(0, "smime verify --anchor q.c1 -o q.v1 --force q.m1", NULL);
  ok(same("q.v1", "q.b4") && has("q.out", "OK, signed by Sig One "
                                          "<one@example.org>"),
     "smime verify gives the content back and names the signer");
  want(1, "smime verify --anchor q.c2 q.m1", NULL);
  ok(has("q.out", "FAILED"), "another anchor: the signer is not trusted");
  want(0, "smime verify --anchor q.c2 --anchor q.c1 q.m1", NULL);
  /* detached text stays readable */
  want(0, "smime sign -k q.sg --cert q.c1 --detached --text -o q.m2 --force "
          "q.b1", NULL);
  ok(has("q.m2", "multipart/signed") && has("q.m2", "hello, stream"),
     "a detached signature keeps the text in the clear");
  want(0, "smime verify --anchor q.c1 -o - q.m2", NULL);
  ok(has("q.out", "hello, stream"), "smime verify of a detached message");
  b = rd("q.m2", &n);
  {
    char *h = strstr((char *)b, "hello");
    if (h != NULL) h[0] = 'j';
  }
  wr("q.m3", b, n);
  free(b);
  want(1, "smime verify --anchor q.c1 q.m3", NULL);
  /* the CMS structure itself */
  want(0, "smime sign -k q.sg --cert q.c1 --der -o q.d1 --force q.b4", NULL);
  want(0, "smime verify --anchor q.c1 -o q.v1 --force q.d1", NULL);
  ok(same("q.v1", "q.b4"), "a DER SignedData verifies");
  want(0, "smime sign -k q.sg --cert q.c1 --der --detached -o q.d2 --force "
          "q.b4", NULL);
  want(0, "smime verify --anchor q.c1 --content q.b4 q.d2", NULL);
  want(1, "smime verify --anchor q.c1 --content q.b1 q.d2", NULL);
  want(2, "smime verify --anchor q.c1 q.d2", NULL);
  ok(has("q.err", "is a detached signature"), "a detached DER wants "
                                              "--content");
  /* encrypted, and signed then encrypted */
  want(0, "smime encrypt --to q.ck -o q.e1 --force q.b4", NULL);
  ok(has("q.e1", "smime-type=authEnveloped-data") && !has("q.e1", "NQKM"),
     "smime encrypt writes authEnveloped-data");
  want(0, "smime decrypt -k q.kk --cert q.ck -o q.v1 --force q.e1", NULL);
  ok(same("q.v1", "q.b4"), "smime decrypt gives the content back");
#ifndef _WIN32
  ok(priv("q.v1"), "smime decrypt writes the content owner-only");
#endif
  want(0, "smime decrypt -k q.kk -o q.v1 --force q.e1", NULL);
  want(2, "smime decrypt -k q.k2 -o q.v1 --force q.e1", NULL);
  ok(has("q.err", "does not open with"), "another key does not open it");
  want(0, "smime encrypt --to q.ck --entity -o q.e2 --force q.m1", NULL);
  want(0, "smime decrypt -k q.kk --entity -o q.v2 --force q.e2", NULL);
  want(0, "smime verify --anchor q.c1 -o q.v1 --force q.v2", NULL);
  ok(same("q.v1", "q.b4"), "signed, encrypted, opened and verified");
  want(0, "smime encrypt --to q.ck --der -o q.e3 --force q.b1", NULL);
  want(0, "smime decrypt -k q.kk -o q.v1 --force q.e3", NULL);
  ok(same("q.v1", "q.b1"), "a DER AuthEnvelopedData opens");
  /* the refusals */
  want(2, "smime encrypt --to q.c1 -o q.e1 --force q.b4", NULL);
  ok(has("q.err", "certificates of ML-KEM keys"), "encrypt to a signature "
                                                  "certificate");
  want(2, "smime sign -k q.sg --cert q.c2 -o q.m1 --force q.b4", NULL);
  ok(has("q.err", "is not the certificate of the key"),
     "sign with another key's certificate");
  want(2, "smime sign -k q.sg -o q.m1 --force q.b4", NULL);
  want(2, "smime verify q.m1", NULL);
  want(2, "smime verify --anchor q.c1 q.b1", NULL);
  want(2, "smime decrypt -k q.sg -o q.v1 --force q.e1", NULL);
  want(2, "smime decrypt -k q.kk -o q.v1 --force q.m1", NULL);
  want(2, "smime sign -k q.sg --cert q.c1 --text --entity q.b1", NULL);
  want(2, "smime bogus q.b1", NULL);
  want(2, "smime sign -k q.sg --cert q.c1 -o q.m1 q.b4", NULL);
  want(0, "smime --help", NULL);
}

int main(int argc, char **argv) {
  static const char *sigs[] = {
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHAKE-128f"
  };
  static const char *slh[] = {
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f"
  };
  static const char *kems[] = {
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "HQC-128", "HQC-192",
    "HQC-256", "FrodoKEM-640-SHAKE", "FrodoKEM-976-AES",
    "FrodoKEM-1344-SHAKE", "eFrodoKEM-640-AES", "X-Wing",
    "X25519-FrodoKEM-640-SHAKE", "X448-FrodoKEM-976-SHAKE",
    "X448-FrodoKEM-1344-SHAKE"
  };
  const char *all = getenv("NQCLIALL");
  size_t i;
  if (argc != 2 && argc != 4) {
    fprintf(stderr, "usage: tcli <path to noqtis> [<path to tsad> "
            "<tests/ in the source tree>]\n");
    return 2;
  }
#ifdef _MSC_VER
  /* a failed check of the debug C runtime is written to standard error
   * and ends the test; no dialog waits for an answer */
  (void)_CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE | _CRTDBG_MODE_DEBUG);
  (void)_CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
  (void)_CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE | _CRTDBG_MODE_DEBUG);
  (void)_CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
  (void)_set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
  (void)SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
#endif
  verbose = getenv("NQCLIV") != NULL;
  exe = argv[1];
  if (argc == 4) {
    tsad = argv[2];
    srcdir = argv[3];
  }
  if (getenv("NQCLIWRAP") != NULL) {
    static char w[1024];
    sn(w, sizeof w, "%s ", getenv("NQCLIWRAP"));
    wrap = w;
  }
  /* a fresh folder each run: a second run in the same build (the
   * Docker image runs the tests again) must not meet the first one's
   * files */
  exe = absp(exe, 0);
  if (tsad != NULL) tsad = absp(tsad, 1);
  if (srcdir != NULL) srcdir = absp(srcdir, 2);
  rmdirs("tcli.run");
  mkd("tcli.run");
#ifdef _WIN32
  if (_chdir("tcli.run") != 0) {
#else
  if (chdir("tcli.run") != 0) {
#endif
    fprintf(stderr, "tcli: cannot enter tcli.run\n");
    return 2;
  }
  tbasic();
  for (i = 0; i < sizeof sigs / sizeof sigs[0]; i++)
    tsig(sigs[i], i == 0 || i == 3);
  if (all != NULL && strcmp(all, "1") == 0) {
    for (i = 0; i < sizeof slh / sizeof slh[0]; i++)
      tsig(slh[i], 0);
  }
  tdet();
  tkeyv2();
  tpass();
  tpassk();
  tstream();
  tbox();
  tpackbox();
  tarm();
  tkeys();
  tsmime();
  tpgp();
  ttoken();
  for (i = 0; i < sizeof kems / sizeof kems[0]; i++)
    tkem(kems[i]);
  thash();
  tcap();
  tinsp();
  treview();
  tidc();
  if (tsad != NULL) {
    tts();
    if (tsaok)
      ters();
    tremote();
    texport();
    trefuse();
    tbl();
  }
  printf("tcli: %d checks, %d failed\n", nrun, nbad);
  return nbad == 0 ? 0 : 1;
}
