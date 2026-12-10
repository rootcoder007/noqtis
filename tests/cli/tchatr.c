/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The relay and helpers of `noqtis chat` (cli/chat.c) from the inside:
 * cli/chat.c is compiled into this test, with stand-ins for the few tool
 * functions it calls. Each check is a regression test: an answer within
 * what a client reads; empty posts counted against the relay's limit; a
 * request trickled a byte at a time cut at its deadline; a name with a
 * zero byte in it shown, and pinned, as a different name. Not on
 * Windows, where `noqtis chat` is not built. */
#include "../../cli/chat.c"

#ifndef _WIN32

#include <stdarg.h>

static int fails = 0, checks = 0;

#define CHK(c)                                                         \
  do {                                                                 \
    checks++;                                                          \
    if (!(c)) {                                                        \
      fails++;                                                         \
      fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, \
              #c);                                                     \
    }                                                                  \
  } while (0)

/* the tool functions chat.c calls */
const char *ncesc(const char *s) { return s; }
void ncmsg(const char *cmd, const char *fmt, ...) {
  va_list a;
  va_start(a, fmt);
  fprintf(stderr, "%s: ", cmd);
  vfprintf(stderr, fmt, a);
  fputc('\n', stderr);
  va_end(a);
}
int ncuse(FILE *f, const char *cmd) {
  (void)f, (void)cmd;
  return 0;
}
int nclib(const char *cmd, const char *what, int rc) {
  ncmsg(cmd, "%s: %s", what, nqerr(rc));
  return NCUSE;
}
int ncargs(const char *cmd, int argc, char **argv, const ncopt *o, size_t n,
           int *npos, int *help) {
  (void)cmd, (void)argc, (void)argv, (void)o, (void)n;
  *npos = 0;
  *help = 0;
  return NCOK;
}
int ncpwget(const char *cmd, const ncpw *o, uint8_t **b, size_t *n) {
  (void)cmd, (void)o;
  *b = NULL;
  *n = 0;
  return NCOK;
}
/* the passphrase floor of init (cli/unl.c): every passphrase passes here,
 * the floor itself is tested through the command (chat.sh) */
int ncpwchk(const char *cmd, const uint8_t *pw, size_t n, const char *cost,
            double gpu, double ms, const ncuo *u) {
  (void)cmd, (void)pw, (void)n, (void)cost, (void)gpu, (void)ms, (void)u;
  return NCOK;
}
double ncgpua2(uint32_t m, uint32_t t) {
  (void)m, (void)t;
  return 1;
}

/* a body: s16 name, then n bytes of x */
static size_t body(uint8_t *b, const char *name, size_t n, uint8_t x) {
  size_t k = strlen(name);
  b[0] = (uint8_t)(k >> 8), b[1] = (uint8_t)k;
  memcpy(b + 2, name, k);
  memset(b + 2 + k, x, n);
  return 2 + k + n;
}

/* three messages of 7 MiB in one mailbox: a listing from the first holds
 * what fits in 16 MiB (two), never all three */
static void listing(void) {
  size_t big = (size_t)7 << 20, an = 0;
  uint8_t *b = (uint8_t *)malloc(big + 16);
  CHK(b != NULL);
  if (b == NULL) return;
  for (int i = 0; i < 3; i++) {
    size_t n = body(b, "dave", big, (uint8_t)i);
    CHK(ncrone('M', b, n, &an) == '+');
  }
  {
    size_t n = body(b, "dave", 4, 0);
    CHK(ncrone('m', b, n, &an) == '+');
    CHK(an <= BODYMAX + 4096);
    CHK(an > big);
  }
  /* from the third: it alone */
  {
    size_t n = body(b, "dave", 4, 0);
    b[n - 1] = 2;
    CHK(ncrone('m', b, n, &an) == '+');
    CHK(an == 4 + 8 + big);
  }
  ncrfree();
  free(b);
}

/* empty posts cost the relay their bookkeeping */
static void empty(void) {
  uint8_t b[16];
  size_t n = body(b, "erin", 0, 0), an = 0;
  for (int i = 0; i < 1000; i++) CHK(ncrone('M', b, n, &an) == '+');
  CHK(held >= 1000 * ENTCOST);
  ncrfree();
  CHK(held == 0);
}

/* a request trickled a byte at a time ends at its deadline */
static void trickle(void) {
  int sv[2];
  uint8_t x[9];
  CHK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  CHK(write(sv[1], "N", 1) == 1);
  dl = time(NULL) - 1; /* past */
  CHK(rall(sv[0], x, sizeof x) != 0);
  dl = 0;
  close(sv[0]);
  close(sv[1]);
}

/* a member named "bob\0x": shown as "bob?x", so not as bob */
static void zeroname(void) {
  uint8_t ida[8192], idb[8192], kp[2048], sec[2048], w[16384];
  size_t an, bn, kpn = sizeof kp, secn = sizeof sec, wn = 0;
  const uint8_t *kps[1] = {kp};
  nqgr *g = NULL;
  char nm[256], fp[NQFPLEN];
  CHK(nqidkg(NQGRX25519, (const uint8_t *)"alice", 5, ida, sizeof ida,
             &an) == NQOK);
  CHK(nqidkg(NQGRX25519, (const uint8_t *)"bob\0x", 5, idb, sizeof idb,
             &bn) == NQOK);
  CHK(nqidkp(idb, bn, 1796000000, 28, kp, kpn, &kpn, sec, secn, &secn) ==
      NQOK);
  CHK(nqgrnew(&g, ida, an, (const uint8_t *)"g", 1) == NQOK);
  CHK(nqgrcmt(g, kps, &kpn, 1, NULL, 0, 1796000000) == NQOK);
  CHK(nqgrout(g, NQGRWELCOME, w, sizeof w, &wn) == NQOK);
  CHK(nqgrmerge(g) == NQOK);
  mname(g, 1, nm, fp);
  CHK(strcmp(nm, "bob?x") == 0);
  nqgrfree(g);
}

int main(void) {
  listing();
  empty();
  trickle();
  zeroname();
  printf("tchatr: %d checks, %d failed\n", checks, fails);
  return fails == 0 ? 0 : 1;
}

#else
int main(void) {
  puts("tchatr: not on Windows");
  return 0;
}
#endif
