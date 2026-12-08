/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Stack use of the public operations: each key generation, signature,
 * verification, encapsulation and decapsulation of every algorithm, and
 * nqselftest, runs in a thread of its own on a stack of NQSTKSZ bytes
 * (128 KiB, what musl gives a new thread) below a guard page. The stack
 * is filled with a pattern first; the bytes no longer holding it after
 * the call are what it used, printed per operation and checked against
 * the bound docs/c-api.md states. With NQTLS, the HTTPS client too:
 * four recorded TLS sessions (1.2 RSA and ECDSA, 1.3) through nqtlhs,
 * nqhrun on a scripted reply, directly and through a proxy, and nqhreq
 * over a loopback socket.
 * Argument: a stack size in KiB, to
 * measure a build that needs more. POSIX threads only; elsewhere the
 * test says so and passes. */
/* under -std=c11 glibc hides pthread_attr_setstack (POSIX 2008) and
 * MAP_ANONYMOUS (_DEFAULT_SOURCE, or _BSD_SOURCE before glibc 2.19); the
 * BSDs hide MAP_ANON under _POSIX_C_SOURCE, so it is set on Linux only */
#if defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#define _BSD_SOURCE
#endif
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#include "noqtis.h"

#include <stdio.h>

#if defined(_WIN32) || defined(__wasi__) || defined(__EMSCRIPTEN__) || \
    defined(NQFREE)
int main(void) {
  puts("tstk: no POSIX threads here, skipped");
  return 0;
}
#else

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "nqt.h"

/* under valgrind's memcheck a thread's stack is no-access once the thread
 * has given it up: the test says that the memory is its own again before
 * it paints it and before it reads it back (no-ops outside valgrind) */
#if defined(__has_include)
#if __has_include(<valgrind/memcheck.h>)
#include <valgrind/memcheck.h>
#endif
#endif
#ifndef VALGRIND_MAKE_MEM_UNDEFINED
#define VALGRIND_MAKE_MEM_UNDEFINED(p, n) ((void)(p), (void)(n))
#define VALGRIND_MAKE_MEM_DEFINED(p, n) ((void)(p), (void)(n))
#endif

#define NQSTKSZ ((size_t)128 << 10)
#define NQSTKMAX ((size_t)64 << 10) /* the bound in docs/c-api.md */
#define PAT 0xa5

typedef struct {
  int op;
  int alg;
  int ph;
  int rc;
  size_t used; /* the bytes of the stack it used */
} job;

static size_t stksz = NQSTKSZ, worst;
static long pg;
static uint8_t *mem; /* the stack of the running operation */
static uint8_t *salloc(void);

/* the bytes of the painted stack no longer holding the pattern, counted
 * by the thread itself before it returns: glibc before 2.23 gives back
 * (MADV_DONTNEED, so zeroes) the part of a caller's stack below its frame
 * when a thread ends, which would leave nothing to read after the join */
static size_t used(void) {
  const uint8_t *lo = mem + pg;
  size_t i;
  (void)VALGRIND_MAKE_MEM_DEFINED(lo, stksz);
  for (i = 0; i < stksz && lo[i] == PAT; i++) {
  }
  return stksz - i;
}

static uint8_t pk[8192], sk[8192], sig[65536], ct[32768], ss[64];
static uint8_t seed[128], rnd[64], mu[NQMU], x[16384];
static const uint8_t msg[] = "stack";
static size_t sdn, rnn, xn;
static nqssz ssz;
static nqksz ksz;

enum { SKG, SKGD, SIGN, SIGND, SIGNX, SIGNPH, VRFY, VRFYPH, SMU, SIGNMU,
       VRFYMU, STRS, STRV, KKG, KKGD, ENC, ENCD, DEC, SELF, TLHS, HRUN,
       HREQ, HPXY };
static const char *const opn[] = {
  "nqskg", "nqskgd", "nqsign", "nqsignd", "nqsign(X)", "nqsign(ph)",
  "nqvrfy", "nqvrfy(ph)", "nqsmu", "nqsignmu", "nqvrfymu", "nqsfin",
  "nqvfin", "nqkkg", "nqkkgd", "nqenc", "nqencd", "nqdec", "nqselftest",
  "nqtlhs", "nqhrun", "nqhreq", "nqhrun(proxy)"};

static int strs(nqsalg a, int ph) {
  nqsctx c;
  size_t n;
  int rc = nqsini(&c, a, sk, ssz.sk, NULL, 0, ph);
  if (rc == NQOK) rc = nqsupd(&c, msg, sizeof msg);
  if (rc == NQOK) rc = nqsfin(&c, sk, ssz.sk, NULL, 0, sig, ssz.sig, &n);
  return rc;
}

static int strv(nqsalg a, int ph) {
  nqsctx c;
  int rc = nqvini(&c, a, pk, ssz.pk, NULL, 0, ph);
  if (rc == NQOK) rc = nqsupd(&c, msg, sizeof msg);
  if (rc == NQOK) rc = nqvfin(&c, pk, ssz.pk, sig, ssz.sig);
  return rc;
}

#ifdef NQTLSON
/* ---- the HTTPS client: TLS 1.2 and 1.3 sessions recorded against
 * OpenSSL's s_server (tests/tls/tlcli.c -w), replayed through nqtlhs,
 * nqtlwr and nqtlrd with the full path check; the HTTP layer over a
 * scripted reply (nqhrun); and nqhreq over a real loopback socket that
 * never answers (name, connect, send, the read's timeout) ---- */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "core/json.h"
#include "tls/tls.h"
#include "web/web.h"

#ifndef NQTDIR
#define NQTDIR "."
#endif

static const uint8_t fixk[32] = {
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
    0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
    0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};

typedef struct {
  char host[64];
  int64_t now;
  uint8_t *ch, *srv;
  size_t chn, srvn;
} sess;

static sess ses[4];
static uint8_t *anc;
static size_t ancn;
static int lport;

typedef struct {
  const uint8_t *b;
  size_t n, at;
} feed;

static int frd(void *u, uint8_t *b, size_t cap, size_t *got) {
  feed *f = (feed *)u;
  size_t m = f->n - f->at;
  if (m > cap) m = cap;
  memcpy(b, f->b + f->at, m);
  f->at += m;
  *got = m;
  return NQOK;
}

static int fwr(void *u, const uint8_t *b, size_t n) {
  (void)u;
  (void)b;
  (void)n;
  return NQOK;
}

static int hexv(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

/* the hex after the line "tag" up to the line "." */
static uint8_t *field(const char *f, size_t fn, const char *tag, size_t *n) {
  size_t tl = strlen(tag), i, k = 0;
  uint8_t *b;
  *n = 0;
  for (i = 0; i + tl + 1 <= fn; i++) {
    if ((i == 0 || f[i - 1] == '\n') && memcmp(f + i, tag, tl) == 0 &&
        f[i + tl] == '\n') {
      break;
    }
  }
  if (i + tl + 1 > fn || (b = (uint8_t *)malloc(fn)) == NULL) return NULL;
  for (i += tl + 1; i + 1 < fn && f[i] != '.';) {
    if (f[i] == '\n') {
      i++;
      continue;
    }
    if (hexv(f[i]) < 0 || hexv(f[i + 1]) < 0) break;
    b[k++] = (uint8_t)(hexv(f[i]) * 16 + hexv(f[i + 1]));
    i += 2;
  }
  *n = k;
  return b;
}

static int lsess(sess *s, const char *name) {
  char p[512], *f = NULL;
  const char *h, *w;
  size_t fn = 0;
  snprintf(p, sizeof p, "%s/vectors/tls/%s.txt", NQTDIR, name);
  if (nqreadf(p, (size_t)1 << 22, &f, &fn) != NQOK) return -1;
  h = strstr(f, "\nhost ");
  w = strstr(f, "\nnow ");
  if (h == NULL || w == NULL) return -1;
  sscanf(h + 6, "%63s", s->host);
  s->now = (int64_t)strtoll(w + 5, NULL, 10);
  s->ch = field(f, fn, "ch", &s->chn);
  s->srv = field(f, fn, "srv", &s->srvn);
  free(f);
  return s->ch != NULL && s->srv != NULL ? 0 : -1;
}

/* one recorded session, whole: the handshake, a request, the reply */
static int tlplay(const sess *s) {
  nqtls *t = NULL;
  nqtlio io;
  nqtlhk hk;
  feed f;
  uint8_t out[4096];
  int rc;
  f.b = s->srv;
  f.n = s->srvn;
  f.at = 0;
  io.wr = fwr;
  io.rd = frd;
  io.user = &f;
  if ((rc = nqtlmk(&t, s->host, anc, ancn, &io)) != NQOK) return rc;
  memset(&hk, 0, sizeof hk);
  hk.ch1 = s->ch;
  hk.ch1n = s->chn;
  hk.xsk = fixk;
  hk.now = s->now;
  nqtlhook(t, &hk);
  rc = nqtlhs(t);
  if (rc == NQOK) rc = nqtlwr(t, (const uint8_t *)"GET / HTTP/1.0\r\n\r\n", 18);
  while (rc == NQOK) {
    size_t got = 0;
    rc = nqtlrd(t, out, sizeof out, &got);
    if (got == 0) break;
  }
  nqtlfree(t);
  return rc;
}

/* the HTTP layer over a scripted chunked reply */
typedef struct {
  size_t at;
} hsc;
static const char hrep[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                           "X-A: b\r\n\r\n5;e=1\r\nhello\r\n0\r\n\r\n";
static const char hdeny[] = "HTTP/1.1 407 Auth\r\nContent-Length: 0\r\n\r\n";
static const char *hcur = hrep; /* the reply hrd gives */
static int hopen(void *ctx, const char *host, const char *port,
                 const nqhtime *tm, void **c, char *why, size_t wn) {
  static hsc k;
  (void)ctx;
  (void)host;
  (void)port;
  (void)tm;
  (void)why;
  (void)wn;
  k.at = 0;
  *c = &k;
  return NQOK;
}
static int hwr(void *c, const uint8_t *b, size_t n) {
  (void)c;
  (void)b;
  (void)n;
  return NQOK;
}
static int hrd(void *c, uint8_t *b, size_t cap, size_t *got) {
  hsc *k = (hsc *)c;
  size_t m = strlen(hcur) - k->at;
  if (m > cap) m = cap;
  memcpy(b, hcur + k->at, m);
  k->at += m;
  *got = m;
  return NQOK;
}
static void hcl(void *c) {
  (void)c;
}

static int hscr(void) {
  nqhnet net;
  nqhopt o;
  nqhres r;
  int rc;
  net.open = hopen;
  net.wr = hwr;
  net.rd = hrd;
  net.close = hcl;
  net.ctx = NULL;
  memset(&o, 0, sizeof o);
  o.fl = NQHPLAIN;
  rc = nqhrun("http://a.test/x?y=1", &o, &r, &net);
  if (rc == NQOK && (r.code != 200 || r.n != 5)) rc = NQEDEC;
  nqhfree(&r);
  return rc;
}

/* nqhrun through a proxy: plain http in absolute form, then a CONNECT
 * the proxy refuses (407) */
static int hpxy(void) {
  nqhnet net;
  nqhopt o;
  nqhres r;
  int rc;
  net.open = hopen;
  net.wr = hwr;
  net.rd = hrd;
  net.close = hcl;
  net.ctx = NULL;
  memset(&o, 0, sizeof o);
  o.fl = NQHPLAIN;
  o.proxy = "http://u:p@p.test:3128";
  o.noproxy = "b.test, 10.0.0.0/8, fd00::/8";
  hcur = hrep;
  rc = nqhrun("http://a.test/x?y=1", &o, &r, &net);
  if (rc == NQOK && (r.code != 200 || r.n != 5)) rc = NQEDEC;
  nqhfree(&r);
  if (rc != NQOK) return rc;
  hcur = hdeny;
  rc = nqhrun("https://a.test/", &o, &r, &net);
  nqhfree(&r);
  hcur = hrep;
  return rc == NQEIO ? NQOK : rc == NQOK ? NQEDEC : rc;
}

/* nqhreq to a loopback socket that never answers: NQEIO after 1 s */
static int hnet(void) {
  char url[64];
  nqhopt o;
  nqhres r;
  int rc;
  snprintf(url, sizeof url, "http://127.0.0.1:%d/", lport);
  memset(&o, 0, sizeof o);
  o.fl = NQHPLAIN;
  o.rsecs = 1;
  rc = nqhreq(url, &o, &r);
  nqhfree(&r);
  return rc == NQEIO ? NQOK : rc == NQOK ? NQEDEC : rc;
}

static int lsn(void) {
  struct sockaddr_in a;
  socklen_t al = (socklen_t)sizeof a;
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) return -1;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  /* 127.0.0.1 (no INADDR_LOOPBACK in POSIX) */
  a.sin_addr.s_addr = htonl(0x7f000001u);
  if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 4) != 0 ||
      getsockname(s, (struct sockaddr *)&a, &al) != 0) {
    close(s);
    return -1;
  }
  lport = (int)ntohs(a.sin_port);
  return s;
}
#endif

static void *run(void *arg) {
  job *j = arg;
  nqsalg a = (nqsalg)j->alg;
  nqkalg k = (nqkalg)j->alg;
  size_t n;
  switch (j->op) {
  case SKG: j->rc = nqskg(a, pk, ssz.pk, sk, ssz.sk); break;
  case SKGD: j->rc = nqskgd(a, seed, sdn, pk, ssz.pk, sk, ssz.sk); break;
  case SIGN:
    j->rc = nqsign(a, sk, ssz.sk, msg, sizeof msg, NULL, 0, 0, sig, ssz.sig,
                   &n);
    break;
  case SIGND:
    j->rc = nqsignd(a, sk, ssz.sk, msg, sizeof msg, NULL, 0, 0,
                    rnn ? rnd : NULL, rnn, sig, ssz.sig, &n);
    break;
  case SIGNX:
    j->rc = nqsign(a, x, xn, msg, sizeof msg, NULL, 0, 0, sig, ssz.sig, &n);
    break;
  case SIGNPH:
    j->rc = nqsign(a, sk, ssz.sk, msg, sizeof msg, NULL, 0, NQS512, sig,
                   ssz.sig, &n);
    break;
  case VRFY:
  case VRFYPH:
    j->rc = nqvrfy(a, pk, ssz.pk, msg, sizeof msg, NULL, 0,
                   j->op == VRFYPH ? NQS512 : 0, sig, ssz.sig);
    break;
  case SMU:
    j->rc = nqsmu(a, pk, ssz.pk, msg, sizeof msg, NULL, 0, 0, mu, NQMU);
    break;
  case SIGNMU:
    j->rc = nqsignmu(a, sk, ssz.sk, mu, NQMU, NULL, 0, sig, ssz.sig, &n);
    break;
  case VRFYMU: j->rc = nqvrfymu(a, pk, ssz.pk, mu, NQMU, sig, ssz.sig); break;
  case STRS: j->rc = strs(a, j->ph); break;
  case STRV: j->rc = strv(a, j->ph); break;
  case KKG: j->rc = nqkkg(k, pk, ksz.pk, sk, ksz.sk); break;
  case KKGD: j->rc = nqkkgd(k, seed, sdn, pk, ksz.pk, sk, ksz.sk); break;
  case ENC: j->rc = nqenc(k, pk, ksz.pk, ct, ksz.ct, ss, ksz.ss); break;
  case ENCD:
    j->rc = nqencd(k, pk, ksz.pk, seed, sdn, ct, ksz.ct, ss, ksz.ss);
    break;
  case DEC: j->rc = nqdec(k, sk, ksz.sk, ct, ksz.ct, ss, ksz.ss); break;
#ifdef NQTLSON
  case TLHS: j->rc = tlplay(&ses[j->alg]); break;
  case HRUN: j->rc = hscr(); break;
  case HREQ: j->rc = hnet(); break;
  case HPXY: j->rc = hpxy(); break;
#endif
  default: j->rc = nqselftest(); break;
  }
  j->used = used();
  return NULL;
}

/* Runs one operation on the painted stack; returns the bytes it used. */
static size_t one(int op, int alg, int ph, const char *name) {
  int k;
  pthread_attr_t at;
  pthread_t t;
  job j;
  uint8_t *lo;
  /* a stack of its own for every operation, never written again once a
   * thread has run on it: OpenBSD wakes pthread_join before the thread
   * has left its stack (_thread_release posts the join semaphore, then
   * returns through RETGUARD epilogues before __threxit), so painting a
   * reused stack there overwrote live frames: SIGTRAP. Not unmapped
   * either, for the same reason: 270 operations at 128 KiB, 36 MB. */
  mem = salloc();
  NQTCHK(mem != NULL);
  if (mem == NULL) return 0;
  lo = mem + pg;
  j.op = op;
  j.alg = alg;
  j.ph = ph;
  j.rc = -1;
  j.used = 0;
  NQTEQI(pthread_attr_init(&at), 0);
  k = pthread_attr_setstack(&at, lo, stksz);
  if (k != 0) fprintf(stderr, "tstk: pthread_attr_setstack: %s\n", strerror(k));
  NQTEQI(k, 0);
  /* painted after setstack: OpenBSD maps the stack anew there (MAP_FIXED
   * | MAP_STACK), which zeroes what was in it */
  (void)VALGRIND_MAKE_MEM_UNDEFINED(lo, stksz);
  memset(lo, PAT, stksz);
  k = pthread_create(&t, &at, run, &j);
  if (k != 0) fprintf(stderr, "tstk: pthread_create: %s\n", strerror(k));
  NQTEQI(k, 0);
  NQTEQI(pthread_join(t, NULL), 0);
  pthread_attr_destroy(&at);
  printf("%-12s %-22s %7lu\n", opn[op], name, (unsigned long)j.used);
  if (j.rc != NQOK) {
    fprintf(stderr, "%s %s: rc %d\n", opn[op], name, j.rc);
  }
  NQTEQI(j.rc, NQOK);
  if (j.used > worst) worst = j.used;
  return j.used;
}

/* the measured stack: stksz rounded up to whole pages, at least
 * PTHREAD_STACK_MIN, with a guard page below it (running past it faults).
 * MAP_STACK where it is a plain flag: OpenBSD runs threads on such memory
 * only (its pthread_attr_setstack maps the range so again); on FreeBSD it
 * makes a stack that grows on demand, which the painting would defeat */
static uint8_t *salloc(void) {
  int fl = MAP_PRIVATE | MAP_ANONYMOUS;
  size_t u = (size_t)pg;
  void *p;
#ifdef PTHREAD_STACK_MIN
  if (stksz < (size_t)PTHREAD_STACK_MIN) stksz = (size_t)PTHREAD_STACK_MIN;
#endif
  stksz = (stksz + u - 1) / u * u;
#if defined(MAP_STACK) && !defined(__FreeBSD__)
  fl |= MAP_STACK;
#endif
  p = mmap(NULL, stksz + u, PROT_READ | PROT_WRITE, fl, -1, 0);
  if (p == MAP_FAILED) {
    fprintf(stderr, "tstk: mmap of %lu bytes: %s\n",
            (unsigned long)(stksz + u), strerror(errno));
    return NULL;
  }
  if (mprotect(p, u, PROT_NONE) != 0) {
    fprintf(stderr, "tstk: mprotect: %s\n", strerror(errno));
    munmap(p, stksz + u);
    return NULL;
  }
  return (uint8_t *)p;
}

static int slow(nqsalg a) {
  const char *n = nqsname(a);
  /* the "s" sets of SLH-DSA sign in seconds; NQFAST keeps the 128-bit */
  return getenv("NQFAST") != NULL && n != NULL && strchr(n, 's') != NULL &&
         n[strlen(n) - 1] == 's' && strstr(n, "128") == NULL;
}

int main(int argc, char **argv) {
  int a;
  if (argc > 1) stksz = (size_t)strtoul(argv[1], NULL, 10) << 10;
  pg = sysconf(_SC_PAGESIZE);
  /* each line out at once: a test killed by a signal still names the
   * last operation it finished */
  setvbuf(stdout, NULL, _IOLBF, 0);
  memset(seed, 7, sizeof seed);
  memset(rnd, 0, sizeof rnd);
  for (a = NQMLDSA44; a <= NQMDED87; a++) {
    const char *name = nqsname((nqsalg)a);
    int md = a <= NQMLDSA87, hy = a >= NQMDED44, ed = a == NQED25519;
    if (slow((nqsalg)a)) continue;
    NQTEQI(nqssize((nqsalg)a, &ssz), NQOK);
    sdn = md ? 32 : hy ? 64 : ed ? 32 : 3 * (ssz.pk / 2);
    rnn = (md || hy) ? 32 : ed ? 0 : ssz.pk / 2;
    one(SKG, a, 0, name);
    one(SKGD, a, 0, name);
    one(SIGN, a, 0, name);
    one(VRFY, a, 0, name);
    one(SIGND, a, 0, name);
    one(VRFY, a, 0, name);
    NQTEQI(nqsxsz((nqsalg)a, &xn), NQOK);
    NQTEQI(nqsxmk((nqsalg)a, sk, ssz.sk, x, xn), NQOK);
    one(SIGNX, a, 0, name);
    one(SIGNPH, a, 0, name);
    one(VRFYPH, a, 0, name);
    if (md) {
      one(SMU, a, 0, name);
      one(SIGNMU, a, 0, name);
      one(VRFYMU, a, 0, name);
      one(STRS, a, 0, name);
      one(STRV, a, 0, name);
    }
    one(STRS, a, NQS512, name);
    one(STRV, a, NQS512, name);
  }
  for (a = NQMLKEM512; a <= NQHQC256; a++) {
    const char *name = nqkname((nqkalg)a);
    NQTEQI(nqksize((nqkalg)a, &ksz), NQOK);
    sdn = a <= NQMLKEM1024 ? 64 : 32;
    one(KKG, a, 0, name);
    one(KKGD, a, 0, name);
    one(ENC, a, 0, name);
    one(DEC, a, 0, name);
    /* the encapsulation seed's length: the first nqencd takes */
    for (sdn = 1; sdn < sizeof seed &&
                  nqencd((nqkalg)a, pk, ksz.pk, seed, sdn, ct, ksz.ct, ss,
                         ksz.ss) == NQEARG;
         sdn++) {
    }
    one(ENCD, a, 0, name);
    one(DEC, a, 0, name);
  }
  one(SELF, 0, 0, "-");
#ifdef NQTLSON
  {
    static const char *const sn[] = {"t12/rsa-ems", "t12/rsa-noems",
                                     "t12/ec-cc20", "t13/ec-x25519"};
    char p[512], *ca = NULL;
    size_t i;
    int ls;
    snprintf(p, sizeof p, "%s/vectors/tls/pki/root.pem", NQTDIR);
    NQTEQI(nqreadf(p, (size_t)1 << 20, &ca, &ancn), NQOK);
    anc = (uint8_t *)ca;
    for (i = 0; i < sizeof sn / sizeof sn[0]; i++) {
      NQTEQI(lsess(&ses[i], sn[i]), 0);
      one(TLHS, (int)i, 0, sn[i]);
    }
    one(HRUN, 0, 0, "-");
    one(HPXY, 0, 0, "-");
    ls = lsn();
    NQTCHK(ls >= 0);
    if (ls >= 0) {
      one(HREQ, 0, 0, "loopback");
      close(ls);
    }
  }
#endif
  printf("tstk: at most %lu bytes of a %lu-byte stack\n",
         (unsigned long)worst, (unsigned long)stksz);
#if defined(__OPTIMIZE__) && !defined(__SANITIZE_ADDRESS__) && \
    !defined(__SANITIZE_THREAD__)
  /* the bound holds for an optimised build; without optimisation or
   * under a sanitizer the frames are larger, and only the 128 KiB run
   * above is checked */
  NQTCHK(worst <= NQSTKMAX);
#endif
  return nqtdone("tstk");
}
#endif
