/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Stack use of the public operations: each key generation, signature,
 * verification, encapsulation and decapsulation of every algorithm, and
 * nqselftest, runs in a thread of its own on a stack of NQSTKSZ bytes
 * (128 KiB, what musl gives a new thread) below a guard page. The stack
 * is filled with a pattern first; the bytes no longer holding it after
 * the call are what it used, printed per operation and checked against
 * the bound docs/c-api.md states. Argument: a stack size in KiB, to
 * measure a build that needs more. POSIX threads only; elsewhere the
 * test says so and passes. */
#define _DEFAULT_SOURCE /* pthread_attr_setstack, MAP_ANONYMOUS */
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

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "nqt.h"

#define NQSTKSZ ((size_t)128 << 10)
#define NQSTKMAX ((size_t)64 << 10) /* the bound in docs/c-api.md */
#define PAT 0xa5

typedef struct {
  int op;
  int alg;
  int ph;
  int rc;
} job;

static uint8_t pk[8192], sk[8192], sig[65536], ct[32768], ss[64];
static uint8_t seed[128], rnd[64], mu[NQMU], x[16384];
static const uint8_t msg[] = "stack";
static size_t sdn, rnn, xn;
static nqssz ssz;
static nqksz ksz;

enum { SKG, SKGD, SIGN, SIGND, SIGNX, SIGNPH, VRFY, VRFYPH, SMU, SIGNMU,
       VRFYMU, STRS, STRV, KKG, KKGD, ENC, ENCD, DEC, SELF };
static const char *const opn[] = {
  "nqskg", "nqskgd", "nqsign", "nqsignd", "nqsign(X)", "nqsign(ph)",
  "nqvrfy", "nqvrfy(ph)", "nqsmu", "nqsignmu", "nqvrfymu", "nqsfin",
  "nqvfin", "nqkkg", "nqkkgd", "nqenc", "nqencd", "nqdec", "nqselftest"};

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
  default: j->rc = nqselftest(); break;
  }
  return NULL;
}

static size_t stksz = NQSTKSZ, worst;
static long pg;
static uint8_t *mem;

/* Runs one operation on the painted stack; returns the bytes it used. */
static size_t one(int op, int alg, int ph, const char *name) {
  pthread_attr_t at;
  pthread_t t;
  job j;
  size_t i;
  uint8_t *lo = mem + pg;
  memset(lo, PAT, stksz);
  j.op = op;
  j.alg = alg;
  j.ph = ph;
  j.rc = -1;
  NQTEQI(pthread_attr_init(&at), 0);
  NQTEQI(pthread_attr_setstack(&at, lo, stksz), 0);
  NQTEQI(pthread_create(&t, &at, run, &j), 0);
  NQTEQI(pthread_join(t, NULL), 0);
  pthread_attr_destroy(&at);
  for (i = 0; i < stksz && lo[i] == PAT; i++) {
  }
  printf("%-12s %-22s %7lu\n", opn[op], name, (unsigned long)(stksz - i));
  if (j.rc != NQOK) {
    fprintf(stderr, "%s %s: rc %d\n", opn[op], name, j.rc);
  }
  NQTEQI(j.rc, NQOK);
  if (stksz - i > worst) worst = stksz - i;
  return stksz - i;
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
  /* a guard page below the stack: running past it faults */
  mem = mmap(NULL, stksz + (size_t)pg, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  NQTCHK(mem != MAP_FAILED);
  if (mem == MAP_FAILED) return 1;
  NQTEQI(mprotect(mem, (size_t)pg, PROT_NONE), 0);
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
  printf("tstk: at most %lu bytes of a %lu-byte stack\n",
         (unsigned long)worst, (unsigned long)stksz);
#if defined(__OPTIMIZE__) && !defined(__SANITIZE_ADDRESS__) && \
    !defined(__SANITIZE_THREAD__)
  /* the bound holds for an optimised build; without optimisation or
   * under a sanitizer the frames are larger, and only the 128 KiB run
   * above is checked */
  NQTCHK(worst <= NQSTKMAX);
#endif
  munmap(mem, stksz + (size_t)pg);
  return nqtdone("tstk");
}
#endif
