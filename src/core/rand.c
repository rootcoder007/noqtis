/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The operating system's CSPRNG. Never falls back to a weaker source: when
 * the OS call fails, the caller gets NQERNG. */
#if defined(__linux__)
#define _GNU_SOURCE /* getrandom() in glibc's <sys/random.h> */
#elif defined(__EMSCRIPTEN__) || defined(__wasi__)
#define _DEFAULT_SOURCE /* getentropy() is hidden under strict -std=c11 */
#endif

#include "noqtis.h"
#include "core/int.h"
#include "core/lock.h"

#if defined(NQFREE)
/* freestanding: no operating system source, only nqsetrng's */
#elif defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#elif defined(__EMSCRIPTEN__) || defined(__wasi__)
#include <unistd.h> /* getentropy: crypto.getRandomValues / WASI random_get */
#elif defined(__linux__)
#include <errno.h>
/* glibc < 2.25 (RHEL/CentOS 7, the manylinux2014 and conda-forge sysroots)
 * and old Android have the getrandom system call (Linux 3.17) but no
 * <sys/random.h>: call it directly there */
#if defined(__has_include)
#if __has_include(<sys/random.h>)
#define NQHAVE_SYSRANDOM 1
#endif
#endif
#if defined(NQHAVE_SYSRANDOM)
#include <sys/random.h>
#else
#include <sys/syscall.h>
#include <unistd.h>
#endif
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__NetBSD__)
#include <stdlib.h> /* arc4random_buf */
#else
#error "noqtis: no CSPRNG known for this platform"
#endif

/* one lock for the hooks of this file: each is set and read under it,
 * and called outside it */
NQLKDEF(hlk);

static nqrngfn currng = NULL;
static void *rnguser = NULL;

int nqsetrng(nqrngfn fn, void *user) {
  nqlk(hlk);
  currng = fn;
  rnguser = fn != NULL ? user : NULL;
  nqul(hlk);
  return NQOK;
}

/* ---- progress (nqsetprog): one stage at a time ---- */

static nqprogfn progfn = NULL;
static void *proguser = NULL;
/* the stage a call is in belongs to the thread making the call */
static NQTLOC int pstage = 0;
static NQTLOC uint64_t pdone = 0, ptotal = 0;

int nqsetprog(nqprogfn fn, void *user) {
  nqlk(hlk);
  progfn = fn;
  proguser = fn != NULL ? user : NULL;
  nqul(hlk);
  pstage = 0;
  return NQOK;
}

#if !defined(NQFREE)
/* the default bar: decided once, from the terminal and NOQTIS_PROGRESS */
static int dflt = -1;
#endif

/* the hook and its user pointer, as one pair; without one, the bar when
 * standard error is a terminal */
static nqprogfn prog(void **user) {
  nqprogfn fn;
  nqlk(hlk);
  fn = progfn;
  *user = proguser;
  nqul(hlk);
#if !defined(NQFREE)
  /* no default bar where there is no standard error (the freestanding
   * and kernel builds): nor a reference to it, which gcc 13 would reach
   * through the GOT in position-independent code */
  if (fn == NULL) {
    if (dflt < 0) dflt = nqprogtty();
    if (dflt) {
      fn = nqprogbar;
      *user = NULL;
    }
  }
#endif
  return fn;
}

void nqpbeg(int stage, uint64_t total) {
  void *u;
  nqprogfn fn = prog(&u);
  if (fn == NULL) return;
  pstage = stage;
  pdone = 0;
  ptotal = total;
  fn(stage, 0, total, u);
}

void nqpstep(uint64_t n) {
  void *u;
  nqprogfn fn = prog(&u);
  if (fn == NULL || pstage == 0) return;
  pdone = n > ptotal - pdone ? ptotal : pdone + n;
  fn(pstage, pdone, ptotal, u);
}

void nqpend(void) {
  void *u;
  nqprogfn fn = prog(&u);
  if (fn == NULL || pstage == 0) return;
  fn(pstage, ptotal, ptotal, u);
  pstage = 0;
}

/* ---- stopping (nqsetstop) ---- */

static nqstopfn stopfn = NULL;
static void *stopuser = NULL;

int nqsetstop(nqstopfn fn, void *user) {
  nqlk(hlk);
  stopfn = fn;
  stopuser = fn != NULL ? user : NULL;
  nqul(hlk);
  return NQOK;
}

int nqstop(void) {
  nqstopfn fn;
  void *u;
  nqlk(hlk);
  fn = stopfn;
  u = stopuser;
  nqul(hlk);
  return fn != NULL && fn(u) != 0;
}

/* ---- temporary files (nqsettmp) ---- */

static nqtmpfn tmpfn = NULL;
static void *tmpuser = NULL;

int nqsettmp(nqtmpfn fn, void *user) {
  nqlk(hlk);
  tmpfn = fn;
  tmpuser = fn != NULL ? user : NULL;
  nqul(hlk);
  return NQOK;
}

void nqtmpev(int ev, const char *path) {
  nqtmpfn fn;
  void *u;
  nqlk(hlk);
  fn = tmpfn;
  u = tmpuser;
  nqul(hlk);
  if (fn != NULL) fn(ev, path, u);
}

int nqrand(uint8_t *buf, size_t len) {
  if (buf == NULL && len != 0) {
    return NQEARG;
  }
  {
    nqrngfn fn;
    void *u;
    nqlk(hlk);
    fn = currng;
    u = rnguser;
    nqul(hlk);
    if (fn != NULL) return fn(buf, len, u) == 0 ? NQOK : NQERNG;
  }
#if defined(NQFREE)
  return NQERNG;
#elif defined(_WIN32)
  while (len > 0) {
    ULONG chunk = len > 0x10000000u ? 0x10000000u : (ULONG)len;
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, buf, chunk,
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
      return NQERNG;
    }
    buf += chunk;
    len -= chunk;
  }
  return NQOK;
#elif defined(__EMSCRIPTEN__) || defined(__wasi__)
  while (len > 0) {
    /* getentropy() gives at most 256 bytes per call */
    size_t chunk = len > 256 ? 256 : len;
    if (getentropy(buf, chunk) != 0) {
      return NQERNG;
    }
    buf += chunk;
    len -= chunk;
  }
  return NQOK;
#elif defined(__linux__)
  while (len > 0) {
    /* at most 32 MiB per call; blocks until the pool is seeded */
#if defined(NQHAVE_SYSRANDOM)
    ssize_t n = getrandom(buf, len, 0);
#else
    ssize_t n = (ssize_t)syscall(SYS_getrandom, buf, len, 0);
#endif
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return NQERNG;
    }
    buf += (size_t)n;
    len -= (size_t)n;
  }
  return NQOK;
#else
  arc4random_buf(buf, len);
  return NQOK;
#endif
}
