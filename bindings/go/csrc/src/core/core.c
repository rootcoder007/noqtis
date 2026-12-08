/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Error strings, version, wiping, constant-time comparison, allocator,
 * the environment. */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* secure_getenv, where the C library has it */
#endif
#include "noqtis.h"
#include "core/int.h"
#include "core/lock.h"
#include "core/lk.h"

#ifndef NQFREE
#include <stdlib.h>
#if defined(_WIN32)
#include <windows.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__) || defined(__DragonFly__)
#include <unistd.h> /* issetugid */
#endif
#endif
#include <string.h>

#define NQSTR2(x) #x
#define NQSTR(x) NQSTR2(x)

const char *nqver(void) {
  return NQSTR(NQVMAJ) "." NQSTR(NQVMIN) "." NQSTR(NQVPAT);
}

const char *nqerr(int err) {
  switch (err) {
  case NQOK: return "success";
  case NQEARG: return "invalid argument";
  case NQEBUF: return "output buffer too small";
  case NQEVRFY: return "verification failed";
  case NQEDEC: return "input is not in the encoding the standard defines";
  case NQERNG: return "the random source failed";
  case NQEMEM: return "out of memory";
  case NQEIO: return "file could not be read or written";
  case NQENOSUP: return "algorithm or option not supported";
  case NQELIM: return "input exceeds a size or depth limit";
  case NQESTATE: return "context used out of order";
  case NQEFLT: return "the signature failed the check after signing (a fault)";
  case NQEKAT: return "a self-test known answer did not match";
  case NQESTOP: return "stopped by the caller";
  default: return "unknown error";
  }
}

/* C23's memset_explicit where the build is C23 and the C library has it
 * (NQHAVEMSX, from CMake's check); memset and a compiler barrier with
 * GCC and clang; elsewhere stores through a volatile pointer, which
 * cannot be removed as dead stores either. */
#if defined(NQHAVEMSX) && defined(__STDC_VERSION__) && \
    __STDC_VERSION__ >= 202311L
#define NQMSX 1
#else
#define NQMSX 0
#endif

void nqwipe(void *p, size_t len) {
  if (p == NULL) {
    return;
  }
#if NQMSX
  memset_explicit(p, 0, len);
#elif defined(__GNUC__) || defined(__clang__)
  /* memset at full speed, then an empty asm the compiler must assume
   * reads the buffer, so the stores are not dead (the volatile loop
   * below stores a byte at a time, which the masked code, wiping its
   * gadgets' locals, pays for many times over) */
  memset(p, 0, len);
  __asm__ __volatile__("" : : "r"(p) : "memory");
#else
  {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (len--) {
      *v++ = 0;
    }
  }
#endif
}

#ifdef NQTEST
unsigned nqtflt = 0;
#endif

/* the mask of the verdicts: all ones when each holds its tag */
static uint32_t vmask(const volatile uint32_t *v, const uint32_t *t,
                      size_t k) {
  uint32_t m = 0xffffffffu;
  size_t j;
  for (j = 0; j < k; j++) m &= ~nqctmask(v[j] ^ t[j]);
  return m;
}

int nqrel(uint8_t *p, size_t n, const volatile uint32_t *v, const uint32_t *t,
          size_t k) {
  uint32_t m1, m2;
  size_t i;
  m1 = vmask(v, t, k);
  for (i = 0; i < n; i++) p[i] = (uint8_t)(p[i] & m1);
  /* again, from the verdicts read again: a compiler cannot merge the
   * passes, and a fault that skips one leaves the other */
  m2 = vmask(v, t, k);
  for (i = 0; i < n; i++) p[i] = (uint8_t)(p[i] & m2);
  /* NQEFLT is -11: 0 when both masks are all ones */
  return -(int)(~(m1 & m2) & 11u);
}

int nqcteq(const void *a, const void *b, size_t len) {
  const unsigned char *x = (const unsigned char *)a;
  const unsigned char *y = (const unsigned char *)b;
  unsigned char d = 0;
  size_t i;
  for (i = 0; i < len; i++) {
    d = (unsigned char)(d | (x[i] ^ y[i]));
  }
  /* 1 when d == 0, without a branch on d */
  return (int)(1u & (((unsigned int)d - 1u) >> 8));
}

/* ---- allocator hook ---- */

/* freestanding (NQFREE): no default allocator; nqsetal gives one */
static void *defmal(size_t size, void *user) {
  (void)user;
#ifdef NQFREE
  (void)size;
  return NULL;
#else
  return malloc(size);
#endif
}

static void deffree(void *ptr, size_t size, void *user) {
  (void)user;
  (void)size;
#ifdef NQFREE
  (void)ptr;
#else
  free(ptr);
#endif
}

NQLKDEF(alk);
static nqmalfn curmal = defmal;
static nqfreefn curfree = deffree;
static void *curuser = NULL;

int nqsetal(nqmalfn mal, nqfreefn fre, void *user) {
  if ((mal == NULL) != (fre == NULL)) {
    return NQEARG;
  }
  nqlk(alk);
  curmal = mal != NULL ? mal : defmal;
  curfree = fre != NULL ? fre : deffree;
  curuser = mal != NULL ? user : NULL;
  nqul(alk);
  return NQOK;
}

void *nqmal(size_t size) {
  nqmalfn fn;
  void *u;
  if (size == 0) {
    return NULL;
  }
  nqlk(alk);
  fn = curmal;
  u = curuser;
  nqul(alk);
  return fn(size, u);
}

void nqfree(void *ptr, size_t size) {
  nqfreefn fn;
  void *u;
  if (ptr == NULL) {
    return;
  }
  /* freed memory may hold secrets: wipe it first */
  nqwipe(ptr, size);
  nqlk(alk);
  fn = curfree;
  u = curuser;
  nqul(alk);
  fn(ptr, size, u);
}

#ifdef NQTVLA
/* the leakage hooks of core/lk.h, in the TVLA build only */
void (*nqlkfn)(uint64_t v, unsigned what, unsigned step) = NULL;
unsigned nqlkst = 0;
unsigned nqlkatt = 0;
int nqlkzm = 0;
unsigned nqlkkd = 0;
#endif

#ifndef NQFREE
/* The variable name of the process's environment; NULL when unset, and
 * in a set-user-ID or set-group-ID process. On Windows it is read with
 * GetEnvironmentVariableA into b (n bytes, n >= 2): getenv there reads
 * the C runtime's copy, made when that runtime started, and a runtime
 * linked into the DLL never sees what the host set since (Go's
 * os.Setenv, a language binding); a value too long for b is "?", which
 * no caller takes for a valid one. */
const char *nqenv(const char *name, char *b, size_t n) {
#if defined(_WIN32)
  DWORD k = GetEnvironmentVariableA(name, b, (DWORD)n);
  if (k == 0) return NULL;
  if (k >= n) memcpy(b, "?", 2);
  return b;
#else
  (void)b;
  (void)n;
#if defined(__GLIBC__) && !defined(__UCLIBC__)
  return secure_getenv(name);
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__) || defined(__DragonFly__)
  return issetugid() ? NULL : getenv(name);
#else
  return getenv(name);
#endif
#endif
}
#endif
