/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis in the macOS kernel: the kext's start gives the NQKERN library
 * the kernel's allocator (IOMallocZero, IOFree) and random source
 * (read_random, the generator behind /dev/random and getentropy), then
 * runs the known answers of nqselftest; a mismatch fails the load. The
 * same file without KERNEL is the user-space harness (make tmac): calloc,
 * free and getentropy in their place, and a main that also checks every
 * allocation was freed. */
#include <stddef.h>
#include <stdint.h>

#include "noqtis.h"

#ifdef KERNEL
#include <mach/mach_types.h>
#include <mach/kmod.h>
#include <IOKit/IOLib.h>
#include <sys/random.h>
#define MZ(n) IOMallocZero((vm_size_t)(n))
#define MF(p, n) IOFree((p), (vm_size_t)(n))
#else
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#define MZ(n) calloc(1, (n))
#define MF(p, n) free(p)
#endif

/* allocations not yet freed, and how many there were */
static size_t live, nal;

static void *mal(size_t n, void *u) {
  void *p = MZ(n);
  (void)u;
  if (p != NULL) {
    live++;
    nal++;
  }
  return p;
}

static void fre(void *p, size_t n, void *u) {
  (void)u;
  (void)n;
  live--;
  MF(p, n);
}

static int rng(uint8_t *b, size_t n, void *u) {
  (void)u;
  while (n > 0) {
#ifdef KERNEL
    /* read_random takes a u_int and cannot fail */
    u_int c = n > 0x10000u ? 0x10000u : (u_int)n;
    read_random(b, c);
#else
    /* getentropy gives at most 256 bytes a call */
    size_t c = n > 256 ? 256 : n;
    if (getentropy(b, c) != 0) {
      return 1;
    }
#endif
    b += c;
    n -= c;
  }
  return 0;
}

/* NQFREE has no locks: set the hooks before anything else calls in */
static int go(void) {
  if (nqsetal(mal, fre, NULL) != NQOK || nqsetrng(rng, NULL) != NQOK) {
    return NQEARG;
  }
  return nqselftest();
}

static void end(void) {
  nqsetrng(NULL, NULL);
  nqsetal(NULL, NULL, NULL);
}

#ifdef KERNEL
kern_return_t nqmac_start(kmod_info_t *ki, void *d);
kern_return_t nqmac_stop(kmod_info_t *ki, void *d);

kern_return_t nqmac_start(kmod_info_t *ki, void *d) {
  int rc = go();
  (void)ki;
  (void)d;
  if (rc != NQOK) {
    IOLog("nqmac: self-test failed: %s\n", nqerr(rc));
    end();
    return KERN_FAILURE;
  }
  IOLog("nqmac: noqtis %s, self-test ok (%lu allocations)\n", nqver(),
        (unsigned long)nal);
  return KERN_SUCCESS;
}

kern_return_t nqmac_stop(kmod_info_t *ki, void *d) {
  (void)ki;
  (void)d;
  end();
  return KERN_SUCCESS;
}

/* what Xcode writes into a kext's <name>_info.c: libkmod's _start and
 * _stop call _realmain and _antimain (hidden, as -fvisibility=hidden
 * makes every symbol but kmod_info) */
extern kern_return_t _start(kmod_info_t *ki, void *d);
extern kern_return_t _stop(kmod_info_t *ki, void *d);
__attribute__((visibility("default")))
KMOD_EXPLICIT_DECL(dev.noqtis.nqmac, NQMVER, _start, _stop)
kmod_start_func_t *_realmain = nqmac_start;
kmod_stop_func_t *_antimain = nqmac_stop;
int _kext_apple_cc = __APPLE_CC__;
#else
int main(void) {
  uint8_t b[8];
  int bad = 0, rc;
  bad |= nqrand(b, sizeof b) != NQERNG; /* no source until one is set */
  rc = go();
  bad |= rc != NQOK;
  /* the allocator was used: the hybrid known answers (X-Wing, X25519 +
   * ML-KEM-768) and Argon2id ran, not skipped for want of memory */
  bad |= nal == 0;
  bad |= live != 0;
  end();
  printf("tmac: %s (%s; %lu allocations, %lu not freed)\n",
         bad ? "FAIL" : "ok", nqerr(rc), (unsigned long)nal,
         (unsigned long)live);
  return bad;
}
#endif
