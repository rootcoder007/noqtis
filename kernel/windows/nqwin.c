/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis's hooks for a Windows kernel driver: memory from non-paged pool
 * (ExAllocatePool2; nqfree wipes a block before it comes back here) and
 * randomness from BCryptGenRandom with the system's preferred generator,
 * which runs at PASSIVE_LEVEL only. Built with NQWUSER, the same glue
 * for a user-mode program (the CI harness): the process heap instead of
 * pool, the same BCryptGenRandom call. */
#include "noqtis.h"
#include "nqwin.h"

#ifdef NQWUSER
#include <windows.h>
#include <bcrypt.h>

static void *pmal(size_t n, void *user) {
  (void)user;
  return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n);
}

static void pfree(void *p, size_t n, void *user) {
  (void)n;
  (void)user;
  HeapFree(GetProcessHeap(), 0, p);
}
#else
#include <ntddk.h>
#include <bcrypt.h>

/* shows as "Nqtq" in pool dumps and poolmon */
#define NQTAG 'qtqN'

static void *pmal(size_t n, void *user) {
  (void)user;
  return ExAllocatePool2(POOL_FLAG_NON_PAGED, n, NQTAG);
}

static void pfree(void *p, size_t n, void *user) {
  (void)n;
  (void)user;
  ExFreePoolWithTag(p, NQTAG);
}
#endif

static int rng(uint8_t *buf, size_t len, void *user) {
  (void)user;
#ifndef NQWUSER
  /* BCRYPT_USE_SYSTEM_PREFERRED_RNG is PASSIVE_LEVEL only: above it,
   * fail (noqtis returns NQERNG) rather than call it */
  if (KeGetCurrentIrql() != PASSIVE_LEVEL) return 1;
#endif
  while (len > 0) {
    ULONG c = len > 0x10000000u ? 0x10000000u : (ULONG)len;
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, buf, c,
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
      return 1;
    }
    buf += c;
    len -= c;
  }
  return 0;
}

int nqwinit(void) {
  int rc = nqsetal(pmal, pfree, NULL);
  if (rc == NQOK) rc = nqsetrng(rng, NULL);
  if (rc == NQOK) rc = nqselftest();
  return rc;
}
