/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis in a Windows kernel driver: the glue (nqwin.c) and the known
 * answers of the test driver (nqkat.c). README.md says which calls may
 * run at which IRQL. */
#ifndef NQWIN_H
#define NQWIN_H

/* Once, from DriverEntry, at PASSIVE_LEVEL, before any other thread
 * calls noqtis: sets the allocator (non-paged pool, tag 'Nqtq') and the
 * random source (BCryptGenRandom, the system's preferred generator),
 * then runs nqselftest. NQOK, or the first error. */
int nqwinit(void);

/* The test driver's known answers, after nqwinit: ML-KEM-512 and
 * ML-DSA-44 key generation (NIST ACVP), X25519 (RFC 7748, 5.2), an
 * ML-KEM round trip and an ML-DSA signature that verifies and, changed,
 * does not. log(name, rc) for each; NQOK when all pass, else the first
 * failure. Not reentrant: one caller at a time (its buffers are
 * static). */
typedef void (*nqwlog)(const char *name, int rc);
int nqwkat(nqwlog log);

#endif /* NQWIN_H */
