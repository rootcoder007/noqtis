/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over ML-DSA-87+Ed448 in OpenPGP (RFC 9980, pgp/pgp.c)
 * and Ed448 itself (ed/ed448.c). At start it makes an ML-DSA-87+Ed448
 * key and, of one message, a detached signature (binary), a cleartext
 * signature and a signed message. The first byte of an input picks how
 * the rest is read:
 *   0  as a key or certificate (nqpgpinfo)
 *   1  as a detached signature of the message, under the key
 *   2  as a cleartext signature or a signed message, under the key
 *   3  as an edit of one of the good signatures (a byte choosing it,
 *      two of offset, then the bytes written there): a detached one
 *      changed inside its 4741 bytes of signature material (the Ed448
 *      part, then the ML-DSA-87 part) must not verify, so neither half
 *      alone can carry it
 *   4  as an edit of the certificate, the good detached signature
 *      checked under it
 *   5  as Ed448 key, signature and message: a public key (57 bytes), a
 *      signature (114) and the message for nqe4vrfy; and the first 57
 *      bytes as a secret key, whose signature of the rest must verify
 *      under its public key and not under the input's
 * Self-signatures of the fixed key are checked once, at start
 * (nqpgpvouch). */
#include "fz.h"
#include "ed/ed.h"
#include "pgp/pgp.h"

#define T0 1767225600
static const uint8_t msg[] = "Origin: fuzz\nSuite: stable\n- a dash\n";
#define MSGN (sizeof msg - 1)
#define SIGM (114 + 4627) /* the signature material of a detached one */

static uint8_t sec[16384], cert[16384];
static size_t secn, certn;
static uint8_t *good[3];
static size_t goodn[3];
static int ready = 0;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  size_t i;
  int rc;
  (void)argc;
  (void)argv;
  rc = nqpgpgen(NQPGPMLDSA87, 0, "Fuzz87 <fuzz@example.org>", T0, NULL, 0,
                sec, sizeof sec, &secn, cert, sizeof cert, &certn);
  for (i = 0; i < 3 && rc == NQOK; i++) {
    goodn[i] = 16384;
    good[i] = (uint8_t *)malloc(goodn[i]);
    if (good[i] == NULL) rc = NQEMEM;
  }
  if (rc == NQOK)
    rc = nqpgpsign(sec, secn, NULL, 0, msg, MSGN, NQPGPDETACHED, T0 + 60,
                   good[0], goodn[0], &goodn[0]);
  if (rc == NQOK)
    rc = nqpgpsign(sec, secn, NULL, 0, msg, MSGN, NQPGPCLEAR, T0 + 60,
                   good[1], goodn[1], &goodn[1]);
  if (rc == NQOK)
    rc = nqpgpsign(sec, secn, NULL, 0, msg, MSGN, NQPGPINLINE, T0 + 60,
                   good[2], goodn[2], &goodn[2]);
  if (rc != NQOK) {
    fprintf(stderr, "fpq87: cannot make the fixtures: %s\n", nqerr(rc));
    return 0;
  }
  nqpgpvouch(sec, cert);
  ready = 1;
  return 0;
}

static void ed448(const uint8_t *d, size_t n) {
  uint8_t pk[NQE4PK], sig[NQE4SIG];
  int rc;
  if (n < NQE4PK + NQE4SIG) return;
  (void)nqe4vrfy(d, d + NQE4PK + NQE4SIG, n - NQE4PK - NQE4SIG, NULL, 0,
                 d + NQE4PK);
  /* the first 57 bytes as a secret key: its signature verifies under
   * its own public key */
  if (nqe4kg(d, pk) != NQOK) abort();
  if (nqe4sign(d, d + NQE4PK, n - NQE4PK, NULL, 0, sig) != NQOK) abort();
  if (nqe4vrfy(pk, d + NQE4PK, n - NQE4PK, NULL, 0, sig) != NQOK) abort();
  rc = nqe4vrfy(d, d + NQE4PK, n - NQE4PK, NULL, 0, sig);
  if (rc == NQOK && memcmp(d, pk, NQE4PK) != 0) abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint8_t *out, *b;
  size_t on = 0, n, which, off, k;
  int64_t at = 0;
  nqpgpk f;
  int rc;
  if (!ready || size < 1 || size > 65536) return 0;
  out = (uint8_t *)malloc(size + 16384);
  if (out == NULL) return 0;
  switch (data[0] % 6) {
  case 0:
    (void)nqpgpinfo(data + 1, size - 1, &f);
    break;
  case 1:
    (void)nqpgpvrfy(cert, certn, data + 1, size - 1, msg, MSGN, NULL, 0,
                    NULL, &at);
    break;
  case 2:
    rc = nqpgpvrfy(cert, certn, data + 1, size - 1, NULL, 0, out,
                   size + 16384, &on, &at);
    /* what verifies under the key is what it signed */
    if (rc == NQOK && !(on == MSGN && memcmp(out, msg, MSGN) == 0) &&
        !(on == MSGN - 1 && memcmp(out, msg, MSGN - 1) == 0))
      abort();
    break;
  case 3:
  case 4:
    if (size < 4) break;
    which = data[0] % 6 == 4 ? 3 : data[1] % 3;
    n = which == 3 ? certn : goodn[which];
    b = (uint8_t *)malloc(n);
    if (b == NULL) break;
    memcpy(b, which == 3 ? cert : good[which], n);
    off = (((size_t)data[2] << 8) | data[3]) * 3 % n;
    k = size - 4 < n - off ? size - 4 : n - off;
    memcpy(b + off, data + 4, k);
    if (which == 3) {
      (void)nqpgpvrfy(b, n, good[0], goodn[0], msg, MSGN, NULL, 0, NULL,
                      &at);
    } else if (which == 0) {
      rc = nqpgpvrfy(cert, certn, b, n, msg, MSGN, NULL, 0, NULL, &at);
      if (rc == NQOK && off + k > n - SIGM &&
          memcmp(b + n - SIGM, good[0] + n - SIGM, SIGM) != 0)
        abort(); /* changed signature material verified */
    } else {
      rc = nqpgpvrfy(cert, certn, b, n, NULL, 0, out, size + 16384, &on,
                     &at);
      if (rc == NQOK && !(on == MSGN && memcmp(out, msg, MSGN) == 0) &&
          !(on == MSGN - 1 && memcmp(out, msg, MSGN - 1) == 0))
        abort();
    }
    free(b);
    break;
  default:
    ed448(data + 1, size - 1);
    break;
  }
  free(out);
  return 0;
}
