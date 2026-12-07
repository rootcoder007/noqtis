/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The LUKS2 token of type "noqtis" (noqtis-luks(1)): what the token
 * plugin (luks/tok.c) and `noqtis luks` (cli/luks.c) share. Internal.
 *
 * The token's JSON:
 *
 *   {"type":"noqtis","keyslots":["<n>"],"noqtis-version":1,
 *    "noqtis-unlock":"<base64>"[,"noqtis-recovery":"<base64>"]}
 *
 * noqtis-unlock is the unlock record (nqunlk(3)) of P, the keyslot's
 * passphrase: 64 random bytes. noqtis-recovery, when present, is P
 * sealed to a recovery key (nqkseal, a max profile KEM) under the
 * context "noqtis-luks-1" || the volume's UUID. */
#ifndef NQLK_H
#define NQLK_H

#include <stddef.h>
#include <stdint.h>

#define NQLKTYPE "noqtis"
#define NQLKP 64            /* the keyslot passphrase's bytes */
#define NQLKCTX "noqtis-luks-1"
#define NQLKMAG 0x6e716c6bu /* "nqlk" */

/* What `noqtis luks open` hands the plugin through cryptsetup's usrptr
 * (cryptsetup itself passes NULL): the secrets that do not fit in one
 * passphrase prompt. Every pointer may be NULL. */
typedef struct {
  uint32_t mag;            /* NQLKMAG */
  uint32_t ver;            /* 1 */
  const char *pin;         /* the PKCS #11 token's PIN */
  size_t pinn;
  const char *fdev;        /* the FIDO2 device */
  const char *fpin;        /* the FIDO2 PIN (NUL-terminated) */
  const uint8_t *kf;       /* the key file's bytes */
  size_t kfn;
  const uint8_t *rsk;      /* a recovery secret key, and its KEM */
  size_t rskn;
  int ralg;
  const uint8_t *rext;     /* a recovery wrapping kept outside the header */
  size_t rextn;
  int weak;                /* open a record under 1 GiB */
  int vrfy;                /* set by the plugin: a wrong secret, a
                            * changed record or the floor */
  char why[160];           /* the plugin's reason, when it refuses */
} nqlkusr;

/* The token's JSON parsed: the record and the recovery wrapping,
 * decoded into rec and rcv (allocated with nqmal; free with nqlkfree). */
typedef struct {
  uint8_t *rec, *rcv;
  size_t recn, rcvn;
  int slot;                /* the keyslot named, or -1 */
} nqlktok;

/* NQOK, or NQEDEC for a JSON that is not a noqtis token of version 1
 * (a field missing, unknown or of another type, base64 that is not
 * strict, a record that does not parse) */
int nqlkparse(const char *json, size_t n, nqlktok *t);
void nqlkfree(nqlktok *t);

#endif /* NQLK_H */
