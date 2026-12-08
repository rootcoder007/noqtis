/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The LUKS2 token of type "noqtis" (noqtis-luks(1)): what the token
 * plugin (luks/tok.c) and `noqtis luks` (cli/luks.c) share. Internal.
 *
 * The token's JSON:
 *
 *   {"type":"noqtis","keyslots":["<n>"],"noqtis-version":1,
 *    "noqtis-unlock":"<base64>"[,"noqtis-recovery":"<base64>"]
 *    [,"noqtis-recovery-sha3":"<64 hex>"][,"noqtis-key-file":"<path>"]
 *    [,"noqtis-pins":["pkcs11"|"fido2",...]]}
 *
 * noqtis-unlock is the unlock record (nqunlk(3)) of P, the keyslot's
 * passphrase: 64 random bytes. noqtis-recovery, when present, is P
 * sealed to a recovery key (nqkseal, a max profile KEM) under the
 * context "noqtis-luks-1" || the volume's UUID; noqtis-recovery-sha3 is
 * SHA3-256 of that wrapping when it is kept in a file instead, so that
 * no other file is taken for it. noqtis-key-file is the absolute path
 * of the key file factor, for cryptsetup alone to read (as root: a
 * file root owns that no one else may write). noqtis-pins names the
 * factors whose PIN cryptsetup's one prompt carries after the
 * passphrase, each after a space, in that order. */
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
#define NQLKPATH 4096     /* the longest key file path, NUL included */
typedef struct {
  uint8_t *rec, *rcv;
  size_t recn, rcvn;
  int slot;                /* the keyslot named, or -1 */
  int hrsha;               /* rsha holds noqtis-recovery-sha3 */
  uint8_t rsha[32];
  char kf[NQLKPATH];       /* noqtis-key-file, or "" */
  int pins[2];             /* noqtis-pins: NQUKP11, NQUKFIDO, or 0 */
  int npins;
} nqlktok;

/* NQOK, or NQEDEC for a JSON that is not a noqtis token of version 1
 * (a field missing, unknown or of another type, base64 that is not
 * strict, a record that does not parse) */
int nqlkparse(const char *json, size_t n, nqlktok *t);
void nqlkfree(nqlktok *t);
/* (luks/tok.c) The key file at path (absolute) to a new buffer (nqmal; nqfree it
 * with its size), 32 bytes to 1 MiB, read without following a link at
 * its end; as root (euid 0) only a file root owns that its group and
 * others may not write. NQOK, NQEARG for a path or file refused, NQEIO. */
int nqlkkf(const char *path, uint8_t **b, size_t *n);

#endif /* NQLK_H */
