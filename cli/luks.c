/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis luks: unlocking a LUKS2 volume through a token of type noqtis
 * (noqtis-luks(1), luks/nqlk.h). enroll adds a keyslot of a random
 * 64-byte passphrase P (PBKDF2 at its floor: P is a key, not a
 * passphrase) and a token holding P's unlock record and, with
 * --recovery-pub, P sealed to a recovery key; open has cryptsetup run
 * the token plugin with the secrets of the options; list and remove.
 * Built only where libcryptsetup's header was found (NQLUKS); elsewhere
 * the command says so. rekey gives the volume a new volume key through
 * LUKS2 reencryption, the noqtis token enrolled again for it. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L /* sigaction */
#endif
#include "cli.h"

#ifndef NQLUKS
int ncluks(int argc, char **argv) {
  (void)argc;
  (void)argv;
  ncmsg("luks", "this build of noqtis has no LUKS2 support (it was built "
        "without libcryptsetup)");
  return NCUSE;
}
#else
#include <errno.h>
#include <libcryptsetup.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "nqlk.h"

static void quiet(int level, const char *msg, void *usrptr) {
  (void)level;
  (void)msg;
  (void)usrptr;
}

static int dev(const char *path, struct crypt_device **cd) {
  int r = crypt_init(cd, path);
  if (r >= 0) r = crypt_load(*cd, CRYPT_LUKS2, NULL);
  if (r < 0) {
    if (*cd != NULL) crypt_free(*cd);
    *cd = NULL;
    ncmsg("luks", "%s is not a LUKS2 volume noqtis can open (%s)",
          ncesc(path), strerror(-r));
    return NCUSE;
  }
  return NCOK;
}

/* b64 without the line breaks ncb64e puts in */
static char *b64(const uint8_t *b, size_t n) {
  size_t l = ncb64n(n), i, k = 0;
  char *s = (char *)malloc(l + 1);
  if (s == NULL) return NULL;
  ncb64e(b, n, s);
  for (i = 0; i < l && s[i] != '\0'; i++)
    if (s[i] != '\n' && s[i] != '\r') s[k++] = s[i];
  s[k] = '\0';
  return s;
}

/* The header of the volume at path written again with 128 KiB of
 * metadata (room for a recovery wrapping of the max profile), the same
 * volume key, UUID, cipher, data offset, sector size, label and flags,
 * and the one keyslot of the passphrase lp in it again under the PBKDF
 * it had: the data is not touched. The old header goes to backup first
 * (cryptsetup luksHeaderRestore puts it back). Only a volume of that
 * one keyslot and no token, and no integrity or reencryption: anything
 * else would be lost. *cd is the volume, opened again. */
#define NQLKMETA 131072u
static int grow(struct crypt_device **cd, const char *path, const uint8_t *lp,
                size_t ln, const char *backup) {
  struct crypt_device *nd = NULL;
  struct crypt_pbkdf_type pb;
  struct crypt_params_integrity ip;
  struct crypt_params_luks2 pr;
  char vk[512], cipher[64], mode[64], uuid[64], label[64], sub[64],
      pty[32], phash[32];
  size_t vn = sizeof vk;
  uint64_t off;
  uint32_t fl = 0, ssz;
  int slot = -1, k, ks = crypt_keyslot_max(CRYPT_LUKS2), nk = 0, ret = NCUSE;
  const char *ty = NULL;
  if (crypt_get_metadata_size(*cd, &off, NULL) == 0 && off >= NQLKMETA) {
    ncmsg("luks", "%s has room enough already: --grow-header is not needed",
          ncesc(path));
    return NCUSE;
  }
  for (k = 0; k < ks; k++) {
    crypt_keyslot_info i = crypt_keyslot_status(*cd, k);
    if (i == CRYPT_SLOT_INACTIVE || i == CRYPT_SLOT_INVALID) continue;
    nk++;
  }
  for (k = 0; k < crypt_token_max(CRYPT_LUKS2); k++) {
    if (crypt_token_status(*cd, k, &ty) != CRYPT_TOKEN_INACTIVE) nk += 100;
  }
  memset(&ip, 0, sizeof ip);
  if (nk != 1 || crypt_get_integrity_info(*cd, &ip) < 0 ||
      ip.integrity != NULL ||
      crypt_reencrypt_status(*cd, NULL) != CRYPT_REENCRYPT_NONE) {
    ncmsg("luks", "--grow-header writes the header anew: only for a volume "
          "of one keyslot (the one --luks-pass-fd opens), no token, no "
          "integrity and no reencryption, which %s is not", ncesc(path));
    return NCUSE;
  }
  slot = crypt_volume_key_get(*cd, CRYPT_ANY_SLOT, vk, &vn, (const char *)lp,
                              ln);
  if (slot < 0) {
    ncmsg("luks", "the passphrase of --luks-pass-fd does not open %s",
          ncesc(path));
    return NCBAD;
  }
  if (crypt_keyslot_get_pbkdf(*cd, slot, &pb) < 0 ||
      crypt_persistent_flags_get(*cd, CRYPT_FLAGS_ACTIVATION, &fl) < 0 ||
      crypt_get_cipher(*cd) == NULL || crypt_get_cipher_mode(*cd) == NULL ||
      crypt_get_uuid(*cd) == NULL) {
    ncmsg("luks", "cannot read what %s's header holds", ncesc(path));
    goto done;
  }
  snprintf(cipher, sizeof cipher, "%s", crypt_get_cipher(*cd));
  snprintf(mode, sizeof mode, "%s", crypt_get_cipher_mode(*cd));
  snprintf(uuid, sizeof uuid, "%s", crypt_get_uuid(*cd));
  snprintf(label, sizeof label, "%s",
           crypt_get_label(*cd) != NULL ? crypt_get_label(*cd) : "");
  snprintf(sub, sizeof sub, "%s",
           crypt_get_subsystem(*cd) != NULL ? crypt_get_subsystem(*cd) : "");
  off = crypt_get_data_offset(*cd);
  ssz = (uint32_t)crypt_get_sector_size(*cd);
  /* the PBKDF's names live in *cd, freed below */
  snprintf(pty, sizeof pty, "%s", pb.type != NULL ? pb.type : "");
  snprintf(phash, sizeof phash, "%s", pb.hash != NULL ? pb.hash : "");
  pb.type = pty;
  pb.hash = phash[0] != '\0' ? phash : NULL;
  pb.flags |= CRYPT_PBKDF_NO_BENCHMARK;
  if (crypt_header_backup(*cd, CRYPT_LUKS2, backup) < 0) {
    ncmsg("luks", "cannot write the header's backup to %s (it must not "
          "exist yet)", ncesc(backup));
    goto done;
  }
  crypt_free(*cd);
  *cd = NULL;
  memset(&pr, 0, sizeof pr);
  pr.sector_size = ssz;
  pr.label = label[0] != '\0' ? label : NULL;
  pr.subsystem = sub[0] != '\0' ? sub : NULL;
  if (crypt_init(&nd, path) < 0 || crypt_set_data_offset(nd, off) < 0 ||
      crypt_set_metadata_size(nd, NQLKMETA, 0) < 0 ||
      crypt_set_pbkdf_type(nd, &pb) < 0 ||
      crypt_format(nd, CRYPT_LUKS2, cipher, mode, uuid, vk, vn, &pr) < 0 ||
      crypt_keyslot_add_by_volume_key(nd, slot, vk, vn, (const char *)lp,
                                      ln) != slot ||
      (fl != 0 && crypt_persistent_flags_set(nd, CRYPT_FLAGS_ACTIVATION, fl) <
                      0)) {
    ncmsg("luks", "writing %s's header anew failed: put the old one back "
          "with cryptsetup luksHeaderRestore %s --header-backup-file %s",
          ncesc(path), ncesc(path), ncesc(backup));
    if (nd != NULL) crypt_free(nd);
    goto done;
  }
  crypt_free(nd);
  fprintf(stderr, "noqtis luks: %s: header written anew with 128 KiB of "
          "metadata; the old one is in %s\n", path, backup);
  ret = dev(path, cd);
done:
  nqwipe(vk, sizeof vk);
  return ret;
}

/* 1 when s may go into the token's JSON as it is: no quote, backslash
 * or control character to escape */
static int jsafe(const char *s) {
  for (; *s != '\0'; s++)
    if ((unsigned char)*s < 0x20 || *s == '"' || *s == '\\') return 0;
  return 1;
}

/* the noqtis tokens and their keyslot, printed; *nt gets how many */
static int list(struct crypt_device *cd, int pr, int *nt) {
  int t, k, max = crypt_token_max(CRYPT_LUKS2), ks = crypt_keyslot_max(
                                                     CRYPT_LUKS2);
  *nt = 0;
  for (t = 0; t < max; t++) {
    const char *ty = NULL;
    crypt_token_info i = crypt_token_status(cd, t, &ty);
    if (i == CRYPT_TOKEN_INACTIVE || i == CRYPT_TOKEN_INVALID || ty == NULL ||
        strcmp(ty, NQLKTYPE) != 0)
      continue;
    (*nt)++;
    if (pr) {
      printf("token %d: noqtis, keyslot", t);
      for (k = 0; k < ks; k++)
        if (crypt_token_is_assigned(cd, t, k) == 0) printf(" %d", k);
      printf("\n");
    }
  }
  return NCOK;
}

/* P's unlock record from the passphrase pp and the factors of u, and,
 * with rpub, P sealed to the recovery key, bound to cd's UUID */
static int mkrec(struct crypt_device *cd, const char *path, const ncuo *u,
                 const uint8_t *pp, size_t pn, const uint8_t *p,
                 const char *rpub, uint8_t **rec, size_t *rn, uint8_t **rcv,
                 size_t *cn) {
  if (ncukmk("luks", u, pp, pn, p, NQLKP, rec, rn) != NCOK) return NCUSE;
  if (rpub != NULL) {
    const char *id = crypt_get_uuid(cd);
    uint8_t ctx[sizeof NQLKCTX - 1 + 64];
    size_t il = id != NULL ? strlen(id) : 0;
    if (il == 0 || il > 64) {
      ncmsg("luks", "%s has no UUID", ncesc(path));
      return NCUSE;
    }
    memcpy(ctx, NQLKCTX, sizeof NQLKCTX - 1);
    memcpy(ctx + sizeof NQLKCTX - 1, id, il);
    if (ncrcvwrap("luks", rpub, ctx, sizeof NQLKCTX - 1 + il, p, NQLKP, rcv,
                  cn) != NCOK)
      return NCUSE;
  }
  return NCOK;
}

/* the noqtis token of keyslot slot: the record, the recovery wrapping
 * (in the token, or in the file rout), the key file's path kfp, the
 * PINs of u; *tok its number. NCOK, or NCUSE with a message (nothing
 * left in the header). */
static int settok(struct crypt_device *cd, const char *path, int slot,
                  const ncuo *u, const uint8_t *rec, size_t rn,
                  const uint8_t *rcv, size_t cn, const char *rout,
                  const char *kfp, int force, int *tok) {
  char *e1 = NULL, *e2 = NULL, *json = NULL, rh[65], pins[64];
  int ret = NCUSE;
  e1 = b64(rec, rn);
  e2 = rcv != NULL && rout == NULL ? b64(rcv, cn) : NULL;
  /* a wrapping kept in a file: its hash in the token, so that no other
   * file is taken for it */
  rh[0] = '\0';
  if (rcv != NULL && rout != NULL) {
    uint8_t h[32];
    if (nqhash(NQS3256, rcv, cn, h, 32) != NQOK) goto done;
    nchexe(h, 32, rh);
    rh[64] = '\0';
  }
  /* the PINs cryptsetup's one prompt carries after the passphrase */
  snprintf(pins, sizeof pins, "%s%s%s",
           u->pinfd != NULL || u->fpinfd != NULL ? ",\"noqtis-pins\":[" : "",
           u->pinfd != NULL ? "\"pkcs11\"" : "",
           u->pinfd != NULL && u->fpinfd != NULL ? ",\"fido2\"]"
           : u->fpinfd != NULL                    ? "\"fido2\"]"
           : u->pinfd != NULL                     ? "]"
                                                  : "");
  {
    size_t jn = (e1 != NULL ? strlen(e1) : 0) + (e2 != NULL ? strlen(e2) : 0) +
                (kfp != NULL ? strlen(kfp) : 0) + 512;
    json = (char *)malloc(jn);
    if (e1 == NULL || json == NULL ||
        (rcv != NULL && rout == NULL && e2 == NULL)) {
      nclib("luks", "memory", NQEMEM);
      goto done;
    }
    snprintf(json, jn,
             "{\"type\":\"" NQLKTYPE "\",\"keyslots\":[\"%d\"],"
             "\"noqtis-version\":1,\"noqtis-unlock\":\"%s\"%s%s%s%s%s%s%s%s%s}",
             slot, e1, e2 != NULL ? ",\"noqtis-recovery\":\"" : "",
             e2 != NULL ? e2 : "", e2 != NULL ? "\"" : "",
             rh[0] != '\0' ? ",\"noqtis-recovery-sha3\":\"" : "", rh,
             rh[0] != '\0' ? "\"" : "",
             kfp != NULL ? ",\"noqtis-key-file\":\"" : "",
             kfp != NULL ? kfp : "", kfp != NULL ? "\"" : "");
    if (pins[0] != '\0') {
      /* before the closing brace */
      size_t l = strlen(json);
      snprintf(json + l - 1, jn - l + 1, "%s}", pins);
    }
  }
  *tok = crypt_token_json_set(cd, CRYPT_ANY_TOKEN, json);
  if (*tok < 0) {
    if (e2 != NULL)
      ncmsg("luks", "the token does not fit in %s's LUKS2 header with the "
            "recovery wrapping (some 31 KiB of it): --grow-header <backup> "
            "writes the header anew with room for it (the data stays), "
            "--recovery-out <file> keeps the wrapping apart", ncesc(path));
    else
      ncmsg("luks", "cannot write the token to %s (%s)", ncesc(path),
            strerror(-*tok));
    goto done;
  }
  if (rout != NULL && ncwr(rout, rcv, cn, force, 0) != NQOK) {
    ncwfail("luks", rout, force);
    crypt_token_json_set(cd, *tok, NULL);
    goto done;
  }
  ret = NCOK;
done:
  free(e1);
  free(e2);
  free(json);
  return ret;
}

/* the checks of --recovery-out, --grow-header and --key-file-in-token
 * that need no volume; *kfp the key file's absolute path for the token */
static int encheck(const ncuo *u, const char *rpub, const char *rout,
                   const char *gb, int kfin, int force, char **kfp) {
  *kfp = NULL;
  if (rout != NULL && rpub == NULL) {
    ncmsg("luks", "--recovery-out goes with --recovery-pub");
    return NCUSE;
  }
  if (rout != NULL && !force && ncexist(rout))
    return ncwfail("luks", rout, force);
  if (gb != NULL && (rpub == NULL || rout != NULL)) {
    ncmsg("luks", "--grow-header makes room for --recovery-pub in the "
          "token: not with --recovery-out");
    return NCUSE;
  }
  if (kfin && u->kf == NULL) {
    ncmsg("luks", "--key-file-in-token goes with --key-file");
    return NCUSE;
  }
  if (kfin && ((*kfp = ncabs(u->kf)) == NULL || (*kfp)[0] != '/' ||
               !jsafe(*kfp) || strlen(*kfp) >= 4096)) {
    ncmsg("luks", "the key file's path cannot go into the token: an "
          "absolute path with no quote, backslash or control character");
    free(*kfp);
    *kfp = NULL;
    return NCUSE;
  }
  return NCOK;
}

static int enroll(const char *path, const ncpw *pw, const ncpw *lpw,
                  const ncuo *u, const char *rpub, const char *rout,
                  const char *gb, int kfin, int force) {
  struct crypt_device *cd = NULL;
  struct crypt_pbkdf_type pb = {CRYPT_KDF_PBKDF2, "sha256", 0, 1000, 0, 0,
                                CRYPT_PBKDF_NO_BENCHMARK};
  uint8_t p[NQLKP], *pp = NULL, *lp = NULL, *rec = NULL, *rcv = NULL;
  size_t pn = 0, ln = 0, rn = 0, cn = 0;
  char *kfp = NULL;
  int ret = NCUSE, slot = -1, tok = -1;
  if (pw->fd == NULL || lpw->fd == NULL) {
    ncmsg("luks", "enroll needs the new passphrase (--pass-fd) and one the "
          "volume opens with now (--luks-pass-fd)");
    return NCUSE;
  }
  if (encheck(u, rpub, rout, gb, kfin, force, &kfp) != NCOK) return NCUSE;
  if (dev(path, &cd) != NCOK) {
    free(kfp);
    return NCUSE;
  }
  if (ncpwgetn("luks", lpw, "luks-pass", &lp, &ln) != NCOK) goto done;
  if (crypt_activate_by_passphrase(cd, NULL, CRYPT_ANY_SLOT, (const char *)lp,
                                   ln, 0) < 0) {
    ncmsg("luks", "the passphrase of --luks-pass-fd does not open %s",
          ncesc(path));
    ret = NCBAD;
    goto done;
  }
  if (ncpwget("luks", pw, &pp, &pn) != NCOK) goto done;
  if (nqrand(p, sizeof p) != NQOK) {
    nclib("luks", "random", NQERNG);
    goto done;
  }
  if (mkrec(cd, path, u, pp, pn, p, rpub, &rec, &rn, &rcv, &cn) != NCOK)
    goto done;
  /* the header grown only now that everything else is ready */
  if (gb != NULL && (ret = grow(&cd, path, lp, ln, gb)) != NCOK) goto done;
  ret = NCUSE;
  if (crypt_set_pbkdf_type(cd, &pb) < 0) {
    ncmsg("luks", "cannot set the keyslot's PBKDF2");
    goto done;
  }
  slot = crypt_keyslot_add_by_passphrase(cd, CRYPT_ANY_SLOT, (const char *)lp,
                                         ln, (const char *)p, sizeof p);
  if (slot < 0) {
    ncmsg("luks", "cannot add a keyslot to %s (%s)", ncesc(path),
          strerror(-slot));
    goto done;
  }
  if (settok(cd, path, slot, u, rec, rn, rcv, cn, rout, kfp, force, &tok) !=
      NCOK) {
    crypt_keyslot_destroy(cd, slot);
    goto done;
  }
  printf("%s: token %d, keyslot %d%s\n", path, tok, slot,
         rcv == NULL ? "" : rout != NULL ? ", recovery wrapping in the file"
                                         : ", with a recovery key");
  ret = NCOK;
done:
  nqwipe(p, sizeof p);
  ncfree(pp, NQPWLEN, 1);
  ncfree(lp, NQPWLEN, 1);
  free(rec);
  free(rcv);
  free(kfp);
  if (cd != NULL) crypt_free(cd);
  return ret;
}

/* ---- rekey: a new volume key, the data reencrypted ---- */

/* 1 when no enrolling option is given */
static int nenrol(const ncuo *u) {
  return u->kf == NULL && u->mod == NULL && u->slot == NULL &&
         u->label == NULL && u->id == NULL && u->pinfd == NULL && !u->fido &&
         u->fdev == NULL && u->fpinfd == NULL && u->mib == NULL &&
         u->ms == NULL && u->gpus == NULL;
}

static volatile sig_atomic_t stop;

static void onsig(int s) {
  (void)s;
  stop = 1;
}

/* cryptsetup's progress: a percentage on a terminal; nonzero stops the
 * run where it is, cleanly, to be resumed */
static int prog(uint64_t size, uint64_t off, void *usr) {
  int *last = (int *)usr;
  if (size > 0 && isatty(2)) {
    int pc = (int)(off * 100 / size);
    if (pc != *last) {
      fprintf(stderr, "\rnoqtis luks: reencrypting, %d%%", pc);
      *last = pc;
    }
  }
  return stop != 0;
}

/* the noqtis tokens no active keyslot is left to: removed; how many */
static int prune(struct crypt_device *cd) {
  int n = 0, t, k, max = crypt_token_max(CRYPT_LUKS2),
            ks = crypt_keyslot_max(CRYPT_LUKS2);
  for (t = 0; t < max; t++) {
    const char *ty = NULL;
    int live = 0;
    crypt_token_info i = crypt_token_status(cd, t, &ty);
    if (i == CRYPT_TOKEN_INACTIVE || ty == NULL || strcmp(ty, NQLKTYPE) != 0)
      continue;
    for (k = 0; k < ks; k++)
      if (crypt_token_is_assigned(cd, t, k) == 0 &&
          crypt_keyslot_status(cd, k) == CRYPT_SLOT_ACTIVE)
        live = 1;
    if (!live && crypt_token_json_set(cd, t, NULL) >= 0) n++;
  }
  return n;
}

/* A new random volume key and the volume reencrypted under it (LUKS2
 * reencryption, online when name is the volume's open mapping): the
 * passphrase of --luks-pass-fd in a keyslot of the new key, and with
 * --pass-fd a new noqtis token and keyslot of it; the keyslots and
 * noqtis tokens of the old key go when it ends. An interrupted run (a
 * signal, a crash) is resumed by the same command with --luks-pass-fd
 * alone. */
static int rekey(const char *path, const char *name, const ncpw *pw,
                 const ncpw *lpw, const ncuo *u, const char *rpub,
                 const char *rout, int kfin, int force) {
  struct crypt_device *cd = NULL;
  struct crypt_pbkdf_type fl = {CRYPT_KDF_PBKDF2, "sha256", 0, 1000, 0, 0,
                                CRYPT_PBKDF_NO_BENCHMARK},
                          pb;
  struct crypt_params_reencrypt rp;
  struct crypt_params_luks2 l2;
  struct crypt_params_integrity ip;
  struct sigaction sa, oi, ot;
  crypt_reencrypt_info st;
  uint8_t p[NQLKP], nvk[512], *pp = NULL, *lp = NULL, *rec = NULL,
      *rcv = NULL;
  char ovk[512], cipher[64], mode[64], pty[32], phash[32];
  size_t pn = 0, ln = 0, rn = 0, cn = 0, on = sizeof ovk, ks = 0;
  char *kfp = NULL;
  int ret = NCUSE, os = -1, ls = -1, ps = -1, tok = -1, r, last = -1;
  memset(&rp, 0, sizeof rp);
  memset(&l2, 0, sizeof l2);
  /* stretches of 64 MiB at most (in sectors): with the checksum
   * resilience a stretch may otherwise be the whole device, and a signal
   * waits for its end */
  rp.max_hotzone_size = (64u << 20) / 512;
  if (lpw->fd == NULL) {
    ncmsg("luks", "rekey needs a passphrase the volume opens with now "
          "(--luks-pass-fd): it is kept, in a keyslot of the new key");
    return NCUSE;
  }
  if (encheck(u, rpub, rout, NULL, kfin, force, &kfp) != NCOK) return NCUSE;
  /* SIGINT and SIGTERM, from here on, stop the run at the end of a
   * stretch (or before the first), to be resumed */
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = onsig;
  sigemptyset(&sa.sa_mask);
  stop = 0;
  sigaction(SIGINT, &sa, &oi);
  sigaction(SIGTERM, &sa, &ot);
  if (dev(path, &cd) != NCOK) goto done;
  if (ncpwgetn("luks", lpw, "luks-pass", &lp, &ln) != NCOK) goto done;
  st = crypt_reencrypt_status(cd, NULL);
  if (st == CRYPT_REENCRYPT_INVALID) {
    ncmsg("luks", "%s's reencryption state is damaged: see cryptsetup "
          "repair", ncesc(path));
    goto done;
  }
  if (st != CRYPT_REENCRYPT_NONE) {
    /* resumed: the new keyslots and token are there already */
    if (pw->fd != NULL || !nenrol(u) || rpub != NULL || kfin) {
      ncmsg("luks", "a rekey of %s is under way: run it again with "
            "--luks-pass-fd alone to resume it", ncesc(path));
      goto done;
    }
    if (st == CRYPT_REENCRYPT_CRASH) {
      rp.flags = CRYPT_REENCRYPT_RECOVERY;
      r = crypt_reencrypt_init_by_passphrase(cd, name, (const char *)lp, ln,
                                             CRYPT_ANY_SLOT, CRYPT_ANY_SLOT,
                                             NULL, NULL, &rp);
      if (r < 0) {
        ncmsg("luks", "cannot recover the interrupted rekey of %s (%s)",
              ncesc(path), strerror(-r));
        ret = r == -EPERM ? NCBAD : NCUSE;
        goto done;
      }
      crypt_free(cd);
      cd = NULL;
      if (dev(path, &cd) != NCOK) goto done;
    }
    rp.flags = CRYPT_REENCRYPT_RESUME_ONLY;
    r = crypt_reencrypt_init_by_passphrase(cd, name, (const char *)lp, ln,
                                           CRYPT_ANY_SLOT, CRYPT_ANY_SLOT,
                                           NULL, NULL, &rp);
    if (r < 0) {
      ncmsg("luks", "cannot resume the rekey of %s (%s)", ncesc(path),
            r == -EPERM ? "the passphrase of --luks-pass-fd does not open it"
                        : strerror(-r));
      ret = r == -EPERM ? NCBAD : NCUSE;
      goto done;
    }
    fprintf(stderr, "noqtis luks: %s: resuming the rekey\n", path);
  } else {
    memset(&ip, 0, sizeof ip);
    if (crypt_get_integrity_info(cd, &ip) < 0 || ip.integrity != NULL) {
      ncmsg("luks", "%s has integrity protection: cryptsetup cannot "
            "reencrypt it in place", ncesc(path));
      goto done;
    }
    os = crypt_volume_key_get(cd, CRYPT_ANY_SLOT, ovk, &on, (const char *)lp,
                              ln);
    if (os < 0) {
      ncmsg("luks", "the passphrase of --luks-pass-fd does not open %s",
            ncesc(path));
      ret = NCBAD;
      goto done;
    }
    nqwipe(ovk, sizeof ovk);
    if (pw->fd != NULL) {
      if (ncpwget("luks", pw, &pp, &pn) != NCOK) goto done;
      if (nqrand(p, sizeof p) != NQOK) {
        nclib("luks", "random", NQERNG);
        goto done;
      }
      if (mkrec(cd, path, u, pp, pn, p, rpub, &rec, &rn, &rcv, &cn) != NCOK)
        goto done;
    } else if (!nenrol(u) || rpub != NULL || kfin) {
      ncmsg("luks", "enrolling options go with --pass-fd, the passphrase of "
            "the new noqtis token");
      goto done;
    }
    ks = on;
    if (crypt_keyslot_get_pbkdf(cd, os, &pb) < 0 ||
        crypt_get_cipher(cd) == NULL || crypt_get_cipher_mode(cd) == NULL ||
        nqrand(nvk, ks) != NQOK) {
      ncmsg("luks", "cannot read what %s's header holds", ncesc(path));
      goto done;
    }
    snprintf(cipher, sizeof cipher, "%s", crypt_get_cipher(cd));
    snprintf(mode, sizeof mode, "%s", crypt_get_cipher_mode(cd));
    /* the passphrase's keyslot again at the cost it had */
    snprintf(pty, sizeof pty, "%s", pb.type != NULL ? pb.type : "");
    snprintf(phash, sizeof phash, "%s", pb.hash != NULL ? pb.hash : "");
    pb.type = pty;
    pb.hash = phash[0] != '\0' ? phash : NULL;
    pb.flags |= CRYPT_PBKDF_NO_BENCHMARK;
    if (crypt_set_pbkdf_type(cd, &pb) < 0 ||
        (ls = crypt_keyslot_add_by_key(cd, CRYPT_ANY_SLOT, (const char *)nvk, ks,
                                       (const char *)lp, ln,
                                       CRYPT_VOLUME_KEY_NO_SEGMENT |
                                           CRYPT_VOLUME_KEY_DIGEST_REUSE)) < 0) {
      ncmsg("luks", "cannot add a keyslot of the new key to %s (%s)",
            ncesc(path), strerror(ls < 0 ? -ls : EINVAL));
      goto undo;
    }
    if (pw->fd != NULL) {
      if (crypt_set_pbkdf_type(cd, &fl) < 0 ||
          (ps = crypt_keyslot_add_by_key(cd, CRYPT_ANY_SLOT, (const char *)nvk, ks,
                                         (const char *)p, sizeof p,
                                         CRYPT_VOLUME_KEY_NO_SEGMENT |
                                           CRYPT_VOLUME_KEY_DIGEST_REUSE)) < 0) {
        ncmsg("luks", "cannot add the noqtis keyslot of the new key to %s",
              ncesc(path));
        goto undo;
      }
      if (settok(cd, path, ps, u, rec, rn, rcv, cn, rout, kfp, force, &tok) !=
          NCOK)
        goto undo;
    }
    l2.sector_size = (uint32_t)crypt_get_sector_size(cd);
    rp.mode = CRYPT_REENCRYPT_REENCRYPT;
    rp.direction = CRYPT_REENCRYPT_FORWARD;
    rp.resilience = "checksum";
    rp.hash = "sha256";
    rp.luks2 = &l2;
    r = crypt_reencrypt_init_by_passphrase(cd, name, (const char *)lp, ln, os,
                                           ls, cipher, mode, &rp);
    if (r < 0) {
      ncmsg("luks", "cannot start reencrypting %s (%s)%s", ncesc(path),
            strerror(-r),
            name == NULL ? ": if it is open, give its mapping's name" : "");
      goto undo;
    }
  }
  r = crypt_reencrypt_run(cd, prog, &last);
  if (last >= 0) fprintf(stderr, "\n");
  /* a signal after the last stretch: done all the same */
  if (crypt_reencrypt_status(cd, NULL) != CRYPT_REENCRYPT_NONE) {
    ncmsg("luks", "the rekey of %s %s: run noqtis luks rekey %s "
          "--luks-pass-fd <n> again to resume it (the volume opens with "
          "its passphrase meanwhile)", ncesc(path),
          stop ? "was interrupted" : "stopped", ncesc(path));
    if (r < 0 && !stop) ncmsg("luks", "cryptsetup: %s", strerror(-r));
    goto done;
  }
  if (r < 0) {
    ncmsg("luks", "reencrypting %s failed (%s)", ncesc(path), strerror(-r));
    goto done;
  }
  /* the old key's noqtis tokens, whose keyslots went with it */
  crypt_free(cd);
  cd = NULL;
  if (dev(path, &cd) != NCOK) goto done;
  if (prune(cd) > 0 && tok < 0)
    fprintf(stderr, "noqtis luks: %s: the noqtis tokens of the old key went "
            "with it: noqtis luks enroll adds one for the new key\n", path);
  printf("%s: reencrypted under a new volume key%s\n", path,
         tok >= 0 ? ", with a new noqtis token" : "");
  if (tok >= 0)
    printf("%s: token %d, keyslot %d%s\n", path, tok, ps,
           rcv == NULL ? "" : rout != NULL ? ", recovery wrapping in the file"
                                           : ", with a recovery key");
  ret = NCOK;
  goto done;
undo:
  if (tok >= 0) crypt_token_json_set(cd, tok, NULL);
  if (ps >= 0) crypt_keyslot_destroy(cd, ps);
  if (ls >= 0) crypt_keyslot_destroy(cd, ls);
done:
  nqwipe(p, sizeof p);
  nqwipe(ovk, sizeof ovk);
  nqwipe(nvk, sizeof nvk);
  ncfree(pp, NQPWLEN, 1);
  ncfree(lp, NQPWLEN, 1);
  free(rec);
  free(rcv);
  free(kfp);
  if (cd != NULL) crypt_free(cd);
  sigaction(SIGINT, &oi, NULL);
  sigaction(SIGTERM, &ot, NULL);
  return ret;
}

static int lopen(const char *path, const char *name, const ncpw *pw,
                 const ncuo *u, const char *rkey, const char *rin,
                 const char *tokn) {
  struct crypt_device *cd = NULL;
  nqlkusr x;
  nckey k = {{0, 0, NULL}, 0, NULL, 0};
  uint8_t *pp = NULL, *pin = NULL, *fpin = NULL, *kf = NULL, *re = NULL;
  size_t pn = 0, in = 0, fn = 0, kn = 0, rn = 0;
  char fp[NQPWLEN + 1];
  int ret = NCUSE, r, t = CRYPT_ANY_TOKEN;
  memset(&x, 0, sizeof x);
  fp[0] = '\0';
  x.mag = NQLKMAG;
  x.ver = 1;
  x.weak = u->weak;
  if (tokn != NULL) {
    char *e = NULL;
    long v = strtol(tokn, &e, 10);
    if (e == NULL || *e != '\0' || v < 0 || v > 31) {
      ncmsg("luks", "--token takes a token number (see noqtis luks list)");
      return NCUSE;
    }
    t = (int)v;
  }
  if (rkey != NULL) {
    if (ncskrd("luks", rkey, pw, "pass", &k) != NCOK) return NCUSE;
    if (!k.a.kem || (k.a.alg != NQKCMAX && k.a.alg != NQKCMAXH)) {
      ncmsg("luks", "%s is not a recovery key", ncesc(rkey));
      goto done;
    }
    x.rsk = k.b;
    x.rskn = k.n;
    x.ralg = k.a.alg;
    if (rin != NULL) {
      if (ncrdx(rin, 0, NQKSMAX, &re, &rn) != NQOK) {
        ncmsg("luks", "cannot read %s%s", ncesc(rin), ncwhy());
        goto done;
      }
      x.rext = re;
      x.rextn = rn;
    }
  } else {
    if (pw->fd == NULL) {
      ncmsg("luks", "the passphrase: give --pass-fd");
      return NCUSE;
    }
    if (ncpwget("luks", pw, &pp, &pn) != NCOK) goto done;
    if (u->pinfd != NULL) {
      ncpw o = {u->pinfd, NULL};
      if (ncpwgetn("luks", &o, "pin", &pin, &in) != NCOK) goto done;
      x.pin = (const char *)pin;
      x.pinn = in;
    }
    if (u->fpinfd != NULL) {
      ncpw o = {u->fpinfd, NULL};
      if (ncpwgetn("luks", &o, "fido2-pin", &fpin, &fn) != NCOK) goto done;
      memcpy(fp, fpin, fn);
      fp[fn] = '\0';
      x.fpin = fp;
    }
    x.fdev = u->fdev;
    if (u->kf != NULL) {
      if (ncrdx(u->kf, 1, NCRDSMALL, &kf, &kn) != NQOK) {
        ncmsg("luks", "cannot read the key file %s%s", ncesc(u->kf),
              ncwhy());
        goto done;
      }
      x.kf = kf;
      x.kfn = kn;
    }
  }
  if (dev(path, &cd) != NCOK) goto done;
  r = crypt_activate_by_token_pin(cd, name, NQLKTYPE, t, (const char *)pp,
                                  pn, &x, 0);
  if (r >= 0) {
    printf("%s: open as /dev/mapper/%s (keyslot %d)\n", path, name, r);
    ret = NCOK;
  } else {
    if (x.why[0] != '\0')
      ncmsg("luks", "%s", x.why);
    else if (r == -ENOENT || r == -EINVAL)
      ncmsg("luks", "%s has no noqtis token the plugin accepts (none, a "
            "damaged one, or cryptsetup did not find "
            "libcryptsetup-token-noqtis.so)", ncesc(path));
    else
      ncmsg("luks", "cannot open %s (%s)", ncesc(path), strerror(-r));
    ret = x.vrfy || r == -EPERM ? NCBAD : NCUSE;
  }
done:
  nqwipe(fp, sizeof fp);
  nqwipe(&x, sizeof x);
  ncfree(pp, NQPWLEN, 1);
  ncfree(pin, NQPWLEN, 1);
  ncfree(fpin, NQPWLEN, 1);
  if (kf != NULL) ncfree(kf, kn, 1);
  free(re);
  nckfree(&k);
  if (cd != NULL) crypt_free(cd);
  return ret;
}

static int lremove(const char *path, const char *tokn) {
  struct crypt_device *cd = NULL;
  const char *ty = NULL;
  char *e = NULL;
  long t;
  int k, ks = crypt_keyslot_max(CRYPT_LUKS2), others = 0, mine[32], nm = 0,
         ret = NCUSE;
  if (tokn == NULL) {
    ncmsg("luks", "remove: name the token with --token (noqtis luks list)");
    return NCUSE;
  }
  t = strtol(tokn, &e, 10);
  if (e == NULL || *e != '\0' || t < 0 || t > 31) {
    ncmsg("luks", "--token takes a token number (see noqtis luks list)");
    return NCUSE;
  }
  if (dev(path, &cd) != NCOK) return NCUSE;
  if (crypt_token_status(cd, (int)t, &ty) == CRYPT_TOKEN_INACTIVE ||
      ty == NULL || strcmp(ty, NQLKTYPE) != 0) {
    ncmsg("luks", "token %ld of %s is not a noqtis token", t, ncesc(path));
    goto done;
  }
  for (k = 0; k < ks && k < 32; k++) {
    crypt_keyslot_info i = crypt_keyslot_status(cd, k);
    if (i == CRYPT_SLOT_INACTIVE || i == CRYPT_SLOT_INVALID) continue;
    if (crypt_token_is_assigned(cd, (int)t, k) == 0)
      mine[nm++] = k;
    else
      others++;
  }
  /* the volume must still open some other way */
  if (others == 0) {
    ncmsg("luks", "the token's keyslot is the last of %s: refused (the "
          "volume would open no more)", ncesc(path));
    goto done;
  }
  if (crypt_token_json_set(cd, (int)t, NULL) < 0) {
    ncmsg("luks", "cannot remove token %ld", t);
    goto done;
  }
  for (k = 0; k < nm; k++) {
    if (crypt_keyslot_destroy(cd, mine[k]) < 0) {
      ncmsg("luks", "the token is gone but keyslot %d is not: remove it "
            "with cryptsetup luksKillSlot", mine[k]);
      goto done;
    }
  }
  printf("%s: token %ld and its keyslot removed\n", path, t);
  ret = NCOK;
done:
  crypt_free(cd);
  return ret;
}

int ncluks(int argc, char **argv) {
  const char *sub, *rpub = NULL, *rout = NULL, *rkey = NULL, *rin = NULL,
                   *tokn = NULL, *gb = NULL;
  int help = 0, np, force = 0, ret = NCUSE, kfin = 0;
  ncpw pw = {NULL, NULL}, lpw = {NULL, NULL};
  ncuo u;
  ncopt op[] = {
    {'\0', "pass-fd", 1, &pw.fd, NULL},
    {'\0', "luks-pass-fd", 1, &lpw.fd, NULL},
    {'\0', "recovery-pub", 1, &rpub, NULL},
    {'\0', "recovery-out", 1, &rout, NULL},
    {'\0', "recovery-key", 1, &rkey, NULL},
    {'\0', "recovery-in", 1, &rin, NULL},
    {'\0', "token", 1, &tokn, NULL},
    {'\0', "grow-header", 1, &gb, NULL},
    {'\0', "key-file-in-token", 0, NULL, &kfin},
    {'\0', "weak", 0, NULL, &u.weak},
    {'\0', "gpus", 1, &u.gpus, NULL},
    {'f', "force", 0, NULL, &force},
    NCUEN(u, "")
  };
  ncnocore();
  memset(&u, 0, sizeof u);
  if (argc < 2 || strcmp(argv[1], "-h") == 0 ||
      strcmp(argv[1], "--help") == 0) {
    ncuse(argc < 2 ? stderr : stdout, "luks");
    return argc < 2 ? NCUSE : NCOK;
  }
  sub = argv[1];
  if (ncargs("luks", argc - 1, argv + 1, op, sizeof op / sizeof op[0], &np,
             &help) != NCOK)
    return NCUSE;
  argv++;
  if (help) {
    ncuse(stdout, "luks");
    return NCOK;
  }
  /* the plugin's reasons come back through usrptr: cryptsetup's own
   * log stays quiet */
  crypt_set_log_callback(NULL, quiet, NULL);
  /* a token folder other than cryptsetup's own (a plugin not installed
   * yet, the tests) */
  {
    const char *tp = getenv("NOQTIS_CRYPTSETUP_TOKENS");
    if (tp != NULL && tp[0] != '\0' && crypt_token_set_external_path(tp) < 0) {
      ncmsg("luks", "NOQTIS_CRYPTSETUP_TOKENS: %s is not a folder cryptsetup "
            "takes", ncesc(tp));
      return NCUSE;
    }
  }
  if (strcmp(sub, "enroll") == 0) {
    if (np != 1 || rkey != NULL || rin != NULL || tokn != NULL) {
      ncuse(stderr, "luks");
      return NCUSE;
    }
    return enroll(argv[0], &pw, &lpw, &u, rpub, rout, gb, kfin, force);
  }
  if (strcmp(sub, "rekey") == 0) {
    if ((np != 1 && np != 2) || rkey != NULL || rin != NULL ||
        tokn != NULL || gb != NULL) {
      ncuse(stderr, "luks");
      return NCUSE;
    }
    return rekey(argv[0], np == 2 ? argv[1] : NULL, &pw, &lpw, &u, rpub,
                 rout, kfin, force);
  }
  /* enrolling options belong to enroll */
  if (u.mod != NULL || u.slot != NULL || u.label != NULL || u.id != NULL ||
      u.fido || u.mib != NULL || u.ms != NULL || rpub != NULL ||
      rout != NULL || lpw.fd != NULL || u.gpus != NULL || force ||
      gb != NULL || kfin) {
    ncuse(stderr, "luks");
    return NCUSE;
  }
  if (strcmp(sub, "open") == 0) {
    if (np != 2 || (rkey != NULL && (u.kf != NULL || u.pinfd != NULL ||
                                     u.fdev != NULL || u.fpinfd != NULL)) ||
        (rin != NULL && rkey == NULL)) {
      ncuse(stderr, "luks");
      return NCUSE;
    }
    return lopen(argv[0], argv[1], &pw, &u, rkey, rin, tokn);
  }
  if (np != 1 || rkey != NULL || rin != NULL || pw.fd != NULL ||
      u.kf != NULL || u.pinfd != NULL || u.fdev != NULL || u.fpinfd != NULL ||
      u.weak) {
    ncuse(stderr, "luks");
    return NCUSE;
  }
  if (strcmp(sub, "list") == 0) {
    struct crypt_device *cd = NULL;
    int nt = 0;
    if (tokn != NULL) {
      ncuse(stderr, "luks");
      return NCUSE;
    }
    if (dev(argv[0], &cd) != NCOK) return NCUSE;
    ret = list(cd, 1, &nt);
    if (nt == 0) printf("%s: no noqtis token\n", argv[0]);
    crypt_free(cd);
    return ret;
  }
  if (strcmp(sub, "remove") == 0) return lremove(argv[0], tokn);
  ncmsg("luks", "unknown subcommand %s (enroll, rekey, open, list, remove)",
        ncesc(sub));
  return NCUSE;
}
#endif
