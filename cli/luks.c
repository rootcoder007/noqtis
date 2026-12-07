/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis luks: unlocking a LUKS2 volume through a token of type noqtis
 * (noqtis-luks(1), luks/nqlk.h). enroll adds a keyslot of a random
 * 64-byte passphrase P (PBKDF2 at its floor: P is a key, not a
 * passphrase) and a token holding P's unlock record and, with
 * --recovery-pub, P sealed to a recovery key; open has cryptsetup run
 * the token plugin with the secrets of the options; list and remove.
 * Built only where libcryptsetup's header was found (NQLUKS); elsewhere
 * the command says so. */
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
#include <stdlib.h>
#include <string.h>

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

static int enroll(const char *path, const ncpw *pw, const ncpw *lpw,
                  const ncuo *u, const char *rpub, const char *rout,
                  int force) {
  struct crypt_device *cd = NULL;
  struct crypt_pbkdf_type pb = {CRYPT_KDF_PBKDF2, "sha256", 0, 1000, 0, 0,
                                CRYPT_PBKDF_NO_BENCHMARK};
  uint8_t p[NQLKP], *pp = NULL, *lp = NULL, *rec = NULL, *rcv = NULL;
  size_t pn = 0, ln = 0, rn = 0, cn = 0;
  char *e1 = NULL, *e2 = NULL, *json = NULL;
  int ret = NCUSE, slot = -1, tok;
  if (pw->fd == NULL || lpw->fd == NULL) {
    ncmsg("luks", "enroll needs the new passphrase (--pass-fd) and one the "
          "volume opens with now (--luks-pass-fd)");
    return NCUSE;
  }
  if (rout != NULL && rpub == NULL) {
    ncmsg("luks", "--recovery-out goes with --recovery-pub");
    return NCUSE;
  }
  if (rout != NULL && !force && ncexist(rout))
    return ncwfail("luks", rout, force);
  if (dev(path, &cd) != NCOK) return NCUSE;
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
  if (ncukmk("luks", u, pp, pn, p, sizeof p, &rec, &rn) != NCOK) goto done;
  if (rpub != NULL) {
    const char *id = crypt_get_uuid(cd);
    uint8_t ctx[sizeof NQLKCTX - 1 + 64];
    size_t il = id != NULL ? strlen(id) : 0;
    if (il == 0 || il > 64) {
      ncmsg("luks", "%s has no UUID", ncesc(path));
      goto done;
    }
    memcpy(ctx, NQLKCTX, sizeof NQLKCTX - 1);
    memcpy(ctx + sizeof NQLKCTX - 1, id, il);
    if (ncrcvwrap("luks", rpub, ctx, sizeof NQLKCTX - 1 + il, p, sizeof p,
                  &rcv, &cn) != NCOK)
      goto done;
  }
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
  e1 = b64(rec, rn);
  e2 = rcv != NULL && rout == NULL ? b64(rcv, cn) : NULL;
  json = (char *)malloc((e1 != NULL ? strlen(e1) : 0) +
                        (e2 != NULL ? strlen(e2) : 0) + 256);
  if (e1 == NULL || json == NULL || (rcv != NULL && rout == NULL && e2 == NULL)) {
    nclib("luks", "memory", NQEMEM);
    goto undo;
  }
  sprintf(json, "{\"type\":\"" NQLKTYPE "\",\"keyslots\":[\"%d\"],"
                "\"noqtis-version\":1,\"noqtis-unlock\":\"%s\"%s%s%s}",
          slot, e1, e2 != NULL ? ",\"noqtis-recovery\":\"" : "",
          e2 != NULL ? e2 : "", e2 != NULL ? "\"" : "");
  tok = crypt_token_json_set(cd, CRYPT_ANY_TOKEN, json);
  if (tok < 0) {
    if (e2 != NULL)
      ncmsg("luks", "the token does not fit in %s's LUKS2 header with the "
            "recovery wrapping (some 31 KiB of it): give --recovery-out "
            "<file> to keep that apart, or format with "
            "--luks2-metadata-size 128k", ncesc(path));
    else
      ncmsg("luks", "cannot write the token to %s (%s)", ncesc(path),
            strerror(-tok));
    goto undo;
  }
  if (rout != NULL && ncwr(rout, rcv, cn, force, 0) != NQOK) {
    ncwfail("luks", rout, force);
    crypt_token_json_set(cd, tok, NULL);
    goto undo;
  }
  printf("%s: token %d, keyslot %d%s\n", path, tok, slot,
         rcv == NULL ? "" : rout != NULL ? ", recovery wrapping in the file"
                                         : ", with a recovery key");
  ret = NCOK;
  goto done;
undo:
  crypt_keyslot_destroy(cd, slot);
done:
  nqwipe(p, sizeof p);
  ncfree(pp, NQPWLEN, 1);
  ncfree(lp, NQPWLEN, 1);
  free(rec);
  free(rcv);
  free(e1);
  free(e2);
  free(json);
  crypt_free(cd);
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
                   *tokn = NULL;
  int help = 0, np, force = 0, ret = NCUSE;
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
    {'\0', "weak", 0, NULL, &u.weak},
    {'\0', "gpus", 1, &u.gpus, NULL},
    {'f', "force", 0, NULL, &force},
    NCUEN(u, "")
  };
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
    return enroll(argv[0], &pw, &lpw, &u, rpub, rout, force);
  }
  /* enrolling options belong to enroll */
  if (u.mod != NULL || u.slot != NULL || u.label != NULL || u.id != NULL ||
      u.fido || u.mib != NULL || u.ms != NULL || rpub != NULL ||
      rout != NULL || lpw.fd != NULL || u.gpus != NULL || force) {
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
  ncmsg("luks", "unknown subcommand %s (enroll, open, list, remove)",
        ncesc(sub));
  return NCUSE;
}
#endif
