/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/*
 * libcryptsetup-token-noqtis.so: the token plugin of cryptsetup for the
 * LUKS2 token of type "noqtis" (nqlk.h, noqtis-luks(1)). cryptsetup
 * loads it from its token folder and calls the six functions of
 * CRYPTSETUP_TOKEN_1.0 (luks/tok.map); the plugin gives back the
 * keyslot's passphrase P from the unlock record in the token, opened
 * with the passphrase cryptsetup asks for ("Enter token PIN") and the
 * factors enrolled. From `noqtis luks open` it also takes, through
 * usrptr, a token PIN, a key file, a FIDO2 PIN, or a recovery key.
 *
 * cryptsetup alone (cryptsetup open, systemd-cryptsetup): its one
 * prompt gives the passphrase and, for each factor noqtis-pins names,
 * a space and that factor's PIN after it; a key file is read from the
 * path noqtis-key-file names. A factor that is still missing answers
 * -EAGAIN (what it needs is not here) and `noqtis luks open` opens it.
 */
#define _XOPEN_SOURCE 700 /* O_NOFOLLOW, O_CLOEXEC */
#include <errno.h>
#include <fcntl.h>
#include <libcryptsetup.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noqtis.h"
#include "core/int.h"
#include "nqlk.h"

#define EXPORT __attribute__((visibility("default")))

EXPORT int cryptsetup_token_open(struct crypt_device *cd, int token,
                                 char **buffer, size_t *buffer_len,
                                 void *usrptr);
EXPORT int cryptsetup_token_open_pin(struct crypt_device *cd, int token,
                                     const char *pin, size_t pin_size,
                                     char **buffer, size_t *buffer_len,
                                     void *usrptr);
EXPORT void cryptsetup_token_buffer_free(void *buffer, size_t buffer_len);
EXPORT int cryptsetup_token_validate(struct crypt_device *cd,
                                     const char *json);
EXPORT void cryptsetup_token_dump(struct crypt_device *cd, const char *json);
EXPORT const char *cryptsetup_token_version(void);

int nqlkkf(const char *path, uint8_t **b, size_t *n) {
  struct stat st;
  uint8_t *p;
  size_t got = 0;
  int fd;
  *b = NULL;
  *n = 0;
  if (path == NULL || path[0] != '/') return NQEARG;
  fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return NQEIO;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 32 ||
      st.st_size > (1 << 20) ||
      (geteuid() == 0 && (st.st_uid != 0 || (st.st_mode & 022) != 0))) {
    close(fd);
    return NQEARG;
  }
  if ((p = (uint8_t *)nqmal((size_t)st.st_size)) == NULL) {
    close(fd);
    return NQEMEM;
  }
  while (got < (size_t)st.st_size) {
    ssize_t r = read(fd, p + got, (size_t)st.st_size - got);
    if (r <= 0) break;
    got += (size_t)r;
  }
  close(fd);
  if (got != (size_t)st.st_size) {
    nqfree(p, (size_t)st.st_size);
    return NQEIO;
  }
  *b = p;
  *n = got;
  return NQOK;
}

static void say(struct crypt_device *cd, nqlkusr *u, const char *s) {
  if (u != NULL) snprintf(u->why, sizeof u->why, "%s", s);
  crypt_log(cd, CRYPT_LOG_ERROR, "noqtis: ");
  crypt_log(cd, CRYPT_LOG_ERROR, s);
  crypt_log(cd, CRYPT_LOG_ERROR, "\n");
}

/* the usrptr of `noqtis luks open`, or NULL (cryptsetup's own) */
static nqlkusr *usr(void *p) {
  nqlkusr *u = (nqlkusr *)p;
  return u != NULL && u->mag == NQLKMAG && u->ver == 1 ? u : NULL;
}

/* P to a new buffer cryptsetup frees with buffer_free */
/* say, for a refusal the caller should count as a wrong secret or a
 * changed record (exit 1 of noqtis luks open) */
static void sayv(struct crypt_device *cd, nqlkusr *u, const char *s) {
  if (u != NULL) u->vrfy = 1;
  say(cd, u, s);
}

static int give(const uint8_t *p, char **buffer, size_t *buffer_len) {
  char *b = (char *)malloc(NQLKP);
  if (b == NULL) return -ENOMEM;
  memcpy(b, p, NQLKP);
  *buffer = b;
  *buffer_len = NQLKP;
  return 0;
}

static int recover(struct crypt_device *cd, nqlkusr *u, const nqlktok *t,
                   char **buffer, size_t *buffer_len) {
  uint8_t p[NQLKP], ctx[sizeof NQLKCTX - 1 + 64];
  const uint8_t *w = u->rext != NULL ? u->rext : t->rcv;
  size_t wn = u->rext != NULL ? u->rextn : t->rcvn, pn = 0, cn;
  const char *id = crypt_get_uuid(cd);
  int rc;
  if (w == NULL || wn < 6) {
    say(cd, u, "the token holds no recovery wrapping: give the file "
               "enroll wrote with --recovery-in");
    return -ENOENT;
  }
  if (id == NULL || strlen(id) > 64) return -EINVAL;
  /* a wrapping file: the one enrolled, when the token names its hash */
  if (u->rext != NULL && t->hrsha) {
    uint8_t h[32];
    int same = nqhash(NQS3256, u->rext, u->rextn, h, 32) == NQOK &&
               nqcteq(h, t->rsha, 32);
    if (!same) {
      sayv(cd, u, "the recovery file is not the one enrolled with this "
                  "volume");
      return -EPERM;
    }
  }
  if ((u->ralg != NQKCMAX && u->ralg != NQKCMAXH) || w[5] != u->ralg) {
    sayv(cd, u, "the recovery key is of another kind than the wrapping");
    return -EPERM;
  }
  cn = sizeof NQLKCTX - 1 + strlen(id);
  memcpy(ctx, NQLKCTX, sizeof NQLKCTX - 1);
  memcpy(ctx + sizeof NQLKCTX - 1, id, strlen(id));
  rc = nqkopen((nqkalg)u->ralg, u->rsk, u->rskn, ctx, cn, w, wn, p, sizeof p,
               &pn);
  if (rc != NQOK || pn != NQLKP) {
    nqwipe(p, sizeof p);
    sayv(cd, u, "the recovery key does not open the wrapping (another key, "
               "or a changed token)");
    return -EPERM;
  }
  rc = give(p, buffer, buffer_len);
  nqwipe(p, sizeof p);
  return rc;
}

static int opentok(struct crypt_device *cd, int token, const char *pin,
                   size_t pin_size, char **buffer, size_t *buffer_len,
                   void *usrptr) {
  nqlkusr *u = usr(usrptr);
  const char *json = NULL;
  nqlktok t;
  nqukinf in;
  nqukf *f = NULL;
  uint8_t p[NQLKP], *kfb = NULL;
  char pins[2][256];
  size_t i, kl = 0, kfn = 0;
  int rc, ret, k;
  *buffer = NULL;
  *buffer_len = 0;
  if (crypt_token_json_get(cd, token, &json) < 0 || json == NULL)
    return -EINVAL;
  if (nqlkparse(json, strlen(json), &t) != NQOK) {
    sayv(cd, u, "the token is damaged or not of this version: refused");
    return -EINVAL;
  }
  if (u != NULL && u->rsk != NULL) {
    ret = recover(cd, u, &t, buffer, buffer_len);
    nqlkfree(&t);
    return ret;
  }
  if (pin == NULL || pin_size == 0) {
    nqlkfree(&t);
    return -ENOANO;
  }
  /* cryptsetup's own prompt: the PINs noqtis-pins names follow the
   * passphrase, each after a space; the last word is the last PIN */
  memset(pins, 0, sizeof pins);
  if (u == NULL) {
    for (k = t.npins - 1; k >= 0; k--) {
      size_t e = pin_size, b;
      while (e > 0 && pin[e - 1] != ' ') e--;
      b = pin_size - e;
      if (e < 2 || b < 1 || b >= sizeof pins[k]) {
        say(cd, u, "the token wants the passphrase, then each PIN after a "
                   "space");
        memset(pins, 0, sizeof pins);
        nqlkfree(&t);
        return -ENOANO;
      }
      memcpy(pins[k], pin + e, b);
      pin_size = e - 1;
    }
  }
  (void)nqukinfo(t.rec, t.recn, &in);
  if (in.m < NQUKMPOL && (u == NULL || !u->weak)) {
    sayv(cd, u, "the unlock record has less than 1 GiB of Argon2id memory: "
               "refused (noqtis luks open --weak)");
    nqlkfree(&t);
    return -EPERM;
  }
  f = (nqukf *)calloc(NQUKFMAX, sizeof *f);
  if (f == NULL) {
    nqlkfree(&t);
    return -ENOMEM;
  }
  ret = 0;
  for (i = 0; i < in.nf && ret == 0; i++) {
    (void)nqukfac(t.rec, t.recn, i, &f[i]);
    if (f[i].kind == NQUKKEY) {
      if (u != NULL && u->kf != NULL) {
        if (nqukkey(u->kf, u->kfn, &f[i]) != NQOK) ret = -EINVAL;
      } else if (t.kf[0] != '\0') {
        rc = nqlkkf(t.kf, &kfb, &kfn);
        if (rc == NQEARG) {
          sayv(cd, u, "the key file the token names is refused: not a plain "
                      "file of 32 bytes or more, or (as root) not root's "
                      "alone");
          ret = -EPERM;
        } else if (rc != NQOK) {
          say(cd, u, "the key file the token names is not there");
          ret = -EAGAIN;
        } else if (nqukkey(kfb, kfn, &f[i]) != NQOK) {
          ret = -EINVAL;
        }
        if (kfb != NULL) nqfree(kfb, kfn);
        kfb = NULL;
      } else {
        say(cd, u, "the token needs its key file: use noqtis luks open "
                   "--key-file");
        ret = -EAGAIN;
      }
    } else if (f[i].kind == NQUKP11) {
      const char *pp = u != NULL ? u->pin : NULL;
      size_t ppn = u != NULL ? u->pinn : 0;
      for (k = 0; u == NULL && k < t.npins; k++) {
        if (t.pins[k] == NQUKP11) {
          pp = pins[k];
          ppn = strlen(pins[k]);
        }
      }
      rc = nqukp11at(pp, ppn, &f[i]);
      if (rc == NQEVRFY) {
        sayv(cd, u, "the PKCS #11 token's PIN is wrong, or missing (noqtis "
                   "luks open --pin-fd)");
        ret = -ENOANO;
      } else if (rc == NQELIM) {
        say(cd, u, "the PKCS #11 module the token names is not loaded: not "
                   "an absolute path, or not root's alone");
        ret = -EPERM;
      } else if (rc != NQOK) {
        say(cd, u, "the PKCS #11 token key it was enrolled with is not here");
        ret = -EAGAIN;
      }
    } else {
      const char *fp = u != NULL ? u->fpin : NULL;
      for (k = 0; u == NULL && k < t.npins; k++) {
        if (t.pins[k] == NQUKFIDO) fp = pins[k];
      }
      rc = nqukfido(u != NULL ? u->fdev : NULL, fp, &f[i]);
      if (rc == NQEVRFY) {
        int left = -1;
        char m[96];
        if (nqukfidopin(u != NULL ? u->fdev : NULL, &left) == NQOK &&
            left == 0)
          snprintf(m, sizeof m, "the FIDO2 authenticator's PIN is blocked");
        else if (left > 0)
          snprintf(m, sizeof m, "wrong FIDO2 PIN (%d %s left)", left,
                   left == 1 ? "try" : "tries");
        else
          snprintf(m, sizeof m, "wrong FIDO2 PIN");
        sayv(cd, u, m);
        ret = -ENOANO;
      } else if (rc == NQELIM) {
        sayv(cd, u, "the FIDO2 authenticator takes no PIN now (too many "
                    "wrong in a row): unplug it and plug it in again");
        ret = -EPERM;
      } else if (rc == NQEARG) {
        say(cd, u, "the FIDO2 authenticator needs its PIN (after the "
                   "passphrase and a space, or noqtis luks open "
                   "--fido2-pin-fd)");
        ret = -ENOANO;
      } else if (rc != NQOK) {
        say(cd, u, "the FIDO2 authenticator is not here, or refused");
        ret = -EAGAIN;
      }
    }
  }
  if (ret == 0) {
    rc = nqukopen((const uint8_t *)pin, pin_size, f, in.nf,
                  u != NULL && u->weak ? NQUKMMIN : NQUKMPOL, t.rec, t.recn,
                  p, sizeof p, &kl);
    if (rc == NQEVRFY) {
      sayv(cd, u, "wrong passphrase or factor");
      ret = -ENOANO;
    } else if (rc == NQEMEM) {
      ret = -ENOMEM;
    } else if (rc != NQOK || kl != NQLKP) {
      sayv(cd, u, "the unlock record is damaged: refused");
      ret = -EINVAL;
    } else {
      ret = give(p, buffer, buffer_len);
    }
  }
  nqwipe(p, sizeof p);
  nqwipe(pins, sizeof pins);
  nqwipe(f, NQUKFMAX * sizeof *f);
  free(f);
  nqlkfree(&t);
  return ret;
}

int cryptsetup_token_open(struct crypt_device *cd, int token, char **buffer,
                          size_t *buffer_len, void *usrptr) {
  return opentok(cd, token, NULL, 0, buffer, buffer_len, usrptr);
}

int cryptsetup_token_open_pin(struct crypt_device *cd, int token,
                              const char *pin, size_t pin_size, char **buffer,
                              size_t *buffer_len, void *usrptr) {
  return opentok(cd, token, pin, pin_size, buffer, buffer_len, usrptr);
}

void cryptsetup_token_buffer_free(void *buffer, size_t buffer_len) {
  if (buffer == NULL) return;
  nqwipe(buffer, buffer_len);
  free(buffer);
}

int cryptsetup_token_validate(struct crypt_device *cd, const char *json) {
  nqlktok t;
  (void)cd;
  if (json == NULL || nqlkparse(json, strlen(json), &t) != NQOK)
    return -EINVAL;
  nqlkfree(&t);
  return 0;
}

void cryptsetup_token_dump(struct crypt_device *cd, const char *json) {
  nqlktok t;
  nqukinf in;
  char s[256];
  size_t i, at;
  if (json == NULL || nqlkparse(json, strlen(json), &t) != NQOK) {
    crypt_log(cd, CRYPT_LOG_NORMAL, "\tnoqtis:     damaged\n");
    return;
  }
  (void)nqukinfo(t.rec, t.recn, &in);
  at = (size_t)snprintf(s, sizeof s, "\tnoqtis:     passphrase");
  for (i = 0; i < in.nf && at < sizeof s; i++)
    at += (size_t)snprintf(s + at, sizeof s - at, " + %s",
                           in.kind[i] == NQUKKEY   ? "key file"
                           : in.kind[i] == NQUKP11 ? "PKCS#11"
                                                   : "FIDO2");
  if (at < sizeof s)
    snprintf(s + at, sizeof s - at, "\n\tArgon2id:   %lu MiB, %lu passes, "
             "%lu lanes\n\trecovery:   %s\n",
             (unsigned long)(in.m / 1024), (unsigned long)in.t,
             (unsigned long)in.p,
             t.rcv != NULL ? "in the token" : t.hrsha ? "in a file" : "none here");
  crypt_log(cd, CRYPT_LOG_NORMAL, s);
  nqlkfree(&t);
}

const char *cryptsetup_token_version(void) { return "1.0"; }
