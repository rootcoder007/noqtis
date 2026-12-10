/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/*
 * noqtis: algorithm names and key files.
 *
 * A key file is text: one header line
 *   noqtis-key-1 <algorithm> <pub|sec>
 * then the key bytes, in the standard's encoding, as base64 (RFC 4648,
 * padded) in lines of 64 characters. See docs/guides/keys.md. A secret key
 * under a passphrase has the same first line; its body is the
 * noqtis-pwkey-1 bytes of nqpwenc (NQPWOVH bytes longer than the key,
 * starting "NQPW"), with that line, as nckwrp writes it, for their
 * associated data.
 */
#include "cli.h"

#ifndef _WIN32
#include <sys/resource.h>
#endif
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <stdlib.h>
#include <string.h>

#define NCMAGIC "noqtis-key-1"
/* a signature secret key in the version 2 container (nqsxmk), with its
 * integrity value: docs/spec/keyfile.md */
#define NCMAGIC2 "noqtis-key-2"

static int lower(int c) {
  return c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
}

static int same(const char *a, const char *b) {
  for (; *a != '\0' && *b != '\0'; a++, b++) {
    if (lower((unsigned char)*a) != lower((unsigned char)*b))
      return 0;
  }
  return *a == *b;
}

int ncfind(const char *name, ncalg *a) {
  int i;
  for (i = 1; i <= 64; i++) {
    const char *n = nqsname((nqsalg)i);
    if (n == NULL)
      break;
    if (same(n, name)) {
      a->kem = 0;
      a->alg = i;
      a->name = n;
      return NQOK;
    }
  }
  for (i = 1; i <= 64; i++) {
    const char *n = nqkname((nqkalg)i);
    if (n == NULL)
      break;
    if (same(n, name)) {
      a->kem = 1;
      a->alg = i;
      a->name = n;
      return NQOK;
    }
  }
  return NQENOSUP;
}

int ncksz(const ncalg *a, size_t *pk, size_t *sk) {
  int rc;
  if (a->kem) {
    nqksz z = {0, 0, 0, 0};
    rc = nqksize((nqkalg)a->alg, &z);
    *pk = z.pk;
    *sk = z.sk;
  } else {
    nqssz z = {0, 0, 0};
    rc = nqssize((nqsalg)a->alg, &z);
    *pk = z.pk;
    *sk = z.sk;
  }
  return rc;
}

int ncprof(const char *cmd, const char *opt, int *p) {
  const char *v = opt != NULL ? opt : getenv("NOQTIS_PROFILE");
  *p = 0;
  if (v == NULL || (opt == NULL && v[0] == '\0')) return NCOK;
  if (strcmp(v, "standard") == 0) {
    *p = NCPSTD;
  } else if (strcmp(v, "max") == 0) {
    *p = NCPMAX;
  } else {
    ncmsg(cmd, "%s%s is not a profile: max or standard",
          opt != NULL ? "--profile " : "NOQTIS_PROFILE=", v);
    return NCUSE;
  }
  return NCOK;
}

int ncprofk(const char *cmd, const char *path, int p, const ncalg *a) {
  int ok;
  if (p == 0) return NCOK;
  if (a->kem)
    ok = p == NCPSTD ? a->alg == (int)NQKCSTD
                     : a->alg == (int)NQKCMAX || a->alg == (int)NQKCMAXH;
  else
    ok = a->alg == (int)(p == NCPSTD ? NQPSTD : NQPMAX);
  if (ok) return NCOK;
  ncmsg(cmd, "%s names a %s key; the %s profile takes only %s%s keys here "
        "(see noqtis-profiles(7))", path, a->name,
        p == NCPSTD ? "standard" : "max",
        a->kem ? nqkname(p == NCPSTD ? NQKCSTD : NQKCMAX)
               : nqsname(p == NCPSTD ? NQPSTD : NQPMAX),
        a->kem && p == NCPMAX ? " (with or without +HQC-256)" : "");
  return NCUSE;
}

void nckfree(nckey *k) {
  ncfree(k->b, k->n, k->sec);
  k->b = NULL;
  k->n = 0;
}

/* the secret-key length an HQC set had in specification 5.0 (ek ||
 * seed_dk || sigma || seed_kem), which noqtis no longer reads; 0 for
 * other algorithms. A 5.0 public key has the 5.1 length and cannot be
 * told apart. */
static size_t hq50(const ncalg *a) {
  if (!a->kem) return 0;
  switch ((nqkalg)a->alg) {
  case NQHQC128: return 2321;
  case NQHQC192: return 4602;
  case NQHQC256: return 7333;
  default: return 0;
  }
}

/* the first line of a secret key file of a, version v, the
 * passphrase's ad */
static size_t adof(const ncalg *a, int v, char *ad, size_t cap) {
  int n = snprintf(ad, cap, "%s %s sec", v == 2 ? NCMAGIC2 : NCMAGIC,
                   a->name);
  return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

/* the length of a's version 2 container, 0 for a KEM */
static size_t xsz(const ncalg *a) {
  size_t n = 0;
  if (a->kem || nqsxsz((nqsalg)a->alg, &n) != NQOK) return 0;
  return n;
}

/* the version of a secret key of n bytes of a: 2 for a container */
static int verof(const ncalg *a, size_t n) {
  return xsz(a) != 0 && n == xsz(a) ? 2 : 1;
}

int ncstore(const char *opt, char *out, size_t cap) {
  const char *a = opt, *b = "";
  int n;
  if (a == NULL || a[0] == '\0') a = getenv("NOQTIS_KEYS");
  if (a == NULL || a[0] == '\0') {
    b = "/noqtis/keys";
#ifdef _WIN32
    a = getenv("APPDATA");
#else
    a = getenv("XDG_CONFIG_HOME");
    if (a == NULL || a[0] != '/') {
      a = getenv("HOME");
      b = "/.config/noqtis/keys";
    }
#endif
  }
  if (a == NULL || a[0] == '\0') return NCUSE;
  n = snprintf(out, cap, "%s%s", a, b);
  return n > 0 && (size_t)n < cap ? NCOK : NCUSE;
}

/* the public key of the store that answers q (the path was @q) */
static int atkey(const char *cmd, const char *q, nckey *k) {
  char dir[1024];
  nqkse e[2];
  size_t n = 0;
  const char *an;
  int rc;
  if (q[0] == '\0' || ncstore(NULL, dir, sizeof dir) != NCOK) {
    ncmsg(cmd, "@%s names a key of the key store: give a name after the "
          "@, and set NOQTIS_KEYS or HOME", q);
    return NCUSE;
  }
  rc = nqkslist(dir, q, e, 2, &n);
  if ((rc != NQOK && rc != NQEBUF) || n != 1) {
    if (rc != NQOK && rc != NQEBUF)
      ncmsg(cmd, "@%s: cannot read the key store %s (%s)", q, dir,
            nqerr(rc));
    else
      ncmsg(cmd, "@%s: %lu keys of the key store answer; `noqtis keys "
            "list` shows them", q, (unsigned long)n);
    return NCUSE;
  }
  if (e[0].valid != NQKVFULL) {
    ncmsg(cmd, "@%s: the key store does not know that this key belongs to "
          "its name: certify it (`noqtis keys certify`), or give the key "
          "file itself", q);
    return NCUSE;
  }
  an = e[0].kem ? nqkname((nqkalg)e[0].alg) : nqsname((nqsalg)e[0].alg);
  if (an == NULL || ncfind(an, &k->a) != NQOK) return nclib(cmd, q, NQENOSUP);
  k->b = (uint8_t *)malloc(e[0].pklen);
  if (k->b == NULL) return nclib(cmd, q, NQEMEM);
  rc = nqksget(dir, e[0].fp, NULL, NULL, k->b, e[0].pklen, &k->n);
  if (rc != NQOK) {
    free(k->b);
    k->b = NULL;
    k->n = 0;
    return nclib(cmd, q, rc);
  }
  return NCOK;
}

/* a version 2 key read: its integrity value must hold */
static int xok(const char *cmd, const char *path, nckey *k) {
  int rc = nqsxchk((nqsalg)k->a.alg, k->b, k->n);
  if (rc == NQOK) return NCOK;
  ncmsg(cmd, "%s: the secret key is damaged: its integrity value does not "
        "match (restore the file from a copy)", path);
  ncfree(k->b, k->n, 1);
  k->b = NULL;
  k->n = 0;
  return NCUSE;
}

/* a version 1 signature secret key read: it works, without the integrity
 * check, and the user is told how to add one */
static int old1(const char *cmd, const char *path, nckey *k) {
  if (!k->a.kem)
    ncmsg(cmd, "note: %s is a version 1 key file, with no integrity value "
          "for the checks before a signature is released; `noqtis passwd "
          "-k %s` writes it again as version 2", path, path);
  return NCOK;
}

/* a key file of the kind sec; a secret one under a passphrase opened
 * with pw (pwn bytes; NULL when none was given), and when none was, the
 * options of that name (opt: "pass", "new-pass") are what it asks for;
 * *kdf (when not NULL) gets the KDF byte of a protected one, else 0 */
static int nckrdp(const char *cmd, const char *path, int sec,
                  const uint8_t *pw, size_t pwn, const char *opt,
                  nckey *k, int *kdf) {
  uint8_t *t, *d;
  size_t tn, hl, pk, sk, want, i, dn, old;
  char hdr[96], ad[96], *alg, *kind;
  int rc, v;
  if (kdf != NULL) *kdf = 0;
  k->b = NULL;
  k->n = 0;
  k->sec = sec;
  if (!sec && path[0] == '@') return atkey(cmd, path + 1, k);
  rc = ncrdx(path, 1, NCRDSMALL, &t, &tn);
  if (rc != NQOK) {
    ncmsg(cmd, "cannot read key file %s%s (give a key file `noqtis keygen` "
          "wrote)", path, ncwhy());
    return NCUSE;
  }
  for (hl = 0; hl < tn && t[hl] != '\n'; hl++)
    ;
  if (hl == tn || hl >= sizeof hdr)
    goto bad;
  memcpy(hdr, t, hl);
  hdr[hl] = '\0';
  if (hl > 0 && hdr[hl - 1] == '\r')
    hdr[hl - 1] = '\0';
  alg = strchr(hdr, ' ');
  if (alg == NULL)
    goto bad;
  *alg++ = '\0';
  kind = strchr(alg, ' ');
  if (kind == NULL)
    goto bad;
  *kind++ = '\0';
  if (strchr(kind, ' ') != NULL)
    goto bad;
  if (strcmp(hdr, NCMAGIC) == 0)
    v = 1;
  else if (strcmp(hdr, NCMAGIC2) == 0 && strcmp(kind, "sec") == 0)
    v = 2;
  else
    goto bad;
  if (strcmp(kind, "sec") == 0) {
    if (!sec) {
      ncmsg(cmd, "%s is a secret key; give the public key (.pub)", path);
      ncfree(t, tn, 1);
      return NCUSE;
    }
  } else if (strcmp(kind, "pub") == 0) {
    if (sec) {
      ncmsg(cmd, "%s is a public key; give the secret key", path);
      ncfree(t, tn, 1);
      return NCUSE;
    }
  } else {
    goto bad;
  }
  if (ncfind(alg, &k->a) != NQOK) {
    ncmsg(cmd, "%s: unknown algorithm %s (this noqtis knows the names "
          "`noqtis algs` lists)", path, alg);
    ncfree(t, tn, 1);
    return NCUSE;
  }
  if (ncksz(&k->a, &pk, &sk) != NQOK)
    goto bad;
  if (v == 2 && xsz(&k->a) == 0) {
    ncmsg(cmd, "%s: a %s key has no version 2 container (only signature "
          "keys do)", path, k->a.name);
    ncfree(t, tn, 1);
    return NCUSE;
  }
  want = sec ? (v == 2 ? xsz(&k->a) : sk) : pk;
  old = sec ? hq50(&k->a) : 0;
  /* room for a key under a passphrase too, and for a 5.0 HQC key */
  dn = (old > want ? old : want) + (sec ? NQPWOVH : 0);
  d = (uint8_t *)malloc(dn);
  if (d == NULL) {
    ncfree(t, tn, 1);
    return nclib(cmd, path, NQEMEM);
  }
  rc = ncb64d((const char *)t + hl + 1, tn - hl - 1, d, dn, &i);
  ncfree(t, tn, 1);
  if (rc == NQOK && old != 0 &&
      (i == old || (i == old + NQPWOVH && memcmp(d, "NQPW", 4) == 0))) {
    ncfree(d, dn, 1);
    ncmsg(cmd, "%s: this %s key was made for HQC specification 5.0, "
          "which noqtis no longer reads (5.1 keys and ciphertexts differ); "
          "make a new key pair with `noqtis keygen -a %s`", path,
          k->a.name, k->a.name);
    return NCUSE;
  }
  if (rc == NQOK && sec && i == want + NQPWOVH &&
      memcmp(d, "NQPW", 4) == 0) {
    size_t an = adof(&k->a, v, ad, sizeof ad), got = 0;
    int kb = d[5];
    if (pw == NULL) {
      ncfree(d, dn, 1);
      ncmsg(cmd, "%s is protected by a passphrase: give it with --%s-fd "
            "<n> or --%s-env <name>", path, opt, opt);
      return NCUSE;
    }
    if (kdf != NULL) *kdf = kb;
    k->b = (uint8_t *)malloc(want);
    rc = k->b == NULL ? NQEMEM
                      : nqpwdec(pw, pwn, (const uint8_t *)ad, an, d, i,
                                k->b, want, &got);
    ncfree(d, dn, 1);
    if (rc != NQOK || got != want) {
      ncfree(k->b, want, 1);
      k->b = NULL;
      if (rc == NQEVRFY)
        ncmsg(cmd, "%s: wrong passphrase, or the key file was changed",
              path);
      else if (rc == NQELIM && kb == NQPWPB)
        ncmsg(cmd, "%s: its PBKDF2 iteration count is outside what noqtis "
              "allows (%u to %u, with m and p 0); it was not written by "
              "noqtis keygen", path, NQPWIMIN, NQPWIMAX);
      else if (rc == NQELIM)
        ncmsg(cmd, "%s asks for more memory or passes than noqtis allows "
              "(at most %u MiB, %u passes, %u lanes); it was not written "
              "by noqtis keygen", path, NQPWMMAX / 1024, NQPWTMAX,
              NQPWPMAX);
      else if (rc == NQEMEM)
        nclib(cmd, path, NQEMEM);
      else
        ncmsg(cmd, "%s: the passphrase-protected key is damaged (%s)", path,
              nqerr(rc));
      return NCUSE;
    }
    k->n = want;
    return v == 2 ? xok(cmd, path, k) : old1(cmd, path, k);
  }
  if (rc != NQOK || i != want) {
    ncfree(d, dn, 1);
    ncmsg(cmd, "%s: the key is not %lu bytes of base64 for %s (the file "
          "is damaged or cut short; use the file keygen wrote)", path,
          (unsigned long)want, k->a.name);
    return NCUSE;
  }
  if (pw != NULL)
    ncmsg(cmd, "warning: %s is not protected by a passphrase; the "
          "passphrase was not used", path);
  k->b = d;
  k->n = want;
  if (sec) return v == 2 ? xok(cmd, path, k) : old1(cmd, path, k);
  return NCOK;
bad:
  ncfree(t, tn, 1);
  ncmsg(cmd, "%s is not a noqtis key file (want a first line \""
        NCMAGIC " <alg> <pub|sec>\" or \"" NCMAGIC2 " <alg> sec\")",
        path);
  return NCUSE;
}

/* No core file, and on Linux no reading of this process's memory by
 * another of the same user (/proc/<pid>/mem, environ, a debugger): it
 * holds secret keys and passphrases. A program it runs starts afresh. */
void ncnocore(void) {
#ifndef _WIN32
  struct rlimit l;
  l.rlim_cur = 0;
  l.rlim_max = 0;
  (void)setrlimit(RLIMIT_CORE, &l);
#endif
#ifdef __linux__
  (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

int nckrd(const char *cmd, const char *path, nckey *k) {
  return nckrdp(cmd, path, 0, NULL, 0, "pass", k, NULL);
}

int ncskrd(const char *cmd, const char *path, const ncpw *o,
           const char *opt, nckey *k) {
  return ncskrdk(cmd, path, o, opt, k, NULL);
}

int ncskrdk(const char *cmd, const char *path, const ncpw *o,
            const char *opt, nckey *k, int *kdf) {
  uint8_t *pw;
  size_t pn;
  int rc;
  k->b = NULL;
  k->n = 0;
  k->sec = 1;
  /* a secret key is about to be in memory, under a passphrase or not */
  ncnocore();
  if (ncpwgetn(cmd, o, opt, &pw, &pn) != NCOK)
    return NCUSE;
  rc = nckrdp(cmd, path, 1, pw, pn, opt, k, kdf);
  ncfree(pw, NQPWLEN, 1);
  return rc;
}

int nckdf(const char *cmd, const char *s, int *kdf) {
  *kdf = NQPWA2;
  if (s == NULL || strcmp(s, "argon2id") == 0) return NCOK;
  if (strcmp(s, "pbkdf2") == 0) {
    *kdf = NQPWPB;
    return NCOK;
  }
  ncmsg(cmd, "--kdf %s: give argon2id or pbkdf2", ncesc(s));
  return NCUSE;
}

/* a key file of version v: its first line, then b in base64 */
static int wrv(FILE *f, const ncalg *a, int sec, int v, const uint8_t *b,
               size_t n) {
  size_t en = ncb64n(n);
  char *e = (char *)malloc(en);
  int ok;
  if (e == NULL)
    return NQEMEM;
  ncb64e(b, n, e);
  ok = fprintf(f, "%s %s %s\n", v == 2 ? NCMAGIC2 : NCMAGIC, a->name,
               sec ? "sec" : "pub") > 0 &&
       fwrite(e, 1, en, f) == en;
  ncfree(e, en, sec);
  return ok ? NQOK : NQEIO;
}

int nckwrp(FILE *f, const ncalg *a, int kdf, const uint8_t *pw, size_t pwn,
           const uint8_t *b, size_t n) {
  char ad[96];
  int v = verof(a, n);
  size_t an = adof(a, v, ad, sizeof ad), on = 0;
  uint8_t *e = (uint8_t *)malloc(n + NQPWOVH);
  int rc;
  if (e == NULL)
    return NQEMEM;
  rc = nqpwenc2(kdf, pw, pwn, (const uint8_t *)ad, an, 0, 0, 0, b, n, e,
                n + NQPWOVH, &on);
  if (rc == NQOK)
    rc = wrv(f, a, 1, v, e, on);
  ncfree(e, n + NQPWOVH, 1);
  return rc;
}

/* the decimal descriptor number of --pass-fd; -1 if it is not one */
static int fdnum(const char *s) {
  long v = 0;
  if (*s == '\0')
    return -1;
  for (; *s != '\0'; s++) {
    if (*s < '0' || *s > '9' || v > 100000)
      return -1;
    v = v * 10 + (*s - '0');
  }
  return (int)v;
}

/* passphrases read from a descriptor, kept for the rest of the run: a
 * descriptor gives its bytes only once, and seal -r (each folder), pack
 * build (its seal) and rotate (one descriptor for both keys) ask again;
 * wiped at exit */
static struct {
  int fd;
  size_t n;
  uint8_t b[NQPWLEN];
} pwc[2];
static int npwc;

static void pwcwipe(void) {
  nqwipe(pwc, sizeof pwc);
  npwc = 0;
}

int ncpwget(const char *cmd, const ncpw *o, uint8_t **b, size_t *n) {
  return ncpwgetn(cmd, o, "pass", b, n);
}

int ncpwgetn(const char *cmd, const ncpw *o, const char *opt, uint8_t **b,
             size_t *n) {
  *b = NULL;
  *n = 0;
  if (o->fd == NULL && o->env == NULL)
    return NCOK;
  /* a passphrase is about to be in memory: no core file holds it */
  ncnocore();
  if (o->fd != NULL && o->env != NULL) {
    ncmsg(cmd, "give one of --%s-fd and --%s-env, not both", opt, opt);
    return NCUSE;
  }
  *b = (uint8_t *)malloc(NQPWLEN);
  if (*b == NULL)
    return nclib(cmd, "memory", NQEMEM);
  if (o->fd != NULL) {
    int fd = fdnum(o->fd), rc, i;
    if (fd < 0) {
      ncmsg(cmd, "--%s-fd wants a descriptor number, not %s", opt,
            ncesc(o->fd));
      goto fail;
    }
    for (i = 0; i < npwc && pwc[i].fd != fd; i++)
      ;
    if (i < npwc) {
      memcpy(*b, pwc[i].b, pwc[i].n);
      *n = pwc[i].n;
      return NCOK;
    }
    rc = ncrdfd(fd, *b, NQPWLEN, n);
    if (rc == NQELIM) {
      ncmsg(cmd, "the passphrase on descriptor %d is over %u bytes", fd,
            NQPWLEN);
      goto fail;
    }
    if (rc != NQOK) {
      ncmsg(cmd, "cannot read a passphrase from descriptor %d", fd);
      goto fail;
    }
    /* note: two slots, the most one command reads (old and new key) */
    if (*n > 0 && npwc < 2) {
      if (npwc == 0)
        (void)atexit(pwcwipe);
      pwc[npwc].fd = fd;
      pwc[npwc].n = *n;
      memcpy(pwc[npwc].b, *b, *n);
      npwc++;
    }
  } else {
    const char *v = getenv(o->env);
    size_t l = v != NULL ? strlen(v) : 0;
    if (l > NQPWLEN) {
      ncmsg(cmd, "the passphrase in %s is over %u bytes", ncesc(o->env),
            NQPWLEN);
      goto fail;
    }
    if (l > 0)
      memcpy(*b, v, l);
    *n = l;
  }
  if (*n == 0) {
    if (o->fd != NULL)
      ncmsg(cmd, "descriptor %s gave an empty passphrase", ncesc(o->fd));
    else
      ncmsg(cmd, "%s is not set, or empty", ncesc(o->env));
    goto fail;
  }
  return NCOK;
fail:
  ncfree(*b, NQPWLEN, 1);
  *b = NULL;
  *n = 0;
  return NCUSE;
}

int nckwr(FILE *f, const ncalg *a, int sec, const uint8_t *b, size_t n) {
  return wrv(f, a, sec, sec ? verof(a, n) : 1, b, n);
}
