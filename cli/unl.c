/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/*
 * What vault and luks share: the unlock record (nqunlk(3)) made from
 * the factor options and opened with them, the passphrase strength
 * check, and `noqtis recovery`.
 */
#include "cli.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---- the strength of a passphrase ---- */

/* The attacker the estimate assumes (docs/guides/disk-and-vault.md):
 * a GPU moves NCGPUBW bytes a second through its memory, and one
 * Argon2id guess moves about 3 * m * t KiB (each block of each pass is
 * written once and two are read to make it). The machine at hand runs
 * one derivation at a time, as fast as nqukcal measured. */
#define NCGPUBW 2e12 /* a 2026 data-centre GPU: about 2 TB/s */
#define NCGPUS 100   /* the default attacker */
#define NCFLOORY 100 /* refused below 100 years on that attacker */

/* passwords and words attackers try first; a word found here is one of
 * a short list, whatever its length */
static const char *const common[] = {
    "password", "passw0rd", "qwerty", "qwertyuiop", "letmein", "welcome",
    "admin", "administrator", "login", "master", "monkey", "dragon",
    "iloveyou", "sunshine", "princess", "football", "baseball", "shadow",
    "superman", "batman", "trustno1", "secret", "changeme", "default",
    "abc", "abcdef", "abcdefg", "abcdefgh", "asdf", "asdfgh", "zxcvbn",
    "hello", "freedom", "whatever", "summer", "winter", "spring", "autumn",
    "michael", "jennifer", "charlie", "jordan", "hunter", "ranger",
    "computer", "internet", "starwars", "pokemon", "soccer", "hockey",
    "killer", "access", "flower", "cookie", "cheese", "pepper", "ginger",
    "orange", "banana", "chocolate", "love", "god", "jesus", "money",
    "noqtis", "bitlocker", "luks", "vault", "linux", "windows", "apple",
    "google", "facebook", "correcthorsebatterystaple"};

/* the letter a common substitution stands for, or 0 */
static char unleet(char c) {
  switch (c) {
  case '0': return 'o';
  case '1': return 'l';
  case '3': return 'e';
  case '4': return 'a';
  case '5': return 's';
  case '7': return 't';
  case '@': return 'a';
  case '$': return 's';
  case '!': return 'i';
  default: return 0;
  }
}

/* x to the n: a loop, so the tool needs no libm (inf past the range) */
static double ipow(double x, size_t n) {
  double r = 1;
  while (n-- > 0 && r < 1e300) r *= x;
  return r;
}

static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static int isalpha8(int c) { return lower(c) >= 'a' && lower(c) <= 'z'; }
static int isdig(int c) { return c >= '0' && c <= '9'; }

/* the guesses for one token (no separator in it) */
static double tok(const uint8_t *s, size_t n, int *word) {
  int lo = 0, up = 0, dg = 0, sy = 0, hi = 0, same = 1, seq = 1;
  size_t i, nl = 0, nd = 0, ns = 0;
  double pool = 0, g;
  char w[64];
  for (i = 0; i < n; i++) {
    int c = s[i];
    if (c >= 'a' && c <= 'z') lo = 1;
    else if (c >= 'A' && c <= 'Z') up = 1;
    else if (isdig(c)) dg = 1;
    else if (c >= 0x80) hi = 1;
    else sy = 1;
    if (i > 0 && s[i] != s[0]) same = 0;
    if (i > 0 && s[i] != (uint8_t)(s[i - 1] + 1) &&
        s[i] != (uint8_t)(s[i - 1] - 1)) {
      seq = 0;
    }
  }
  pool = 26.0 * lo + 26.0 * up + 10.0 * dg + 33.0 * sy + 100.0 * hi;
  if (pool == 0) pool = 1;
  g = ipow(pool, n);
  /* aaaaaa, 123456, abcdef, 987654 */
  if (n > 0 && (same || (seq && n > 2))) {
    double r = pool * (double)n * 2;
    if (r < g) g = r;
  }
  /* a word, perhaps with substitutions, a capital and a few digits or
   * symbols after it: one of a million words, its variants, the tail */
  for (i = 0; i < n && i < sizeof w - 1; i++) {
    char c = (char)lower(s[i]);
    if (isalpha8(c)) {
      w[nl++] = c;
    } else if (unleet(c) != 0 && nd == 0 && ns == 0 && i + 1 < n &&
               isalpha8(s[i + 1])) {
      w[nl++] = unleet(c); /* a substitution inside the word */
    } else if (nl > 0) {
      break;
    } else {
      break;
    }
  }
  w[nl] = '\0';
  for (; i < n; i++) {
    if (isdig(s[i])) nd++;
    else if (!isalpha8(s[i]) && s[i] < 0x80) ns++;
    else break;
  }
  if (nl >= 1 && i == n && nl + nd + ns == n) {
    size_t j;
    double dict = 1e6;
    for (j = 0; j < sizeof common / sizeof common[0]; j++) {
      if (strcmp(w, common[j]) == 0) {
        dict = (double)(sizeof common / sizeof common[0]);
        break;
      }
    }
    /* a capital or not, a substitution or not, then the tail */
    dict *= 4.0 * ipow(10.0, nd) * ipow(33.0, ns);
    if (nd + ns == 0 && nl > 20) dict = g; /* past a word's length */
    if (dict < g) {
      g = dict;
      *word = 1;
    }
  }
  return g;
}

/* the guesses for the whole passphrase: tokens split at spaces and
 * dashes; two or more letter tokens are words of a 7776-word list (a
 * diceware passphrase), counted as such whatever their letters */
static double guesses(const uint8_t *pw, size_t n, char *what, size_t cap) {
  size_t i = 0, nt = 0, nw = 0, ndig = 0, ts[64], tl[64], k2;
  double g = 1, sep = 1;
  int alldig = n > 0, word = 0;
  for (i = 0; i < n; i++) alldig &= isdig(pw[i]);
  if (alldig) {
    snprintf(what, cap, "%lu digits", (unsigned long)n);
    return ipow(10.0, n);
  }
  i = 0;
  while (i < n) {
    size_t j = i, k;
    int letters = 1, w = 0;
    double t;
    while (j < n && pw[j] != ' ' && pw[j] != '-' && pw[j] != '_' &&
           pw[j] != '.')
      j++;
    for (k = i; k < j; k++) letters &= isalpha8(pw[k]);
    if (j > i) {
      t = tok(pw + i, j - i, &w);
      if (letters && j - i <= 12 && t > 7776.0) t = 7776.0, w = 1;
      /* a token said before adds only which one it repeats */
      for (k2 = 0; k2 < nt && k2 < 64; k2++) {
        if (tl[k2] == j - i && memcmp(pw + ts[k2], pw + i, j - i) == 0) {
          t = (double)nt;
          break;
        }
      }
      if (nt < 64) {
        ts[nt] = i;
        tl[nt] = j - i;
      }
      g *= t;
      nt++;
      nw += (size_t)w;
      if (w) word = 1;
      for (k = i; k < j; k++) ndig += isdig(pw[k]) ? 1u : 0u;
    }
    if (j < n) {
      j++;
      sep = 4; /* which separator */
    }
    i = j;
  }
  g *= sep;
  if (nt > 1 && nw == nt) {
    snprintf(what, cap, "%lu words", (unsigned long)nt);
  } else if (word && nt == 1) {
    snprintf(what, cap, "a word%s", ndig > 0 ? " and digits" : "");
  } else {
    snprintf(what, cap, "%lu characters", (unsigned long)n);
  }
  return g < 1 ? 1 : g;
}

/* "about 12 days" */
static void span(double s, char *o, size_t cap) {
  static const struct {
    double sec;
    const char *one, *many;
  } u[] = {{3.15576e7, "year", "years"}, {86400, "day", "days"},
           {3600, "hour", "hours"},      {60, "minute", "minutes"},
           {1, "second", "seconds"}};
  size_t i;
  if (s < 1) {
    snprintf(o, cap, "under a second");
    return;
  }
  if (s > 3.15576e7 * 1e6) {
    snprintf(o, cap, "over a million years");
    return;
  }
  for (i = 0; i < sizeof u / sizeof u[0]; i++) {
    if (s >= u[i].sec) {
      double v = s / u[i].sec;
      if (v < 10)
        snprintf(o, cap, "about %.1f %s", v, v < 1.05 ? u[i].one : u[i].many);
      else
        snprintf(o, cap, "about %.0f %s", v, u[i].many);
      return;
    }
  }
}

double ncgpua2(uint32_t m, uint32_t t) {
  return NCGPUBW / (3.0 * 1024.0 * (double)m * (double)t);
}

double ncgpupb(uint32_t iters) {
  /* PBKDF2-HMAC-SHA-256: two SHA-256 blocks an iteration, at 1e10 a
   * second on such a GPU; no memory to slow it */
  return 1e10 / (2.0 * (double)iters);
}

int ncpwchk(const char *cmd, const uint8_t *pw, size_t n, const char *cost,
            double gpu, double ms, const ncuo *u) {
  char what[64], a[48], b[48], c[48];
  double g, ng = NCGPUS, here, one, all;
  if (u->gpus != NULL) {
    char *e = NULL;
    ng = strtod(u->gpus, &e);
    if (e == NULL || *e != '\0' || !(ng >= 1 && ng <= 1e9)) {
      ncmsg(cmd, "--gpus takes a number of GPUs, 1 or more");
      return NCUSE;
    }
  }
  g = guesses(pw, n, what, sizeof what);
  here = g * (ms > 0 ? ms : 1) / 1000.0;
  one = g / gpu;
  all = g / (gpu * ng);
  span(here, a, sizeof a);
  span(one, b, sizeof b);
  span(all, c, sizeof c);
  fprintf(stderr,
          "noqtis %s: passphrase: %s, about %.1e guesses to try them all\n"
          "noqtis %s: worst case at %s: %s on this machine, %s on one "
          "GPU, %s on %.0f GPUs\n",
          cmd, what, g, cmd, cost, a, b, c, ng);
  if (all < NCFLOORY * 3.15576e7 && !u->weak) {
    ncmsg(cmd, "refused: under %d years on %.0f GPUs. Use more words or "
          "characters (5 random words, or 12 random characters of every "
          "kind), or --weak to keep it anyway", NCFLOORY, ng);
    return NCUSE;
  }
  return NCOK;
}

/* ---- the unlock record ---- */

/* a secret from descriptor fd (opt names the option) */
static int fdsec(const char *cmd, const char *fd, const char *opt,
                 uint8_t **b, size_t *n) {
  ncpw o = {fd, NULL};
  return ncpwgetn(cmd, &o, opt, b, n);
}

static int keyfile(const char *cmd, const char *path, nqukf *f) {
  uint8_t *b = NULL;
  size_t n = 0;
  int rc;
  if (ncrdx(path, 1, NCRDSMALL, &b, &n) != NQOK) {
    ncmsg(cmd, "cannot read the key file %s%s", ncesc(path), ncwhy());
    return NCUSE;
  }
  rc = nqukkey(b, n, f);
  ncfree(b, n, 1);
  if (rc != NQOK) {
    ncmsg(cmd, "the key file %s is under 32 bytes: make one of random "
          "bytes (64, say)", ncesc(path));
    return NCUSE;
  }
  return NCOK;
}

static int fido(const char *cmd, const char *dev, const char *pinfd,
                nqukf *f) {
  uint8_t *pin = NULL;
  size_t pn = 0;
  char p[NQPWLEN + 1];
  int rc;
  if (pinfd != NULL && fdsec(cmd, pinfd, "fido2-pin", &pin, &pn) != NCOK)
    return NCUSE;
  if (pin != NULL) {
    memcpy(p, pin, pn);
    p[pn] = '\0';
    ncfree(pin, NQPWLEN, 1);
  }
  if (f->publen == 0)
    fprintf(stderr, "noqtis %s: touch the FIDO2 authenticator (twice)\n",
            cmd);
  else
    fprintf(stderr, "noqtis %s: touch the FIDO2 authenticator\n", cmd);
  rc = nqukfido(dev, pin != NULL ? p : NULL, f);
  nqwipe(p, sizeof p);
  if (rc == NQENOSUP) {
    ncmsg(cmd, "this build of noqtis has no FIDO2 (built without libfido2)");
    return NCUSE;
  }
  if (rc == NQEVRFY) {
    int left = -1;
    if (nqukfidopin(dev, &left) == NQOK && left == 0)
      ncmsg(cmd, "the FIDO2 authenticator's PIN is blocked: no tries left "
            "(only a reset of the authenticator, which ends its "
            "credentials, lifts it)");
    else if (left > 0)
      ncmsg(cmd, "wrong FIDO2 PIN (%d %s left)", left,
            left == 1 ? "try" : "tries");
    else
      ncmsg(cmd, "wrong FIDO2 PIN");
    return NCUSE;
  }
  if (rc == NQELIM) {
    ncmsg(cmd, "the FIDO2 authenticator takes no PIN now (too many wrong "
          "in a row): unplug it and plug it in again");
    return NCUSE;
  }
  if (rc == NQEARG && pin == NULL) {
    ncmsg(cmd, "the FIDO2 authenticator needs its PIN: give "
          "--fido2-pin-fd");
    return NCUSE;
  }
  if (rc == NQEARG) {
    ncmsg(cmd, "the FIDO2 authenticator has no PIN set: set one "
          "(fido2-token -S) and enrol again");
    return NCUSE;
  }
  if (rc != NQOK) {
    ncmsg(cmd, "the FIDO2 authenticator did not answer, or refused (%s)",
          nqerr(rc));
    return NCUSE;
  }
  return NCOK;
}

int ncukmk(const char *cmd, const ncuo *u, const uint8_t *pw, size_t pwn,
           const uint8_t *key, size_t klen, uint8_t **rec, size_t *recn) {
  nqukf *f = NULL;
  size_t nf = 0, n = 0, i;
  uint32_t m = NQUKMPOL, t = 0, est = 0, ms = NQUKMS;
  int rc, ret = NCUSE;
  char *e = NULL;
  *rec = NULL;
  *recn = 0;
  if (u->mib != NULL) {
    unsigned long v = strtoul(u->mib, &e, 10);
    if (u->mib[0] == '-' || e == NULL || *e != '\0' || v < 8 || v > 4096) {
      ncmsg(cmd, "--kdf-mib takes 8 to 4096 (MiB)");
      return NCUSE;
    }
    m = (uint32_t)v * 1024;
    if (m < NQUKMPOL && !u->weak) {
      ncmsg(cmd, "--kdf-mib under 1024 makes each guess cheaper: give "
            "--weak too if that is what you want");
      return NCUSE;
    }
  }
  if (u->ms != NULL) {
    unsigned long v = strtoul(u->ms, &e, 10);
    if (u->ms[0] == '-' || e == NULL || *e != '\0' || v < 1 || v > 600000) {
      ncmsg(cmd, "--kdf-ms takes 1 to 600000 (milliseconds)");
      return NCUSE;
    }
    ms = (uint32_t)v;
  }
  if ((u->label != NULL || u->id != NULL || u->slot != NULL) &&
      u->mod == NULL && getenv("NOQTIS_PKCS11") == NULL) {
    ncmsg(cmd, "a token key needs its module: --token-module <path>");
    return NCUSE;
  }
  /* the passphrase checked first, at the cost measured here: before a
   * token or authenticator is asked, before Argon2id runs at all */
  rc = nqukcal(ms, m, &t, &est);
  if (rc != NQOK) return nclib(cmd, "timing Argon2id", rc);
  {
    char cs[64];
    snprintf(cs, sizeof cs, "Argon2id %lu MiB x %lu pass%s",
             (unsigned long)(m / 1024), (unsigned long)t, t == 1 ? "" : "es");
    if (ncpwchk(cmd, pw, pwn, cs, ncgpua2(m, t), (double)est, u) != NCOK)
      return NCUSE;
  }
  f = (nqukf *)calloc(NQUKFMAX, sizeof *f);
  if (f == NULL) return nclib(cmd, "memory", NQEMEM);
  if (u->kf != NULL) {
    if (keyfile(cmd, u->kf, &f[nf]) != NCOK) goto done;
    nf++;
  }
  if (u->label != NULL || u->id != NULL) {
    nqp11 *p = NULL;
    nqp11k k;
    ncpw po = {u->pinfd, NULL};
    const char *mod = u->mod != NULL ? u->mod : getenv("NOQTIS_PKCS11");
    char *ab;
    if (nctkopen(mod, u->slot, &po, u->label, u->id, &p, &k) != NCOK)
      goto done;
    /* the module by an absolute path: the record names it for later */
    ab = ncabs(mod);
    rc = ab != NULL ? nqukp11(p, &k, ab, &f[nf]) : NQEMEM;
    free(ab);
    if (rc == NQENOSUP) {
      ncmsg(cmd, "the token key %s cannot be a factor: an ML-KEM key, or "
            "an Ed25519 key the token signs with deterministically",
            nctkname(&k));
      nqp11close(p);
      goto done;
    }
    if (rc != NQOK) {
      nctkfail(p, "the token key", rc);
      nqp11close(p);
      goto done;
    }
    nqp11close(p);
    nf++;
  } else if (u->pinfd != NULL || u->mod != NULL) {
    ncmsg(cmd, "--token-module and --pin-fd go with --token-label or "
          "--token-id");
    goto done;
  }
  if (u->fido) {
    if (fido(cmd, u->fdev, u->fpinfd, &f[nf]) != NCOK) goto done;
    nf++;
  } else if (u->fdev != NULL || u->fpinfd != NULL) {
    ncmsg(cmd, "--fido2-dev and --fido2-pin-fd go with --fido2");
    goto done;
  }
  rc = nqukseal(pw, pwn, m, t, 0, f, nf, key, klen, NULL, 0, &n);
  if (rc != NQEBUF) {
    nclib(cmd, "the unlock record", rc);
    goto done;
  }
  *rec = (uint8_t *)malloc(n);
  if (*rec == NULL) {
    nclib(cmd, "memory", NQEMEM);
    goto done;
  }
  rc = nqukseal(pw, pwn, m, t, 0, f, nf, key, klen, *rec, n, recn);
  if (rc != NQOK) {
    nclib(cmd, rc == NQEMEM ? "the unlock record (Argon2id's memory)"
                            : "the unlock record",
          rc);
    ncfree(*rec, n, 1);
    *rec = NULL;
    *recn = 0;
    goto done;
  }
  ret = NCOK;
  fprintf(stderr, "noqtis %s: unlock: passphrase", cmd);
  for (i = 0; i < nf; i++)
    fprintf(stderr, " + %s", f[i].kind == NQUKKEY   ? "key file"
                             : f[i].kind == NQUKP11 ? "PKCS #11 token"
                                                    : "FIDO2");
  fprintf(stderr, ", Argon2id %lu MiB x %lu, %.1f s here\n",
          (unsigned long)(m / 1024), (unsigned long)t, est / 1000.0);
done:
  nqwipe(f, NQUKFMAX * sizeof *f);
  free(f);
  return ret;
}

int ncukopen(const char *cmd, const ncuo *u, const uint8_t *pw, size_t pwn,
             const uint8_t *rec, size_t n, uint8_t *key, size_t cap,
             size_t *klen) {
  nqukinf in;
  nqukf *f = NULL;
  size_t i;
  int rc, ret = NCUSE;
  uint8_t *pin = NULL;
  size_t pn = 0;
  rc = nqukinfo(rec, n, &in);
  if (rc != NQOK) {
    ncmsg(cmd, rc == NQELIM ? "the unlock record asks for more memory or "
                              "time than noqtis allows"
                            : "the unlock record is damaged or not one");
    return NCBAD;
  }
  if (in.m < NQUKMPOL && !u->weak) {
    ncmsg(cmd, "the unlock record's Argon2id has %lu MiB, under the floor "
          "of 1024: refused (--weak to open it anyway)",
          (unsigned long)(in.m / 1024));
    return NCBAD;
  }
  f = (nqukf *)calloc(NQUKFMAX, sizeof *f);
  if (f == NULL) return nclib(cmd, "memory", NQEMEM);
  for (i = 0; i < in.nf; i++) {
    if (nqukfac(rec, n, i, &f[i]) != NQOK) goto done;
    if (f[i].kind == NQUKKEY) {
      if (u->kf == NULL) {
        ncmsg(cmd, "this needs its key file too: give --key-file");
        goto done;
      }
      if (keyfile(cmd, u->kf, &f[i]) != NCOK) goto done;
    } else if (f[i].kind == NQUKP11) {
      if (u->pinfd != NULL &&
          fdsec(cmd, u->pinfd, "pin", &pin, &pn) != NCOK)
        goto done;
      rc = nqukp11at(pin != NULL ? (const char *)pin : NULL, pn, &f[i]);
      if (pin != NULL) {
        ncfree(pin, NQPWLEN, 1);
        pin = NULL;
      }
      if (rc != NQOK) {
        ncmsg(cmd, rc == NQEVRFY ? "the token's PIN is wrong, or the "
                                   "token has locked it"
                   : rc == NQEARG ? "the token key it was enrolled with is "
                                    "not there: is the token present?"
                   : rc == NQELIM ? "the PKCS #11 module the record names is "
                                    "not loaded: not an absolute path, or a "
                                    "file or folder others may change"
                                  : "the PKCS #11 token refused (%s)",
              nqerr(rc));
        goto done;
      }
    } else {
      if (fido(cmd, u->fdev, u->fpinfd, &f[i]) != NCOK) goto done;
    }
  }
  rc = nqukopen(pw, pwn, f, in.nf, u->weak ? NQUKMMIN : NQUKMPOL, rec, n,
                key, cap, klen);
  if (rc == NQEVRFY) {
    ncmsg(cmd, "wrong passphrase%s, or the unlock record was changed",
          in.nf > 0 ? " or factor" : "");
    ret = NCBAD;
  } else if (rc != NQOK) {
    nclib(cmd, "unlocking", rc);
  } else {
    ret = NCOK;
  }
done:
  nqwipe(f, NQUKFMAX * sizeof *f);
  free(f);
  return ret;
}

/* ---- noqtis recovery ---- */

/* the recovery KEM: the max profile, with HQC when asked */
static int reckem(const char *cmd, const ncalg *a) {
  if (!a->kem || (a->alg != NQKCMAX && a->alg != NQKCMAXH)) {
    ncmsg(cmd, "a recovery key is a max profile KEM key (`noqtis recovery "
          "keygen`), not %s", a->name);
    return NCUSE;
  }
  return NCOK;
}

int ncrcvwrap(const char *cmd, const char *pub, const uint8_t *ctx,
              size_t cn, const uint8_t *msg, size_t n, uint8_t **out,
              size_t *on) {
  nckey k = {{0, 0, NULL}, 0, NULL, 0};
  size_t cap = 0;
  int rc, ret = NCUSE;
  *out = NULL;
  *on = 0;
  if (nckrd(cmd, pub, &k) != NCOK) return NCUSE;
  if (reckem(cmd, &k.a) != NCOK) goto done;
  {
    nqksz z;
    rc = nqksize((nqkalg)k.a.alg, &z);
    cap = NQKSOVH + z.ct + n;
  }
  if (rc != NQOK || (*out = (uint8_t *)malloc(cap)) == NULL) {
    nclib(cmd, "wrapping to the recovery key", rc != NQOK ? rc : NQEMEM);
    goto done;
  }
  rc = nqkseal((nqkalg)k.a.alg, k.b, k.n, ctx, cn, msg, n, *out, cap, on);
  if (rc != NQOK) {
    free(*out);
    *out = NULL;
    nclib(cmd, "wrapping to the recovery key", rc);
    goto done;
  }
  ret = NCOK;
done:
  nckfree(&k);
  return ret;
}

int ncrcvopen(const char *cmd, const char *keyp, const ncpw *pwo,
              const uint8_t *ctx, size_t cn, const uint8_t *in, size_t n,
              uint8_t *msg, size_t cap, size_t *mn) {
  nckey k = {{0, 0, NULL}, 0, NULL, 0};
  int rc, ret = NCUSE;
  if (ncskrd(cmd, keyp, pwo, "pass", &k) != NCOK) return NCUSE;
  if (reckem(cmd, &k.a) != NCOK) goto done;
  if (n < 6 || in[5] != (uint8_t)k.a.alg) {
    ncmsg(cmd, "the recovery wrapping is for another kind of key, or "
          "damaged");
    ret = NCBAD;
    goto done;
  }
  rc = nqkopen((nqkalg)k.a.alg, k.b, k.n, ctx, cn, in, n, msg, cap, mn);
  if (rc == NQEVRFY || rc == NQEDEC) {
    ncmsg(cmd, "the recovery key does not open it: another recovery key, "
          "or a changed wrapping");
    ret = NCBAD;
  } else if (rc != NQOK) {
    nclib(cmd, "recovery", rc);
  } else {
    ret = NCOK;
  }
done:
  nckfree(&k);
  return ret;
}

#define RCTX "noqtis-recovery-1"

int ncrecovery(int argc, char **argv) {
  const char *sub, *out = NULL, *pub = NULL, *key = NULL;
  int help = 0, np, force = 0, hqc = 0, nopass = 0, ret = NCUSE;
  ncpw pwo = {NULL, NULL};
  ncuo u;
  ncopt o[] = {
    {'o', "out", 1, &out, NULL},
    {'p', "pub", 1, &pub, NULL},
    {'k', "key", 1, &key, NULL},
    {'\0', "pass-fd", 1, &pwo.fd, NULL},
    {'\0', "with-hqc", 0, NULL, &hqc},
    {'\0', "no-pass", 0, NULL, &nopass},
    {'\0', "weak", 0, NULL, &u.weak},
    {'\0', "gpus", 1, &u.gpus, NULL},
    {'f', "force", 0, NULL, &force}
  };
  ncnocore();
  memset(&u, 0, sizeof u);
  if (argc < 2 || strcmp(argv[1], "-h") == 0 ||
      strcmp(argv[1], "--help") == 0) {
    ncuse(argc < 2 ? stderr : stdout, "recovery");
    return argc < 2 ? NCUSE : NCOK;
  }
  sub = argv[1];
  if (ncargs("recovery", argc - 1, argv + 1, o, sizeof o / sizeof o[0], &np,
             &help) != NCOK)
    return NCUSE;
  if (help) {
    ncuse(stdout, "recovery");
    return NCOK;
  }
  if (strcmp(sub, "keygen") == 0) {
    /* noqtis keygen with the max profile's KEM; a passphrase on the
     * secret key is checked first */
    char *av[10];
    int ac = 0;
    if (out == NULL || np != 0 || pub != NULL || key != NULL ||
        (pwo.fd == NULL) == (nopass == 0)) {
      if (out != NULL && np == 0 && (pwo.fd == NULL) == (nopass == 0))
        ncmsg("recovery", "give --pass-fd to keep the secret key under a "
              "passphrase, or --no-pass for none (keep it offline then)");
      ncuse(stderr, "recovery");
      return NCUSE;
    }
    if (pwo.fd != NULL) {
      uint8_t *pw = NULL;
      size_t pn = 0;
      if (ncpwget("recovery", &pwo, &pw, &pn) != NCOK) return NCUSE;
      /* the key file's Argon2id: 64 MiB, 3 passes (nqpwenc) */
      {
        uint32_t t = 0, est = 0;
        int rc = nqukcal(1, NQPWM, &t, &est);
        ret = rc == NQOK ? ncpwchk("recovery", pw, pn,
                                   "Argon2id 64 MiB x 3 passes",
                                   ncgpua2(NQPWM, NQPWT),
                                   (double)est * NQPWT, &u)
                         : nclib("recovery", "timing Argon2id", rc);
      }
      ncfree(pw, NQPWLEN, 1);
      if (ret != NCOK) return NCUSE;
    }
    {
      static char kg[] = "keygen", fa[] = "-a", fo[] = "-o",
                  fp[] = "--pass-fd", ff[] = "--force";
      static char an[64], op[4200], pf[32];
      snprintf(an, sizeof an, "%s", nqkname(hqc ? NQKCMAXH : NQKCMAX));
      if (snprintf(op, sizeof op, "%s", out) >= (int)sizeof op) {
        ncmsg("recovery", "the path of -o is too long");
        return NCUSE;
      }
      av[ac++] = kg;
      av[ac++] = fa;
      av[ac++] = an;
      av[ac++] = fo;
      av[ac++] = op;
      if (pwo.fd != NULL) {
        snprintf(pf, sizeof pf, "%s", pwo.fd);
        av[ac++] = fp;
        av[ac++] = pf;
      }
      if (force) av[ac++] = ff;
      av[ac] = NULL;
    }
    return nckeygen(ac, av);
  }
  if (hqc || nopass || u.weak || u.gpus != NULL) {
    ncmsg("recovery", "--with-hqc, --no-pass, --weak and --gpus go with "
          "keygen");
    return NCUSE;
  }
  if (strcmp(sub, "wrap") == 0) {
    uint8_t *b = NULL, *w = NULL;
    size_t n = 0, wn = 0;
    if (pub == NULL || out == NULL || np != 1 || key != NULL ||
        pwo.fd != NULL) {
      ncuse(stderr, "recovery");
      return NCUSE;
    }
    if (!force && ncexist(out)) return ncwfail("recovery", out, force);
    if (ncrdx(argv[1], 1, NQKSMAX, &b, &n) != NQOK) {
      ncmsg("recovery", "cannot read %s%s", ncesc(argv[1]), ncwhy());
      return NCUSE;
    }
    if (ncrcvwrap("recovery", pub, (const uint8_t *)RCTX, sizeof RCTX - 1,
                  b, n, &w, &wn) == NCOK) {
      if (ncwr(out, w, wn, force, 0) != NQOK)
        ncwfail("recovery", out, force);
      else
        ret = NCOK;
    }
    ncfree(b, n, 1);
    free(w);
    return ret;
  }
  if (strcmp(sub, "unwrap") == 0) {
    uint8_t *b = NULL, *m = NULL;
    size_t n = 0, mn = 0;
    if (key == NULL || out == NULL || np != 1 || pub != NULL) {
      ncuse(stderr, "recovery");
      return NCUSE;
    }
    if (!force && ncexist(out)) return ncwfail("recovery", out, force);
    if (ncrdx(argv[1], 0, NQKSMAX + 65536, &b, &n) != NQOK) {
      ncmsg("recovery", "cannot read %s%s", ncesc(argv[1]), ncwhy());
      return NCUSE;
    }
    if ((m = (uint8_t *)malloc(n > 0 ? n : 1)) == NULL) {
      free(b);
      return nclib("recovery", "memory", NQEMEM);
    }
    ret = ncrcvopen("recovery", key, &pwo, (const uint8_t *)RCTX,
                    sizeof RCTX - 1, b, n, m, n, &mn);
    if (ret == NCOK && ncwr(out, m, mn, force, 1) != NQOK)
      ret = ncwfail("recovery", out, force);
    ncfree(m, n > 0 ? n : 1, 1);
    free(b);
    return ret;
  }
  ncmsg("recovery", "unknown subcommand %s (keygen, wrap, unwrap)",
        ncesc(sub));
  return NCUSE;
}
