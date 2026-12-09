/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Unlocking a key (noqtis-unlock-1, noqtis.h, nqunlk(3)): a random key
 * kept under a passphrase and every factor enrolled beside it.
 *
 * The record is
 *
 *   "NQUK" || 1 || klen || nf || m || t || p || salt[32]       (51 bytes)
 *   || nf times: kind || publen (16 bits) || pub
 *   || ChaCha20-Poly1305(key) || tag
 *
 * with m, t and p 32-bit big-endian. With H the record up to the
 * wrapped key,
 *
 *   a   = Argon2id(pw, salt, ad = H, t, m, p, 32 bytes)
 *   okm = HKDF-SHA-256(salt "noqtis-unlock-1", a || sec_1 || ... || sec_nf,
 *                      info SHA3-256(H), 44 bytes)
 *
 * and the key is sealed under okm[0..32) with nonce okm[32..44) and H as
 * associated data. Each sec_i is 32 bytes, so the concatenation is
 * unambiguous; without any one of them (or with a wrong passphrase) the
 * key is another and the tag fails. The salt is fresh for every record,
 * so a key and nonce are never used twice. Everything that needs no
 * secret (magic, sizes, the limits, the factors given) is checked before
 * Argon2id runs. Every secret is wiped on every path. */
#if !defined(_WIN32) && !defined(NQFREE)
#define _XOPEN_SOURCE 700 /* realpath, S_ISVTX, clock_gettime */
#if defined(__NetBSD__)
#define _NETBSD_SOURCE 1
#endif
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#endif
#include <stdio.h>
#include <string.h>
#include <time.h>
#if !defined(_WIN32) && !defined(NQFREE) && !defined(__EMSCRIPTEN__) && \
    !defined(__wasi__)
#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#define MODCHK 1
#endif

#include "aead/aead.h"
#include "core/int.h"
#include "hash/h.h"

#ifdef NQFIDO
#include <fido.h>
#endif

#define SALT 32
#define KN 44
#define LAB "noqtis-unlock-1"

static const uint8_t mag[5] = {'N', 'Q', 'U', 'K', 1};

typedef struct {
  uint32_t m, t, p;
  size_t klen, nf, hl;
  size_t fo[NQUKFMAX]; /* where factor i's kind byte is */
} rec;

static int kindok(int k) {
  return k == NQUKFIDO || k == NQUKP11 || k == NQUKKEY;
}

static int parok(uint32_t m, uint32_t t, uint32_t p) {
  return m >= NQUKMMIN && m <= NQUKMMAX && t >= 1 && t <= NQUKTMAX &&
         p >= 1 && p <= NQA2PMAX && m >= 8 * p &&
         (uint64_t)m * t <= NQUKWORK;
}

/* the record's layout, with no secret: NQEDEC or NQELIM */
static int parse(const uint8_t *r, size_t n, rec *x) {
  size_t at, i;
  memset(x, 0, sizeof *x);
  if (r == NULL || n < NQUKFIX || memcmp(r, mag, sizeof mag) != 0) {
    return NQEDEC;
  }
  x->klen = r[5];
  x->nf = r[6];
  x->m = nqld32b(r + 7);
  x->t = nqld32b(r + 11);
  x->p = nqld32b(r + 15);
  if (x->klen < NQUKKMIN || x->klen > NQUKKMAX || x->nf > NQUKFMAX) {
    return NQEDEC;
  }
  if (!parok(x->m, x->t, x->p)) return NQELIM;
  at = NQUKFIX;
  for (i = 0; i < x->nf; i++) {
    size_t pl, j;
    if (n - at < 3) return NQEDEC;
    if (!kindok(r[at])) return NQEDEC;
    for (j = 0; j < i; j++) {
      if (r[x->fo[j]] == r[at]) return NQEDEC; /* one of each kind */
    }
    pl = (size_t)r[at + 1] << 8 | r[at + 2];
    if (pl > NQUKPUB || n - at - 3 < pl) return NQEDEC;
    x->fo[i] = at;
    at += 3 + pl;
  }
  x->hl = at;
  if (n - at != x->klen + NQAEADTAG) return NQEDEC;
  return NQOK;
}

/* okm from the passphrase, the header h (hl bytes) and the factors'
 * secrets in record order */
static int derive(const uint8_t *pw, size_t pwlen, const uint8_t *h,
                  size_t hl, const rec *x, const uint8_t *const *sec,
                  uint8_t okm[KN]) {
  uint8_t ikm[32 * (1 + NQUKFMAX)], prk[32], hh[32];
  size_t i;
  int rc;
  rc = nqa2(2, pw, pwlen, h + 19, SALT, NULL, 0, h, hl, x->t, x->m, x->p,
            ikm, 32);
  for (i = 0; rc == NQOK && i < x->nf; i++) {
    memcpy(ikm + 32 * (i + 1), sec[i], 32);
  }
  if (rc == NQOK) {
    rc = nqhkx(NQS256, (const uint8_t *)LAB, sizeof LAB - 1, ikm,
               32 * (1 + x->nf), prk);
  }
  if (rc == NQOK) {
    nqs3(256, h, hl, hh);
    rc = nqhke(NQS256, prk, 32, hh, 32, okm, KN);
  }
  nqwipe(ikm, sizeof ikm);
  nqwipe(prk, sizeof prk);
  if (rc != NQOK) nqwipe(okm, KN);
  return rc;
}

/* SHA3-256(lab, with its NUL || b): a factor's secret */
static int lab2(const char *lab, size_t ln, const uint8_t *b, size_t n,
                uint8_t out[32]) {
  nqhctx c;
  int rc = nqhini(&c, NQS3256);
  if (rc == NQOK) rc = nqhupd(&c, (const uint8_t *)lab, ln);
  if (rc == NQOK) rc = nqhupd(&c, b, n);
  if (rc == NQOK) rc = nqhfin(&c, out, 32);
  nqwipe(&c, sizeof c);
  return rc;
}

/* milliseconds of the wall clock (the lanes run on threads of their
 * own, so the processor time would count each of them), or -1 */
static double msnow(void) {
#if defined(CLOCK_MONOTONIC) && !defined(_WIN32)
  /* never clock() here: WASI has no processor time (wasi-libc marks it
   * deprecated), and elsewhere it would count every lane's thread */
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
  return -1;
#else
  /* Windows' clock() is the wall clock already */
  clock_t c = clock();
  return c == (clock_t)-1 ? -1 : (double)c * 1000.0 / CLOCKS_PER_SEC;
#endif
}

int nqukcal(uint32_t ms, uint32_t m, uint32_t *t, uint32_t *est) {
  uint8_t o[32];
  double c0, c1, per, one;
  uint32_t tt;
  int rc;
  if (est != NULL) *est = 0;
  if (t == NULL) return NQEARG;
  *t = 0;
  if (ms == 0) ms = NQUKMS;
  if (m == 0) m = NQUKMPOL;
  if (m < NQUKMMIN || m > NQUKMMAX) return NQEARG;
  c0 = msnow();
  rc = nqa2(2, (const uint8_t *)"calibrate", 9, (const uint8_t *)"noqtis-unlock-1",
            15, NULL, 0, NULL, 0, 1, 65536, NQUKP, o, sizeof o);
  c1 = msnow();
  nqwipe(o, sizeof o);
  if (rc != NQOK) return rc;
  if (c0 < 0 || c1 < 0) return NQENOSUP;
  per = (c1 - c0) / 65536.0;
  if (per <= 0) per = 1e-6;
  one = per * m; /* ms for one pass of m KiB */
  tt = (uint32_t)((double)ms / one);
  if (tt < 1) tt = 1;
  if (tt > NQUKTMAX) tt = NQUKTMAX;
  while (tt > 1 && (uint64_t)m * tt > NQUKWORK) tt--;
  *t = tt;
  if (est != NULL) {
    double e = one * tt;
    *est = e > 4e9 ? 4000000000u : (uint32_t)(e + 0.5);
  }
  return NQOK;
}

int nqukseal(const uint8_t *pw, size_t pwlen, uint32_t m, uint32_t t,
             uint32_t p, const nqukf *f, size_t nf, const uint8_t *key,
             size_t klen, uint8_t *out, size_t cap, size_t *outlen) {
  const uint8_t *sec[NQUKFMAX];
  uint8_t okm[KN];
  size_t need = NQUKFIX, i, j, at;
  rec x;
  int rc;
  if (outlen != NULL) *outlen = 0;
  if (pw == NULL || pwlen < 1 || pwlen > NQPWLEN || key == NULL ||
      (out == NULL && cap > 0) || klen < NQUKKMIN || klen > NQUKKMAX ||
      nf > NQUKFMAX || (f == NULL && nf > 0)) {
    return NQEARG;
  }
  if (p == 0) p = NQUKP;
  if (!parok(m, t, p)) return NQEARG;
  for (i = 0; i < nf; i++) {
    if (!kindok(f[i].kind) || !f[i].has || f[i].publen > NQUKPUB) {
      return NQEARG;
    }
    for (j = 0; j < i; j++) {
      if (f[j].kind == f[i].kind) return NQEARG;
    }
    need += 3 + f[i].publen;
  }
  if (outlen != NULL) *outlen = need + klen + NQAEADTAG;
  if (cap < need + klen + NQAEADTAG) return NQEBUF;
  memcpy(out, mag, sizeof mag);
  out[5] = (uint8_t)klen;
  out[6] = (uint8_t)nf;
  nqst32b(out + 7, m);
  nqst32b(out + 11, t);
  nqst32b(out + 15, p);
  rc = nqrand(out + 19, SALT);
  at = NQUKFIX;
  for (i = 0; i < nf; i++) {
    out[at] = (uint8_t)f[i].kind;
    out[at + 1] = (uint8_t)(f[i].publen >> 8);
    out[at + 2] = (uint8_t)f[i].publen;
    if (f[i].publen > 0) memcpy(out + at + 3, f[i].pub, f[i].publen);
    at += 3 + f[i].publen;
    sec[i] = f[i].sec;
  }
  if (rc == NQOK) rc = parse(out, need + klen + NQAEADTAG, &x);
  if (rc == NQOK) rc = derive(pw, pwlen, out, need, &x, sec, okm);
  if (rc == NQOK) {
    rc = nqccpe(okm, 32, okm + 32, 12, out, need, key, klen, out + need,
                out + need + klen);
  }
  nqwipe(okm, sizeof okm);
  if (rc != NQOK) {
    nqwipe(out, need + klen + NQAEADTAG);
    if (outlen != NULL) *outlen = 0;
  }
  return rc;
}

int nqukinfo(const uint8_t *r, size_t n, nqukinf *i) {
  rec x;
  size_t j;
  int rc;
  if (i == NULL) return NQEARG;
  memset(i, 0, sizeof *i);
  rc = parse(r, n, &x);
  if (rc != NQOK) return rc;
  i->m = x.m;
  i->t = x.t;
  i->p = x.p;
  i->klen = x.klen;
  i->nf = x.nf;
  for (j = 0; j < x.nf; j++) i->kind[j] = r[x.fo[j]];
  return NQOK;
}

int nqukfac(const uint8_t *r, size_t n, size_t i, nqukf *f) {
  rec x;
  int rc;
  if (f == NULL) return NQEARG;
  memset(f, 0, sizeof *f);
  rc = parse(r, n, &x);
  if (rc != NQOK) return rc;
  if (i >= x.nf) return NQEARG;
  f->kind = r[x.fo[i]];
  f->publen = (size_t)r[x.fo[i] + 1] << 8 | r[x.fo[i] + 2];
  if (f->publen > 0) memcpy(f->pub, r + x.fo[i] + 3, f->publen);
  return NQOK;
}

int nqukopen(const uint8_t *pw, size_t pwlen, const nqukf *f, size_t nf,
             uint32_t mfloor, const uint8_t *r, size_t n, uint8_t *key,
             size_t cap, size_t *klen) {
  const uint8_t *sec[NQUKFMAX];
  uint8_t okm[KN];
  size_t i, j;
  rec x;
  int rc;
  if (klen != NULL) *klen = 0;
  if (pw == NULL || pwlen < 1 || pwlen > NQPWLEN || key == NULL ||
      (f == NULL && nf > 0)) {
    if (key != NULL) nqwipe(key, cap);
    return NQEARG;
  }
  rc = parse(r, n, &x);
  if (rc == NQOK && x.m < mfloor) rc = NQELIM;
  if (rc == NQOK && cap < x.klen) {
    if (klen != NULL) *klen = x.klen;
    rc = NQEBUF;
  }
  /* every factor of the record, given: the same kind and public part */
  for (i = 0; rc == NQOK && i < x.nf; i++) {
    size_t at = x.fo[i], pl = (size_t)r[at + 1] << 8 | r[at + 2];
    for (j = 0; j < nf; j++) {
      if (f[j].kind == r[at] && f[j].has && f[j].publen == pl &&
          (pl == 0 || memcmp(f[j].pub, r + at + 3, pl) == 0)) {
        break;
      }
    }
    if (j == nf) {
      rc = NQEARG;
    } else {
      sec[i] = f[j].sec;
    }
  }
  if (rc == NQOK) rc = derive(pw, pwlen, r, x.hl, &x, sec, okm);
  if (rc == NQOK) {
    rc = nqccpd(okm, 32, okm + 32, 12, r, x.hl, r + x.hl, x.klen,
                r + x.hl + x.klen, NQAEADTAG, key);
  }
  nqwipe(okm, sizeof okm);
  if (rc == NQOK) {
    if (klen != NULL) *klen = x.klen;
  } else if (rc != NQEBUF) {
    nqwipe(key, cap);
  }
  return rc;
}

int nqukkey(const uint8_t *b, size_t n, nqukf *f) {
  static const char lab[] = "noqtis-unlock-key-1";
  int rc;
  if (f == NULL) return NQEARG;
  memset(f, 0, sizeof *f);
  if (b == NULL || n < 32) return NQEARG;
  rc = lab2(lab, sizeof lab, b, n, f->sec);
  if (rc != NQOK) return rc;
  f->kind = NQUKKEY;
  f->has = 1;
  return NQOK;
}

/* ---- PKCS #11 ---- */

/* the public part: type (1 KEM, 2 Ed25519) || alg || serial[16] ||
 * idlen || id || modlen (16 bits) || module || the ciphertext (KEM) or
 * the challenge (32 bytes, Ed25519) */
#define PKEM 1
#define PED 2

/* the secret from the token's answer */
static void p11sec(const uint8_t *a, size_t n, uint8_t sec[32]) {
  static const char lab[] = "noqtis-unlock-p11-1";
  (void)lab2(lab, sizeof lab, a, n, sec);
}

typedef struct {
  int type, alg;
  const uint8_t *serial, *id, *mod, *rest;
  size_t idlen, modlen, restlen;
} p11pub;

static int p11parse(const nqukf *f, p11pub *q) {
  const uint8_t *b = f->pub;
  size_t n = f->publen, at;
  nqksz z;
  memset(q, 0, sizeof q[0]);
  if (f->kind != NQUKP11 || n < 21 || n > NQUKPUB) return NQEDEC;
  q->type = b[0];
  q->alg = b[1];
  q->serial = b + 2;
  q->idlen = b[18];
  if (q->idlen > 32 || n < 21 + q->idlen) return NQEDEC;
  q->id = b + 19;
  at = 19 + q->idlen;
  q->modlen = (size_t)b[at] << 8 | b[at + 1];
  at += 2;
  if (q->modlen < 1 || q->modlen > 255 || n - at < q->modlen) return NQEDEC;
  q->mod = b + at;
  at += q->modlen;
  q->rest = b + at;
  q->restlen = n - at;
  if (q->type == PKEM) {
    if (q->alg < NQMLKEM512 || q->alg > NQMLKEM1024 ||
        nqksize((nqkalg)q->alg, &z) != NQOK || q->restlen != z.ct) {
      return NQEDEC;
    }
  } else if (q->type == PED) {
    if (q->alg != NQED25519 || q->restlen != 32) return NQEDEC;
  } else {
    return NQEDEC;
  }
  return NQOK;
}

int nqukp11(nqp11 *p, const nqp11k *k, const char *module, nqukf *f) {
  uint8_t pk[1568], ss[32], sig[2][64];
  size_t pkn = 0, sn = 0, sn2 = 0, ml, at;
  /* set before use, as nqksize answered NQOK; MSVC cannot tell (C4701) */
  nqksz z = {0, 0, 0, 0};
  int rc;
  if (p == NULL || k == NULL || f == NULL) return NQEARG;
  f->has = 0;
  nqwipe(f->sec, sizeof f->sec);
  if (f->publen == 0) {
    /* enrol */
    nqp11t t[16];
    size_t nt = 0, i;
    if (module == NULL || (ml = strlen(module)) < 1 || ml > 255) {
      return NQEARG;
    }
    if (!(k->kem && k->alg >= NQMLKEM512 && k->alg <= NQMLKEM1024) &&
        !(!k->kem && k->alg == NQED25519)) {
      return NQENOSUP;
    }
    if (k->idlen > 32) return NQEARG;
    /* the logged-in token's serial: the one whose session p has; with
     * several tokens the caller's slot is not known here, so the serial
     * is that of the only token, else empty (any token with the key) */
    rc = nqp11toks(p, t, 16, &nt);
    if (rc != NQOK && rc != NQEBUF) return rc;
    f->kind = NQUKP11;
    f->pub[0] = (uint8_t)(k->kem ? PKEM : PED);
    f->pub[1] = (uint8_t)k->alg;
    memset(f->pub + 2, ' ', 16);
    if (nt == 1) {
      for (i = 0; i < 16 && t[0].serial[i] != '\0'; i++) {
        f->pub[2 + i] = (uint8_t)t[0].serial[i];
      }
    }
    f->pub[18] = (uint8_t)k->idlen;
    memcpy(f->pub + 19, k->id, k->idlen);
    at = 19 + k->idlen;
    f->pub[at] = (uint8_t)(ml >> 8);
    f->pub[at + 1] = (uint8_t)ml;
    memcpy(f->pub + at + 2, module, ml);
    at += 2 + ml;
    if (k->kem) {
      rc = nqp11pub(p, k, pk, sizeof pk, &pkn);
      if (rc == NQOK) rc = nqksize((nqkalg)k->alg, &z);
      if (rc == NQOK) {
        rc = nqenc((nqkalg)k->alg, pk, pkn, f->pub + at, z.ct, ss, 32);
      }
      if (rc == NQOK) {
        p11sec(ss, 32, f->sec);
        f->publen = at + z.ct;
      }
    } else {
      rc = nqrand(f->pub + at, 32);
      if (rc == NQOK) {
        rc = nqp11sign(p, k, f->pub + at, 32, NULL, 0, sig[0], 64, &sn);
      }
      if (rc == NQOK) {
        rc = nqp11sign(p, k, f->pub + at, 32, NULL, 0, sig[1], 64, &sn2);
      }
      /* the same signature twice, or the factor would not open again */
      if (rc == NQOK && (sn != 64 || sn2 != 64 || !nqcteq(sig[0], sig[1], 64))) {
        rc = NQENOSUP;
      }
      if (rc == NQOK) {
        p11sec(sig[0], 64, f->sec);
        f->publen = at + 32;
      }
    }
    nqwipe(ss, sizeof ss);
    nqwipe(sig, sizeof sig);
    if (rc == NQOK) {
      f->has = 1;
    } else {
      memset(f, 0, sizeof *f);
    }
    return rc;
  }
  {
    p11pub q;
    rc = p11parse(f, &q);
    if (rc != NQOK) return rc;
    if (k->idlen != q.idlen || memcmp(k->id, q.id, q.idlen) != 0 ||
        k->alg != q.alg || (k->kem != 0) != (q.type == PKEM)) {
      return NQEARG;
    }
    if (q.type == PKEM) {
      rc = nqp11dec(p, k, q.rest, q.restlen, ss, 32);
      if (rc == NQOK) p11sec(ss, 32, f->sec);
    } else {
      rc = nqp11sign(p, k, q.rest, 32, NULL, 0, sig[0], 64, &sn);
      if (rc == NQOK && sn != 64) rc = NQEVRFY;
      if (rc == NQOK) p11sec(sig[0], 64, f->sec);
    }
    nqwipe(ss, sizeof ss);
    nqwipe(sig, sizeof sig);
    if (rc == NQOK) {
      f->has = 1;
    } else {
      nqwipe(f->sec, sizeof f->sec);
    }
    return rc;
  }
}

/* the key of f's public part on the token in slot, through a session of
 * its own: NQOK with f's secret, NQEARG when the token has no such key */
static int p11slot(const char *mod, unsigned long slot, const char *pin,
                   size_t pinlen, const p11pub *q, nqukf *f) {
  nqp11 *p = NULL;
  nqp11k *k = NULL;
  size_t nk = 0, i;
  int rc = nqp11open(mod, &p);
  if (rc != NQOK) return rc;
  rc = nqp11login(p, slot, pin, pin != NULL ? pinlen : 0);
  if (rc == NQOK) {
    k = (nqp11k *)nqmal(64 * sizeof *k);
    if (k == NULL) rc = NQEMEM;
  }
  if (rc == NQOK) {
    rc = nqp11keys(p, k, 64, &nk);
    if (rc == NQEBUF) {
      nk = 64;
      rc = NQOK;
    }
  }
  if (rc == NQOK) {
    for (i = 0; i < nk; i++) {
      if (k[i].idlen == q->idlen && memcmp(k[i].id, q->id, q->idlen) == 0 &&
          k[i].alg == q->alg && (k[i].kem != 0) == (q->type == PKEM)) {
        break;
      }
    }
    rc = i < nk ? nqukp11(p, &k[i], NULL, f) : NQEARG;
  }
  if (k != NULL) nqfree(k, 64 * sizeof *k);
  nqp11close(p);
  return rc;
}

/* 1 when the module a record names may be loaded: the record is read
 * before anything authenticates it, and a library loaded runs its code.
 * An absolute path; on POSIX the file, after links, and every folder
 * above it owned by root or this user and writable by no one else
 * (a folder that is, sticky as /tmp, still is fine); as root, by root
 * alone and not writable by its group either. The path to load into use
 * (cap bytes): on POSIX the one checked, its links resolved, so a link
 * on the path as named, which another user may point elsewhere between
 * the check and the load, is not followed again. */
static int modok(const char *mod, char *use, size_t cap) {
#ifdef MODCHK
  char rp[PATH_MAX];
  struct stat st;
  uid_t me = geteuid();
  mode_t w = me == 0 ? (mode_t)022 : (mode_t)002;
  char *s;
  if (mod[0] != '/' || strlen(mod) >= sizeof rp || realpath(mod, rp) == NULL)
    return 0;
  if (strlen(rp) >= cap) return 0;
  memcpy(use, rp, strlen(rp) + 1);
  if (stat(rp, &st) != 0 || !S_ISREG(st.st_mode) ||
      (st.st_uid != 0 && st.st_uid != me) || (st.st_mode & w) != 0)
    return 0;
  while ((s = strrchr(rp, '/')) != NULL) {
    s[s == rp ? 1 : 0] = '\0';
    if (stat(rp, &st) != 0 || (st.st_uid != 0 && st.st_uid != me) ||
        ((st.st_mode & w) != 0 && (st.st_mode & S_ISVTX) == 0))
      return 0;
    if (s == rp) break;
  }
  return 1;
#else
  /* Windows: a drive or a share, never a name the loader searches for */
  if (strlen(mod) >= cap) return 0;
  memcpy(use, mod, strlen(mod) + 1);
  return (((mod[0] >= 'A' && mod[0] <= 'Z') ||
           (mod[0] >= 'a' && mod[0] <= 'z')) &&
          mod[1] == ':' && (mod[2] == '\\' || mod[2] == '/')) ||
         (mod[0] == '\\' && mod[1] == '\\');
#endif
}

int nqukp11at(const char *pin, size_t pinlen, nqukf *f) {
  char mod[256], use[4096];
  nqp11 *p = NULL;
  nqp11t t[16];
  size_t nt = 0, i, j;
  int rc, any, last = NQEARG;
  p11pub q;
  if (f == NULL) return NQEARG;
  f->has = 0;
  rc = p11parse(f, &q);
  if (rc != NQOK) return rc;
  memcpy(mod, q.mod, q.modlen);
  mod[q.modlen] = '\0';
  if (strlen(mod) != q.modlen) return NQEDEC;
  if (!modok(mod, use, sizeof use)) return NQELIM;
  rc = nqp11open(use, &p);
  if (rc != NQOK) return rc;
  rc = nqp11toks(p, t, 16, &nt);
  if (rc == NQEBUF) {
    nt = 16;
    rc = NQOK;
  }
  nqp11close(p);
  if (rc != NQOK) return rc;
  /* the token of that serial; a blank serial (several tokens were
   * present at enrolment): each token in turn, the first that has the
   * key; a wrong PIN on any is said */
  any = 1;
  for (i = 0; i < 16; i++) any &= q.serial[i] == ' ';
  for (i = 0; i < nt; i++) {
    uint8_t s[16];
    memset(s, ' ', 16);
    for (j = 0; j < 16 && t[i].serial[j] != '\0'; j++) {
      s[j] = (uint8_t)t[i].serial[j];
    }
    if (!any && memcmp(s, q.serial, 16) != 0) continue;
    rc = p11slot(use, t[i].slot, pin, pinlen, &q, f);
    if (rc == NQOK) return NQOK;
    if (rc == NQEVRFY || last == NQEARG) last = rc;
  }
  return last;
}

/* ---- FIDO2 ---- */

#ifndef NQFIDO
int nqukfido(const char *dev, const char *pin, nqukf *f) {
  (void)dev;
  (void)pin;
  if (f == NULL) return NQEARG;
  f->has = 0;
  return NQENOSUP;
}

int nqukfidopin(const char *dev, int *tries) {
  (void)dev;
  if (tries == NULL) return NQEARG;
  *tries = -1;
  return NQENOSUP;
}
#else
/* the public part: rp id length || "noqtis" || credential id length (16
 * bits) || credential id || hmac salt (32) */
#define RP "noqtis"

static int fdev(const char *path, fido_dev_t **d) {
  fido_dev_info_t *di = NULL;
  size_t n = 0;
  char p[1024];
  *d = NULL;
  if (path == NULL) {
    if ((di = fido_dev_info_new(16)) == NULL) return NQEMEM;
    if (fido_dev_info_manifest(di, 16, &n) != FIDO_OK || n == 0) {
      fido_dev_info_free(&di, 16);
      return NQEIO;
    }
    snprintf(p, sizeof p, "%s", fido_dev_info_path(fido_dev_info_ptr(di, 0)));
    fido_dev_info_free(&di, 16);
    path = p;
  }
  if ((*d = fido_dev_new()) == NULL) return NQEMEM;
  if (fido_dev_open(*d, path) != FIDO_OK) {
    fido_dev_free(d);
    return NQEIO;
  }
  return NQOK;
}

/* libfido2's answer as noqtis's: a wrong PIN, and one the authenticator
 * blocked (no tries left), NQEVRFY; blocked until it is plugged in
 * again (too many wrong PINs in a row), NQELIM; a PIN it needs and was
 * not given, or has none set, NQEARG; anything else NQEIO */
static int fderr(int r) {
  switch (r) {
  case FIDO_OK:
    return NQOK;
  case FIDO_ERR_PIN_INVALID:
  case FIDO_ERR_PIN_BLOCKED:
    return NQEVRFY;
  case FIDO_ERR_PIN_AUTH_BLOCKED:
    return NQELIM;
  case FIDO_ERR_PIN_REQUIRED:
  case FIDO_ERR_PIN_NOT_SET:
    return NQEARG;
  default:
    return NQEIO;
  }
}

/* the hmac-secret of the credential (id, idlen) for salt */
static int fdask(fido_dev_t *d, const char *pin, const uint8_t *id,
                 size_t idlen, const uint8_t salt[32], uint8_t sec[32]) {
  fido_assert_t *a = fido_assert_new();
  uint8_t cdh[32];
  int rc = NQOK;
  if (a == NULL) return NQEMEM;
  if (nqrand(cdh, sizeof cdh) != NQOK) rc = NQERNG;
  if (rc == NQOK &&
      (fido_assert_set_clientdata_hash(a, cdh, sizeof cdh) != FIDO_OK ||
       fido_assert_set_rp(a, RP) != FIDO_OK ||
       fido_assert_allow_cred(a, id, idlen) != FIDO_OK ||
       fido_assert_set_extensions(a, FIDO_EXT_HMAC_SECRET) != FIDO_OK ||
       fido_assert_set_hmac_salt(a, salt, 32) != FIDO_OK ||
       fido_assert_set_up(a, FIDO_OPT_TRUE) != FIDO_OK)) {
    rc = NQEARG;
  }
  if (rc == NQOK) rc = fderr(fido_dev_get_assert(d, a, pin));
  if (rc == NQOK) {
    if (fido_assert_count(a) != 1 || fido_assert_hmac_secret_len(a, 0) != 32) {
      rc = NQEIO;
    } else {
      memcpy(sec, fido_assert_hmac_secret_ptr(a, 0), 32);
    }
  }
  fido_assert_free(&a);
  return rc;
}

int nqukfido(const char *dev, const char *pin, nqukf *f) {
  fido_dev_t *d = NULL;
  int rc;
  if (f == NULL) return NQEARG;
  f->has = 0;
  nqwipe(f->sec, sizeof f->sec);
  fido_init(0);
  if (f->publen == 0) {
    fido_cred_t *c = fido_cred_new();
    uint8_t cdh[32], uid[32];
    size_t il = 0, at;
    if (c == NULL) return NQEMEM;
    rc = nqrand(cdh, 32);
    if (rc == NQOK) rc = nqrand(uid, 32);
    if (rc == NQOK &&
        (fido_cred_set_type(c, COSE_ES256) != FIDO_OK ||
         fido_cred_set_clientdata_hash(c, cdh, 32) != FIDO_OK ||
         fido_cred_set_rp(c, RP, RP) != FIDO_OK ||
         fido_cred_set_user(c, uid, 32, RP, NULL, NULL) != FIDO_OK ||
         fido_cred_set_extensions(c, FIDO_EXT_HMAC_SECRET) != FIDO_OK ||
         fido_cred_set_rk(c, FIDO_OPT_FALSE) != FIDO_OK)) {
      rc = NQEARG;
    }
    if (rc == NQOK) rc = fdev(dev, &d);
    if (rc == NQOK) rc = fderr(fido_dev_make_cred(d, c, pin));
    if (rc == NQOK) {
      il = fido_cred_id_len(c);
      if (il < 1 || il > NQUKPUB - 3 - sizeof RP - 32) rc = NQEIO;
    }
    if (rc == NQOK) {
      f->kind = NQUKFIDO;
      f->pub[0] = (uint8_t)(sizeof RP - 1);
      memcpy(f->pub + 1, RP, sizeof RP - 1);
      at = sizeof RP;
      f->pub[at] = (uint8_t)(il >> 8);
      f->pub[at + 1] = (uint8_t)il;
      memcpy(f->pub + at + 2, fido_cred_id_ptr(c), il);
      at += 2 + il;
      rc = nqrand(f->pub + at, 32);
      if (rc == NQOK) {
        rc = fdask(d, pin, f->pub + sizeof RP + 2, il, f->pub + at, f->sec);
      }
      if (rc == NQOK) f->publen = at + 32;
    }
    fido_cred_free(&c);
  } else {
    size_t at = (size_t)f->pub[0] + 1, il;
    rc = NQOK;
    if (f->kind != NQUKFIDO || f->publen > NQUKPUB ||
        f->publen < at + 2 + 32) {
      rc = NQEDEC;
    } else {
      il = (size_t)f->pub[at] << 8 | f->pub[at + 1];
      if (f->publen != at + 2 + il + 32 || il < 1) rc = NQEDEC;
      if (rc == NQOK) rc = fdev(dev, &d);
      if (rc == NQOK) {
        rc = fdask(d, pin, f->pub + at + 2, il, f->pub + at + 2 + il, f->sec);
      }
    }
  }
  if (d != NULL) {
    fido_dev_close(d);
    fido_dev_free(&d);
  }
  if (rc == NQOK) {
    f->has = 1;
  } else {
    nqwipe(f->sec, sizeof f->sec);
    if (f->kind == NQUKFIDO && !f->has && f->publen == 0) f->kind = 0;
  }
  return rc;
}

int nqukfidopin(const char *dev, int *tries) {
  fido_dev_t *d = NULL;
  int rc, n = -1;
  if (tries == NULL) return NQEARG;
  *tries = -1;
  fido_init(0);
  rc = fdev(dev, &d);
  if (rc == NQOK && fido_dev_get_retry_count(d, &n) != FIDO_OK) rc = NQEIO;
  if (rc == NQOK) *tries = n;
  if (d != NULL) {
    fido_dev_close(d);
    fido_dev_free(&d);
  }
  return rc;
}
#endif
