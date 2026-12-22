/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/*
 * noqtis gpg and noqtis gpgv: the part of gpg's and gpgv's command line
 * that git, apt, apt-ftparchive and reprepro scripts, rpm and people at
 * a shell use, over the version 6 OpenPGP keys of `noqtis pgp`. Run as
 * gpg or gpgv (a link of that name) it takes the same arguments. Every
 * option it does not know is refused by name, never passed over.
 *
 * Keys come from a keyring folder (--homedir, $NOQTIS_PGP_HOME or
 * ~/.noqtis/pgp: every file in it, armored or binary, each holding one
 * or more keys or certificates) or from --keyring files. Signing with
 * several -u keys writes every signature into one output. A
 * verification passes when the signatures of at least --signatures
 * keys of the keyring verify (by default all of them) and none of the
 * keyring's keys has a signature that does not; the [GNUPG:] status
 * lines are gpg's (doc/DETAILS of GnuPG).
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L /* setenv, mkdtemp, O_NOFOLLOW */
#if defined(__NetBSD__)
#define _NETBSD_SOURCE 1
#endif
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE /* mkdtemp, O_NOFOLLOW are hidden under POSIX */
#endif
#endif
#include "cli.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <io.h>
#else
#include <dirent.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#ifdef __linux__
#include <sys/prctl.h>
#endif

#define KMAX ((size_t)1 << 18) /* one key or certificate */
#define GMAXK 64               /* keys in a keyring */
#define GMAXS 32               /* signatures in one file */
/* how far ahead of the system clock a signature may be dated: Sequoia's
 * clock-skew tolerance (30 minutes). Beyond it a signature, or a key's
 * self-signature, is from the future, and is not taken */
#define GSKEW 1800

static const char *gme = "gpg"; /* the name messages go under */

/* ---- packets ---- */

/* the header of the packet at p[at]: its tag, the header's length and
 * the body's; NQEDEC when it is not a packet whole within n (partial
 * lengths are not taken: no key or signature has them) */
static int pkthdr(const uint8_t *p, size_t n, size_t at, int *tag,
                  size_t *hl, size_t *bl) {
  uint8_t c;
  size_t r = n - at;
  if (at >= n || (p[at] & 0x80) == 0) return NQEDEC;
  c = p[at];
  if (c & 0x40) { /* new format */
    *tag = c & 0x3f;
    if (r < 2) return NQEDEC;
    if (p[at + 1] < 192) {
      *hl = 2;
      *bl = p[at + 1];
    } else if (p[at + 1] < 224) {
      if (r < 3) return NQEDEC;
      *hl = 3;
      *bl = (((size_t)p[at + 1] - 192) << 8) + p[at + 2] + 192;
    } else if (p[at + 1] == 255) {
      if (r < 6) return NQEDEC;
      *hl = 6;
      *bl = ((size_t)p[at + 2] << 24) | ((size_t)p[at + 3] << 16) |
            ((size_t)p[at + 4] << 8) | p[at + 5];
    } else {
      return NQEDEC; /* partial */
    }
  } else { /* old format */
    int lt = c & 3, i, k = lt == 0 ? 1 : lt == 1 ? 2 : 4;
    *tag = (c >> 2) & 0x0f;
    if (lt == 3 || r < (size_t)k + 1) return NQEDEC;
    *hl = (size_t)k + 1;
    *bl = 0;
    for (i = 0; i < k; i++) *bl = (*bl << 8) | p[at + 1 + (size_t)i];
  }
  if (*bl > r - *hl) return NQEDEC;
  return NQOK;
}

/* whether the packets at p are a signed message (a one-pass signature,
 * literal or compressed data among them) rather than signatures alone,
 * which are a detached signature */
/* the offset of the first line of t (n bytes) that begins "-----BEGIN
 * PGP ", or n: GnuPG reads an armored block after any text, so its
 * rules are held to that block wherever it starts (E01) */
static size_t armat(const uint8_t *t, size_t n) {
  static const char b[] = "-----BEGIN PGP ";
  size_t i = 0;
  for (;;) {
    const uint8_t *nl;
    if (n - i >= sizeof b - 1 && memcmp(t + i, b, sizeof b - 1) == 0)
      return i;
    nl = (const uint8_t *)memchr(t + i, '\n', n - i);
    if (nl == NULL) return n;
    i = (size_t)(nl - t) + 1;
  }
}

static int ismsg(const uint8_t *p, size_t n) {
  size_t at = 0, hl, bl;
  int tag;
  while (at < n && (p[at] & 0x80) != 0) {
    /* the tag of the header, whatever its length is */
    tag = p[at] & 0x40 ? p[at] & 0x3f : (p[at] >> 2) & 0x0f;
    if (tag == 4 || tag == 8 || tag == 11) return 1;
    if (pkthdr(p, n, at, &tag, &hl, &bl) != NQOK) return 0;
    at += hl + bl;
  }
  return 0;
}

/* the armor checksum line of RFC 4880 section 6.1 ("=" and the CRC-24
 * of b in base64) into o (6 bytes and a line end): GnuPG's gpgv reads a
 * cleartext signature whose armor has none and no padding as "no valid
 * OpenPGP data found" (exit status 2) after its good signature, and
 * refuses an armor whose checksum line is wrong ("CRC error") */
static void crc24(const uint8_t *b, size_t n, char o[7]) {
  static const char a[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  uint32_t c = 0xB704CEu;
  size_t i;
  int k;
  for (i = 0; i < n; i++) {
    c ^= (uint32_t)b[i] << 16;
    for (k = 0; k < 8; k++) {
      c <<= 1;
      if (c & 0x1000000u) c ^= 0x1864CFBu;
    }
  }
  c &= 0xFFFFFFu;
  o[0] = '=';
  o[1] = a[(c >> 18) & 63];
  o[2] = a[(c >> 12) & 63];
  o[3] = a[(c >> 6) & 63];
  o[4] = a[c & 63];
  o[5] = '\n';
  o[6] = '\0';
}

/* whether the armor t[b..e) (one block, decoded to the got bytes d)
 * has a checksum line ("=" and four characters, RFC 4880 section 6.1)
 * that is not d's: 1 when it is wrong. RFC 9580 lets a reader pass a
 * wrong one over, and the library does; GnuPG's gpgv refuses it, and so
 * does noqtis gpg, whichever system gpgv is installed */
static int crcbad(const char *t, size_t b, size_t e, const uint8_t *d,
                  size_t got) {
  size_t i = b, j, k;
  char ck[7];
  while (i < e) {
    for (j = i; j < e && t[j] != '\n'; j++)
      ;
    k = j;
    while (k > i && (t[k - 1] == '\r' || t[k - 1] == ' ' || t[k - 1] == '\t'))
      k--;
    if (k - i == 5 && t[i] == '=') {
      crc24(d, got, ck);
      return memcmp(t + i, ck, 5) != 0;
    }
    i = j + 1;
  }
  return 0;
}

/* the armor blocks labelled "-----BEGIN PGP <label>" in t (n bytes)
 * turned to binary and appended to *o (a buffer of cap, grown); the
 * count of blocks, or -1 on a block that does not decode, or with crc
 * one whose checksum line is wrong (crcbad) */
static int dearmall(const char *t, size_t n, const char *label,
                    uint8_t **o, size_t *on, size_t *cap, int crc) {
  char beg[64], end[64];
  size_t bl, i = 0;
  int cnt = 0, kind;
  snprintf(beg, sizeof beg, "-----BEGIN PGP %s-----", label);
  snprintf(end, sizeof end, "-----END PGP %s-----", label);
  bl = strlen(beg);
  while (i + bl <= n) {
    const char *b = NULL, *e = NULL;
    size_t j, en = strlen(end), len, got = 0;
    for (j = i; j + bl <= n; j++)
      if ((j == 0 || t[j - 1] == '\n') && memcmp(t + j, beg, bl) == 0) {
        b = t + j;
        break;
      }
    if (b == NULL) break;
    for (j = (size_t)(b - t) + bl; j + en <= n; j++)
      if (t[j - 1] == '\n' && memcmp(t + j, end, en) == 0) {
        e = t + j + en;
        break;
      }
    if (e == NULL) return -1;
    len = (size_t)(e - b);
    if (*on + len > *cap) {
      /* grown by a fresh buffer, the old one wiped: a private key block
       * decodes to secret key material, which realloc would leave
       * behind in the heap */
      size_t nc = *on + len + 4096;
      uint8_t *nb = (uint8_t *)malloc(nc);
      if (nb == NULL) return -1;
      if (*o != NULL) {
        memcpy(nb, *o, *on);
        ncfree(*o, *cap, 1);
      }
      *o = nb;
      *cap = nc;
    }
    if (nqpgpdearm(b, len, &kind, *o + *on, *cap - *on, &got) != NQOK)
      return -1;
    if (crc && crcbad(t, (size_t)(b - t), (size_t)(e - t), *o + *on, got)) {
      ncmsg(gme, "an armor's checksum line is wrong (CRC error, as GnuPG "
            "says)");
      return -1;
    }
    *on += got;
    cnt++;
    i = (size_t)(e - t);
  }
  return cnt;
}

/* ---- keyrings ---- */

typedef struct {
  uint8_t *b; /* the transferable key, binary */
  size_t n;
  nqpgpk f;
  int used; /* signed (verify) */
} gkey;

typedef struct {
  gkey k[GMAXK];
  int n;
  /* keys of noqtis's kind (version 6, or of no version OpenPGP has)
   * that could not be read: damaged, revoked; and keyring files that
   * could not be opened */
  int other;
  /* keys of a kind it does not read (versions 3, 4 and 5, other
   * algorithms), kept for the system's gpgv (gdeleg) */
  uint8_t *cls;
  size_t clsn;
  int ncls;
  /* secret parts alone (pgp export --secret-only), joined to their
   * certificates once the keyring is read (ringjoin) */
  uint8_t *so[GMAXK];
  size_t son[GMAXK];
  int nso;
  /* copies of a classical key merged into its first (clsmerge) */
  int dup;
  /* reading a --keyring file whose keys are armored (armf), and how many
   * classical keys such files held (carm): GnuPG's gpgv reads no armored
   * keyring, gpgv-sq does, so they are read by neither (S03) */
  int armf, carm;
} gring;

static void ringfree(gring *r) {
  int i;
  for (i = 0; i < r->n; i++) ncfree(r->k[i].b, r->k[i].n, r->k[i].f.secret);
  for (i = 0; i < r->nso; i++) ncfree(r->so[i], r->son[i], 1);
  free(r->cls);
  r->cls = NULL;
  r->clsn = 0;
  r->n = 0;
  r->nso = 0;
}

/* the transferable keys in the binary b, one from each Public-Key or
 * Secret-Key packet to the next */
static int ringbin(gring *r, const uint8_t *b, size_t n, const char *src) {
  size_t at = 0, st = 0, hl = 0, bl = 0;
  int tag = 0, have = 0, sttag = 0;
  for (;;) {
    int end = at >= n;
    if (!end && pkthdr(b, n, at, &tag, &hl, &bl) != NQOK) {
      ncmsg(gme, "%s: not OpenPGP keys", ncesc(src));
      return NCUSE;
    }
    if (end || tag == 5 || tag == 6) {
      if (have) {
        nqpgpk f;
        int rc = nqpgpinfo(b + st, at - st, &f), t0;
        size_t h0, l0;
        /* noqtis's kind is a key of version 6. One of version 2 to 5
         * (LibrePGP's version 5, as GnuPG 2.4 makes for Ed448 and GnuPG
         * 2.5 for its post-quantum keys) is a classical key like those
         * of version 4: the system's gpgv's, where it can affect the
         * signatures made by itself alone, never a key of noqtis's kind
         * that could not be read, which refuses every classical file
         * (unread). A version no OpenPGP has is a damaged key, which
         * may have been the post-quantum one: still that */
        if (rc != NQOK && rc != NQENOSUP &&
            pkthdr(b, n, st, &t0, &h0, &l0) == NQOK && l0 > 0 &&
            b[st + h0] >= 2 && b[st + h0] <= 5)
          rc = NQENOSUP;
        if (rc == NQENOSUP && r->armf > 0) {
          /* a classical key in an armored --keyring file: not kept
           * for the system's gpgv, as GnuPG's reads no armored
           * keyring (gpgv-sq would, so it would depend on which is
           * installed) */
          r->carm++;
        } else if (rc == NQENOSUP) {
          /* a classical key (gpg's version 4): not one of noqtis's,
           * and no part of what must sign; kept for the system's
           * gpgv */
          uint8_t *c = (uint8_t *)realloc(r->cls, r->clsn + (at - st));
          if (c == NULL) return nclib(gme, "memory", NQEMEM);
          memcpy(c + r->clsn, b + st, at - st);
          r->cls = c;
          r->clsn += at - st;
          r->ncls++;
        } else if (rc == NQOK) {
          gkey *k;
          if (r->n == GMAXK) {
            ncmsg(gme, "more than %d keys in the keyring", GMAXK);
            return NCUSE;
          }
          k = &r->k[r->n];
          k->b = (uint8_t *)malloc(at - st);
          if (k->b == NULL) return nclib(gme, "memory", NQEMEM);
          memcpy(k->b, b + st, at - st);
          k->n = at - st;
          k->f = f;
          k->used = 0;
          r->n++;
        } else if (sttag == 5 && r->nso < GMAXK &&
                   (r->so[r->nso] = (uint8_t *)malloc(at - st)) != NULL) {
          /* a secret part alone, maybe: kept for ringjoin */
          memcpy(r->so[r->nso], b + st, at - st);
          r->son[r->nso++] = at - st;
        } else {
          r->other++;
        }
      }
      if (end) break;
      st = at;
      sttag = tag;
      have = 1;
    }
    at += hl + bl;
  }
  return NCOK;
}

/* each secret part alone joined to the certificate it belongs to
 * (nqpgpjoin), which it then replaces: the whole secret key again */
static void ringjoin(gring *r) {
  int i, j;
  for (i = 0; i < r->nso; i++) {
    int done = 0;
    for (j = 0; j < r->n && !done; j++) {
      uint8_t *o;
      size_t on = 0;
      nqpgpk f;
      if (r->k[j].f.secret ||
          nqpgpjoin(r->so[i], r->son[i], r->k[j].b, r->k[j].n, NULL, 0,
                    &on) != NQOK)
        continue;
      o = (uint8_t *)malloc(on);
      if (o == NULL) continue;
      if (nqpgpjoin(r->so[i], r->son[i], r->k[j].b, r->k[j].n, o, on,
                    &on) != NQOK ||
          nqpgpinfo(o, on, &f) != NQOK) {
        ncfree(o, on, 1);
        continue;
      }
      ncfree(r->k[j].b, r->k[j].n, 0);
      r->k[j].b = o;
      r->k[j].n = on;
      r->k[j].f = f;
      done = 1;
    }
    if (!done) {
      ncmsg(gme, "a secret key there was exported with --secret-only, and "
            "its certificate is not beside it: put the certificate (its "
            ".pub, or the keyring it is in) in the same place");
      r->other++;
    }
  }
}

static int nopermw; /* --no-permission-warning */
static int special; /* --enable-special-filenames: -&n is descriptor n */

/* a secret key in path (of the mode mode, -1: not known yet), which a
 * group or others can read: said, as gpg says it (not on Windows, whose
 * files have no such modes) */
static void permsec(const char *path, long mode) {
#ifndef _WIN32
  struct stat st;
  if (mode < 0 && stat(path, &st) == 0) mode = (long)st.st_mode;
  if (!nopermw && mode >= 0 && (mode & (S_IRGRP | S_IROTH)) != 0)
    ncmsg(gme, "warning: %s holds a secret key and can be read by a "
          "group or by others (chmod 600 it)", ncesc(path));
#else
  (void)path;
  (void)mode;
#endif
}

/* the keys in b (bn bytes, read from path, of the mode mode or -1),
 * armored or binary; b is wiped and freed */
static int ringmem(gring *r, uint8_t *b, size_t bn, const char *path,
                   long mode) {
  uint8_t *o = NULL;
  size_t on = 0, cap = 0;
  int rc, c1, c2, i, n0 = r->n, s0 = r->nso;
  c1 = dearmall((const char *)b, bn, "PUBLIC KEY BLOCK", &o, &on, &cap, 0);
  c2 = c1 < 0 ? -1
              : dearmall((const char *)b, bn, "PRIVATE KEY BLOCK", &o, &on,
                         &cap, 0);
  if (c1 < 0 || c2 < 0) {
    ncmsg(gme, "%s: an armored key there does not decode", ncesc(path));
    rc = NCUSE;
  } else if (c1 + c2 > 0) {
    /* armf -1: a --keyring file (ringfile); 1 while its armor is read */
    r->armf = r->armf < 0;
    rc = ringbin(r, o, on, path);
    r->armf = r->armf ? -1 : 0;
  } else {
    rc = bn == 0 ? NCOK : ringbin(r, b, bn, path);
  }
  ncfree(b, bn, 1);
  if (o != NULL) ncfree(o, cap, 1);
  /* the secret keys it held, whole or a secret part alone */
  for (i = n0; i < r->n && !r->k[i].f.secret; i++)
    ;
  if (i < r->n || r->nso > s0) permsec(path, mode);
  return rc;
}

static int ringfile(gring *r, const char *path) {
  uint8_t *b = NULL;
  size_t bn = 0;
  int rc;
  if (ncrdx(path, 1, NCRDMAX, &b, &bn) != NQOK) {
    ncmsg(gme, "cannot read the keyring %s%s", ncesc(path), ncwhy());
    return NCUSE;
  }
  r->armf = -1;
  rc = ringmem(r, b, bn, path, -1);
  r->armf = 0;
  return rc;
}

#ifndef _WIN32
/* a file of the keyring folder, opened where it is (no link followed,
 * no wait on a FIFO) and read from that descriptor, so what is checked
 * is what is read: NCOK, also for what is passed over */
static int ringent(gring *r, const char *path) {
  struct stat st;
  uint8_t *b = NULL, *nb;
  size_t bn = 0, cap = 0;
  ssize_t k;
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    /* gone meanwhile: no key */
    if (errno == ENOENT) return NCOK;
    /* a link (ELOOP; EMLINK on FreeBSD, EFTYPE on NetBSD), or a file
     * this user cannot open: not read, and, as a key it might hold
     * must still sign, counted as a key that could not be read */
    if (nclnk(errno))
      ncmsg(gme, "%s is a link: not read (put the key itself there)",
            ncesc(path));
    else
      ncmsg(gme, "cannot read the keyring %s: %s", ncesc(path),
            strerror(errno));
    r->other++;
    return NCOK;
  }
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    /* a folder, FIFO or socket there: no key read, counted the same */
    ncmsg(gme, "%s is not a file: not read (keep only keys there)",
          ncesc(path));
    close(fd);
    r->other++;
    return NCOK;
  }
  for (;;) {
    if (bn == cap) {
      size_t nc = cap == 0 ? 4096 : cap * 2;
      if (nc > NCRDMAX + 1 || (nb = (uint8_t *)malloc(nc)) == NULL) {
        ncfree(b, cap, 1);
        close(fd);
        ncmsg(gme, "cannot read the keyring %s: %s", ncesc(path),
              nc > NCRDMAX + 1 ? "larger than 1 GiB" : "no memory");
        return NCUSE;
      }
      if (bn > 0) memcpy(nb, b, bn);
      ncfree(b, cap, 1);
      b = nb;
      cap = nc;
    }
    k = read(fd, b + bn, cap - bn);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) break;
    bn += (size_t)k;
  }
  close(fd);
  if (k < 0) {
    ncmsg(gme, "cannot read the keyring %s: %s", ncesc(path),
          strerror(errno));
    ncfree(b, cap, 1);
    return NCUSE;
  }
  if (cap > bn) nqwipe(b + bn, cap - bn);
  return ringmem(r, b, bn, path, (long)st.st_mode);
}
#endif

/* a/b into o: 0, or -1 when it does not fit */
static int join(char *o, size_t cap, const char *a, const char *b) {
  size_t x = strlen(a), y = strlen(b);
  if (x + y + 2 > cap) return -1;
  memcpy(o, a, x);
  o[x] = '/';
  memcpy(o + x + 1, b, y + 1);
  return 0;
}

static const char *homeopt;
static char homebuf[4200];

static const char *home(void) {
  const char *h;
  if (homeopt != NULL) return homeopt;
  h = getenv("NOQTIS_PGP_HOME");
  if (h != NULL && *h != '\0') return h;
#ifdef _WIN32
  h = getenv("USERPROFILE");
#else
  h = getenv("HOME");
#endif
  if (h == NULL) return NULL;
  return join(homebuf, sizeof homebuf, h, ".noqtis/pgp") == 0 ? homebuf
                                                               : NULL;
}

/* every file in the keyring folder */
static int ringdir(gring *r) {
  const char *d = home();
#ifdef _WIN32
  (void)r;
  ncmsg(gme, "on Windows give the keys with --keyring <file>; the "
        "keyring folder %s is not read", d != NULL ? d : "");
  return NCUSE;
#else
  DIR *dp;
  struct dirent *e;
  char p[4400];
  struct stat st;
  int rc = NCOK;
  if (d == NULL) {
    ncmsg(gme, "no keyring: set --homedir, NOQTIS_PGP_HOME or HOME");
    return NCUSE;
  }
  dp = opendir(d);
  if (dp == NULL) return NCOK; /* no folder: no keys */
  /* one who can write there can add a key every verification trusts */
  if (!nopermw && stat(d, &st) == 0 &&
      (st.st_mode & (S_IWGRP | S_IWOTH)) != 0)
    ncmsg(gme, "warning: the keyring folder %s can be written by a group "
          "or by others, who could put their keys in it (chmod 700 it)",
          ncesc(d));
  while (rc == NCOK && (e = readdir(dp)) != NULL) {
    if (e->d_name[0] == '.') continue;
    if (join(p, sizeof p, d, e->d_name) != 0) continue;
    rc = ringent(r, p);
  }
  closedir(dp);
  return rc;
#endif
}

/* --keyring f: a name without a slash is in the keyring folder, as gpg
 * has it */
static int ringopt(gring *r, const char *f) {
  char p[4400];
  const char *d;
  if (strchr(f, '/') != NULL
#ifdef _WIN32
      || strchr(f, '\\') != NULL
#endif
      || (d = home()) == NULL)
    return ringfile(r, f);
  if (join(p, sizeof p, d, f) != 0) return ringfile(r, f);
  return ringfile(r, p);
}

/* ---- names of keys ---- */

/* in capitals, as gpg writes fingerprints and key IDs (status lines
 * are read by programs that compare them as text) */
static void hex(const uint8_t *b, size_t n, char *o) {
  size_t i;
  nchexe(b, n, o);
  for (i = 0; i < 2 * n; i++) o[i] = (char)toupper((unsigned char)o[i]);
  o[2 * n] = '\0';
}

/* the key ID of a status line: RFC 9580's (the first 8 bytes of the
 * version 6 fingerprint), but in gpgv mode bytes 13 to 20, the 16 hex
 * digits apt compares a long key ID with (it reads a fingerprint as a
 * 40-digit version 4 one) */
static int gpgvmode;
static void keyid(const uint8_t fp[32], char o[17]) {
  hex(fp + (gpgvmode ? 12 : 0), 8, o);
}

static int same(const char *a, const char *b) {
  for (; *a != '\0' && *b != '\0'; a++, b++)
    if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
  return *a == *b;
}

static const char *algn(int a) {
  switch (a) {
  case NQPGPED25519:
    return "Ed25519";
  case NQPGPMLDSA65:
    return "ML-DSA-65+Ed25519";
  case NQPGPMLDSA87:
    return "ML-DSA-87+Ed448";
  case NQPGPSLH128S:
    return "SLH-DSA-SHAKE-128s";
  case NQPGPSLH128F:
    return "SLH-DSA-SHAKE-128f";
  case NQPGPSLH256S:
    return "SLH-DSA-SHAKE-256s";
  default:
    return "an algorithm not taken here";
  }
}

/* the key spec names k: a fingerprint or a key ID in hex (0x and a
 * trailing ! allowed), else a part of the user ID, case ignored */
static int named(const gkey *k, const char *spec) {
  char fp[65], s[80];
  size_t n, i;
  if (spec[0] == '0' && (spec[1] == 'x' || spec[1] == 'X')) spec += 2;
  n = strlen(spec);
  if (n > 0 && spec[n - 1] == '!') n--;
  if (n < sizeof s && (n == 16 || n == 64)) {
    for (i = 0; i < n && isxdigit((unsigned char)spec[i]); i++)
      s[i] = (char)toupper((unsigned char)spec[i]);
    if (i == n) {
      hex(k->f.fp, 32, fp);
      return memcmp(fp, s, n) == 0;
    }
  }
  for (i = 0; k->f.uid[i] != '\0'; i++) {
    size_t j;
    for (j = 0; spec[j] != '\0' && k->f.uid[i + j] != '\0' &&
                tolower((unsigned char)k->f.uid[i + j]) ==
                    tolower((unsigned char)spec[j]);
         j++)
      ;
    if (spec[j] == '\0' && j > 0) return 1;
  }
  return 0;
}

/* the one secret key spec names */
static int findsec(const gring *r, const char *spec) {
  int i, at = -1;
  for (i = 0; i < r->n; i++) {
    if (!r->k[i].f.secret || !named(&r->k[i], spec)) continue;
    if (at >= 0 && memcmp(r->k[at].f.fp, r->k[i].f.fp, 32) != 0) {
      ncmsg(gme, "\"%s\" names more than one secret key: give its "
            "fingerprint", ncesc(spec));
      return -2;
    }
    at = i;
  }
  if (at < 0)
    ncmsg(gme, "no secret key \"%s\" in the keyring%s", ncesc(spec),
          r->other + r->ncls > 0 ? " (keys that could not be read, or of "
                                   "versions or algorithms not taken here, "
                                   "were passed over)" : "");
  return at;
}

/* ---- status lines ---- */

static int sfd = -1;

static void st(const char *fmt, ...) NCFMT(1, 2);
static void st(const char *fmt, ...) {
  char b[1024];
  int n;
  va_list ap;
  if (sfd < 0) return;
  memcpy(b, "[GNUPG:] ", 9);
  va_start(ap, fmt);
  n = vsnprintf(b + 9, sizeof b - 10, fmt, ap);
  va_end(ap);
  if (n < 0) return;
  n += 9;
  if (n > (int)sizeof b - 2) n = (int)sizeof b - 2;
  b[n++] = '\n';
  fflush(stdout);
  fflush(stderr);
#ifdef _WIN32
  (void)_write(sfd, b, (unsigned)n);
#else
  {
    int w = 0;
    while (w < n) {
      ssize_t k = write(sfd, b + w, (size_t)(n - w));
      if (k <= 0) break;
      w += (int)k;
    }
  }
#endif
}

/* a user ID for a status line: % and control characters escaped as gpg
 * does (%XX) */
static void stuid(const char *u, char *o, size_t cap) {
  size_t j = 0;
  for (; *u != '\0' && j + 4 < cap; u++) {
    unsigned char c = (unsigned char)*u;
    if (c < 0x20 || c == '%' || c == 0x7f) {
      snprintf(o + j, cap - j, "%%%02X", c);
      j += 3;
    } else {
      o[j++] = (char)c;
    }
  }
  o[j] = '\0';
}

/* ---- signing ---- */

/* the data at path (- for standard input) hashed as it comes into the n
 * states, so that a file of any size is signed or checked in little
 * memory: NCOK, or NCUSE with the reason said */
static int gfeed(const char *path, nqpgpst *st, int n) {
  static uint8_t b[1 << 16];
  int std = strcmp(path, "-") == 0, i, ret = NCOK;
  FILE *f = std ? stdin : ncfopen(path, "rb");
  size_t got;
  if (f == NULL) {
    ncmsg(gme, "cannot read %s%s", ncesc(path), ncwhy());
    return NCUSE;
  }
  if (std) ncbin();
  while ((got = fread(b, 1, sizeof b, f)) > 0)
    for (i = 0; i < n; i++) nqpgpupd(&st[i], b, got);
  if (ferror(f)) {
    ncmsg(gme, "cannot read %s: %s", std ? "stdin" : ncesc(path),
          strerror(errno));
    ret = NCUSE;
  }
  if (!std) fclose(f);
  return ret;
}

/* the signatures of the nk keys over msg in one output: detached (the
 * signature packets one after the other, over the data at path, read as
 * it comes), cleartext (the text and one armor holding them all) or, of
 * one key, a signed message */
static int gsign(const gring *r, const int *ks, int nk, const uint8_t *pw,
                 size_t pn, const uint8_t *msg, size_t n, const char *path,
                 int mode, int armor, uint8_t **out, size_t *outn) {
  uint8_t *all = NULL, *o = NULL;
  nqpgpst *hs = NULL;
  /* one signature (SLH-DSA-SHAKE-256s, the largest, is under 30 KB) and
   * for a cleartext or signed message the text, every line of it at
   * most doubled by its dash escape */
  size_t an = 0, acap = 0, on = 0,
         cap = (mode == NQPGPDETACHED ? 0 : 2 * n) + ((size_t)1 << 17);
  char *text = NULL;
  size_t tn = 0;
  int i, rc, ret = NCUSE, kind = 0;
  o = (uint8_t *)malloc(cap);
  if (o == NULL) return nclib(gme, "memory", NQEMEM);
  if (mode == NQPGPDETACHED) {
    /* one state for each key: each signature has its own salt */
    hs = (nqpgpst *)calloc((size_t)nk, sizeof *hs);
    if (hs == NULL) {
      nclib(gme, "memory", NQEMEM);
      goto done;
    }
    for (i = 0; i < nk; i++) {
      rc = nqpgpbeg(&hs[i], NULL, 0);
      if (rc != NQOK) {
        nclib(gme, "signing", rc);
        goto done;
      }
    }
    if (gfeed(path, hs, nk) != NCOK) goto done;
  }
  for (i = 0; i < nk; i++) {
    const gkey *k = &r->k[ks[i]];
    char fp[65];
    hex(k->f.fp, 32, fp);
    st("KEY_CONSIDERED %s 0", fp);
    st("BEGIN_SIGNING H10");
    rc = mode == NQPGPDETACHED
             ? nqpgpsend(&hs[i], k->b, k->n, pw, pn, ncnow(), o, cap, &on)
             : nqpgpsign(k->b, k->n, pw, pn, msg, n, mode, ncnow(), o, cap,
                         &on);
    if (rc != NQOK) {
      if (rc == NQEARG && k->f.locked && pw == NULL)
        ncmsg(gme, "the key %s is under a passphrase: give it with "
              "--passphrase-fd, --passphrase-file or NOQTIS_PGP_PASS", fp);
      else if (rc == NQEVRFY && k->f.locked)
        ncmsg(gme, "the passphrase does not open the key %s", fp);
      else if (rc == NQEARG && mode == NQPGPCLEAR)
        ncmsg(gme, "--clearsign signs UTF-8 text; this is not");
      else
        nclib(gme, "signing", rc);
      goto done;
    }
    st("SIG_CREATED %c %d 10 %02x %lld %s",
       mode == NQPGPDETACHED ? 'D' : mode == NQPGPCLEAR ? 'C' : 'S',
       k->f.alg, mode == NQPGPCLEAR ? 1 : 0, (long long)ncnow(), fp);
    if (mode == NQPGPINLINE) break;
    if (mode == NQPGPCLEAR) {
      /* the text up to the armored signature, the same every time */
      static const char sb[] = "-----BEGIN PGP SIGNATURE-----";
      size_t j;
      for (j = 0; j + sizeof sb - 1 <= on; j++)
        if ((j == 0 || o[j - 1] == '\n') &&
            memcmp(o + j, sb, sizeof sb - 1) == 0)
          break;
      if (text == NULL) {
        text = (char *)malloc(j + 1);
        if (text == NULL) {
          nclib(gme, "memory", NQEMEM);
          goto done;
        }
        memcpy(text, o, j);
        tn = j;
      }
      if (dearmall((const char *)o + j, on - j, "SIGNATURE", &all, &an,
                   &acap, 0) != 1) {
        nclib(gme, "signing", NQEDEC);
        goto done;
      }
    } else {
      if (an + on > acap) {
        uint8_t *nb = (uint8_t *)realloc(all, an + on);
        if (nb == NULL) {
          nclib(gme, "memory", NQEMEM);
          goto done;
        }
        all = nb;
        acap = an + on;
      }
      memcpy(all + an, o, on);
      an += on;
    }
  }
  if (mode == NQPGPINLINE) {
    all = o;
    an = on;
    o = NULL;
    kind = armor ? NQPGPMSG : 0;
  } else {
    kind = mode == NQPGPCLEAR || armor ? NQPGPSIG : 0;
  }
  if (kind != 0) {
    size_t arn = 0;
    char *a;
    if (nqpgparm(kind, all, an, NULL, 0, &arn) != NQOK) goto done;
    a = (char *)malloc(tn + arn);
    if (a == NULL) {
      nclib(gme, "memory", NQEMEM);
      goto done;
    }
    if (tn > 0) memcpy(a, text, tn);
    if (nqpgparm(kind, all, an, a + tn, arn, &arn) != NQOK) {
      free(a);
      goto done;
    }
    *out = (uint8_t *)a;
    *outn = tn + arn;
  } else {
    *out = all;
    *outn = an;
    all = NULL;
  }
  ret = NCOK;
done:
  free(all);
  free(o);
  free(text);
  free(hs);
  return ret;
}

/* ---- verifying ---- */

/* what a signature packet says of itself (version 4 or 6) */
typedef struct {
  int ver, type, pk, h;
  uint32_t created, sexp; /* sexp: its expiration, 0: never */
  int hasfp, haskid;
  uint8_t fp[32], kid[8];
} gsig;

static void subs(const uint8_t *p, size_t n, gsig *s) {
  size_t i = 0;
  while (i < n) {
    size_t l;
    int t;
    if (p[i] < 192) {
      l = p[i];
      i += 1;
    } else if (p[i] < 255) {
      if (i + 1 >= n) return;
      l = (((size_t)p[i] - 192) << 8) + p[i + 1] + 192;
      i += 2;
    } else {
      if (i + 4 >= n) return;
      l = ((size_t)p[i + 1] << 24) | ((size_t)p[i + 2] << 16) |
          ((size_t)p[i + 3] << 8) | p[i + 4];
      i += 5;
    }
    if (l == 0 || l > n - i) return;
    t = p[i] & 0x7f;
    if (t == 2 && l == 5)
      s->created = ((uint32_t)p[i + 1] << 24) | ((uint32_t)p[i + 2] << 16) |
                   ((uint32_t)p[i + 3] << 8) | p[i + 4];
    if (t == 3 && l == 5)
      s->sexp = ((uint32_t)p[i + 1] << 24) | ((uint32_t)p[i + 2] << 16) |
                ((uint32_t)p[i + 3] << 8) | p[i + 4];
    if (t == 16 && l == 9) {
      memcpy(s->kid, p + i + 1, 8);
      s->haskid = 1;
    }
    if (t == 33 && l >= 2 && (p[i + 1] == 6 ? l == 34 : l == 22)) {
      memset(s->fp, 0, sizeof s->fp);
      memcpy(s->fp, p + i + 2, l - 2);
      s->hasfp = p[i + 1];
    }
    i += l;
  }
}

static int sigparse(const uint8_t *b, size_t n, gsig *s) {
  size_t hn, un, at;
  memset(s, 0, sizeof *s);
  if (n < 4) return NQEDEC;
  s->ver = b[0];
  s->type = b[1];
  s->pk = b[2];
  s->h = b[3];
  if (s->ver == 6) {
    if (n < 8) return NQEDEC;
    hn = ((size_t)b[4] << 24) | ((size_t)b[5] << 16) | ((size_t)b[6] << 8) |
         b[7];
    at = 8;
  } else if (s->ver == 4) {
    if (n < 6) return NQEDEC;
    hn = ((size_t)b[4] << 8) | b[5];
    at = 6;
  } else {
    return NQENOSUP;
  }
  if (hn > n - at) return NQEDEC;
  subs(b + at, hn, s);
  at += hn;
  if (s->ver == 6) {
    if (n - at < 4) return NQEDEC;
    un = ((size_t)b[at] << 24) | ((size_t)b[at + 1] << 16) |
         ((size_t)b[at + 2] << 8) | b[at + 3];
    at += 4;
  } else {
    if (n - at < 2) return NQEDEC;
    un = ((size_t)b[at] << 8) | b[at + 1];
    at += 2;
  }
  if (un > n - at) return NQEDEC;
  subs(b + at, un, s);
  if (s->ver == 6 && s->hasfp == 6) {
    memcpy(s->kid, s->fp, 8);
    s->haskid = 1;
  }
  if (s->ver == 4 && s->hasfp == 4 && !s->haskid) {
    memcpy(s->kid, s->fp + 12, 8);
    s->haskid = 1;
  }
  return NQOK;
}

/* the result of one signature; RDENY: good, by a key whose algorithm
 * --assert-pubkey-algo does not take */
enum { RGOOD, RBAD, RNOKEY, RNOSUP, REXP, RDENY, RSEXP, RCLS, RFUT };
typedef struct {
  int res, key;
  gsig s;
  int64_t at;
  size_t off, len; /* the packet in the signature file */
  int brc;         /* what nqpgpbeg said of it */
} gres;

#define GDELEG 100 /* gvrfy: the system gpgv's to check (gdeleg) */
static int minsig; /* --signatures, 0: every key of the keyring */
static int quiet;
static const char *apalgs; /* --assert-pubkey-algo, NULL: none given */

/* the name --assert-pubkey-algo knows an algorithm by: gpg's for
 * Ed25519, and these for those of RFC 9980 */
static const char *apname(int a) {
  switch (a) {
  case NQPGPED25519:
    return "ed25519";
  case NQPGPMLDSA65:
    return "mldsa65";
  case NQPGPMLDSA87:
    return "mldsa87";
  case NQPGPSLH128S:
    return "slhdsa128s";
  case NQPGPSLH128F:
    return "slhdsa128f";
  case NQPGPSLH256S:
    return "slhdsa256s";
  default:
    return "unknown";
  }
}

/* whether the list of --assert-pubkey-algo (gpgv's: names, some after
 * >=, by commas) takes a key of the algorithm a: when it names it, or,
 * for a post-quantum one, when it names none of them (apt's list knows
 * only the classical algorithms of gpg, and would refuse every key of
 * noqtis) */
static int apok(int a) {
  const char *p = apalgs, *n = apname(a);
  size_t l, nl = strlen(n);
  int pq = 0;
  if (p == NULL) return 1;
  while (*p != '\0') {
    while (*p == ',' || *p == ' ' || *p == '>' || *p == '=') p++;
    for (l = 0; p[l] != '\0' && p[l] != ','; l++)
      ;
    if (l == nl && strncmp(p, n, l) == 0) return 1;
    if (strncmp(p, "mldsa", 5) == 0 || strncmp(p, "slhdsa", 6) == 0) pq = 1;
    p += l;
  }
  return a != NQPGPED25519 && !pq;
}

/* whether the ASSERT_PUBKEY_ALGO line of a key of algorithm a is
 * written: not for a post-quantum key when the list names no
 * post-quantum algorithm, as apt's does not. apt then holds the name
 * against its own APT::Key::Assert-Pubkey-Algo::Next list, which knows
 * none either, and warns "uses weak algorithm (mldsa87)" on every
 * update; a list that names one gets the line, and its answer */
static int apsay(int a) {
  const char *p = apalgs;
  if (p == NULL) return 0;
  if (a == NQPGPED25519) return 1;
  for (; *p != '\0'; p++)
    if (strncmp(p, "mldsa", 5) == 0 || strncmp(p, "slhdsa", 6) == 0)
      return 1;
  return 0;
}

/* a key past the expiry its self-signature states: its signatures no
 * longer count (EXPKEYSIG, which apt refuses). By the system clock, as
 * gpgv judges it: SOURCE_DATE_EPOCH sets only times written, and one
 * that is not a number (ncnow's -1) once let every key live */
static int expired(const gkey *k) {
  return k->f.expires != 0 && (int64_t)time(NULL) >= k->f.expires;
}

/* the keys of the keyring, each once (a key and its certificate may
 * both be there) */
static int distinct(const gring *r) {
  int i, j, n = 0;
  for (i = 0; i < r->n; i++) {
    for (j = 0; j < i && memcmp(r->k[j].f.fp, r->k[i].f.fp, 32) != 0; j++)
      ;
    if (j == i) n++;
  }
  return n;
}

/* how a signature that cannot be checked here is shown */
static void errsig(const gres *g, int rc) {
  char kid[17] = "0000000000000000", fp[65];
  if (g->s.haskid) {
    if (g->s.ver == 6 && g->s.hasfp == 6)
      keyid(g->s.fp, kid);
    else
      hex(g->s.kid, 8, kid);
  }
  if (g->s.hasfp)
    hex(g->s.fp, g->s.hasfp == 6 ? 32 : 20, fp);
  else
    ncscpy(fp, sizeof fp, "-");
  st("NEWSIG");
  st("ERRSIG %s %d %d %02x %lu %d %s", kid, g->s.pk, g->s.h, g->s.type,
     (unsigned long)g->s.created, rc, fp);
  if (rc == 9) st("NO_PUBKEY %s", kid);
}

/* checks the signature packets in sig (binary) over data (or, with path
 * not NULL, the file at path, read as it comes) under the keyring: the
 * exit status, with the status lines and a line on standard error for
 * each signature. textsig: the data is the text of a cleartext
 * signature, whose signatures must be text ones. */
/* a key of noqtis's kind in the keyring that could not be read (its
 * self-signatures do not verify, it is revoked, it could not be opened)
 * still counts, so the number of keys asked for never falls without a
 * word: without --signatures nothing is accepted, whatever the form of
 * the signature. With all, also under --signatures: before classical
 * signatures go to the system's gpgv, as such a key may be a
 * post-quantum one, which a classical signature alone must not pass.
 * 1 when refused, said */
static int unread(const gring *r, int all) {
  if ((minsig != 0 && !all) || r->other == 0) return 0;
  st("ERROR noqtis-gpg-keyring %d", r->other);
  ncmsg(gme,
        "%d key%s of noqtis's kind in the keyring could not be read "
        "(damaged, revoked, or a file that cannot be opened); %s, "
        "so nothing is accepted: remove %s%s",
        r->other, r->other == 1 ? "" : "s",
        all ? "it may be post-quantum, which a classical signature alone "
              "does not pass"
            : "every key must sign",
        r->other == 1 ? "it" : "them", all ? "" : " or give --signatures");
  return 1;
}

#ifndef _WIN32
static int gargc;
static char **gargv; /* the command line, for the system's gpgv */
#endif
/* the cleartext file being checked (gclrn bytes), or NULL; clearsplit
 * puts where its text is: gclr[gtxa..gtxb) */
static const char *gclr;
static size_t gclrn, gtxa, gtxb;
/* the hashes a cleartext's Hash: lines name, by OpenPGP id (bit
 * 1u << id); 0: no such line (clearsplit, hashhdr) */
static unsigned ghmask;
#ifndef _WIN32
/* what the system's gpgv said on its status descriptor: the signers
 * whose good signature it reported (a GOODSIG with the VALIDSIG of the
 * same key after it, its key judged by noqtis: clsjudge; EXPKEYSIG,
 * REVKEYSIG, EXPSIG, BADSIG and ERRSIG do not count), each primary key
 * once (sysline) */
typedef struct {
  char fp[GMAXS][65];
  int n;
  int valid; /* any VALIDSIG: the verifier reports them */
  char good[41]; /* the key ID of the last GOODSIG, "" when none */
  const gring *r; /* the keyring, whose classical keys noqtis judges */
  int ap;         /* the system's gpgv was given --assert-pubkey-algo */
  int bad, weak;  /* signatures noqtis refused itself: exit status 1, 2 */
  int noap;       /* the system's next ASSERT_PUBKEY_ALGO line dropped */
  int sbad;       /* the system's gpgv reported a signature that does not
                   * verify or count (BADSIG, EXPSIG, EXPKEYSIG,
                   * REVKEYSIG): its exit status 1 is then such a one's */
  char hold[4096]; /* a GOODSIG line, and those after it, until its
                    * VALIDSIG says whether it stands (sysline) */
  size_t hn;
} gcount;
static int gclsrun(const gring *r, int argc, char **argv, const void *sig,
                   size_t sn, int sin, const void *data, size_t dn,
                   const char *dpath, gcount *c);
#ifndef _WIN32
static int canread(const char *p);
static int clsneed(int ex, const gcount *c);
#endif
static int gclrrun(const gring *r, const uint8_t *cs, size_t cn,
                   gcount *c);
#endif

/* the Hash: headers of a cleartext signature (ghmask, from clearsplit)
 * held against its signatures sig (sn bytes, binary), as GnuPG holds
 * them ("signature digest conflict in message"): each must be over a
 * hash they name. With no Hash: line, signatures all of version 3, 4 or
 * 5 are over MD5 (RFC 4880 section 7.1), so conflict, as GnuPG says;
 * a version 6 one needs none (RFC 9580, and noqtis writes none), and
 * beside one the classical signatures are checked under a Hash: line of
 * their own hashes (gclrrun). 1 when they hold, else 0, said. Before any
 * hand-over to the system's gpgv too, so the answer is noqtis's
 * whichever gpgv is installed */
static int hashok(const uint8_t *sig, size_t sn) {
  size_t at = 0, hl, bl;
  int tag, v6 = 0;
  while (at < sn && pkthdr(sig, sn, at, &tag, &hl, &bl) == NQOK) {
    if (tag == 2 && bl > 0 && sig[at + hl] == 6) v6 = 1;
    at += hl + bl;
  }
  if (ghmask == 0 && v6) return 1;
  for (at = 0; at < sn && pkthdr(sig, sn, at, &tag, &hl, &bl) == NQOK;) {
    const uint8_t *b = sig + at + hl;
    int hv;
    at += hl + bl;
    if (tag != 2 || bl < 4) continue;
    /* the hash algorithm: byte 3 of a version 4, 5 or 6 signature, byte
     * 16 of a version 3 one */
    hv = b[0] == 3 ? (bl > 16 ? b[16] : -1) : b[3];
    if (hv < 0 || hv > 31 || !(ghmask & (1u << hv))) {
      ncmsg(gme, "a signature over a hash its Hash: header does not "
            "name%s (signature digest conflict, as GnuPG says)",
            ghmask == 0 ? " (there is none: a classical signature needs "
                          "one)"
                        : "");
      return 0;
    }
  }
  return 1;
}

static int gvrfy(gring *r, const uint8_t *sig, size_t sn,
                 const uint8_t *data, size_t dn, const char *path,
                 int textsig) {
  gres g[GMAXS];
  nqpgpst *hs;
  size_t at = 0, hl, bl;
  int ng = 0, i, j, tag, good = 0, bad = 0, keys = 0, need, cg = 0;
  for (i = 0; i < r->n; i++) r->k[i].used = 0;
  while (at < sn) {
    if (pkthdr(sig, sn, at, &tag, &hl, &bl) != NQOK) {
      ncmsg(gme, "the signature is not OpenPGP");
      st("NODATA 3");
      return NCUSE;
    }
    if (tag == 2) {
      gres *x;
      if (ng == GMAXS) {
        ncmsg(gme, "more than %d signatures", GMAXS);
        return NCUSE;
      }
      x = &g[ng++];
      x->key = -1;
      x->at = 0;
      x->off = at;
      x->len = hl + bl;
      x->res = sigparse(sig + at + hl, bl, &x->s) != NQOK || x->s.ver != 6
                   ? RNOSUP
                   : RNOKEY;
    } else if (tag != 10 && tag != 21) { /* marker, padding */
      ncmsg(gme, "the signature holds a packet of type %d, not a "
            "signature", tag);
      st("NODATA 3");
      return NCUSE;
    }
    at += hl + bl;
  }
  if (ng <= 0) {
    ncmsg(gme, "no signature found");
    st("NODATA 1");
    return NCUSE;
  }
  if (textsig && !hashok(sig, sn)) return NCUSE;
#ifndef _WIN32
  /* as gpgv, signatures none of which is of version 6 are the system
   * gpgv's, over the classical keys of the keyring (gdeleg), but only
   * where the keyring holds no post-quantum key of noqtis: where it
   * does, those keys must sign, and a classical signature alone, which
   * one classical key could make, is refused. A key of noqtis's kind
   * that could not be read may be post-quantum: refused too (unread) */
  if (gpgvmode) {
    for (i = 0; i < ng && g[i].s.ver != 6; i++)
      ;
    if (i == ng) {
      for (j = 0; j < r->n && r->k[j].f.alg == NQPGPED25519; j++)
        ;
      if (j < r->n) {
        st("ERROR noqtis-gpg-classical %d", ng);
        ncmsg(gme, "the keyring holds post-quantum keys: a classical "
              "signature alone is not accepted");
        return NCBAD;
      }
      if (unread(r, 1)) return NCUSE;
      return GDELEG;
    }
  }
#endif
  /* the data hashed once for every signature, then each checked under
   * the keys */
  hs = (nqpgpst *)calloc((size_t)(unsigned int)ng, sizeof *hs);
  if (hs == NULL) return nclib(gme, "memory", NQEMEM);
  for (i = 0; i < ng; i++)
    g[i].brc = g[i].res == RNOSUP ? NQOK
                                  : nqpgpbeg(&hs[i], sig + g[i].off,
                                             g[i].len);
  if (path != NULL) {
    if (gfeed(path, hs, ng) != NCOK) {
      free(hs);
      return NCUSE;
    }
  } else {
    for (i = 0; i < ng; i++) nqpgpupd(&hs[i], data, dn);
  }
  for (j = 0; j < ng; j++) {
    gres *x = &g[j];
    if (x->res == RNOSUP) continue;
    for (i = 0; i < r->n; i++) {
      int rc;
      if (x->s.hasfp == 6 && memcmp(x->s.fp, r->k[i].f.fp, 32) != 0)
        continue;
      if (textsig && x->s.type != 0x01)
        rc = NQEVRFY;
      else if (x->brc != NQOK)
        rc = x->brc;
      else
        rc = nqpgpvend(&hs[j], r->k[i].b, r->k[i].n, &x->at);
      if (rc == NQOK) {
        /* dated beyond the clock and its skew: BAD, as gpgv-sq says it,
         * whichever gpgv checks the classical signatures */
        x->res = x->at > (int64_t)time(NULL) + GSKEW ? RFUT
                 : expired(&r->k[i])                 ? REXP
                 : !apok(r->k[i].f.alg)              ? RDENY
                                                     : RGOOD;
        x->key = i;
        break;
      }
      if (x->s.hasfp == 6) {
        /* past its own expiration, which the library refuses: EXPSIG,
         * as gpgv says, and as there it fails the file */
        x->res = rc != NQEVRFY ? RNOSUP
                 : x->s.sexp != 0 && (int64_t)time(NULL) >=
                                         (int64_t)x->s.created + x->s.sexp
                     ? RSEXP
                     : RBAD;
        x->key = i;
        break;
      }
    }
  }
  free(hs);
#ifndef _WIN32
  /* classical signatures beside version 6 ones (gpgv): the system's
   * gpgv checks them over the classical keys of the keyring (gclsrun),
   * and its signers count with those of noqtis toward --signatures; a
   * bad one fails the file, as a bad one of noqtis does */
  for (i = 0; i < ng && !(g[i].res == RNOSUP &&
                          (g[i].s.ver == 4 || g[i].s.ver == 3));
       i++)
    ;
  if (gpgvmode && i < ng && r->clsn > 0) {
    uint8_t *cs = (uint8_t *)malloc(sn);
    size_t cn = 0;
    gcount *c = (gcount *)calloc(1, sizeof *c);
    int ex;
    if (cs == NULL || c == NULL) {
      free(cs);
      free(c);
      return nclib(gme, "memory", NQEMEM);
    }
    for (i = 0; i < ng; i++)
      if (g[i].res == RNOSUP && (g[i].s.ver == 4 || g[i].s.ver == 3)) {
        memcpy(cs + cn, sig + g[i].off, g[i].len);
        cn += g[i].len;
      }
    if (path != NULL && strcmp(path, "-") == 0) {
      ncmsg(gme, "classical signatures over standard input: the system's "
            "gpgv cannot read it again; give the file");
      ex = NCUSE;
    } else if (textsig && gclr != NULL) {
      /* a cleartext signature: its own text, as it stands in the file
       * (dash escapes, white space, line ends), under a Hash: header of
       * the classical signatures' hashes and with their armor alone, so
       * the system's gpgv reads it by its own rules (a text rebuilt for
       * a detached check came out BAD where gpgv hashes it as it is) */
      ex = gclrrun(r, cs, cn, c);
    } else if (textsig) {
      ex = NCUSE;
    } else {
      ex = gclsrun(r, gargc, gargv, cs, cn, -1, data, dn, path, c);
    }
    if (ex == 0) {
      for (i = 0; i < ng; i++)
        if (g[i].res == RNOSUP && (g[i].s.ver == 4 || g[i].s.ver == 3))
          g[i].res = RCLS;
      cg = c->n;
    } else if (ex == NCBAD) {
      bad++;
    }
    free(cs);
    free(c);
  }
#endif
  for (i = 0; i < ng; i++) {
    if (g[i].res == RGOOD && !r->k[g[i].key].used) {
      /* one key once, however often it signed */
      for (j = 0; j < r->n; j++)
        if (memcmp(r->k[j].f.fp, r->k[g[i].key].f.fp, 32) == 0)
          r->k[j].used = 1;
      good++;
    }
    if (g[i].res == RBAD || g[i].res == RDENY || g[i].res == RSEXP ||
        g[i].res == RFUT)
      bad++;
  }
  keys = distinct(r);
  /* every key of the keyring must sign: a key of noqtis's kind there
   * that could not be read (its self-signatures do not verify, it is
   * revoked) still counts, so the number asked for never falls without
   * a word; with --signatures the caller says how many. A classical
   * key (version 4) is no part of it: apt puts every keyring it trusts
   * into one, and their sources are the system gpgv's (gdeleg) */
  if (unread(r, 0)) return NCUSE;
  need = minsig > 0 ? minsig : keys;
  /* the classical signers count toward --signatures; without it every
   * key of noqtis must sign, and the classical ones are extra */
  if (minsig > 0) good += cg;
  for (i = 0; i < ng; i++) {
    const gres *x = &g[i];
    char fp[65], kid[17], uid[800], ts[32];
    struct tm tm;
    if (x->res == RCLS) continue; /* said by the system's gpgv */
    if (x->res == RNOKEY || x->res == RNOSUP) {
      errsig(x, x->res == RNOKEY ? 9 : 4);
      if (!quiet) {
        if (x->s.hasfp)
          hex(x->s.fp, x->s.hasfp == 6 ? 32 : 20, fp);
        else
          ncscpy(fp, sizeof fp, "(no issuer fingerprint)");
        ncmsg(gme, "%s %s", x->res == RNOKEY ? "no key in the keyring for "
                                                 "the signature of"
                                               : "cannot check the "
                                                 "signature (a version or "
                                                 "an algorithm not taken "
                                                 "here) of",
              fp);
      }
      continue;
    }
    hex(r->k[x->key].f.fp, 32, fp);
    keyid(r->k[x->key].f.fp, kid);
    stuid(r->k[x->key].f.uid, uid, sizeof uid);
    st("NEWSIG");
    st("KEY_CONSIDERED %s 0", fp);
    if (x->res == RBAD) {
      st("BADSIG %s %s", kid, uid);
      ncmsg(gme, "BAD signature from \"%s\" (%s)",
            ncesc(r->k[x->key].f.uid), fp);
      continue;
    }
    if (x->res == RFUT) {
      st("BADSIG %s %s", kid, uid);
      ncmsg(gme, "the signature by %s (\"%s\") is dated %lld, after the "
            "clock: it does not count", fp, ncesc(r->k[x->key].f.uid),
            (long long)x->at);
      continue;
    }
    if (x->res == RSEXP) {
      st("EXPSIG %s %s", kid, uid);
      ncmsg(gme, "the signature by %s (\"%s\") expired at %lld: it does "
            "not count", fp, ncesc(r->k[x->key].f.uid),
            (long long)x->s.created + x->s.sexp);
      continue;
    }
    if (x->res == REXP) {
      st("EXPKEYSIG %s %s", kid, uid);
      ncmsg(gme, "the key %s (\"%s\") has expired: its signature does "
            "not count", fp, ncesc(r->k[x->key].f.uid));
      continue;
    }
    ts[0] = '\0';
    if (ncgmtime(x->at, &tm) == NCOK)
      strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tm);
    /* as gpgv: a signer --assert-pubkey-algo does not take is named
     * after its good signature, and fails the check */
    if ((good >= need && bad == 0) || x->res == RDENY) {
      st("GOODSIG %s %s", kid, uid);
      st("VALIDSIG %s %.10s %lld 0 6 0 %d %d %02x %s", fp, ts,
         (long long)x->at, x->s.pk, x->s.h, x->s.type, fp);
      if (apsay(r->k[x->key].f.alg))
        st("ASSERT_PUBKEY_ALGO %s %d %s", fp, x->res != RDENY,
           apname(r->k[x->key].f.alg));
      if (x->res != RDENY) st("TRUST_FULLY 0 pgp");
    }
    if (x->res == RDENY) {
      ncmsg(gme, "denied signer %s with algo %s (--assert-pubkey-algo)",
            fp, apname(r->k[x->key].f.alg));
      continue;
    }
    if (!quiet)
      ncmsg(gme, "good signature from \"%s\" (%s, %s), made %s",
            ncesc(r->k[x->key].f.uid), algn(r->k[x->key].f.alg), fp, ts);
  }
  if (bad > 0) return NCBAD;
  /* as gpgv: a signature that cannot be checked (no key for it, or of
   * a kind not taken here) fails the file with 2, whatever else signed
   * it; apt refuses it */
  for (i = 0; i < ng; i++)
    if (g[i].res == RNOKEY || g[i].res == RNOSUP) return NCUSE;
  /* no key of the keyring signed (or the keyring has none): never a
   * pass, whatever was asked */
  if (good < need || good == 0) {
    st("ERROR noqtis-gpg-signatures %d/%d", good, need);
    ncmsg(gme, "%d of the %d keys %s signed: refused", good, need,
          minsig > 0 ? "asked for" : "of the keyring");
    return good == 0 && keys == 0 ? NCUSE : NCBAD;
  }
  return NCOK;
}

/* a Hash: armor header (n bytes, its trailing white space cut) as
 * GnuPG takes it: "Hash:" and a space, then names of hash algorithms
 * with commas between, white space around them and a comma at the end
 * allowed, in capitals; 1 when it is one (GnuPG refuses any other with
 * "invalid clearsig header"). GnuPG also takes the start of a name
 * ("SHA51"); that is refused here */
static int hashhdr(const char *p, size_t n) {
  static const char *const nm[] = {"RIPEMD160", "SHA1",   "SHA224",
                                   "SHA256",    "SHA384", "SHA512"};
  static const int id[] = {3, 2, 11, 8, 9, 10};
  size_t i = 6, j, k;
  int any = 0;
  if (n < 6 || memcmp(p, "Hash: ", 6) != 0) return 0;
  for (;;) {
    while (i < n && (p[i] == ' ' || p[i] == '\t')) i++;
    if (i == n) return any;
    for (j = i; j < n && p[j] != ' ' && p[j] != '\t' && p[j] != ','; j++)
      ;
    for (k = 0; k < sizeof nm / sizeof nm[0]; k++)
      if (strlen(nm[k]) == j - i && memcmp(p + i, nm[k], j - i) == 0) break;
    if (k == sizeof nm / sizeof nm[0]) return 0;
    any = 1;
    ghmask |= 1u << id[k];
    for (i = j; i < n && (p[i] == ' ' || p[i] == '\t'); i++)
      ;
    if (i < n) {
      if (p[i] != ',') return 0;
      i++;
    }
  }
}

/* a cleartext signature: its text (the lines with the dash escape and
 * the space at their ends taken off, joined by LF) into *txt and its
 * signatures (binary) into *sig; as apt reads it, nothing may come
 * before or after, and only an escaped line may start with a dash */
static int clearsplit(const char *in, size_t n, char **txt, size_t *tn,
                      uint8_t **sig, size_t *sn) {
  static const char hd[] = "-----BEGIN PGP SIGNED MESSAGE-----";
  static const char sb[] = "-----BEGIN PGP SIGNATURE-----";
  size_t i = 0, e, scap = 0;
  char *t;
  int first = 1;
  *tn = 0;
  *sn = 0;
  *sig = NULL;
  t = (char *)malloc(n + 1);
  if (t == NULL) return NQEMEM;
  *txt = t;
  e = 0;
  while (e < n && in[e] != '\n') e++;
  if (e - i < sizeof hd - 1 || memcmp(in, hd, sizeof hd - 1) != 0)
    return NQEDEC;
  /* armor headers up to a line of white space alone (as gpg, apt and
   * dpkg end them), each a Hash: line of hash names (hashhdr): any
   * other header, which GnuPG refuses ("invalid clearsig header"), is
   * refused */
  ghmask = 0;
  for (;;) {
    size_t b;
    i = e + 1;
    if (i >= n) return NQEDEC;
    for (e = i; e < n && in[e] != '\n'; e++)
      ;
    b = e;
    while (b > i && (in[b - 1] == '\r' || in[b - 1] == ' ' ||
                     in[b - 1] == '\t'))
      b--;
    if (b == i) break;
    if (!hashhdr(in + i, b - i)) return NQEDEC;
  }
  gtxa = e + 1;
  for (;;) {
    size_t b, a;
    i = e + 1;
    if (i >= n) return NQEDEC;
    for (e = i; e < n && in[e] != '\n'; e++)
      ;
    if (e - i >= sizeof sb - 1 && memcmp(in + i, sb, sizeof sb - 1) == 0) {
      gtxb = i;
      break;
    }
    a = i;
    if (in[i] == '-') {
      if (e - i < 2 || in[i + 1] != ' ') return NQEDEC;
      a += 2;
    }
    b = e;
    while (b > a && (in[b - 1] == '\r' || in[b - 1] == ' ' ||
                     in[b - 1] == '\t'))
      b--;
    if (!first) t[(*tn)++] = '\n';
    memcpy(t + *tn, in + a, b - a);
    *tn += b - a;
    first = 0;
  }
  /* the signature armors, one after another with only blank lines
   * between them, and nothing after the last: no text, and no second
   * signed message, may hide between or behind them */
  {
    static const char se[] = "-----END PGP SIGNATURE-----";
    size_t p = i, cnt = 0;
    for (;;) {
      size_t q, z;
      while (p < n && (in[p] == '\n' || in[p] == '\r' || in[p] == ' ')) p++;
      if (p == n) break;
      if (n - p < sizeof sb - 1 || memcmp(in + p, sb, sizeof sb - 1) != 0 ||
          (p > 0 && in[p - 1] != '\n'))
        return NQEDEC;
      for (q = p + sizeof sb - 1; q + sizeof se - 1 <= n; q++)
        if (in[q - 1] == '\n' && memcmp(in + q, se, sizeof se - 1) == 0)
          break;
      if (q + sizeof se - 1 > n) return NQEDEC;
      z = q + sizeof se - 1;
      if (dearmall(in + p, z - p, "SIGNATURE", sig, sn, &scap, 1) != 1)
        return NQEDEC;
      cnt++;
      p = z;
    }
    if (cnt == 0) return NQEDEC;
  }
  return NQOK;
}

/* a cleartext signature clearsplit refuses, said */
static void clrbad(const char *sp) {
  ncmsg(gme, "%s is not a cleartext signature as apt and RFC 9580 "
        "section 7 have it (text before or after it, an armor header "
        "other than Hash:, a Hash: header that names no hash GnuPG "
        "knows, an unescaped line starting with a dash, or a broken "
        "armor)", ncesc(sp));
  st("NODATA 3");
}

/* the first Signature packet of the signed message s (armored or
 * binary), as sigparse reads it */
static int msgsig(const uint8_t *s, size_t sn, gsig *g) {
  uint8_t *b = (uint8_t *)malloc(sn + 1);
  const uint8_t *p = s;
  size_t n = sn, at = 0, hl, bl;
  int kind, tag, rc = NQEDEC;
  if (b == NULL) return NQEMEM;
  if (sn >= 5 && memcmp(s, "-----", 5) == 0) {
    if (nqpgpdearm((const char *)s, sn, &kind, b, sn + 1, &n) != NQOK)
      n = 0;
    p = b;
  }
  while (at < n && pkthdr(p, n, at, &tag, &hl, &bl) == NQOK) {
    if (tag == 2) {
      rc = sigparse(p + at + hl, bl, g);
      break;
    }
    at += hl + bl;
  }
  free(b);
  return rc;
}

/* gpg --verify / gpgv: sig alone (a cleartext signature, a signed
 * message, or a detached signature of the file of its name without
 * .sig, .asc or .gpg), or sig and the data */
static int verify(gring *r, const char *sp, const char *dp, const char *out,
                  int force) {
  uint8_t *s = NULL, *bin = NULL;
  const uint8_t *v;
  size_t sn = 0, bn = 0, bcap = 0, a, vn;
  char alt[4200];
  const char *gdp = "";
  int ret = NCUSE;
  if (ncrdx(sp, 0, NCRDMAX, &s, &sn) != NQOK) {
    ncmsg(gme, "cannot read %s%s", ncesc(sp), ncwhy());
    st("NODATA 1");
    return NCUSE;
  }
  /* text: the armored block wherever it starts, as GnuPG reads it; the
   * rules are held to it and it alone is checked or handed over */
  a = sn > 0 && (s[0] & 0x80) == 0 ? armat(s, sn) : 0;
  if (a == sn) a = 0;
  v = s + a;
  vn = sn - a;
  /* nothing may come before a cleartext signature (E02): refused with
   * the cleartext reason, not taken for a detached signature */
  if (a > 0 && vn >= 34 &&
      memcmp(v, "-----BEGIN PGP SIGNED MESSAGE-----", 34) == 0) {
    clrbad(sp);
    goto done;
  }
  if (dp == NULL && sn >= 34 &&
      memcmp(s, "-----BEGIN PGP SIGNED MESSAGE-----", 34) == 0) {
    char *t = NULL;
    size_t tn = 0;
    int rc = clearsplit((const char *)s, sn, &t, &tn, &bin, &bn);
    if (rc != NQOK) {
      clrbad(sp);
    } else {
      gclr = (const char *)s;
      gclrn = sn;
      ret = gvrfy(r, bin, bn, (const uint8_t *)t, tn, NULL, 1);
      gclr = NULL;
      if (ret == NCOK && out != NULL) {
        if (strcmp(out, "-") == 0) {
          ncbin();
          if (fwrite(t, 1, tn, stdout) != tn) ret = NCUSE;
        } else if (ncwr(out, (const uint8_t *)t, tn, force, 0) != NQOK) {
          ret = ncwfail("gpg", out, force);
        }
      }
    }
    free(t);
    goto done;
  }
  if (dp == NULL &&
      ((vn >= 27 && memcmp(v, "-----BEGIN PGP MESSAGE-----", 27) == 0) ||
       ismsg(s, sn))) {
    /* a signed message, armored or binary: one signature, by any key of
     * the keyring. Armored, its armor is held to the rules of every
     * armored signature first (headers, checksum line), as the
     * classical path does, before any key is tried (E07) */
    uint8_t *o;
    if (vn >= 27 && memcmp(v, "-----BEGIN PGP MESSAGE-----", 27) == 0 &&
        dearmall((const char *)v, vn, "MESSAGE", &bin, &bn, &bcap, 1) < 1) {
      ncmsg(gme, "%s is not an armored OpenPGP message", ncesc(sp));
      st("NODATA 1");
      goto done;
    }
    o = (uint8_t *)malloc(sn + 1);
    size_t on = 0;
    int i, rc = NQEDEC;
    int64_t at = 0;
    if (o == NULL) {
      nclib(gme, "memory", NQEMEM);
      goto done;
    }
    if (unread(r, 0)) {
      free(o);
      goto done;
    }
    for (i = 0; i < r->n && rc != NQOK; i++)
      rc = nqpgpvrfy(r->k[i].b, r->k[i].n, v, vn, NULL, 0, o, sn + 1, &on,
                     &at);
    if (rc == NQOK) {
      i--;
      {
        char fp[65], kid[17], uid[800];
        hex(r->k[i].f.fp, 32, fp);
        keyid(r->k[i].f.fp, kid);
        stuid(r->k[i].f.uid, uid, sizeof uid);
        int nk = distinct(r);
        if (expired(&r->k[i])) {
          st("NEWSIG");
          st("EXPKEYSIG %s %s", kid, uid);
          ncmsg(gme, "the key %s has expired: its signature does not "
                "count", fp);
          ret = NCBAD;
        } else if (at > (int64_t)time(NULL) + GSKEW) {
          st("NEWSIG");
          st("BADSIG %s %s", kid, uid);
          ncmsg(gme, "the signature by %s is dated %lld, after the clock: "
                "it does not count", fp, (long long)at);
          ret = NCBAD;
        } else if (minsig > 1 || (minsig == 0 && nk > 1)) {
          ncmsg(gme, "a signed message carries one signature; %d keys "
                "are asked for", minsig > 0 ? minsig : nk);
          st("ERROR noqtis-gpg-signatures 1/%d", minsig > 0 ? minsig : nk);
          ret = NCBAD;
        } else {
          int ok = apok(r->k[i].f.alg);
          gsig g;
          char ts[32];
          struct tm tm;
          /* the date, hash and class of VALIDSIG, from the signature
           * packet of the message (gpg's defaults if it cannot be read
           * there) */
          if (msgsig(s, sn, &g) != NQOK) {
            g.h = 10;
            g.type = 0;
          }
          ts[0] = '-';
          ts[1] = '\0';
          if (ncgmtime(at, &tm) == NCOK)
            strftime(ts, sizeof ts, "%Y-%m-%d", &tm);
          st("NEWSIG");
          st("GOODSIG %s %s", kid, uid);
          st("VALIDSIG %s %s %lld 0 6 0 %d %d %02x %s", fp, ts, (long long)at,
             r->k[i].f.alg, g.h, g.type, fp);
          if (apsay(r->k[i].f.alg))
            st("ASSERT_PUBKEY_ALGO %s %d %s", fp, ok,
               apname(r->k[i].f.alg));
          if (!ok) {
            ncmsg(gme, "denied signer %s with algo %s "
                  "(--assert-pubkey-algo)", fp, apname(r->k[i].f.alg));
            free(o);
            ret = NCBAD;
            goto done;
          }
          st("TRUST_FULLY 0 pgp");
          ncmsg(gme, "good signature from \"%s\" (%s)",
                ncesc(r->k[i].f.uid), fp);
          ret = NCOK;
          if (out != NULL) {
            if (strcmp(out, "-") == 0) {
              ncbin();
              if (fwrite(o, 1, on, stdout) != on) ret = NCUSE;
            } else if (ncwr(out, o, on, force, 0) != NQOK) {
              ret = ncwfail("gpg", out, force);
            }
          }
        }
      }
    } else {
      ncmsg(gme, "%s does not verify under any key of the keyring",
            ncesc(sp));
      st("NEWSIG");
      st("ERRSIG 0000000000000000 0 0 00 0 9 -");
      ret = NCBAD;
    }
    free(o);
    goto done;
  }
  /* a cleartext signature or a signed message given with a file to
   * check it against: as gpgv, not a detached signature (its signature
   * block was once taken for one, over the file) */
  if (dp != NULL &&
      ((vn >= 34 &&
        memcmp(v, "-----BEGIN PGP SIGNED MESSAGE-----", 34) == 0) ||
       (vn >= 27 && memcmp(v, "-----BEGIN PGP MESSAGE-----", 27) == 0) ||
       ismsg(s, sn))) {
    ncmsg(gme, "%s is not a detached signature: give it alone",
          ncesc(sp));
    st("NODATA 3");
    goto done;
  }
  /* a detached signature: armored (one block or more) or binary */
  if (dp == NULL) {
    size_t l = strlen(sp);
    if (l > 4 && l < sizeof alt &&
        (strcmp(sp + l - 4, ".sig") == 0 || strcmp(sp + l - 4, ".asc") == 0 ||
         strcmp(sp + l - 4, ".gpg") == 0)) {
      memcpy(alt, sp, l - 4);
      alt[l - 4] = '\0';
      dp = alt;
      if (!quiet) ncmsg(gme, "the signed data is taken to be in %s",
                        ncesc(dp));
    } else {
      ncmsg(gme, "%s is a detached signature: give the file it signs",
            ncesc(sp));
      st("NODATA 2");
      goto done;
    }
  }
  gdp = dp;
  /* the data is read as it comes: a file of any size */
  if (vn >= 5 && memcmp(v, "-----", 5) == 0) {
    if (dearmall((const char *)v, vn, "SIGNATURE", &bin, &bn, &bcap, 1) < 1) {
      ncmsg(gme, "%s is not an armored OpenPGP signature", ncesc(sp));
      st("NODATA 1");
      goto done;
    }
    ret = gvrfy(r, bin, bn, NULL, 0, dp, 0);
  } else {
    ret = gvrfy(r, s, sn, NULL, 0, dp, 0);
  }
done:
#ifndef _WIN32
  /* classical signatures alone (GDELEG): the system's gpgv checks the
   * very bytes read and judged here, never the file opened again,
   * which could by then be another (E03); standard input works too */
  if (ret == GDELEG) {
    gcount *c = (gcount *)calloc(1, sizeof *c);
    if (c == NULL) {
      ret = nclib(gme, "memory", NQEMEM);
    } else if (gdp[0] != '\0' && strcmp(gdp, "-") != 0 &&
               canread(gdp) != 0) {
      ncmsg(gme, "cannot read %s: %s", ncesc(gdp), strerror(errno));
      ret = NCUSE;
    } else {
      ret = clsneed(gclsrun(r, gargc, gargv, v, vn, -1, NULL, 0, gdp, c), c);
    }
    free(c);
  }
#else
  (void)gdp;
#endif
  if (s != NULL) ncfree(s, sn, 0);
  free(bin);
  return ret;
}

/* ---- gpgv: a keyring with no key of noqtis's goes to the system's
 * gpgv, so one setting can serve every repository of apt ---- */

#ifndef _WIN32
/* the system's gpgv: Sequoia's gpgv-sq first, as apt 3 prefers
 * Sequoia, then GnuPG's; NULL when there is none, or when it is a link
 * back to this program (it must not run itself again) */
static int sysap(const char *sys);

static const char *sysgpgv(void) {
  static const char *const sys[] = {"/usr/bin/gpgv-sq", "/usr/bin/gpgv"};
  int i;
  if (getenv("NOQTIS_GPGV_SYSTEM") != NULL) {
    ncmsg("gpgv", "the system's gpgv is noqtis itself");
    return NULL;
  }
  {
    /* --assert-pubkey-algo given: the first that enforces it (gpgv-sq
     * does not know it, GnuPG's gpgv since 2.4 does), so the caller's
     * policy is never dropped while a verifier that keeps it is there;
     * only when none does is it dropped, with a warning (sysargs) */
    const char *first = NULL;
    for (i = 0; i < 2; i++) {
      if (access(sys[i], X_OK) != 0) continue;
      if (first == NULL) first = sys[i];
      if (apalgs == NULL || sysap(sys[i])) return sys[i];
    }
    if (first != NULL) return first;
  }
  ncmsg("gpgv", "the signatures are not of noqtis, and there is no gpgv "
        "of the system to check them (install the gpgv package)");
  return NULL;
}

/* whether the system's gpgv sys lists --assert-pubkey-algo in its
 * --dump-options. apt passes the option only to a gpgv that lists it
 * (GnuPG's before 2.4, as on EL9, does not, and stops at it with exit
 * status 2); noqtis lists it, so a gpgv that does not know it is given
 * the arguments without it, as apt would have given them. 1 also when
 * it cannot be told: the option is then kept */
static int sysap(const char *sys) {
  static const char want[] = "--assert-pubkey-algo";
  char l[64], c;
  size_t n = 0;
  ssize_t k;
  int fd[2], stv, has = 0;
  pid_t pid;
  if (pipe(fd) != 0) return 1;
  fflush(NULL);
  pid = fork();
  if (pid == 0) {
    char *v[3];
    static char dop[] = "--dump-options";
    v[0] = (char *)(uintptr_t)sys;
    v[1] = dop;
    v[2] = NULL;
    (void)close(fd[0]);
    if (dup2(fd[1], 1) >= 0 && setenv("NOQTIS_GPGV_SYSTEM", "1", 1) == 0)
      execv(sys, v);
    _exit(127);
  }
  (void)close(fd[1]);
  if (pid < 0) {
    (void)close(fd[0]);
    return 1;
  }
  /* line by line: a line of exactly want */
  for (;;) {
    k = read(fd[0], &c, 1);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0 || c == '\n') {
      if (n == sizeof want - 1 && memcmp(l, want, n) == 0) has = 1;
      n = 0;
      if (k <= 0) break;
    } else if (n < sizeof l) {
      l[n++] = c;
    } else {
      n = sizeof l; /* too long to be it */
    }
  }
  (void)close(fd[0]);
  while (waitpid(pid, &stv, 0) < 0 && errno == EINTR)
    ;
  /* a gpgv that did not run its --dump-options: unknown, keep it */
  if (!has && !(WIFEXITED(stv) && WEXITSTATUS(stv) == 0)) return 1;
  return has;
}

/* the arguments for the system's gpgv into v (argc + 8 places): argv
 * less --signatures, noqtis's own, with kr not NULL less every
 * --keyring, which kr then is, and less --assert-pubkey-algo when the
 * system's gpgv does not know it (sysap). The caller's --status-fd is
 * replaced by sf, a pipe noqtis reads (and passes on); with rep not
 * NULL the files named (the signature and the data) are rep[0] and
 * rep[1] instead */
static int gposi[NCMAXV], gnp; /* the argv places of the files named */

static int sysargs(int argc, char **argv, const char *sys, char *kr,
                   char *sf, char **rep, char **v) {
  static char ko[] = "--keyring", so[] = "--status-fd";
  int k, j = 1, ap = apalgs == NULL || sysap(sys), i;
  v[0] = (char *)(uintptr_t)sys;
  if (!ap && !quiet)
    ncmsg("gpgv", "%s does not know --assert-pubkey-algo: it is not "
          "passed on, and noqtis holds the list against the signers "
          "itself", sys);
  if (kr != NULL) {
    v[j++] = ko;
    v[j++] = kr;
  }
  v[j++] = so;
  v[j++] = sf;
  for (k = 1; k < argc; k++) {
    const char *a = argv[k];
    for (i = 0; i < gnp && gposi[i] != k; i++)
      ;
    if (i < gnp) {
      if (rep == NULL) v[j++] = argv[k];
      continue;
    }
    if ((strcmp(a, "--signatures") == 0 || strcmp(a, "--status-fd") == 0 ||
         (kr != NULL && strcmp(a, "--keyring") == 0) ||
         (!ap && strcmp(a, "--assert-pubkey-algo") == 0)) &&
        k + 1 < argc) {
      k++;
      continue;
    }
    if (strncmp(a, "--signatures=", 13) == 0 ||
        strncmp(a, "--status-fd=", 12) == 0 ||
        (kr != NULL && strncmp(a, "--keyring=", 10) == 0) ||
        (!ap && strncmp(a, "--assert-pubkey-algo=", 21) == 0))
      continue;
    v[j++] = argv[k];
  }
  if (rep != NULL) {
    v[j++] = rep[0];
    if (rep[1] != NULL) v[j++] = rep[1];
  }
  v[j] = NULL;
  return apalgs != NULL && ap;
}

/* n bytes of status lines of the system's gpgv to the caller's
 * --status-fd, as they are */
static void fwd(const char *b, size_t n) {
  size_t w = 0;
  while (sfd >= 0 && w < n) {
    ssize_t x = write(sfd, b + w, n - w);
    if (x < 0 && errno == EINTR) continue;
    if (x <= 0) break;
    w += (size_t)x;
  }
}

/* ---- classical keys judged by noqtis itself: a signature the system's
 * gpgv calls good stands only when noqtis, reading the key from the
 * keyring it read, finds it neither expired nor revoked by the system
 * clock, its hash and size taken and --assert-pubkey-algo met, so the
 * answer is the same whichever gpgv is installed (gpgv-sq judges a key
 * at the time the signature states, GnuPG's at the time of the check,
 * and old gpgvs know no --assert-pubkey-algo) ---- */

static uint32_t be32(const uint8_t *p) {
  return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 |
         p[3];
}

/* SHA-1, for the fingerprints of version 4 keys alone (RFC 4880
 * section 12.2): the library's API has none. A byte at a
 * time, enough for the keys of a keyring */
typedef struct {
  uint32_t h[5];
  uint8_t b[64];
  size_t bn;
  uint64_t len;
} s1ctx;

static uint32_t rol(uint32_t x, int k) {
  return x << k | x >> (32 - k);
}

static void s1blk(uint32_t h[5], const uint8_t *p) {
  uint32_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], t;
  int i;
  for (i = 0; i < 16; i++) w[i] = be32(p + 4 * i);
  for (; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
  for (i = 0; i < 80; i++) {
    uint32_t f, k;
    if (i < 20) {
      f = (b & c) | (~b & d);
      k = 0x5A827999u;
    } else if (i < 40) {
      f = b ^ c ^ d;
      k = 0x6ED9EBA1u;
    } else if (i < 60) {
      f = (b & c) | (b & d) | (c & d);
      k = 0x8F1BBCDCu;
    } else {
      f = b ^ c ^ d;
      k = 0xCA62C1D6u;
    }
    t = rol(a, 5) + f + e + k + w[i];
    e = d;
    d = c;
    c = rol(b, 30);
    b = a;
    a = t;
  }
  h[0] += a;
  h[1] += b;
  h[2] += c;
  h[3] += d;
  h[4] += e;
}

static void s1upd(s1ctx *c, const uint8_t *p, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) {
    c->b[c->bn++] = p[i];
    c->len++;
    if (c->bn == 64) {
      s1blk(c->h, c->b);
      c->bn = 0;
    }
  }
}

static void s1fin(s1ctx *c, uint8_t o[20]) {
  uint64_t bits = c->len * 8;
  uint8_t z = 0x80, l[8];
  int k;
  s1upd(c, &z, 1);
  z = 0;
  while (c->bn != 56) s1upd(c, &z, 1);
  for (k = 0; k < 8; k++) l[k] = (uint8_t)(bits >> (56 - 8 * k));
  s1upd(c, l, 8);
  for (k = 0; k < 20; k++)
    o[k] = (uint8_t)(c->h[k / 4] >> (24 - 8 * (k % 4)));
}

/* a key packet (primary or subkey) as read here */
typedef struct {
  uint8_t fp[32];
  size_t fl;      /* 20 (version 4) or 32 (5, 6) */
  int64_t cr;     /* created */
  unsigned bits;  /* RSA, DSA, ElGamal: the size */
  char nm[24];    /* GnuPG's name of it, as --assert-pubkey-algo has it */
} kpk;

/* GnuPG's name of the elliptic curve of the OID o (l bytes), or NULL */
static const char *curve(const uint8_t *o, size_t l) {
  static const struct {
    const char *nm;
    size_t l;
    const char *oid;
  } c[] = {{"ed25519", 9, "\x2b\x06\x01\x04\x01\xda\x47\x0f\x01"},
           {"cv25519", 10, "\x2b\x06\x01\x04\x01\x97\x55\x01\x05\x01"},
           {"nistp256", 8, "\x2a\x86\x48\xce\x3d\x03\x01\x07"},
           {"nistp384", 5, "\x2b\x81\x04\x00\x22"},
           {"nistp521", 5, "\x2b\x81\x04\x00\x23"},
           {"brainpoolP256r1", 9, "\x2b\x24\x03\x03\x02\x08\x01\x01\x07"},
           {"brainpoolP384r1", 9, "\x2b\x24\x03\x03\x02\x08\x01\x01\x0b"},
           {"brainpoolP512r1", 9, "\x2b\x24\x03\x03\x02\x08\x01\x01\x0d"},
           {"secp256k1", 5, "\x2b\x81\x04\x00\x0a"},
           {"ed448", 3, "\x2b\x65\x71"},
           {"cv448", 3, "\x2b\x65\x6f"}};
  size_t i;
  for (i = 0; i < sizeof c / sizeof c[0]; i++)
    if (c[i].l == l && memcmp(c[i].oid, o, l) == 0) return c[i].nm;
  return NULL;
}

/* skips the MPI at p[*at] (RFC 4880 section 3.2): its size in bits */
static unsigned mpi(const uint8_t *p, size_t n, size_t *at) {
  unsigned bits;
  if (*at + 2 > n) {
    *at = n + 1;
    return 0;
  }
  bits = (unsigned)p[*at] << 8 | p[*at + 1];
  *at += 2 + (bits + 7) / 8;
  return bits;
}

/* the key packet body p (n bytes, public or secret) of version 4, 5 or
 * 6: its fingerprint over the public part, creation time, algorithm's
 * name and size; 0, or -1 when it is not one read here */
static int keypk(const uint8_t *p, size_t n, kpk *k) {
  size_t at, ml = 0;
  int v, alg;
  const char *nm = NULL;
  memset(k, 0, sizeof *k);
  if (n < 6) return -1;
  v = p[0];
  k->cr = be32(p + 1);
  alg = p[5];
  if (v == 4) {
    at = 6;
  } else if (v == 5 || v == 6) {
    if (n < 10 || (ml = be32(p + 6)) > n - 10) return -1;
    at = 10;
  } else {
    return -1;
  }
  switch (alg) {
  case 1: case 2: case 3: /* RSA: n, e */
    k->bits = mpi(p, n, &at);
    (void)mpi(p, n, &at);
    snprintf(k->nm, sizeof k->nm, "rsa%u", k->bits);
    break;
  case 17: /* DSA: p, q, g, y */
    k->bits = mpi(p, n, &at);
    (void)mpi(p, n, &at);
    (void)mpi(p, n, &at);
    (void)mpi(p, n, &at);
    snprintf(k->nm, sizeof k->nm, "dsa%u", k->bits);
    break;
  case 16: case 20: /* ElGamal: p, g, y */
    k->bits = mpi(p, n, &at);
    (void)mpi(p, n, &at);
    (void)mpi(p, n, &at);
    snprintf(k->nm, sizeof k->nm, "elg%u", k->bits);
    break;
  case 18: case 19: case 22: /* ECDH, ECDSA, EdDSA: the curve, a point */
    if (at >= n || p[at] == 0 || p[at] == 255 || p[at] > n - at - 1)
      return -1;
    nm = curve(p + at + 1, p[at]);
    at += 1 + (size_t)p[at];
    (void)mpi(p, n, &at);
    if (alg == 18) {
      if (at >= n) return -1;
      at += 1 + (size_t)p[at]; /* the KDF parameters */
    }
    break;
  case 25: nm = "cv25519"; at += 32; break;
  case 26: nm = "cv448"; at += 56; break;
  case 27: nm = "ed25519"; at += 32; break;
  case 28: nm = "ed448"; at += 57; break;
  default:
    if (v == 4) return -1; /* its public part cannot be told */
    break;
  }
  if (k->nm[0] == '\0')
    snprintf(k->nm, sizeof k->nm, "%s", nm != NULL ? nm : "unknown");
  if (v != 4) at = 10 + ml;
  if (at > n) return -1;
  if (v == 4) {
    s1ctx c;
    uint8_t h[3];
    if (at > 0xFFFF) return -1;
    memset(&c, 0, sizeof c);
    c.h[0] = 0x67452301u;
    c.h[1] = 0xEFCDAB89u;
    c.h[2] = 0x98BADCFEu;
    c.h[3] = 0x10325476u;
    c.h[4] = 0xC3D2E1F0u;
    h[0] = 0x99;
    h[1] = (uint8_t)(at >> 8);
    h[2] = (uint8_t)at;
    s1upd(&c, h, 3);
    s1upd(&c, p, at);
    s1fin(&c, k->fp);
    k->fl = 20;
  } else {
    uint8_t *b = (uint8_t *)malloc(at + 5);
    if (b == NULL) return -1;
    b[0] = v == 5 ? 0x9A : 0x9B;
    b[1] = (uint8_t)(at >> 24);
    b[2] = (uint8_t)(at >> 16);
    b[3] = (uint8_t)(at >> 8);
    b[4] = (uint8_t)at;
    memcpy(b + 5, p, at);
    v = nqhash(NQS256, b, at + 5, k->fp, 32);
    free(b);
    if (v != NQOK) return -1;
    k->fl = 32;
  }
  return 0;
}

/* a signature over a key (self-signature, binding, revocation) */
typedef struct {
  int type, h;      /* signature type, hash */
  int64_t cr, kexp; /* created; the key's expiry after its creation */
  int mine;         /* issued by the primary key k */
} ksig;

static void ksubs(const uint8_t *a, size_t n, int hashed, const kpk *k,
                  ksig *s) {
  size_t i = 0, l;
  /* the key ID: the fingerprint's last 8 bytes (version 4), first 8 */
  const uint8_t *kid = k->fp + (k->fl == 20 ? 12 : 0);
  while (i < n) {
    uint8_t o = a[i];
    if (o < 192) {
      l = o;
      i += 1;
    } else if (o < 255) {
      if (n - i < 2) return;
      l = ((size_t)(o - 192) << 8) + a[i + 1] + 192;
      i += 2;
    } else {
      if (n - i < 5) return;
      l = be32(a + i + 1);
      i += 5;
    }
    if (l == 0 || l > n - i) return;
    {
      int t = a[i] & 0x7f;
      const uint8_t *d = a + i + 1;
      size_t dl = l - 1;
      if (hashed && t == 2 && dl >= 4) s->cr = be32(d);
      if (hashed && t == 9 && dl >= 4) s->kexp = be32(d);
      if ((t == 16 && dl == 8 && memcmp(d, kid, 8) == 0) ||
          (t == 33 && dl == k->fl + 1 && memcmp(d + 1, k->fp, k->fl) == 0))
        s->mine = 1;
    }
    i += l;
  }
}

/* the signature packet body p (n bytes) of version 4, 5 or 6, over a
 * key whose primary is k; 0, or -1 */
static int ksig1(const uint8_t *p, size_t n, const kpk *k, ksig *s) {
  size_t at = 4, w, hn, un;
  memset(s, 0, sizeof *s);
  if (n < 6 || (p[0] != 4 && p[0] != 5 && p[0] != 6)) return -1;
  s->type = p[1];
  s->h = p[3];
  w = p[0] == 6 ? 4 : 2;
  if (at + w > n) return -1;
  hn = w == 4 ? be32(p + at) : ((size_t)p[at] << 8 | p[at + 1]);
  at += w;
  if (hn > n - at) return -1;
  ksubs(p + at, hn, 1, k, s);
  at += hn;
  if (at + w > n) return -1;
  un = w == 4 ? be32(p + at) : ((size_t)p[at] << 8 | p[at + 1]);
  at += w;
  if (un > n - at) return -1;
  ksubs(p + at, un, 0, k, s);
  return 0;
}

/* a self-signature over a hash Sequoia's policy no longer takes for one
 * (gpgv-sq then refuses the key, GnuPG's gpgv takes it): MD5 and
 * RIPEMD-160 always, SHA-1 when made from 2023-02-01 */
static int wkself(const ksig *s) {
  return s->h == 1 || s->h == 3 || (s->h == 2 && s->cr >= 1675209600);
}

/* what noqtis knows of the key the system's gpgv names */
typedef struct {
  char nm[24];      /* the signing key's algorithm, as GnuPG names it */
  const char *weak; /* why the key is not taken at all, or NULL: RSA,
                     * DSA or ElGamal of fewer than 2048 bits (the signing
                     * key or its primary), bound by a weak hash (wkself)
                     * or by a self-signature dated in the future */
  int rev, exp;
} ckey;

/* the key of the primary fingerprint pf whose (sub)key of fingerprint
 * sf signed, among the classical keys of r: revoked (a revocation by
 * the primary key), or expired by the system clock (the newest
 * self-signature's key expiry, of the primary key and of a signing
 * subkey). The self-signatures are not checked (noqtis checks no
 * classical signature): the keyring is the caller's trusted one, and
 * what is read here can only refuse more than the system's gpgv. 0, or
 * -1 when the key is not there */
static int clsfind(const gring *r, const char *pf, const char *sf,
                   ckey *o) {
  const uint8_t *b = r->cls;
  size_t n = r->clsn, at = 0, hl, bl;
  int tag, in = 0, cur = 0, found = 0, issub = 0, prev = 0, srev = 0;
  int64_t pexp = 0, pbest = -1, sexp = 0, sbest = -1;
  int pwh = 0, swh = 0, fut = 0;
  int64_t now = (int64_t)time(NULL);
  kpk pk, mp, sk, k; /* a primary key read, the one asked for, ... */
  char hx[65];
  memset(o, 0, sizeof *o);
  memset(&k, 0, sizeof k);
  memset(&mp, 0, sizeof mp);
  while (at < n && pkthdr(b, n, at, &tag, &hl, &bl) == NQOK) {
    const uint8_t *p = b + at + hl;
    at += hl + bl;
    if (tag == 6 || tag == 5) {
      /* every copy of the key is read (apt joins keyrings, and a
       * revocation may be in another copy than the key it came with) */
      kpk np;
      in = 0;
      if (keypk(p, bl, &np) != 0) continue;
      pk = np;
      hex(pk.fp, pk.fl, hx);
      in = same(hx, pf);
      if (in) mp = pk;
      cur = 0;
      if (in && !found && same(hx, sf)) {
        found = 1;
        k = pk;
      }
    } else if (in && (tag == 14 || tag == 7)) {
      cur = 2;
      if (keypk(p, bl, &sk) == 0) {
        hex(sk.fp, sk.fl, hx);
        if (same(hx, sf)) {
          cur = 1;
          if (!found) {
            found = 1;
            issub = 1;
            k = sk;
          }
        }
      }
    } else if (in && tag == 2) {
      ksig s;
      if (ksig1(p, bl, &mp, &s) != 0 || !s.mine) continue;
      /* a self-signature from the future (beyond the skew) is no
       * self-signature yet: gpgv-sq refuses the key ("Bad public key"),
       * GnuPG's gpgv took it as the newest; refused here too, with the
       * same status, whichever gpgv is installed */
      if ((cur == 0 || cur == 1) && s.type != 0x20 && s.type != 0x28 &&
          s.cr > now + GSKEW) {
        fut = 1;
        continue;
      }
      if (cur == 0 && s.type == 0x20) {
        prev = 1;
      } else if (cur == 0 && ((s.type >= 0x10 && s.type <= 0x13) ||
                              s.type == 0x1F) &&
                 s.cr >= pbest) {
        pbest = s.cr;
        pexp = s.kexp;
        pwh = wkself(&s);
      } else if (cur == 1 && s.type == 0x28) {
        srev = 1;
      } else if (cur == 1 && s.type == 0x18 && s.cr >= sbest) {
        sbest = s.cr;
        sexp = s.kexp;
        swh = wkself(&s);
      }
    }
  }
  if (!found) return -1;
  snprintf(o->nm, sizeof o->nm, "%s", k.nm);
  /* the primary key's size too: it binds the signing subkey, so a weak
   * one lets its breaker bind a subkey of their own (gpgv-sq refuses
   * such a key, GnuPG's gpgv took it) */
  o->weak = k.bits != 0 && k.bits < 2048 ? "under 2048 bits"
            : issub && mp.bits != 0 && mp.bits < 2048
                ? "of a primary key under 2048 bits"
            : pwh || (issub && swh) ? "bound by a self-signature over a "
                                      "weak hash"
            : fut ? "bound by a self-signature dated in the future"
                  : NULL;
  o->rev = prev || (issub && srev);
  o->exp = (pexp > 0 && now >= mp.cr + pexp) ||
           (issub && sexp > 0 && now >= k.cr + sexp);
  return 0;
}

/* a packet that the signatures after it are over: a user ID or user
 * attribute, a subkey */
static int comp(int tag) {
  return tag == 13 || tag == 17 || tag == 14 || tag == 7;
}

/* the end of the part of g[a..z) that starts with the packet at a (a
 * key, user ID or subkey): the packets after it up to the next such;
 * *hit is set when one of those has the tag and body (bl bytes) given */
static size_t compend(const uint8_t *g, size_t a, size_t z, int tag,
                      const uint8_t *body, size_t bl, int *hit) {
  size_t at = a, hl, l;
  int t, first = 1;
  while (at < z && pkthdr(g, z, at, &t, &hl, &l) == NQOK) {
    if (!first && (comp(t) || t == 5 || t == 6)) break;
    if (!first && t == tag && l == bl && memcmp(g + at + hl, body, bl) == 0)
      *hit = 1;
    first = 0;
    at += hl + l;
  }
  return at;
}

/* where in g[a..z) a packet of the tag and body (bl bytes) is, or z */
static size_t pktat(const uint8_t *g, size_t a, size_t z, int tag,
                    const uint8_t *body, size_t bl) {
  size_t at = a, hl, l;
  int t;
  while (at < z && pkthdr(g, z, at, &t, &hl, &l) == NQOK) {
    if (t == tag && l == bl && memcmp(g + at + hl, body, bl) == 0) return at;
    at += hl + l;
  }
  return z;
}

/* the copies of one classical key (one fingerprint) among r->cls merged
 * into one, as OpenPGP merges them (gpg --import, Sequoia): the first
 * copy, then each user ID and subkey of the others it lacks, and each
 * signature it lacks under the key, user ID or subkey it is over; trust
 * packets of the others left out. apt joins keyrings, and a key renewed
 * or revoked may be there twice: GnuPG's gpgv takes the first copy
 * alone, gpgv-sq merges them, so the answer followed the verifier. The
 * merged key is what the system's gpgv gets (r->dup: copies merged, the
 * keyrings then never handed over as they are) and what clsfind reads */
static int clsmerge(gring *r) {
  const uint8_t *b = r->cls;
  size_t n = r->clsn, at = 0, hl, bl, *ks, nk = 0, i, j, gn = 0;
  uint8_t *g, *done;
  kpk *kp;
  int t, dup = 0;
  while (at < n && pkthdr(b, n, at, &t, &hl, &bl) == NQOK) {
    if (t == 5 || t == 6) nk++;
    at += hl + bl;
  }
  if (nk < 2) return NCOK;
  ks = (size_t *)calloc(nk + 1, sizeof *ks);
  kp = (kpk *)calloc(nk, sizeof *kp);
  done = (uint8_t *)calloc(nk, 1);
  g = (uint8_t *)malloc(n);
  if (ks == NULL || kp == NULL || done == NULL || g == NULL) {
    free(ks);
    free(kp);
    free(done);
    free(g);
    return nclib(gme, "memory", NQEMEM);
  }
  for (at = 0, i = 0; at < n && pkthdr(b, n, at, &t, &hl, &bl) == NQOK;
       at += hl + bl)
    if ((t == 5 || t == 6) && i < nk) {
      ks[i] = at;
      /* fl 0: a primary key not read here, never merged */
      if (keypk(b + at + hl, bl, &kp[i]) != 0) kp[i].fl = 0;
      i++;
    }
  nk = i;
  ks[nk] = at;
  for (i = 0; i < nk && !dup; i++)
    for (j = i + 1; j < nk && !dup; j++)
      dup = kp[i].fl != 0 && kp[i].fl == kp[j].fl &&
            memcmp(kp[i].fp, kp[j].fp, kp[i].fl) == 0;
  if (!dup) {
    free(ks);
    free(kp);
    free(done);
    free(g);
    return NCOK;
  }
  for (i = 0; i < nk; i++) {
    size_t gs = gn;
    if (done[i]) continue;
    done[i] = 1;
    memcpy(g + gn, b + ks[i], ks[i + 1] - ks[i]);
    gn += ks[i + 1] - ks[i];
    if (kp[i].fl == 0) continue;
    for (j = i + 1; j < nk; j++) {
      size_t cur = gs, e = ks[j + 1];
      if (done[j] || kp[j].fl != kp[i].fl ||
          memcmp(kp[j].fp, kp[i].fp, kp[i].fl) != 0)
        continue;
      done[j] = 1;
      r->dup++;
      if (pkthdr(b, e, ks[j], &t, &hl, &bl) != NQOK) continue;
      /* the packets after its primary key */
      for (at = ks[j] + hl + bl;
           at < e && pkthdr(b, e, at, &t, &hl, &bl) == NQOK; at += hl + bl) {
        const uint8_t *body = b + at + hl;
        size_t w;
        int hit = 0;
        if (t == 12) continue; /* trust: the keyring's own, not the key's */
        if (comp(t)) {
          cur = pktat(g, gs, gn, t, body, bl);
          if (cur == gn) {
            memcpy(g + gn, b + at, hl + bl);
            gn += hl + bl;
          }
          continue;
        }
        w = compend(g, cur, gn, t, body, bl, &hit);
        if (hit) continue;
        memmove(g + w + hl + bl, g + w, gn - w);
        memcpy(g + w, b + at, hl + bl);
        gn += hl + bl;
      }
    }
  }
  free(ks);
  free(kp);
  free(done);
  free(r->cls);
  r->cls = g;
  r->clsn = gn;
  return NCOK;
}

/* GnuPG's parse_one_algo_string (g10/keyid.c): the name at s, after
 * white space, commas and a condition (*c: >= 2, > 1, <= -2, < -1, =
 * 0), its letters (*pl), number (*num) and length (*len); NULL when
 * there is none */
static const char *apone(const char *s, size_t *pl, unsigned *num,
                         size_t *len, int *c) {
  const char *r;
  *c = 0;
  while (*s == ' ' || *s == '\t' || *s == ',') s++;
  if (s[0] == '>' && s[1] == '=') {
    *c = 2;
    s += 2;
  } else if (s[0] == '>') {
    *c = 1;
    s++;
  } else if (s[0] == '<' && s[1] == '=') {
    *c = -2;
    s += 2;
  } else if (s[0] == '<') {
    *c = -1;
    s++;
  } else if (s[0] == '=') {
    s++;
  }
  if (!isalpha((unsigned char)*s)) return NULL;
  r = s;
  for (*pl = 0; isalpha((unsigned char)*s); s++) ++*pl;
  while (*s == '-' || *s == '+') s++;
  *num = (unsigned)atoi(s);
  while (*s != '\0' && *s != ' ' && *s != '\t' && *s != ',') s++;
  *len = (size_t)(s - r);
  return r;
}

static int ncase(const char *a, const char *b, size_t n) {
  size_t i;
  for (i = 0; i < n; i++)
    if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i]))
      return 0;
  return 1;
}

/* whether --assert-pubkey-algo takes the classical key named a (rsa3072,
 * ed25519), as GnuPG's compare_pubkey_string decides it: an item of the
 * same letters whose number is in the item's relation, or without one
 * the same name */
static int apcls(const char *a) {
  const char *b = apalgs;
  while (*b != '\0') {
    size_t apl, al, bpl, bl;
    unsigned an, bn;
    int ac, bc, ok = 0;
    const char *as = apone(a, &apl, &an, &al, &ac);
    const char *bs = apone(b, &bpl, &bn, &bl, &bc);
    if (as == NULL || bs == NULL) return 0;
    /* (ed)50448 is stronger than (ed)25519, as GnuPG has it */
    if (same(as, "ed448") || same(as, "cv448")) an += 50000;
    if (same(bs, "ed448") || same(bs, "cv448")) bn += 50000;
    if (apl == bpl && ncase(as, bs, apl)) {
      switch (bc) {
      case 2: ok = an >= bn; break;
      case 1: ok = an > bn; break;
      case -1: ok = an < bn; break;
      case -2: ok = an <= bn; break;
      default: ok = al == bl && ncase(as, bs, al); break;
      }
    }
    if (ok) return 1;
    b = bs + bl;
  }
  return 0;
}

enum { JOK, JDENY, JEXP, JREV, JSEXP, JWH, JWK, JUNK, JFUT };
static const char *gwhy; /* why clsjudge's JWK: ckey.weak */

/* noqtis's verdict on a signature the system's gpgv reports good, from
 * the nf fields f of its VALIDSIG (fingerprint, date, time, expiry,
 * version, 0, algorithm, hash, class, primary fingerprint); an gets the
 * key's algorithm name */
static int clsjudge(const gcount *c, char **f, int nf, char *an,
                    size_t acap) {
  ckey k;
  long long se;
  int h;
  an[0] = '\0';
  if (nf < 11) return JUNK;
  h = atoi(f[8]);
  /* MD5, SHA-1, RIPEMD-160: refused, as Sequoia's policy refuses them */
  if (h >= 1 && h <= 3) return JWH;
  if (clsfind(c->r, f[10], f[1], &k) != 0) return JUNK;
  snprintf(an, acap, "%s", k.nm);
  gwhy = k.weak;
  if (k.weak != NULL) return JWK;
  /* dated beyond the clock and its skew: BAD, as gpgv-sq says it (GnuPG's
   * gpgv passed it) */
  if (strtoll(f[3], NULL, 10) > (long long)time(NULL) + GSKEW) return JFUT;
  if (k.rev) return JREV;
  if (k.exp) return JEXP;
  se = strtoll(f[4], NULL, 10);
  if (se > 0 && (long long)time(NULL) >= se) return JSEXP;
  if (apalgs != NULL && !apcls(k.nm)) return JDENY;
  return JOK;
}

/* the lines held (hold) passed on */
static void flush(gcount *c) {
  fwd(c->hold, c->hn);
  c->hn = 0;
}

static void hold(gcount *c, const char *l, size_t n) {
  if (c->hn + n > sizeof c->hold) flush(c);
  if (n > sizeof c->hold) {
    fwd(l, n);
    return;
  }
  memcpy(c->hold + c->hn, l, n);
  c->hn += n;
}

/* one status line of the system's gpgv (n bytes with its line end): a
 * GOODSIG is held until its VALIDSIG, then passed on as it is or, for a
 * signature noqtis does not take (clsjudge), as EXPKEYSIG, REVKEYSIG or
 * EXPSIG (exit status 1) or as an ERRSIG in place of both (2); the good
 * ones counted, each primary key once */
static void sysline(gcount *c, const char *l, size_t n) {
  char b[2048], *f[12], *p = b + 9, an[24], kid[17];
  const char *f1;
  size_t ln = n;
  int nf = 0, i, v;
  if (n >= sizeof b || n < 10 || strncmp(l, "[GNUPG:] ", 9) != 0) {
    if (c->hn > 0)
      hold(c, l, n);
    else
      fwd(l, n);
    return;
  }
  memcpy(b, l, n);
  b[n] = '\0';
  while (n > 0 && (b[n - 1] == '\n' || b[n - 1] == '\r')) b[--n] = '\0';
  while (nf < 12 && *p != '\0') {
    f[nf++] = p;
    while (*p != '\0' && *p != ' ') p++;
    if (*p == ' ') *p++ = '\0';
  }
  if (nf == 0) {
    fwd(l, ln);
    return;
  }
  if (strcmp(f[0], "GOODSIG") == 0 && nf >= 2) {
    flush(c);
    hold(c, l, ln);
    snprintf(c->good, sizeof c->good, "%s", f[1]);
    return;
  }
  if (strcmp(f[0], "ASSERT_PUBKEY_ALGO") == 0 && c->noap) {
    c->noap = 0;
    return;
  }
  if (strcmp(f[0], "VALIDSIG") != 0) {
    /* another signature, or this one not good: no GOODSIG pending */
    if (strcmp(f[0], "NEWSIG") == 0 || strcmp(f[0], "BADSIG") == 0 ||
        strcmp(f[0], "EXPSIG") == 0 || strcmp(f[0], "EXPKEYSIG") == 0 ||
        strcmp(f[0], "REVKEYSIG") == 0 || strcmp(f[0], "ERRSIG") == 0) {
      if (strcmp(f[0], "NEWSIG") != 0 && strcmp(f[0], "ERRSIG") != 0)
        c->sbad = 1;
      flush(c);
      c->good[0] = '\0';
      fwd(l, ln);
    } else if (c->hn > 0) {
      hold(c, l, ln);
    } else {
      fwd(l, ln);
    }
    return;
  }
  c->valid = 1;
  c->noap = 0;
  f1 = nf >= 2 ? f[1] : "-";
  snprintf(kid, sizeof kid, "%s",
           strlen(f1) >= 16 ? f1 + strlen(f1) - 16 : f1);
  v = clsjudge(c, f, nf, an, sizeof an);
  if (v == JWH || v == JWK || v == JUNK) {
    /* not taken at all: an ERRSIG in place of the GOODSIG and VALIDSIG,
     * with the code gpgv-sq gives it */
    size_t g = 0;
    if (c->hn > 0 && strncmp(c->hold, "[GNUPG:] GOODSIG ", 17) == 0)
      while (g < c->hn && c->hold[g++] != '\n')
        ;
    fwd(c->hold + g, c->hn - g);
    c->hn = 0;
    if (nf >= 11)
      st("ERRSIG %s %s %s %s %s %d %s", kid, f[7], f[8], f[9], f[3],
         v == JWH ? 5 : v == JWK ? 6 : 9, f[1]);
    if (v == JUNK) st("NO_PUBKEY %s", kid);
    if (v == JWK)
      ncmsg(gme, "the key %s is not taken (%s): its signature does not "
            "count", f1, gwhy != NULL ? gwhy : "weak");
    else
      ncmsg(gme, v == JWH ? "the signature by %s is over a hash noqtis "
                            "does not take (MD5, SHA-1, RIPEMD-160): it "
                            "does not count"
                          : "the system's gpgv reports a signature by %s, "
                            "a key noqtis does not find in the keyring: "
                            "it does not count",
            f1);
    c->weak++;
    c->noap = 1;
    c->good[0] = '\0';
    return;
  }
  if (v == JFUT) {
    /* BADSIG in place of the GOODSIG, with no VALIDSIG (nor the
     * system's ASSERT_PUBKEY_ALGO after it), as gpgv-sq says it */
    if (c->hn > 0 && strncmp(c->hold, "[GNUPG:] GOODSIG ", 17) == 0) {
      fwd("[GNUPG:] BADSIG", 15);
      fwd(c->hold + 16, c->hn - 16);
      c->hn = 0;
    }
    flush(c);
    ncmsg(gme, "the signature by %s is dated %s, after the clock: it does "
          "not count, whatever the system's gpgv says", f[1], f[3]);
    c->bad++;
    c->noap = 1;
    c->good[0] = '\0';
    return;
  }
  if (v == JEXP || v == JREV || v == JSEXP) {
    /* as GnuPG's gpgv says it: the GOODSIG's word changed, VALIDSIG
     * after it */
    if (c->hn > 0 && strncmp(c->hold, "[GNUPG:] GOODSIG ", 17) == 0) {
      const char *w = v == JEXP ? "EXPKEYSIG" : v == JREV ? "REVKEYSIG"
                                                          : "EXPSIG";
      fwd("[GNUPG:] ", 9);
      fwd(w, strlen(w));
      fwd(c->hold + 16, c->hn - 16);
      c->hn = 0;
    }
    flush(c);
    fwd(l, ln);
    ncmsg(gme, "the %s %s%s: its signature does not count, whatever the "
          "system's gpgv says",
          v == JSEXP ? "signature by" : "key", f[1],
          v == JEXP ? " has expired (by the system clock)"
          : v == JREV ? " is revoked"
                      : " has expired (by the system clock)");
    c->bad++;
    c->good[0] = '\0';
    return;
  }
  flush(c);
  fwd(l, ln);
  /* the list, held against the key by noqtis, also where the system's
   * gpgv was not given it (it does not know it) */
  if (apalgs != NULL && !c->ap)
    st("ASSERT_PUBKEY_ALGO %s %d %s", f[1], v == JOK, an);
  if (v == JDENY) {
    ncmsg(gme, "denied signer %s with algo %s (--assert-pubkey-algo)",
          f[1], an);
    c->bad++;
    c->good[0] = '\0';
    return;
  }
  if (c->good[0] != '\0') {
    size_t fl = strlen(f[1]), gl = strlen(c->good);
    const char *pf = f[10];
    if (gl <= fl && strlen(pf) < 65 && same(f[1] + fl - gl, c->good)) {
      for (i = 0; i < c->n && !same(c->fp[i], pf); i++)
        ;
      if (i == c->n && c->n < GMAXS) {
        snprintf(c->fp[c->n], sizeof c->fp[0], "%s", pf);
        c->n++;
      }
    }
  }
  c->good[0] = '\0';
}

/* runs the system's gpgv (sysargs: kr, rep) with its status lines into
 * a pipe: each judged and counted, and passed on to the caller's
 * --status-fd (sysline). Its exit status as noqtis takes it, or NCUSE
 * when it could not run */
static int sysrun(const gring *r, int argc, char **argv, char *kr,
                  char **rep, gcount *c) {
  const char *sys = sysgpgv();
  char sf[24], **v, b[2048];
  size_t bl = 0;
  int pf[2], ret = NCUSE, stv;
  pid_t pid;
  memset(c, 0, sizeof *c);
  c->r = r;
  if (sys == NULL) return NCUSE;
  v = (char **)calloc((size_t)argc + 8, sizeof *v);
  if (v == NULL) return nclib("gpgv", "memory", NQEMEM);
  /* close-on-exec, so that no other program run meanwhile (sysap)
   * holds the pipe open; the write end is opened to gpgv alone */
  if (pipe(pf) != 0) {
    ncmsg("gpgv", "cannot make a pipe: %s", strerror(errno));
    free(v);
    return NCUSE;
  }
  (void)fcntl(pf[0], F_SETFD, FD_CLOEXEC);
  (void)fcntl(pf[1], F_SETFD, FD_CLOEXEC);
  snprintf(sf, sizeof sf, "%d", pf[1]);
  c->ap = sysargs(argc, argv, sys, kr, sf, rep, v);
  fflush(NULL);
  pid = fork();
  if (pid == 0) {
    if (fcntl(pf[1], F_SETFD, 0) == 0 &&
        setenv("NOQTIS_GPGV_SYSTEM", "1", 1) == 0)
      execv(sys, v);
    _exit(NCUSE);
  }
  (void)close(pf[1]);
  if (pid < 0) {
    ncmsg("gpgv", "cannot run %s: %s", sys, strerror(errno));
    (void)close(pf[0]);
    free(v);
    return NCUSE;
  }
  /* line by line: each judged, counted and passed on (sysline) */
  for (;;) {
    size_t i, st0 = 0;
    ssize_t k = read(pf[0], b + bl, sizeof b - 1 - bl);
    if (k < 0 && errno == EINTR) continue;
    if (k > 0) bl += (size_t)k;
    for (i = 0; i < bl; i++)
      if (b[i] == '\n') {
        sysline(c, b + st0, i + 1 - st0);
        st0 = i + 1;
      }
    if (k <= 0 || (st0 == 0 && bl == sizeof b - 1)) {
      /* the end, or a line too long to be one counted: passed on */
      flush(c);
      fwd(b + st0, bl - st0);
      bl = 0;
      if (k <= 0) break;
      continue;
    }
    memmove(b, b + st0, bl - st0);
    bl -= st0;
  }
  (void)close(pf[0]);
  while (waitpid(pid, &stv, 0) < 0 && errno == EINTR)
    ;
  ret = WIFEXITED(stv) ? WEXITSTATUS(stv) : NCUSE;
  flush(c);
  /* a signature noqtis did not take fails the file whatever the
   * system's gpgv said: one it does not take at all as the system's
   * gpgv fails such a one (2), one of a key past its life with 1 */
  if (c->weak > 0) {
    ret = NCUSE;
  } else if (c->bad > 0 && ret == 0) {
    ret = NCBAD;
  } else if (ret == 0 && !c->valid) {
    /* a pass with no VALIDSIG names no key noqtis could judge */
    st("ERROR noqtis-gpg-signatures 0/1");
    ncmsg(gme, "%s passed the file but reports no VALIDSIG, so noqtis "
          "cannot judge its signers' keys: refused", sys);
    ret = NCBAD;
  } else if (ret != 0 && c->bad == 0 && (ret != NCBAD || !c->sbad)) {
    /* noqtis-gpgv(1)'s statuses, which GnuPG's gpgv gives: 1 for a
     * signature that does not verify or count, 2 for anything else.
     * gpgv-sq exits 1 also where it checked nothing (a file missing,
     * bytes after the signature, an armor it does not take), with no
     * such signature reported */
    ret = NCUSE;
  }
  free(v);
  return ret;
}

/* the system's gpgv passed (ex 0) the classical signatures, of c->n
 * signers noqtis took (sysline): enough for --signatures (or 1)? Its
 * exit status otherwise, said */
static int clsneed(int ex, const gcount *c) {
  int need = minsig > 0 ? minsig : 1;
  if (ex != 0) return ex;
  if (c->n < need) {
    st("ERROR noqtis-gpg-signatures %d/%d", c->n, need);
    ncmsg(gme, "%d of the %d keys asked for signed (checked by the "
          "system's gpgv): refused", c->n, need);
    return NCBAD;
  }
  return NCOK;
}

/* the system's gpgv over the keyrings the arguments name (apt's), its
 * signers counted */
static int delegate(const gring *r, int argc, char **argv) {
  gcount c;
  int ex = sysrun(r, argc, argv, NULL, NULL, &c);
  return clsneed(ex, &c);
}

/* a folder only this user reads, under TMPDIR, for the system's gpgv:
 * dir gets its name; 0, or -1 said */
static int tmpdir(char *dir, size_t cap) {
  const char *t = getenv("TMPDIR");
  if (t == NULL || *t != '/') t = "/tmp";
  if (join(dir, cap, t, "noqtis-gpgv.XXXXXX") != 0 || mkdtemp(dir) == NULL) {
    ncmsg("gpgv", "cannot make a folder for the classical keys: %s",
          strerror(errno));
    return -1;
  }
  return 0;
}

/* n bytes of b to the descriptor fd, the file o's */
static int putall(int fd, const void *b, size_t n, const char *o) {
  size_t w = 0;
  while (w < n) {
    ssize_t k = write(fd, (const uint8_t *)b + w, n - w);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) {
      ncmsg("gpgv", "cannot write %s: %s", o, strerror(errno));
      return -1;
    }
    w += (size_t)k;
  }
  return 0;
}

/* b (n bytes), then what the descriptor in reads to its end (in < 0:
 * nothing more), into the new file dir/name, whose path goes to o: a
 * signature of any size passes through a buffer of 64 KiB, not memory
 * of its size */
static int tmpput(const char *dir, const char *name, const void *b,
                  size_t n, int in, char *o, size_t cap) {
  int fd, ret = 0;
  if (join(o, cap, dir, name) != 0) return -1;
  fd = open(o, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) {
    ncmsg("gpgv", "cannot write %s: %s", o, strerror(errno));
    return -1;
  }
  if (putall(fd, b, n, o) != 0) ret = -1;
  if (ret == 0 && in >= 0) {
    uint8_t buf[65536];
    for (;;) {
      ssize_t k = read(in, buf, sizeof buf);
      if (k < 0 && errno == EINTR) continue;
      if (k < 0) {
        ncmsg("gpgv", "cannot read the signature: %s", strerror(errno));
        ret = -1;
        break;
      }
      if (k == 0) break;
      if (putall(fd, buf, (size_t)k, o) != 0) {
        ret = -1;
        break;
      }
    }
  }
  if (close(fd) != 0 && ret == 0) {
    ncmsg("gpgv", "cannot write %s: %s", o, strerror(errno));
    ret = -1;
  }
  return ret;
}

/* the classical keys of r alone, in a keyring of their own (GnuPG's
 * gpgv gives up on a keyring with a version 6 key in it), in a new
 * folder only this user reads, removed after, checked by the system's
 * gpgv over the files the arguments name (rep NULL) or, for the
 * classical signatures among others, over rep[0] (those signatures) and
 * rep[1] (the data); c gets its signers. Its exit status */
static int gclsrun(const gring *r, int argc, char **argv, const void *sig,
                   size_t sn, int sin, const void *data, size_t dn,
                   const char *dpath, gcount *c) {
  char dir[4200], kr[4300], sp[4300], dp[4300], *rep[2];
  int ret = NCUSE;
  memset(c, 0, sizeof *c);
  if (tmpdir(dir, sizeof dir) != 0) return NCUSE;
  kr[0] = sp[0] = dp[0] = '\0';
  if (tmpput(dir, "keyring.gpg", r->cls, r->clsn, -1, kr, sizeof kr) != 0)
    goto out;
  if (sig != NULL) {
    if (tmpput(dir, "sig.gpg", sig, sn, sin, sp, sizeof sp) != 0) goto out;
    rep[0] = sp;
    /* dpath "": a cleartext file, no data file beside it */
    rep[1] = dpath != NULL && dpath[0] == '\0' ? NULL
                                               : (char *)(uintptr_t)dpath;
    if (dpath == NULL) {
      if (tmpput(dir, "data", data, dn, -1, dp, sizeof dp) != 0) goto out;
      rep[1] = dp;
    }
    ret = sysrun(r, argc, argv, kr, rep, c);
  } else {
    ret = sysrun(r, argc, argv, kr, NULL, c);
  }
out:
  if (kr[0] != '\0') (void)unlink(kr);
  if (sp[0] != '\0') (void)unlink(sp);
  if (dp[0] != '\0') (void)unlink(dp);
  (void)rmdir(dir);
  return ret;
}

/* the name of the OpenPGP hash algorithm h in a Hash: header, or NULL */
static const char *hname(int h) {
  switch (h) {
  case 2: return "SHA1";
  case 3: return "RIPEMD160";
  case 8: return "SHA256";
  case 9: return "SHA384";
  case 10: return "SHA512";
  case 11: return "SHA224";
  default: return NULL;
  }
}

/* the classical signatures cs (cn bytes, binary) of the cleartext file
 * gclr: a cleartext file of its text as it stands there, under a Hash:
 * header of those signatures' hashes and with their armor alone, checked
 * by the system's gpgv over the classical keys (gclsrun) */
static int gclrrun(const gring *r, const uint8_t *cs, size_t cn,
                   gcount *c) {
  static const char hd[] = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: ";
  char hs[80] = "";
  size_t at = 0, hl, bl, an = 0, o, cap;
  int tag, ret;
  char *f;
  /* the hashes, each once */
  while (at < cn && pkthdr(cs, cn, at, &tag, &hl, &bl) == NQOK) {
    const uint8_t *b = cs + at + hl;
    const char *nm = bl > 16 ? hname(b[0] == 4 ? b[3] : b[0] == 3 ? b[16]
                                                                   : -1)
                             : NULL;
    if (nm != NULL && strstr(hs, nm) == NULL &&
        strlen(hs) + strlen(nm) + 3 < sizeof hs) {
      if (hs[0] != '\0') ncscat(hs, sizeof hs, ", ");
      ncscat(hs, sizeof hs, nm);
    }
    at += hl + bl;
  }
  if (hs[0] == '\0' || gtxa > gtxb || gtxb > gclrn) return NCUSE;
  if (nqpgparm(NQPGPSIG, cs, cn, NULL, 0, &an) != NQOK) return NCUSE;
  cap = sizeof hd + strlen(hs) + 2 + (gtxb - gtxa) + an + 8;
  f = (char *)malloc(cap);
  if (f == NULL) return nclib(gme, "memory", NQEMEM);
  o = (size_t)snprintf(f, cap, "%s%s\n\n", hd, hs);
  memcpy(f + o, gclr + gtxa, gtxb - gtxa);
  o += gtxb - gtxa;
  if (nqpgparm(NQPGPSIG, cs, cn, f + o, cap - o, &an) != NQOK) {
    free(f);
    return NCUSE;
  }
  {
    /* the checksum line before the END line */
    static const char en[] = "-----END PGP SIGNATURE-----";
    char ck[7];
    size_t e = o + an, q;
    for (q = o; q + sizeof en - 1 <= e &&
                memcmp(f + q, en, sizeof en - 1) != 0;
         q++)
      ;
    if (q + sizeof en - 1 > e) {
      free(f);
      return NCUSE;
    }
    crc24(cs, cn, ck);
    memmove(f + q + 6, f + q, e - q);
    memcpy(f + q, ck, 6);
    o = e + 6;
  }
  ret = gclsrun(r, gargc, gargv, f, o, -1, NULL, 0, "", c);
  free(f);
  return ret;
}

/* p there, readable and not a folder: a folder named as the data passes
 * access(), and the system's gpgv then decides its status (GnuPG 1,
 * gpgv-sq 2); refused here as a file error (2) under either (E09) */
static int canread(const char *p) {
  struct stat sb;
  if (access(p, R_OK) != 0) return -1;
  if (stat(p, &sb) == 0 && S_ISDIR(sb.st_mode)) {
    errno = EISDIR;
    return -1;
  }
  return 0;
}

/* the name of a detached signature's data, sp without .sig, .asc or
 * .gpg, into alt (cap bytes); -1 when sp has no such ending */
static int sigdata(const char *sp, char *alt, size_t cap) {
  size_t l = strlen(sp);
  if (l > 4 && l < cap &&
      (strcmp(sp + l - 4, ".sig") == 0 || strcmp(sp + l - 4, ".asc") == 0 ||
       strcmp(sp + l - 4, ".gpg") == 0)) {
    memcpy(alt, sp, l - 4);
    alt[l - 4] = '\0';
    return 0;
  }
  return -1;
}

/* gpgv where the keyrings hold no key of noqtis, over the signature sp
 * and the data dp (NULL: none given). An armored signature is held to
 * noqtis's rules first, as when noqtis checks it: a cleartext one to
 * clearsplit and hashok (the armor headers, the Hash: line of each
 * signature's hash), a detached one or a signed message to its armor
 * headers and checksum line (dearmall), so the answer does not follow
 * the system's gpgv (gpgv-sq takes a wrong checksum and refuses a bad
 * header with exit status 1). The system's gpgv then checks the very
 * bytes read here, never the file read again; so is standard input,
 * which cannot be read twice; a binary signature, from a file or
 * standard input, is handed over as read too */
static int gvalone(const gring *r, const char *sp, const char *dp,
                   int argc, char **argv) {
  static const char hd[] = "-----BEGIN PGP SIGNED MESSAGE-----";
  static const char sg[] = "-----BEGIN PGP SIGNATURE-----";
  static const char ms[] = "-----BEGIN PGP MESSAGE-----";
  uint8_t *s = NULL, *bin = NULL, b0 = 0;
  size_t sn = 0, bn = 0, tn = 0, bcap = 0, a, cap = 0;
  char *t = NULL, alt[4200];
  const char *dpath = dp != NULL ? dp : "";
  gcount *c = NULL;
  int ret = -1, std = strcmp(sp, "-") == 0, fd;
  ssize_t k;
  /* every input, a regular file too, is opened once and judged from the
   * bytes read through that one descriptor, which are the bytes handed
   * over: looking at a file and then reading it again would judge one
   * file and hand over another if it were swapped in between */
  fd = std ? 0 : open(sp, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    ncmsg(gme, "cannot read %s: %s", ncesc(sp), strerror(errno));
    st("NODATA 1");
    return NCUSE;
  }
  do
    k = read(fd, &b0, 1);
  while (k < 0 && errno == EINTR);
  if (k < 0) {
    ncmsg(gme, "cannot read %s: %s", ncesc(sp), strerror(errno));
    st("NODATA 1");
    ret = NCUSE;
    goto out;
  }
  if (k == 1 && (b0 & 0x80) != 0) {
    /* binary: OpenPGP packets, with no armor or cleartext rules of
     * noqtis to hold them to, copied to the system's gpgv as they are
     * read: a signed message of any size, in 64 KiB of memory (E08) */
    int tag = b0 & 0x40 ? b0 & 0x3f : (b0 >> 2) & 0x0f;
    if (tag == 2) {
      /* a detached signature: of dp, or of the file of its name
       * without .sig, .asc or .gpg, as for an armored one (E04) */
      if (dp == NULL) {
        if (std || sigdata(sp, alt, sizeof alt) != 0) {
          ncmsg(gme, "%s is a detached signature: give the file it signs",
                ncesc(sp));
          st("NODATA 2");
          ret = NCUSE;
          goto out;
        }
        dpath = alt;
        if (!quiet)
          ncmsg(gme, "the signed data is taken to be in %s", ncesc(alt));
      }
      if (strcmp(dpath, "-") != 0 && canread(dpath) != 0) {
        ncmsg(gme, "cannot read %s: %s", ncesc(dpath), strerror(errno));
        ret = NCUSE;
        goto out;
      }
    } else if (dp != NULL) {
      ncmsg(gme, "%s is not a detached signature: give it alone",
            ncesc(sp));
      st("NODATA 3");
      ret = NCUSE;
      goto out;
    }
    c = (gcount *)calloc(1, sizeof *c);
    if (c == NULL) {
      ret = nclib(gme, "memory", NQEMEM);
      goto out;
    }
    ret = clsneed(gclsrun(r, argc, argv, &b0, 1, fd, NULL, 0, dpath, c), c);
    goto out;
  }
  /* text: read whole (1 GiB at most), judged, and those bytes handed
   * over */
  cap = 65536;
  s = (uint8_t *)malloc(cap);
  if (s == NULL) {
    ret = nclib(gme, "memory", NQEMEM);
    goto out;
  }
  sn = (size_t)k;
  if (k == 1) s[0] = b0;
  for (;;) {
    if (sn == cap) {
      /* one byte past 1 GiB tells a file of exactly 1 GiB from a
       * larger one */
      size_t nc = cap * 2 > (size_t)NCRDMAX + 1 ? (size_t)NCRDMAX + 1
                                                : cap * 2;
      uint8_t *nb;
      if (cap > (size_t)NCRDMAX) {
        ncmsg(gme, "cannot read %s: armored text larger than 1 GiB, the "
              "most read here", ncesc(sp));
        st("NODATA 1");
        ret = NCUSE;
        goto out;
      }
      nb = (uint8_t *)realloc(s, nc);
      if (nb == NULL) {
        ret = nclib(gme, "memory", NQEMEM);
        goto out;
      }
      s = nb;
      cap = nc;
    }
    do
      k = read(fd, s + sn, cap - sn);
    while (k < 0 && errno == EINTR);
    if (k < 0) {
      ncmsg(gme, "cannot read %s: %s", ncesc(sp), strerror(errno));
      st("NODATA 1");
      ret = NCUSE;
      goto out;
    }
    if (k == 0) break;
    sn += (size_t)k;
  }
  if (sn > (size_t)NCRDMAX) {
    ncmsg(gme, "cannot read %s: armored text larger than 1 GiB, the most "
          "read here", ncesc(sp));
    st("NODATA 1");
    ret = NCUSE;
    goto out;
  }
  /* the armored block, wherever it starts (GnuPG's gpgv reads it after
   * any text): its rules held to it, and it alone handed over, so the
   * text before it cannot make the answer follow the installed gpgv */
  a = sn > 0 ? armat(s, sn) : 0;
  /* the block starts at a, so a has to be inside the text: at or past the
   * end there is no block, and sn - a would wrap and read past the buffer */
  if (a >= sn) a = 0;
  if (sn - a >= sizeof hd - 1 && memcmp(s + a, hd, sizeof hd - 1) == 0) {
    int rc;
    if (dp != NULL) {
      ncmsg(gme, "%s is not a detached signature: give it alone",
            ncesc(sp));
      st("NODATA 3");
      ret = NCUSE;
      goto out;
    }
    /* nothing may come before a cleartext signature: text there is
     * text a reader takes for signed that is not (E02) */
    if (a > 0) {
      clrbad(sp);
      ret = NCUSE;
      goto out;
    }
    rc = clearsplit((const char *)s, sn, &t, &tn, &bin, &bn);
    if (rc != NQOK) {
      clrbad(sp);
      ret = NCUSE;
      goto out;
    }
    if (!hashok(bin, bn)) {
      ret = NCUSE;
      goto out;
    }
  } else if (a <= sn && sn - a >= sizeof sg - 1 &&
             memcmp(s + a, sg, sizeof sg - 1) == 0) {
    /* a detached signature: of dp, or of the file of its name without
     * .sig, .asc or .gpg, as gpgv takes it (the system's gpgv gets a
     * copy of it, whose name says nothing) */
    if (dearmall((const char *)s + a, sn - a, "SIGNATURE", &bin, &bn, &bcap,
                 1) < 1) {
      ncmsg(gme, "%s is not an armored OpenPGP signature", ncesc(sp));
      st("NODATA 1");
      ret = NCUSE;
      goto out;
    }
    if (dp == NULL) {
      if (std || sigdata(sp, alt, sizeof alt) != 0) {
        ncmsg(gme, "%s is a detached signature: give the file it signs",
              ncesc(sp));
        st("NODATA 2");
        ret = NCUSE;
        goto out;
      }
      dpath = alt;
      if (!quiet)
        ncmsg(gme, "the signed data is taken to be in %s", ncesc(alt));
    }
    if (strcmp(dpath, "-") != 0 && canread(dpath) != 0) {
      ncmsg(gme, "cannot read %s: %s", ncesc(dpath), strerror(errno));
      ret = NCUSE;
      goto out;
    }
  } else if (sn - a >= sizeof ms - 1 &&
             memcmp(s + a, ms, sizeof ms - 1) == 0) {
    if (dp != NULL) {
      ncmsg(gme, "%s is not a detached signature: give it alone",
            ncesc(sp));
      st("NODATA 3");
      ret = NCUSE;
      goto out;
    }
    if (dearmall((const char *)s + a, sn - a, "MESSAGE", &bin, &bn, &bcap,
                 1) < 1) {
      ncmsg(gme, "%s is not an armored OpenPGP message", ncesc(sp));
      st("NODATA 1");
      ret = NCUSE;
      goto out;
    }
  }
  c = (gcount *)calloc(1, sizeof *c);
  if (c == NULL) {
    ret = nclib(gme, "memory", NQEMEM);
    goto out;
  }
  ret = clsneed(gclsrun(r, argc, argv, s + a, sn - a, -1, NULL, 0, dpath, c),
                c);
out:
  if (!std) close(fd);
  free(c);
  free(t);
  free(bin);
  free(s);
  return ret;
}

/* signatures that are all classical, over a keyring that holds keys of
 * noqtis too, or a keyring folder: the system's gpgv checks them over
 * the classical keys alone (gclsrun), its signers counted (clsneed) */
static int gdeleg(const gring *r, int argc, char **argv) {
  gcount c;
  int ex = gclsrun(r, argc, argv, NULL, 0, -1, NULL, 0, NULL, &c);
  return clsneed(ex, &c);
}
#endif

/* ---- the command line ---- */

typedef struct {
  const char *l;
  char s;
  int arg; /* 1: takes a value */
  int id;
} gopt;

enum {
  OSIGN = 1, ODET, OCLEAR, OARMOR, ONOARMOR, OVERIFY, OUSER, ODEFKEY, OOUT,
  OSTATUS, OKIDFMT, OPIN, OPWFD, OPWFILE, OHOME, OKEYRING, OTRUST, ODIGEST,
  OSIGS, OYES, OQUIET, OVERB, OVERSION, ODUMP, OHELP, ONOPERM, OASSERT,
  OLOGFD, OLOGF, OSPECIAL, OWARR, OIGN
};

/* the options taken; IGN: has no effect here, as gpg is told nothing
 * a key of noqtis needs (each one's line in noqtis-gpg(1) says why) */
static const gopt opts[] = {
    {"sign", 's', 0, OSIGN},
    {"detach-sign", 'b', 0, ODET},
    {"clearsign", '\0', 0, OCLEAR},
    {"clear-sign", '\0', 0, OCLEAR},
    {"armor", 'a', 0, OARMOR},
    {"armour", '\0', 0, OARMOR},
    {"no-armor", '\0', 0, ONOARMOR},
    {"no-armour", '\0', 0, ONOARMOR},
    {"verify", '\0', 0, OVERIFY},
    {"local-user", 'u', 1, OUSER},
    {"default-key", '\0', 1, ODEFKEY},
    {"output", 'o', 1, OOUT},
    {"status-fd", '\0', 1, OSTATUS},
    {"keyid-format", '\0', 1, OKIDFMT},
    {"pinentry-mode", '\0', 1, OPIN},
    {"passphrase-fd", '\0', 1, OPWFD},
    {"passphrase-file", '\0', 1, OPWFILE},
    {"homedir", '\0', 1, OHOME},
    {"keyring", '\0', 1, OKEYRING},
    {"trust-model", '\0', 1, OTRUST},
    {"digest-algo", '\0', 1, ODIGEST},
    {"signatures", '\0', 1, OSIGS},
    {"yes", '\0', 0, OYES},
    {"quiet", 'q', 0, OQUIET},
    {"verbose", 'v', 0, OVERB},
    {"version", '\0', 0, OVERSION},
    {"dump-options", '\0', 0, ODUMP},
    {"dump-option-table", '\0', 0, ODUMP},
    {"help", 'h', 0, OHELP},
    /* gpgv's, which apt passes when --dump-options lists them, and
     * which go on to the system's gpgv as they are */
    {"assert-pubkey-algo", '\0', 1, OASSERT},
    {"logger-fd", '\0', 1, OLOGFD},
    {"log-file", '\0', 1, OLOGF},
    {"enable-special-filenames", '\0', 0, OSPECIAL},
    {"warranty", '\0', 0, OWARR},
    /* no effect: version 6 signatures use no weak digest, and there is
     * nothing to debug */
    {"weak-digest", '\0', 1, OIGN},
    {"debug", '\0', 1, OIGN},
    /* no effect: batch mode is the only mode, nothing is asked */
    {"batch", '\0', 0, OIGN},
    {"no-tty", '\0', 0, OIGN},
    {"no-verbose", '\0', 0, OIGN},
    {"no-secmem-warning", '\0', 0, OIGN},
    /* the warnings of a keyring others can change or read */
    {"no-permission-warning", '\0', 0, ONOPERM},
    {"no-greeting", '\0', 0, OIGN},
    {"no-auto-check-trustdb", '\0', 0, OIGN},
    /* the keys used are those given; nothing else is looked in */
    {"no-default-keyring", '\0', 0, OIGN},
    /* a signature is judged at the time it states (noqtis-gpg(1)) */
    {"ignore-time-conflict", '\0', 0, OIGN},
};

static const gopt *optfind(const char *l, char s) {
  size_t i;
  for (i = 0; i < sizeof opts / sizeof opts[0]; i++)
    if (l != NULL ? strcmp(opts[i].l, l) == 0 : opts[i].s == s && s != '\0')
      return &opts[i];
  return NULL;
}

static int bad(const char *me, const char *what) {
  /* as gpg words it, which apt-key looks for */
  ncmsg(me, "invalid option \"%s\": not taken by noqtis %s "
        "(noqtis-gpg(1) lists what is)", ncesc(what), me);
  return NCUSE;
}

/* what the command line asked */
typedef struct {
  const char *me, *user[NCMAXV], *out, *pwfd, *pwfile, *kr[NCMAXV];
  int nu, nk, sign, det, clear, armor, vrfy, yes;
} gst;

/* one option: NCOK, NCUSE, or -1 when the command is done (--version,
 * --dump-options, --help) */
static int setopt(gst *s, const gopt *g, const char *val, const char *a) {
  const char *me = s->me;
  /* never so: the reader gives every option that takes a value one */
  if (g->arg && val == NULL) return bad(me, a);
  switch (g->id) {
  case OSIGN: s->sign = 1; break;
  case ODET: s->det = 1; break;
  case OCLEAR: s->clear = 1; break;
  case OARMOR: s->armor = 1; break;
  case ONOARMOR: s->armor = 0; break;
  case OVERIFY: s->vrfy = 1; break;
  case OUSER:
  case ODEFKEY:
    if (s->nu == NCMAXV) return bad(me, a);
    s->user[s->nu++] = val;
    break;
  case OOUT: s->out = val; break;
  case OSTATUS: {
    char *e;
    long v = strtol(val, &e, 10);
    if (*val == '\0' || *e != '\0' || v < 0 || v > 1000000) {
      ncmsg(me, "--status-fd wants a descriptor number, not %s", ncesc(val));
      return NCUSE;
    }
    sfd = (int)v;
    break;
  }
  case OKIDFMT:
    if (strcmp(val, "long") != 0 && strcmp(val, "0xlong") != 0 &&
        strcmp(val, "none") != 0) {
      ncmsg(me, "--keyid-format %s: only long, 0xlong and none (short key "
            "IDs collide)", ncesc(val));
      return NCUSE;
    }
    break;
  case OPIN:
    if (strcmp(val, "loopback") != 0 && strcmp(val, "default") != 0) {
      ncmsg(me, "--pinentry-mode %s: no pinentry is ever asked here; "
            "loopback and default are taken", ncesc(val));
      return NCUSE;
    }
    break;
  case OPWFD: s->pwfd = val; break;
  case OPWFILE: s->pwfile = val; break;
  case OHOME: homeopt = val; break;
  case OKEYRING:
    if (s->nk == NCMAXV) return bad(me, a);
    s->kr[s->nk++] = val;
    break;
  case OTRUST:
    if (strcmp(val, "always") != 0 && strcmp(val, "direct") != 0 &&
        strcmp(val, "pgp") != 0 && strcmp(val, "auto") != 0) {
      ncmsg(me, "--trust-model %s is not taken: every key of the keyring is "
            "trusted, as gpgv trusts its keyring", ncesc(val));
      return NCUSE;
    }
    break;
  case ODIGEST:
    /* rpm passes its own (%_gpg_digest_algo, SHA256 by default): taken,
     * as noqtis signs over SHA-512 whatever is asked, a digest of at
     * least 256 bits as RFC 9980 asks; a shorter one is refused */
    if (!same(val, "SHA512") && !same(val, "SHA-512") &&
        !same(val, "SHA384") && !same(val, "SHA-384") &&
        !same(val, "SHA256") && !same(val, "SHA-256")) {
      ncmsg(me, "--digest-algo %s: noqtis signs over SHA-512 (RFC 9980 "
            "asks for a digest of at least 256 bits); SHA256, SHA384 and "
            "SHA512 are taken", ncesc(val));
      return NCUSE;
    }
    break;
  case OSIGS: {
    char *e;
    long v = strtol(val, &e, 10);
    if (*val == '\0' || *e != '\0' || v < 1 || v > GMAXK) {
      ncmsg(me, "--signatures wants a number of keys, 1 to %d", GMAXK);
      return NCUSE;
    }
    minsig = (int)v;
    break;
  }
  case OYES: s->yes = 1; break;
  case OQUIET: quiet = 1; break;
  case ONOPERM: nopermw = 1; break;
  case OASSERT: apalgs = val; break;
  case OSPECIAL: special = 1; break;
  case OLOGFD:
  case OLOGF: {
    /* what goes to standard error goes there instead, as gpgv's log */
    int fd = -1;
    if (g->id == OLOGF) {
#ifndef _WIN32
      fd = open(val, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
#endif
    } else {
      char *e;
      long v = strtol(val, &e, 10);
      if (*val != '\0' && *e == '\0' && v >= 0 && v <= 1000000) fd = (int)v;
    }
#ifndef _WIN32
    if (fd < 0) {
      ncmsg(me, "%s %s: cannot write there", a, ncesc(val));
      return NCUSE;
    }
    if (dup2(fd, 2) < 0) {
      /* the descriptor is ours and the copy failed: it goes back */
      if (g->id == OLOGF && fd > 2) close(fd);
      ncmsg(me, "%s %s: cannot write there", a, ncesc(val));
      return NCUSE;
    }
    /* a descriptor of 0, 1 or 2 belongs to the process, not to this option:
     * --log-fd 0 makes standard error a copy of standard input, and 2 means
     * standard error already is the target */
    if (g->id == OLOGF && fd > 2) close(fd);
#else
    if (fd < 0 || _dup2(fd, 2) < 0) {
      ncmsg(me, "%s %s: cannot write there", a, ncesc(val));
      return NCUSE;
    }
#endif
    break;
  }
  case OWARR:
    printf("%s (noqtis) is free software under the GNU General Public "
           "License, version 2 or later; there is NO WARRANTY, to the "
           "extent permitted by law.\n", me);
    return -1;
  case OVERSION:
    printf("%s (noqtis) %s\nOpenPGP version 6 keys and signatures "
           "(RFC 9580, RFC 9980)\n", me, nqver());
    return -1;
  case ODUMP: {
    size_t k;
    for (k = 0; k < sizeof opts / sizeof opts[0]; k++)
      printf("--%s\n", opts[k].l);
    return -1;
  }
  case OHELP:
    ncuse(stdout, me);
    return -1;
  default: /* OVERB, OIGN */
    break;
  }
  return NCOK;
}

int ncgpgrun(int argc, char **argv, int isv) {
  const char *pos[NCMAXV];
  int np = 0, i, ret = NCUSE, ki[NCMAXV], only = 0, rc, mode;
  gst s;
  gring *r = NULL;
  uint8_t *pw = NULL, *msg = NULL, *o = NULL;
  size_t pn = 0, pcap = 0, mn = 0, on = 0;
  ncnocore();
  memset(&s, 0, sizeof s);
  s.me = isv ? "gpgv" : "gpg";
  s.vrfy = isv;
  gpgvmode = isv;
  gme = s.me;
  sfd = -1;
  homeopt = NULL;
  minsig = 0;
  quiet = 0;
  nopermw = 0;
  apalgs = NULL;
  special = 0;
  {
    /* as --signatures takes it: a number of keys, 1 to GMAXK; never
     * from apt's environment (isv 2: run as the link of apt hook
     * install), where it would lower what apt asks of every source */
    const char *e = getenv("NOQTIS_GPG_SIGNATURES");
    if (e != NULL && *e != '\0' && isv == 2) {
      ncmsg(s.me, "NOQTIS_GPG_SIGNATURES is ignored: apt runs this gpgv, "
            "and every key of the keyring must sign");
    } else if (e != NULL && *e != '\0') {
      char *x;
      long v = strtol(e, &x, 10);
      if (*x != '\0' || v < 1 || v > GMAXK) {
        ncmsg(s.me, "NOQTIS_GPG_SIGNATURES wants a number of keys, 1 to "
              "%d, not %s", GMAXK, ncesc(e));
        return NCUSE;
      }
      minsig = (int)v;
    }
  }
  for (i = 1; i < argc; i++) {
    const char *a = argv[i], *val = NULL;
    const gopt *g;
    char lb[64];
    /* with --enable-special-filenames, -&n is the descriptor n, a file
     * name as GnuPG takes it, before -- as well as after it (E05) */
    if (only || a[0] != '-' || a[1] == '\0' ||
        (special && a[1] == '&' && a[2] != '\0' &&
         strspn(a + 2, "0123456789") == strlen(a + 2))) {
      if (np == NCMAXV) return bad(s.me, a);
#ifndef _WIN32
      gposi[np] = i;
#endif
      pos[np++] = a;
      continue;
    }
    if (strcmp(a, "--") == 0) {
      only = 1;
      continue;
    }
    if (a[1] == '-') {
      const char *eq = strchr(a + 2, '=');
      size_t l = eq != NULL ? (size_t)(eq - a - 2) : strlen(a + 2);
      if (l >= sizeof lb) return bad(s.me, a);
      memcpy(lb, a + 2, l);
      lb[l] = '\0';
      g = optfind(lb, 0);
      if (g == NULL || (!g->arg && eq != NULL)) return bad(s.me, a);
      if (g->arg) {
        if (eq != NULL) {
          val = eq + 1;
        } else if (i + 1 < argc) {
          val = argv[++i];
        } else {
          ncmsg(s.me, "missing argument for option \"%s\"", a);
          return NCUSE;
        }
      }
      rc = setopt(&s, g, val, a);
      if (rc != NCOK) return rc < 0 ? NCOK : rc;
      continue;
    }
    /* -bsau key: short options run together; one that takes a value
     * takes the rest of the word, or the next argument */
    {
      const char *c;
      for (c = a + 1; *c != '\0'; c++) {
        char sb[3];
        sb[0] = '-';
        sb[1] = *c;
        sb[2] = '\0';
        g = optfind(NULL, *c);
        if (g == NULL) return bad(s.me, sb);
        val = NULL;
        if (g->arg) {
          if (c[1] != '\0') {
            val = c + 1;
          } else if (i + 1 < argc) {
            val = argv[++i];
          } else {
            ncmsg(s.me, "missing argument for option \"%s\"", sb);
            return NCUSE;
          }
        }
        rc = setopt(&s, g, val, sb);
        if (rc != NCOK) return rc < 0 ? NCOK : rc;
        if (g->arg) break;
      }
    }
  }
  if (isv && (s.sign || s.det || s.clear || s.nu > 0)) {
    ncmsg(s.me, "gpgv only verifies");
    return NCUSE;
  }
#ifndef _WIN32
  if (special) {
    /* -&n, as gpg has it: the open descriptor n, read through
     * /dev/fd/n (ncfopen reads n itself where that name is missing) */
    static char fds[2 * NCMAXV][24];
    int f = 0;
    for (i = 0; i < np + s.nk; i++) {
      const char **a = i < np ? &pos[i] : &s.kr[i - np];
      char *e;
      long v;
      if (strncmp(*a, "-&", 2) != 0) continue;
      v = strtol(*a + 2, &e, 10);
      if ((*a)[2] == '\0' || *e != '\0' || v < 0 || v > 1000000) continue;
      snprintf(fds[f], sizeof fds[f], "/dev/fd/%ld", v);
      *a = fds[f++];
    }
  }
#endif
  if ((s.det || s.clear || s.sign) && s.vrfy) {
    ncmsg(s.me, "sign or verify, not both");
    return NCUSE;
  }
  if (!s.det && !s.clear && !s.sign && !s.vrfy) {
    ncmsg(s.me, "give --detach-sign, --clearsign, --sign or --verify (the "
          "commands of gpg taken here)");
    return NCUSE;
  }
  r = (gring *)calloc(1, sizeof *r);
  if (r == NULL) return nclib(s.me, "memory", NQEMEM);
  if (s.nk > 0) {
    for (i = 0; i < s.nk; i++)
      if (ringopt(r, s.kr[i]) != NCOK) goto done;
  } else if (ringdir(r) != NCOK) {
    goto done;
  }
  ringjoin(r);
#ifndef _WIN32
  if (clsmerge(r) != NCOK) goto done;
  gargc = argc;
  gargv = argv;
  gnp = np;
#endif
  if (s.vrfy) {
    if (np < 1 || np > 2) {
      ncmsg(s.me, "--verify takes a signature and, for a detached one, the "
            "file it signs (- for standard input)");
      goto done;
    }
#ifndef _WIN32
    if (isv && r->n == 0) {
      /* no key of noqtis read. One that could not be read may be
       * post-quantum: refused before any classical check (unread) */
      if (unread(r, 1)) goto done;
      /* --keyring files named by path (apt's): the system's gpgv with
       * the same arguments, so the same keyrings. A name without a
       * slash was read from the keyring folder, which the system's
       * gpgv would look for in its own home */
      for (i = 0; i < s.nk && strchr(s.kr[i], '/') != NULL; i++)
        ;
      if (r->carm > 0)
        ncmsg(s.me, "%d classical key%s in an armored keyring %s not "
              "read, as GnuPG's gpgv reads no armored keyring: give it "
              "binary (noqtis dearmor)", r->carm, r->carm == 1 ? "" : "s",
              r->carm == 1 ? "is" : "are");
      /* the files named, there before anything is handed over: a
       * missing one is a file error (2) whichever gpgv is installed
       * (gpgv-sq exits 1) */
      for (rc = 0; rc < np; rc++)
        if (strcmp(pos[rc], "-") != 0 && canread(pos[rc]) != 0) {
          ncmsg(s.me, "cannot read %s: %s", ncesc(pos[rc]), strerror(errno));
          if (rc == 0) st("NODATA 1");
          goto done;
        }
      if (r->ncls > 0 || (s.nk > 0 && i == s.nk)) {
        ret = gvalone(r, pos[0], np == 2 ? pos[1] : NULL, argc, argv);
        if (ret >= 0) goto done;
        ret = NCUSE;
      }
      /* copies of a key merged (clsmerge): the system's gpgv gets the
       * merged keyring (gdeleg), not the files, whose first copy GnuPG's
       * gpgv would take alone */
      if (s.nk > 0 && i == s.nk && r->carm == 0 && r->dup == 0) {
        ret = delegate(r, argc, argv);
        goto done;
      }
      /* the keyring folder, or a keyring in it, which the system's
       * gpgv does not know: it gets the classical keys read as its
       * keyring (gdeleg), never its own default or home one (GnuPG's
       * trustedkeys.kbx); none there, no key */
      if (r->ncls == 0) {
        if (s.nk > 0)
          ncmsg(s.me, "the keyrings hold no key");
        else
          ncmsg(s.me, "the keyring %s holds no key",
                home() != NULL ? ncesc(home()) : "folder");
        goto done;
      }
      ret = gdeleg(r, argc, argv);
      goto done;
    }
#endif
    /* the secret keys count as their certificates */
    ret = verify(r, pos[0], np == 2 ? pos[1] : NULL, s.out, s.yes);
    goto done;
  }
  /* signing */
  if (np > 1) {
    ncmsg(s.me, "one file to sign (or none: standard input)");
    goto done;
  }
  if (s.sign && s.nu > 1 && !s.det && !s.clear) {
    ncmsg(s.me, "a signed message (--sign) is signed by one key; give one "
          "-u, or sign --detach-sign or --clearsign with several");
    goto done;
  }
  if (s.nu == 0) {
    int c = 0;
    for (i = 0; i < r->n; i++)
      if (r->k[i].f.secret) ki[c++] = i;
    if (c != 1) {
      ncmsg(s.me, "%s secret key in the keyring %s: name the key with -u",
            c == 0 ? "no" : "more than one", home() != NULL ? home() : "");
      goto done;
    }
    s.nu = 1;
  } else {
    for (i = 0; i < s.nu; i++)
      if ((ki[i] = findsec(r, s.user[i])) < 0) goto done;
  }
  {
    ncpw pwo = {NULL, NULL};
    if (s.pwfd != NULL && s.pwfile != NULL) {
      ncmsg(s.me, "give --passphrase-fd or --passphrase-file, not both");
      goto done;
    }
    if (s.pwfile != NULL) {
      uint8_t *b = NULL;
      size_t bn = 0;
      if (ncrdx(s.pwfile, 1, NQPWLEN, &b, &bn) != NQOK) {
        ncmsg(s.me, "cannot read %s%s", ncesc(s.pwfile), ncwhy());
        goto done;
      }
      pw = b;
      pcap = bn;
      /* the first line, as gpg takes it */
      for (pn = 0; pn < bn && b[pn] != '\n'; pn++)
        ;
      if (pn > 0 && b[pn - 1] == '\r') pn--;
    } else {
      pwo.fd = s.pwfd;
      if (s.pwfd == NULL && getenv("NOQTIS_PGP_PASS") != NULL)
        pwo.env = "NOQTIS_PGP_PASS";
      if (ncpwget(s.me, &pwo, &pw, &pn) != NCOK) goto done;
      pcap = NQPWLEN;
    }
  }
  mode = s.clear ? NQPGPCLEAR : s.det ? NQPGPDETACHED : NQPGPINLINE;
  /* a detached signature reads its data as it comes (gfeed); a
   * cleartext signature and a signed message hold all of it */
  if (mode != NQPGPDETACHED &&
      (rc = ncrdx(np == 1 ? pos[0] : "-", 0, NCRDMAX, &msg, &mn)) != NQOK) {
    if (rc == NQELIM)
      ncmsg(s.me, "%s is larger than %lu GiB, the limit for %s; sign it "
            "detached (-b)", np == 1 ? ncesc(pos[0]) : "stdin",
            (unsigned long)(NCRDMAX >> 30),
            mode == NQPGPCLEAR ? "cleartext signatures" : "signed messages");
    else
      ncmsg(s.me, "cannot read %s%s", np == 1 ? ncesc(pos[0]) : "stdin",
            ncwhy());
    goto done;
  }
  if (gsign(r, ki, s.nu, pw, pn, msg, mn, np == 1 ? pos[0] : "-", mode,
            s.armor, &o, &on) != NCOK)
    goto done;
  {
    char dflt[4200];
    const char *out = s.out;
    if (out == NULL && np == 1 && strcmp(pos[0], "-") != 0) {
      snprintf(dflt, sizeof dflt, "%s.%s", pos[0],
               s.clear || s.armor ? "asc" : s.det ? "sig" : "gpg");
      out = dflt;
    }
    if (out == NULL || strcmp(out, "-") == 0) {
      ncbin();
      ret = fwrite(o, 1, on, stdout) == on && fflush(stdout) == 0 ? NCOK
                                                                   : NCUSE;
    } else if (ncwr(out, o, on, s.yes, 0) != NQOK) {
      if (!s.yes && ncexist(out))
        ncmsg(s.me, "%s exists: --yes replaces it", ncesc(out));
      else
        ncwfail(s.me, out, s.yes);
    } else {
      ret = NCOK;
    }
  }
done:
  if (pw != NULL) ncfree(pw, pcap, 1);
  if (msg != NULL) ncfree(msg, mn, 0);
  free(o);
  if (r != NULL) {
    ringfree(r);
    free(r);
  }
  return ret;
}

int ncgpgfp(const char *cmd, const char *path, char *fp) {
  gring *r = (gring *)calloc(1, sizeof *r);
  int rc = NCUSE;
  if (r == NULL) return nclib(cmd, "memory", NQEMEM);
  if (ringfile(r, path) == NCOK) {
    if (r->n == 0) {
      ncmsg(cmd, "%s holds no OpenPGP key of noqtis pgp", ncesc(path));
    } else {
      hex(r->k[0].f.fp, 32, fp);
      rc = NCOK;
    }
  }
  ringfree(r);
  free(r);
  return rc;
}

int ncgpg(int argc, char **argv) { return ncgpgrun(argc, argv, 0); }
int ncgpgv(int argc, char **argv) { return ncgpgrun(argc, argv, 1); }
