/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/*
 * noqtis vault: an encrypted container for files and folders, one file
 * on any system, no driver (noqtis-vault(1)).
 *
 * The file is
 *
 *   "NQVT" || 1 || id[16] || BE64(ver) || BE32(rl) || rec || BE32(cl)
 *   || rcv || mac || salt[32] || BE64(il) || index || body
 *
 * ver counts the writes (1 for a new vault). The highest ver this user
 * has seen of each vault id is kept in ~/.noqtis/vault-state, each line
 * "<id hex> <ver> <HMAC hex>" under HMAC(VK, "noqtis-vault-1 state" ||
 * id), so an older copy put back in its place is refused
 * (--allow-rollback opens it). rekey and recover give the vault a new
 * VK (unless --keep-key) and seal every body again under it, so an old
 * header and the old secrets open no later copy; the write is then
 * noted under the old VK too (a line for each key the id has had), so
 * that a copy from before the rekey is still told older. A writer locks the vault file (fcntl,
 * LockFileEx) from reading it to renaming the new one over it, so two
 * at once wait in turn instead of the last rename losing the first.
 *
 * rec is the unlock record (nqunlk(3)) of the vault key VK (32 bytes);
 * rcv is VK sealed to a recovery key (nqkseal, the max profile KEM,
 * context "noqtis-vault-1" || id), or empty; mac is HMAC-SHA-256 under
 * HMAC(VK, "noqtis-vault-1 header") of every byte before it. The index
 * is the STREAM of nqkfkini (64 KiB chunks, nonce prefix 0) under
 * HMAC(VK, "noqtis-vault-1 index" || id || salt), salt fresh for every
 * write: "NQVI" || BE32(count) || per file BE16(name length) || name ||
 * BE64(size) || BE64(mtime) || fid[32]. The body is each file's STREAM,
 * in index order, under HMAC(VK, "noqtis-vault-1 file" || id || fid),
 * fid random for each file: so names and sizes are inside the index,
 * and only the total of the body shows. Every write goes to a new file
 * beside the vault and is renamed over it (ncopen), owner-only.
 */
#include "cli.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define VCH 65536u
#define VRECMAX 65536u
#define VRCVMAX 65536u
#define VIDXMAX ((uint64_t)256 << 20)
#define VNAME 4096u
#define VNMAX 1000000u
#define RCTX "noqtis-vault-1"
#define VFIX 33u /* the header before the record */

typedef struct {
  char *name;
  uint64_t size;
  int64_t mtime;
  uint8_t fid[32];
  char *src;  /* a file to add; NULL: from the vault as it is */
  size_t tl;  /* src's first tl bytes: the folder added (ncfopenu) */
  uint64_t id[2]; /* what src was when added */
  int keep;   /* 1: in the new vault */
} vent;

typedef struct {
  uint8_t *hdr; /* the header through mac */
  size_t hn;
  uint8_t id[16];
  uint64_t ver; /* the writes so far */
  const uint8_t *rec, *rcv;
  size_t recn, rcvn;
  uint8_t vk[32];
  uint64_t body; /* where the body starts */
  vent *e;
  size_t ne;
  FILE *f; /* at the body */
} vlt;

/* the ciphertext of a STREAM of n plaintext bytes */
static uint64_t ctlen(uint64_t n) {
  uint64_t k = n == 0 ? 1 : (n + VCH - 1) / VCH;
  return n + 16 * k;
}

static int rd(FILE *f, uint8_t *b, size_t n) {
  return fread(b, 1, n, f) == n ? NCOK : NCUSE;
}

/* HMAC-SHA-256(vk, lab || id || x) */
static int kdf(const uint8_t vk[32], const char *lab, const uint8_t *id,
               const uint8_t *x, size_t xn, uint8_t out[32]) {
  uint8_t m[64 + 16 + 32];
  size_t ln = strlen(lab), n = 0;
  int rc;
  memcpy(m, lab, ln);
  n = ln;
  if (id != NULL) {
    memcpy(m + n, id, 16);
    n += 16;
  }
  if (x != NULL) {
    memcpy(m + n, x, xn);
    n += xn;
  }
  rc = nqhmac(NQS256, vk, 32, m, n, out, 32);
  nqwipe(m, sizeof m);
  return rc;
}

static int hdrmac(const uint8_t vk[32], const uint8_t *b, size_t n,
                uint8_t mac[32]) {
  uint8_t hk[32];
  int rc = kdf(vk, "noqtis-vault-1 header", NULL, NULL, 0, hk);
  if (rc == NQOK) rc = nqhmac(NQS256, hk, 32, b, n, mac, 32);
  nqwipe(hk, sizeof hk);
  return rc;
}

/* a name a vault may hold: relative, '/' between components, none
 * empty, "." or "..", no control character, backslash or colon */
static int vname(const char *s, size_t n) {
  size_t i, c = 0;
  if (n < 1 || n > VNAME) return 0;
  for (i = 0; i <= n; i++) {
    if (i == n || s[i] == '/') {
      if (c == 0 || (c == 1 && s[i - 1] == '.') ||
          (c == 2 && s[i - 1] == '.' && s[i - 2] == '.'))
        return 0;
      c = 0;
      continue;
    }
    if ((uint8_t)s[i] < 0x20 || s[i] == 0x7f || s[i] == '\\' || s[i] == ':')
      return 0;
    c++;
  }
  return 1;
}

static void vfree(vlt *v) {
  size_t i;
  for (i = 0; i < v->ne; i++) {
    free(v->e[i].name);
    free(v->e[i].src);
  }
  free(v->e);
  free(v->hdr);
  if (v->f != NULL) fclose(v->f);
  nqwipe(v->vk, sizeof v->vk);
  memset(v, 0, sizeof *v);
}

/* ---- the index ---- */

static int byname(const void *a, const void *b) {
  return strcmp((*(const vent *const *)a)->name,
                (*(const vent *const *)b)->name);
}

/* 1 when two entries to keep share a name */
static int dup(const vent *e, size_t n) {
  const vent **s;
  size_t i, k = 0;
  int d = 0;
  if (n < 2) return 0;
  s = (const vent **)malloc(n * sizeof *s);
  if (s == NULL) return 1;
  for (i = 0; i < n; i++)
    if (e[i].keep) s[k++] = &e[i];
  qsort(s, k, sizeof *s, byname);
  for (i = 1; i < k && !d; i++) d = strcmp(s[i - 1]->name, s[i]->name) == 0;
  free(s);
  return d;
}

/* parses the index plaintext into v->e: NCOK, or NCBAD */
static int ncvidx(const uint8_t *b, size_t n, vent **out, size_t *nout) {
  size_t at = 8, i, cnt;
  vent *e;
  *out = NULL;
  *nout = 0;
  if (n < 8 || memcmp(b, "NQVI", 4) != 0) return NCBAD;
  cnt = (size_t)((uint32_t)b[4] << 24 | (uint32_t)b[5] << 16 |
                 (uint32_t)b[6] << 8 | b[7]);
  if (cnt > VNMAX || cnt > (n - 8) / 51) return NCBAD;
  e = (vent *)calloc(cnt > 0 ? cnt : 1, sizeof *e);
  if (e == NULL) return NCUSE;
  for (i = 0; i < cnt; i++) {
    size_t nl;
    uint64_t sz = 0, mt = 0;
    int j;
    if (n - at < 2) break;
    nl = (size_t)b[at] << 8 | b[at + 1];
    at += 2;
    if (n - at < nl + 48 || !vname((const char *)b + at, nl) ||
        memchr(b + at, 0, nl) != NULL)
      break;
    if ((e[i].name = (char *)malloc(nl + 1)) == NULL) break;
    memcpy(e[i].name, b + at, nl);
    e[i].name[nl] = '\0';
    at += nl;
    for (j = 0; j < 8; j++) sz = sz << 8 | b[at + (size_t)j];
    for (j = 0; j < 8; j++) mt = mt << 8 | b[at + 8 + (size_t)j];
    at += 16;
    if (sz > ((uint64_t)1 << 62)) break;
    e[i].size = sz;
    e[i].mtime = (int64_t)mt;
    memcpy(e[i].fid, b + at, 32);
    at += 32;
    e[i].keep = 1;
  }
  if (i < cnt || at != n || dup(e, cnt)) {
    size_t k;
    for (k = 0; k < cnt; k++) free(e[k].name);
    free(e);
    return NCBAD;
  }
  *out = e;
  *nout = cnt;
  return NCOK;
}

/* the index plaintext of the entries kept */
static int mkidx(const vent *e, size_t n, uint8_t **b, size_t *bn) {
  size_t len = 8, i, k = 0, at = 8;
  uint8_t *p;
  for (i = 0; i < n; i++) {
    if (!e[i].keep) continue;
    len += 2 + strlen(e[i].name) + 48;
    k++;
  }
  if (k > VNMAX || len > VIDXMAX) return NCUSE;
  if ((p = (uint8_t *)malloc(len)) == NULL) return NCUSE;
  memcpy(p, "NQVI", 4);
  p[4] = (uint8_t)(k >> 24);
  p[5] = (uint8_t)(k >> 16);
  p[6] = (uint8_t)(k >> 8);
  p[7] = (uint8_t)k;
  for (i = 0; i < n; i++) {
    size_t nl;
    int j;
    if (!e[i].keep) continue;
    nl = strlen(e[i].name);
    p[at++] = (uint8_t)(nl >> 8);
    p[at++] = (uint8_t)nl;
    memcpy(p + at, e[i].name, nl);
    at += nl;
    for (j = 7; j >= 0; j--) p[at++] = (uint8_t)(e[i].size >> (8 * j));
    for (j = 7; j >= 0; j--)
      p[at++] = (uint8_t)((uint64_t)e[i].mtime >> (8 * j));
    memcpy(p + at, e[i].fid, 32);
    at += 32;
  }
  *b = p;
  *bn = len;
  return NCOK;
}

/* ---- streams ---- */

static const uint8_t zpre[7] = {0, 0, 0, 0, 0, 0, 0};

/* seals n bytes read from in (or taken from b when in is NULL) to out
 * under key: NCOK, NCBAD when in did not hold exactly n bytes */
static int sealto(FILE *out, const uint8_t key[32], FILE *in,
                  const uint8_t *b, uint64_t n) {
  static uint8_t pt[VCH], ct[VCH + 16];
  nqkfctx c;
  uint64_t done = 0;
  size_t k = 0;
  int rc, ret = NCUSE;
  if (nqkfkini(&c, 1, key, 32, zpre, VCH) != NQOK) return NCUSE;
  for (;;) {
    size_t take = n - done > VCH ? VCH : (size_t)(n - done);
    int last = n - done <= VCH;
    if (in != NULL) {
      if (fread(pt, 1, take, in) != take) {
        ret = NCBAD;
        break;
      }
    } else if (take > 0) {
      memcpy(pt, b + done, take);
    }
    rc = last ? nqkfefin(&c, pt, take, ct, sizeof ct, &k)
              : nqkfeupd(&c, pt, take, ct, sizeof ct, &k);
    if (rc != NQOK || fwrite(ct, 1, k, out) != k) break;
    done += take;
    ncpdata("Encrypting", done, n);
    if (last) {
      /* the file must end where its size said */
      ret = in != NULL && getc(in) != EOF ? NCBAD : NCOK;
      break;
    }
  }
  nqwipe(pt, sizeof pt);
  nqwipe(&c, sizeof c);
  return ret;
}

/* opens the STREAM of ct bytes from in under key, each chunk to out
 * (when not NULL) or to b: NCOK, NCBAD when a tag fails or in ends */
static int openfrom(FILE *in, const uint8_t key[32], uint64_t ct, FILE *out,
                    uint8_t *b) {
  static uint8_t buf[VCH + 16], pt[VCH];
  nqkfctx c;
  uint64_t left = ct, at = 0;
  size_t k = 0;
  int rc, ret = NCBAD;
  if (nqkfkini(&c, 0, key, 32, zpre, VCH) != NQOK) return NCUSE;
  while (left > 0) {
    int last = left <= VCH + 16;
    size_t take = last ? (size_t)left : VCH + 16;
    if (take < 16 || rd(in, buf, take) != NCOK) break;
    rc = last ? nqkfdfin(&c, buf, take, pt, sizeof pt, &k)
              : nqkfdupd(&c, buf, take, pt, sizeof pt, &k);
    if (rc != NQOK) break;
    if (out != NULL && k > 0 && fwrite(pt, 1, k, out) != k) {
      ret = NCUSE;
      break;
    }
    if (b != NULL && k > 0) memcpy(b + at, pt, k);
    at += k;
    left -= take;
    ncpdata("Decrypting", ct - left, ct);
    if (last) ret = NCOK;
  }
  nqwipe(pt, sizeof pt);
  nqwipe(&c, sizeof c);
  return ret;
}

/* the STREAM of a file of n bytes from in under ok, sealed again to
 * out under nk chunk by chunk (a rekey to a new vault key): NCOK, NCBAD
 * when a tag fails or in ends */
static int reseal(FILE *in, FILE *out, const uint8_t ok[32],
                  const uint8_t nk[32], uint64_t n) {
  static uint8_t buf[VCH + 16], pt[VCH], ct[VCH + 16];
  nqkfctx d, e;
  uint64_t left = ctlen(n);
  size_t k = 0, m = 0;
  int ret = NCBAD;
  if (nqkfkini(&d, 0, ok, 32, zpre, VCH) != NQOK) return NCUSE;
  if (nqkfkini(&e, 1, nk, 32, zpre, VCH) != NQOK) {
    nqwipe(&d, sizeof d);
    return NCUSE;
  }
  while (left > 0) {
    int last = left <= VCH + 16;
    size_t take = last ? (size_t)left : VCH + 16;
    if (take < 16 || rd(in, buf, take) != NCOK) break;
    if ((last ? nqkfdfin(&d, buf, take, pt, sizeof pt, &k)
              : nqkfdupd(&d, buf, take, pt, sizeof pt, &k)) != NQOK)
      break;
    if ((last ? nqkfefin(&e, pt, k, ct, sizeof ct, &m)
              : nqkfeupd(&e, pt, k, ct, sizeof ct, &m)) != NQOK ||
        fwrite(ct, 1, m, out) != m) {
      ret = NCUSE;
      break;
    }
    left -= take;
    if (last) ret = NCOK;
  }
  nqwipe(pt, sizeof pt);
  nqwipe(&d, sizeof d);
  nqwipe(&e, sizeof e);
  return ret;
}

/* skips n bytes of in, or copies them to out */
static int pass(FILE *in, FILE *out, uint64_t n) {
  static uint8_t b[VCH];
  while (n > 0) {
    size_t k = n > sizeof b ? sizeof b : (size_t)n;
    if (rd(in, b, k) != NCOK) return NCBAD;
    if (out != NULL && fwrite(b, 1, k, out) != k) return NCUSE;
    n -= k;
  }
  return NCOK;
}

/* ---- reading a vault ---- */

/* the header of the vault at path, into v (the file left open after
 * it): NCOK, NCBAD for a file that is not a vault, NCUSE */
static int vheadf(const char *cmd, const char *path, vlt *v) {
  uint8_t h[VFIX];
  size_t rl, cl;
  int j;
  if (rd(v->f, h, VFIX) != NCOK || memcmp(h, "NQVT", 4) != 0 || h[4] != 1) {
    ncmsg(cmd, "%s is not a noqtis vault (or not of this version)",
          ncesc(path));
    return NCBAD;
  }
  memcpy(v->id, h + 5, 16);
  for (j = 0; j < 8; j++) v->ver = v->ver << 8 | h[21 + j];
  rl = (size_t)h[29] << 24 | (size_t)h[30] << 16 | (size_t)h[31] << 8 | h[32];
  if (rl < NQUKFIX || rl > VRECMAX) goto bad;
  v->hn = VFIX + rl + 4;
  if ((v->hdr = (uint8_t *)malloc(v->hn + VRCVMAX + 32)) == NULL)
    return nclib(cmd, "memory", NQEMEM);
  memcpy(v->hdr, h, VFIX);
  if (rd(v->f, v->hdr + VFIX, rl + 4) != NCOK) goto bad;
  cl = (size_t)v->hdr[VFIX + rl] << 24 | (size_t)v->hdr[VFIX + 1 + rl] << 16 |
       (size_t)v->hdr[VFIX + 2 + rl] << 8 | v->hdr[VFIX + 3 + rl];
  if (cl > VRCVMAX || rd(v->f, v->hdr + v->hn, cl + 32) != NCOK) goto bad;
  v->rec = v->hdr + VFIX;
  v->recn = rl;
  v->rcv = v->hdr + v->hn;
  v->rcvn = cl;
  v->hn += cl + 32;
  return NCOK;
bad:
  ncmsg(cmd, "%s: the vault's header is damaged or cut", ncesc(path));
  return NCBAD;
}

/* the vault at path opened and its header read; lk: locked for a
 * write first, and opened again when another writer renamed a new one
 * over it while this one waited */
static int vhead(const char *cmd, const char *path, vlt *v, int lk) {
  int rc;
  memset(v, 0, sizeof *v);
  for (;;) {
    /* a writer opens it for writing too: fcntl's lock wants that */
    if ((v->f = ncfopen(path, lk ? "r+b" : "rb")) == NULL) {
      ncmsg(cmd, "cannot %s %s%s", lk ? "open for writing" : "read",
            ncesc(path), ncwhy());
      return NCUSE;
    }
    if (!lk || (rc = nclockw(cmd, v->f, path)) == NCOK) break;
    fclose(v->f);
    v->f = NULL;
    if (rc != NCBAD) {
      ncmsg(cmd, "cannot lock %s%s", ncesc(path), ncwhy());
      return NCUSE;
    }
  }
  return vheadf(cmd, path, v);
}

/* ---- the versions seen (~/.noqtis/vault-state) ---- */

static int stpath(char *o, size_t cap) {
#ifdef _WIN32
  const char *h = getenv("USERPROFILE");
#else
  const char *h = getenv("HOME");
#endif
  int n;
  if (h == NULL || h[0] == '\0') return NCUSE;
  n = snprintf(o, cap, "%s/.noqtis/vault-state", h);
  return n > 0 && (size_t)n < cap ? NCOK : NCUSE;
}

/* the line of v's id and version ver, with its MAC: 32 + 1 + 20 + 1 +
 * 64 + 1 characters at most */
static int stline(const vlt *v, uint64_t ver, char *o, size_t cap) {
  uint8_t k[32], m[24], mac[32];
  char ih[33], mh[65];
  int j, rc;
  memcpy(m, v->id, 16);
  for (j = 0; j < 8; j++) m[16 + j] = (uint8_t)(ver >> (56 - 8 * j));
  rc = kdf(v->vk, "noqtis-vault-1 state", v->id, NULL, 0, k);
  if (rc == NQOK) rc = nqhmac(NQS256, k, 32, m, sizeof m, mac, 32);
  nqwipe(k, sizeof k);
  if (rc != NQOK) return NCUSE;
  nchexe(v->id, 16, ih);
  ih[32] = '\0';
  nchexe(mac, 32, mh);
  mh[64] = '\0';
  snprintf(o, cap, "%s %llu %s\n", ih, (unsigned long long)ver, mh);
  return NCOK;
}

/* the highest version of v seen here (0: none), from the state file b
 * (n bytes); *at and *len where its line is (len 0: none, a line is to
 * be added). A vault id may have several lines, one under each vault
 * key it has had (a rekey to a new key notes its write under the old
 * key too, so that a copy from before it is still told older): only a
 * line under v's key counts, the others are kept as they are. */
static uint64_t stfind(const char *cmd, const vlt *v, const char *b,
                       size_t n, size_t *at, size_t *len) {
  char ih[33], want[128];
  size_t i = 0;
  uint64_t best = 0;
  int other = 0, mine = 0;
  *at = n;
  *len = 0;
  nchexe(v->id, 16, ih);
  while (i < n) {
    const char *e = (const char *)memchr(b + i, '\n', n - i);
    size_t l = e != NULL ? (size_t)(e - (b + i)) + 1 : n - i;
    if (l > 34 && memcmp(b + i, ih, 32) == 0 && b[i + 32] == ' ') {
      char *end = NULL;
      unsigned long long ver;
      char num[24];
      size_t k = 0;
      while (k < sizeof num - 1 && i + 33 + k < n && b[i + 33 + k] >= '0' &&
             b[i + 33 + k] <= '9') {
        num[k] = b[i + 33 + k];
        k++;
      }
      num[k] = '\0';
      ver = strtoull(num, &end, 10);
      if (k > 0 && k < 21 && stline(v, ver, want, sizeof want) == NCOK &&
          strlen(want) == l &&
          nqcteq((const uint8_t *)want, (const uint8_t *)b + i, l)) {
        if (!mine || ver > best) {
          best = ver;
          *at = i;
          *len = l;
        }
        mine = 1;
      } else {
        other = 1;
      }
    }
    i += l;
  }
  if (other && !mine)
    ncmsg(cmd, "the line of this vault in the vault state was changed, or "
          "is under another vault key: ignored");
  return best;
}

/* v's version, against the state: NCOK, or NCBAD for an older copy
 * than one seen before (unless rb: then v's version becomes the one
 * seen, so that what is written of it counts as newest); the state
 * notes v's version when it is the highest (a note that fails is said,
 * not an error) */
static int stcheck(const char *cmd, const char *path, vlt *v, int rb) {
  char p[4200], line[128];
  uint8_t *b = NULL, *nb;
  size_t n = 0, at = 0, len = 0;
  uint64_t seen;
  if (stpath(p, sizeof p) != NCOK) {
    ncmsg(cmd, "no HOME: an older copy of the vault cannot be told");
    return NCOK;
  }
  if (ncrdx(p, 0, (size_t)1 << 24, &b, &n) != NQOK) {
    free(b);
    b = NULL;
    n = 0;
  }
  seen = stfind(cmd, v, (const char *)b, n, &at, &len);
  if (seen > v->ver && !rb) {
    ncmsg(cmd, "%s is an older copy of the vault (write %llu; write %llu "
          "was seen here): refused (--allow-rollback opens it)",
          ncesc(path), (unsigned long long)v->ver,
          (unsigned long long)seen);
    free(b);
    return NCBAD;
  }
  /* an older copy opened anyway: a write of it comes after the newest */
  if (seen > v->ver) v->ver = seen;
  if (seen >= v->ver && len > 0) {
    free(b);
    return NCOK;
  }
  if (stline(v, v->ver, line, sizeof line) != NCOK ||
      (nb = (uint8_t *)malloc(n + sizeof line)) == NULL) {
    free(b);
    return NCOK;
  }
  /* the file with this vault's line replaced, or added */
  if (at > 0) memcpy(nb, b, at);
  memcpy(nb + at, line, strlen(line));
  if (n > at + len) memcpy(nb + at + strlen(line), b + at + len, n - at - len);
  {
    size_t nn = n - len + strlen(line);
    char d[4200];
    snprintf(d, sizeof d, "%s", p);
    *strrchr(d, '/') = '\0';
    (void)ncmkdir(d);
    if (ncwr(p, nb, nn, 1, 1) != NQOK)
      ncmsg(cmd, "cannot note the vault's write in %s%s: an older copy "
            "will not be told", ncesc(p), ncwhy());
  }
  free(nb);
  free(b);
  return NCOK;
}

int ncvfz(const uint8_t *b, size_t n) {
  vlt v;
  vent *e = NULL;
  size_t ne = 0, i;
  int rc;
  if (n < 1) return 0;
  if (b[0] % 4 == 3) {
    /* a state file, against a vault of a fixed id and key */
    size_t at = 0, len = 0;
    memset(&v, 0, sizeof v);
    memset(v.id, 0x11, sizeof v.id);
    memset(v.vk, 0x22, sizeof v.vk);
    (void)stfind("vault", &v, (const char *)b + 1, n - 1, &at, &len);
    return at + len <= n - 1 ? NCOK : NCUSE;
  }
  if (b[0] & 1) {
    /* the index's plaintext */
    rc = ncvidx(b + 1, n - 1, &e, &ne);
    for (i = 0; i < ne; i++) free(e[i].name);
    free(e);
    return rc;
  }
  /* a header */
  memset(&v, 0, sizeof v);
  if ((v.f = tmpfile()) == NULL) return NCUSE;
  if (fwrite(b + 1, 1, n - 1, v.f) != n - 1 || fseek(v.f, 0, SEEK_SET) != 0) {
    vfree(&v);
    return NCUSE;
  }
  rc = vheadf("vault", "fuzz", &v);
  vfree(&v);
  return rc;
}

/* how a vault is opened: passphrase and factors, or the recovery key */
typedef struct {
  ncpw pw;
  ncuo u;
  const char *rkey; /* --recovery-key */
  int rb;           /* --allow-rollback */
} vopen;

/* unlocks v (its header read), checks the header's MAC and reads the
 * index: NCOK, NCBAD, NCUSE */
static int vunlock(const char *cmd, const char *path, const vopen *o,
                   vlt *v) {
  uint8_t mac[32], salt[32], l8[8], *ib = NULL, ctx[sizeof RCTX - 1 + 16];
  uint64_t il = 0, pl;
  size_t kl = 0, i;
  int ret;
  if (o->rkey != NULL) {
    if (v->rcvn == 0) {
      ncmsg(cmd, "%s has no recovery key", ncesc(path));
      return NCBAD;
    }
    memcpy(ctx, RCTX, sizeof RCTX - 1);
    memcpy(ctx + sizeof RCTX - 1, v->id, 16);
    ret = ncrcvopen(cmd, o->rkey, &o->pw, ctx, sizeof ctx, v->rcv, v->rcvn,
                    v->vk, sizeof v->vk, &kl);
  } else {
    uint8_t *pw = NULL;
    size_t pn = 0;
    if (o->pw.fd == NULL && o->pw.env == NULL) {
      ncmsg(cmd, "the vault's passphrase: give --pass-fd or --pass-env");
      return NCUSE;
    }
    if (ncpwget(cmd, &o->pw, &pw, &pn) != NCOK) return NCUSE;
    ret = ncukopen(cmd, &o->u, pw, pn, v->rec, v->recn, v->vk,
                   sizeof v->vk, &kl);
    ncfree(pw, NQPWLEN, 1);
  }
  if (ret != NCOK) return ret;
  if (kl != 32) {
    ncmsg(cmd, "%s: the vault key is not 32 bytes", ncesc(path));
    return NCBAD;
  }
  if (hdrmac(v->vk, v->hdr, v->hn - 32, mac) != NQOK ||
      !nqcteq(mac, v->hdr + v->hn - 32, 32)) {
    ncmsg(cmd, "%s: the vault's header was changed (its MAC fails)",
          ncesc(path));
    return NCBAD;
  }
  if (v->ver < 1 || stcheck(cmd, path, v, o->rb) != NCOK) {
    if (v->ver < 1) ncmsg(cmd, "%s: the vault's header is damaged", path);
    return NCBAD;
  }
  if (rd(v->f, salt, 32) != NCOK || rd(v->f, l8, 8) != NCOK) goto bad;
  for (i = 0; i < 8; i++) il = il << 8 | l8[i];
  if (il < 16 || il > ctlen(VIDXMAX)) goto bad;
  /* the plaintext is the ciphertext less a tag a chunk */
  pl = il - 16 * ((il + VCH + 15) / (VCH + 16));
  if ((ib = (uint8_t *)malloc((size_t)pl + 1)) == NULL)
    return nclib(cmd, "memory", NQEMEM);
  {
    uint8_t ik[32];
    int rc = kdf(v->vk, "noqtis-vault-1 index", v->id, salt, 32, ik);
    ret = rc == NQOK ? openfrom(v->f, ik, il, NULL, ib) : NCUSE;
    nqwipe(ik, sizeof ik);
  }
  if (ret == NCOK) ret = ncvidx(ib, (size_t)pl, &v->e, &v->ne);
  v->body = v->hn + 40 + il;
  ncfree(ib, (size_t)pl + 1, 1);
  if (ret == NCOK) return NCOK;
bad:
  ncmsg(cmd, "%s: the vault's index is damaged, cut or changed",
        ncesc(path));
  return NCBAD;
}

/* ---- writing a vault ---- */

/* writes the vault at path: the header hdr (hn bytes, MAC included),
 * a new index of v's entries kept, then their bodies, from old (at its
 * body, entries in v's order up to nold; sealed again from the key ok
 * to v's when ok is not NULL) or from their source files */
static int vwrite(const char *cmd, const char *path, int force, vlt *v,
                  size_t nold, FILE *old, const uint8_t *ok) {
  uint8_t salt[32], ik[32], l8[8], *ib = NULL;
  size_t bn = 0, i;
  int ret = NCUSE, bad = 1, j, chg = 0;
  FILE *f;
  /* one write more: the version in the header, under its MAC */
  v->ver++;
  for (j = 0; j < 8; j++) v->hdr[21 + j] = (uint8_t)(v->ver >> (56 - 8 * j));
  if (hdrmac(v->vk, v->hdr, v->hn - 32, v->hdr + v->hn - 32) != NQOK)
    return nclib(cmd, "the header's MAC", NQEARG);
  if (mkidx(v->e, v->ne, &ib, &bn) != NCOK) {
    ncmsg(cmd, "too many files, or names too long, for one vault");
    return NCUSE;
  }
  if (nqrand(salt, 32) != NQOK ||
      kdf(v->vk, "noqtis-vault-1 index", v->id, salt, 32, ik) != NQOK) {
    free(ib);
    return nclib(cmd, "random", NQERNG);
  }
  f = ncopen(path, force, 1);
  if (f == NULL) {
    free(ib);
    nqwipe(ik, sizeof ik);
    return ncwfail(cmd, path, force);
  }
  for (j = 7; j >= 0; j--) l8[7 - j] = (uint8_t)(ctlen(bn) >> (8 * j));
  if (fwrite(v->hdr, 1, v->hn, f) != v->hn || fwrite(salt, 1, 32, f) != 32 ||
      fwrite(l8, 1, 8, f) != 8 || sealto(f, ik, NULL, ib, bn) != NCOK)
    goto done;
  for (i = 0; i < v->ne; i++) {
    uint8_t fk[32];
    int rc;
    if (i < nold) {
      if (ok != NULL && v->e[i].keep) {
        uint8_t ofk[32];
        rc = kdf(ok, "noqtis-vault-1 file", v->id, v->e[i].fid, 32, ofk);
        if (rc == NQOK)
          rc = kdf(v->vk, "noqtis-vault-1 file", v->id, v->e[i].fid, 32, fk);
        rc = rc == NQOK ? reseal(old, f, ofk, fk, v->e[i].size) : NCUSE;
        nqwipe(ofk, sizeof ofk);
        nqwipe(fk, sizeof fk);
        if (rc == NCBAD) {
          ncmsg(cmd, "%s: changed or cut in the vault: refused, the vault "
                "left as it was", ncesc(v->e[i].name));
          chg = 1;
        }
        if (rc != NCOK) goto done;
#ifdef NQTEST
        /* tests/cli/vault.sh: a rekey stopped half-way */
        nctkill("vault");
#endif
        continue;
      }
      rc = pass(old, v->e[i].keep ? f : NULL, ctlen(v->e[i].size));
      if (rc != NCOK) {
        ncmsg(cmd, "the vault's body is cut (at %s)", ncesc(v->e[i].name));
        goto done;
      }
      continue;
    }
    /* a file added and then replaced in the same run (--force) is in no
     * index: no body either, or every body after it would be misplaced */
    if (!v->e[i].keep) continue;
    {
      FILE *in;
      uint64_t sz = 0, id[2] = {0, 0};
      int64_t mt = 0;
#ifdef NQTEST
      /* tests/cli/vault.sh: a file swapped for a link after it was added */
      nctswap(v->e[i].src);
#endif
      in = ncfopenu(v->e[i].src, v->e[i].tl, id);
      if (in == NULL && errno != EINVAL) {
        ncmsg(cmd, "cannot read %s%s", ncesc(v->e[i].src), ncwhy());
        goto done;
      }
      /* the file added, not another put at its name since */
      if (in == NULL || id[0] != v->e[i].id[0] || id[1] != v->e[i].id[1] ||
          ncfstat(in, &sz, &mt) != NCOK || sz != v->e[i].size) {
        if (in != NULL)
          fclose(in);
        ncmsg(cmd, "%s changed while it was added: add it again",
              ncesc(v->e[i].src));
        goto done;
      }
      if (kdf(v->vk, "noqtis-vault-1 file", v->id, v->e[i].fid, 32, fk) !=
          NQOK) {
        fclose(in);
        goto done;
      }
      rc = sealto(f, fk, in, NULL, sz);
      nqwipe(fk, sizeof fk);
      fclose(in);
      if (rc == NCBAD) {
        ncmsg(cmd, "%s changed while it was added: add it again",
              ncesc(v->e[i].src));
        goto done;
      }
      if (rc != NCOK) goto done;
    }
  }
  bad = 0;
done:
  nqwipe(ik, sizeof ik);
  ncfree(ib, bn, 1);
#ifdef _WIN32
  /* where the volume renames over a file still open (NTFS), the lock is
   * held until the new vault is in place, as elsewhere; on one that
   * cannot (FAT) the old vault is closed first, its lock with it */
  if (old != NULL && !ncmvopen(old)) {
    fclose(old);
    old = NULL;
    v->f = NULL;
  }
#endif
  if (ncclose(f, path, bad) != 0 || bad) {
    if (!bad) ncmsg(cmd, "cannot write %s%s", ncesc(path), ncwhy());
    ret = chg ? NCBAD : NCUSE;
  } else {
    ret = stcheck(cmd, path, v, 1);
  }
  /* elsewhere the lock is held until the new one is in place */
  if (old != NULL) {
    fclose(old);
    v->f = NULL;
  }
  return ret;
}

/* the header for v's id, record and recovery wrapping, with its MAC */
static int mkhdr(const char *cmd, vlt *v, const uint8_t *rec, size_t rn,
                 const uint8_t *rcv, size_t cn) {
  size_t n = VFIX + rn + 4 + cn + 32;
  uint8_t *h = (uint8_t *)malloc(n);
  int j;
  if (h == NULL) return nclib(cmd, "memory", NQEMEM);
  memcpy(h, "NQVT", 4);
  h[4] = 1;
  memcpy(h + 5, v->id, 16);
  h[29] = (uint8_t)(rn >> 24);
  h[30] = (uint8_t)(rn >> 16);
  h[31] = (uint8_t)(rn >> 8);
  h[32] = (uint8_t)rn;
  memcpy(h + VFIX, rec, rn);
  h[VFIX + rn] = (uint8_t)(cn >> 24);
  h[VFIX + 1 + rn] = (uint8_t)(cn >> 16);
  h[VFIX + 2 + rn] = (uint8_t)(cn >> 8);
  h[VFIX + 3 + rn] = (uint8_t)cn;
  if (cn > 0) memcpy(h + VFIX + 4 + rn, rcv, cn);
  for (j = 0; j < 8; j++) h[21 + j] = (uint8_t)(v->ver >> (56 - 8 * j));
  if (hdrmac(v->vk, h, n - 32, h + n - 32) != NQOK) {
    free(h);
    return nclib(cmd, "the header's MAC", NQEARG);
  }
  free(v->hdr);
  v->hdr = h;
  v->hn = n;
  v->rec = h + VFIX;
  v->recn = rn;
  v->rcv = h + VFIX + 4 + rn;
  v->rcvn = cn;
  return NCOK;
}

/* a new record (and recovery wrapping, when rpub) for v's key, from the
 * passphrase on pwo and the factors of u, into v's header */
static int enrol(const char *cmd, vlt *v, const ncpw *pwo, const char *popt,
                 const ncuo *u, const char *rpub) {
  uint8_t *pw = NULL, *rec = NULL, *rcv = NULL;
  size_t pn = 0, rn = 0, cn = 0;
  int ret = NCUSE;
  if (pwo->fd == NULL && pwo->env == NULL) {
    ncmsg(cmd, "the vault's passphrase: give --%s-fd or --%s-env", popt,
          popt);
    return NCUSE;
  }
  if (ncpwgetn(cmd, pwo, popt, &pw, &pn) != NCOK) return NCUSE;
  if (ncukmk(cmd, u, pw, pn, v->vk, 32, &rec, &rn) != NCOK) goto done;
  if (rpub != NULL) {
    uint8_t ctx[sizeof RCTX - 1 + 16];
    memcpy(ctx, RCTX, sizeof RCTX - 1);
    memcpy(ctx + sizeof RCTX - 1, v->id, 16);
    if (ncrcvwrap(cmd, rpub, ctx, sizeof ctx, v->vk, 32, &rcv, &cn) != NCOK)
      goto done;
  } else if (v->rcvn > 0) {
    /* the wrapping already there: it holds the same key */
    if ((rcv = (uint8_t *)malloc(v->rcvn)) == NULL) {
      nclib(cmd, "memory", NQEMEM);
      goto done;
    }
    memcpy(rcv, v->rcv, v->rcvn);
    cn = v->rcvn;
  }
  ret = mkhdr(cmd, v, rec, rn, rcv, cn);
done:
  ncfree(pw, NQPWLEN, 1);
  free(rec);
  free(rcv);
  return ret;
}

/* ---- adding ---- */

/* appends the file at src as name to v (replacing one of that name only
 * when force) */
static int addone(const char *cmd, vlt *v, size_t *cap, const char *src,
                  size_t tl, const char *name, int force) {
  FILE *in;
  uint64_t sz = 0, id[2];
  int64_t mt = 0;
  size_t i;
  vent *e;
  if (!vname(name, strlen(name))) {
    ncmsg(cmd, "%s: not a name a vault keeps (relative, no \"..\", no "
          "backslash or colon); give another with --as", ncesc(name));
    return NCUSE;
  }
  for (i = 0; i < v->ne; i++) {
    if (v->e[i].keep && strcmp(v->e[i].name, name) == 0) {
      if (!force) {
        ncmsg(cmd, "the vault already holds %s: --force replaces it",
              ncesc(name));
        return NCUSE;
      }
      v->e[i].keep = 0;
    }
  }
  if ((in = ncfopenu(src, tl, id)) == NULL) {
    if (errno == EINVAL)
      ncmsg(cmd, "%s is not a regular file", ncesc(src));
    else
      ncmsg(cmd, "cannot read %s%s", ncesc(src), ncwhy());
    return NCUSE;
  }
  if (ncfstat(in, &sz, &mt) != NCOK) {
    fclose(in);
    ncmsg(cmd, "%s is not a regular file", ncesc(src));
    return NCUSE;
  }
  fclose(in);
  if (v->ne == *cap) {
    size_t nc = *cap * 2 + 16;
    vent *ne = (vent *)realloc(v->e, nc * sizeof *ne);
    if (ne == NULL) return nclib(cmd, "memory", NQEMEM);
    v->e = ne;
    *cap = nc;
  }
  e = &v->e[v->ne];
  memset(e, 0, sizeof *e);
  e->name = (char *)malloc(strlen(name) + 1);
  e->src = (char *)malloc(strlen(src) + 1);
  if (e->name == NULL || e->src == NULL || nqrand(e->fid, 32) != NQOK) {
    free(e->name);
    free(e->src);
    return nclib(cmd, "memory", NQEMEM);
  }
  ncscpy(e->name, strlen(name) + 1, name);
  ncscpy(e->src, strlen(src) + 1, src);
  e->tl = tl;
  e->id[0] = id[0];
  e->id[1] = id[1];
  e->size = sz;
  e->mtime = mt;
  e->keep = 1;
  v->ne++;
  return NCOK;
}

/* the last component of p (after '/' or '\\') */
static const char *base(const char *p) {
  const char *b = p, *s;
  for (s = p; *s; s++)
    if ((*s == '/' || *s == '\\') && s[1] != '\0') b = s + 1;
  return b;
}

/* a folder: every regular file under it, named base(dir)/... */
static int adddir(const char *cmd, vlt *v, size_t *cap, const char *dir,
                  int force) {
  char **ds = NULL, **fs = NULL, src[4200], nm[4200];
  size_t nd = 0, nl = 0, i, j, nf = 0, dl = strlen(dir);
  int ret = NCOK;
  char top[4200];
  snprintf(top, sizeof top, "%s", base(dir));
  while (dl > 1 && (dir[dl - 1] == '/' || dir[dl - 1] == '\\')) dl--;
  {
    size_t tl = strlen(top);
    while (tl > 0 && (top[tl - 1] == '/' || top[tl - 1] == '\\'))
      top[--tl] = '\0';
  }
  if (ncwalk(cmd, dir, &ds, &nd, &nl) != NCOK) {
    ncmsg(cmd, "cannot list %s%s", ncesc(dir), ncwhy());
    return NCUSE;
  }
  for (i = nd; ret == NCOK && i-- > 0;) {
    const char *rel = ds[i] + (strlen(ds[i]) > dl ? dl : strlen(ds[i]));
    while (*rel == '/') rel++;
#ifdef NQTEST
    /* tests/cli/vault.sh: a folder swapped for a link after the walk */
    nctswap(ds[i]);
#endif
    if (ncls(dir, ds[i], &fs, &nf) != NCOK) {
      ncmsg(cmd, "cannot list %s%s", ncesc(ds[i]), ncwhy());
      ret = NCUSE;
      break;
    }
    for (j = 0; ret == NCOK && j < nf; j++) {
      int a = snprintf(src, sizeof src, "%s/%s", ds[i], fs[j]), b;
      if (*rel != '\0')
        b = snprintf(nm, sizeof nm, "%s/%s/%s", top, rel, fs[j]);
      else
        b = snprintf(nm, sizeof nm, "%s/%s", top, fs[j]);
      /* a path cut short would name another file */
      if (a < 0 || (size_t)a >= sizeof src || b < 0 || (size_t)b >= sizeof nm) {
        ncmsg(cmd, "%s/%s: the path is too long", ncesc(ds[i]), ncesc(fs[j]));
        ret = NCUSE;
        break;
      }
      ret = addone(cmd, v, cap, src, dl, nm, force);
    }
    for (j = 0; j < nf; j++) free(fs[j]);
    free(fs);
    fs = NULL;
  }
  for (i = 0; i < nd; i++) free(ds[i]);
  free(ds);
  return ret;
}

/* 1 when the vault's name is one of the nw names asked for, or under
 * one of them */
static int wanted(const char *name, char *const *w, size_t nw) {
  size_t k;
  if (nw == 0) return 1;
  for (k = 0; k < nw; k++) {
    size_t l = strlen(w[k]);
    while (l > 0 && w[k][l - 1] == '/') l--;
    if (strncmp(name, w[k], l) == 0 && (name[l] == '\0' || name[l] == '/'))
      return 1;
  }
  return 0;
}

/* extract: a first pass checks every chunk of what is asked for (and,
 * for all, that the body ends where the index says); only then does a
 * second pass write, each file under a temporary name renamed when
 * whole. A vault changed between the passes still fails a tag in the
 * second, and the file it was in is removed. */
static int extract(const char *path, vlt *v, const char *to, char *const *w,
                   size_t nw, int force) {
  size_t i, k, nx = 0;
  int ret = NCOK, rc, pas;
  for (k = 0; k < nw; k++) {
    int hit = 0;
    for (i = 0; i < v->ne && !hit; i++) hit = wanted(v->e[i].name, w + k, 1);
    if (!hit) {
      ncmsg("vault", "%s is not in the vault", ncesc(w[k]));
      return NCBAD;
    }
  }
  for (pas = 0; pas < 2 && ret == NCOK; pas++) {
    if (pas == 1) {
      fclose(v->f);
      if ((v->f = ncfopen(path, "rb")) == NULL ||
          pass(v->f, NULL, v->body) != NCOK) {
        ncmsg("vault", "cannot read %s again%s", ncesc(path), ncwhy());
        return NCUSE;
      }
    }
    for (i = 0; i < v->ne && ret == NCOK; i++) {
      uint64_t ct = ctlen(v->e[i].size);
      char p[4200];
      uint8_t fk[32];
      FILE *f = NULL;
      if (!wanted(v->e[i].name, w, nw)) {
        if (pass(v->f, NULL, ct) != NCOK) ret = NCBAD;
        continue;
      }
      snprintf(p, sizeof p, "%s/%s", to, v->e[i].name);
      if (pas == 1 && (f = ncopenat(to, v->e[i].name, force, 1)) == NULL) {
        ret = ncwfail("vault", p, force);
        break;
      }
      rc = kdf(v->vk, "noqtis-vault-1 file", v->id, v->e[i].fid, 32, fk) ==
                   NQOK
               ? openfrom(v->f, fk, ct, f, NULL)
               : NCUSE;
      nqwipe(fk, sizeof fk);
      if (f != NULL && (ncclose(f, p, rc != NCOK) != 0 || rc != NCOK)) {
        if (rc == NCOK) {
          ncmsg("vault", "cannot write %s%s", ncesc(p), ncwhy());
          rc = NCUSE;
        }
      }
      if (rc == NCBAD)
        ncmsg("vault", "%s: changed, cut or reordered in the vault: "
              "refused, nothing written", ncesc(v->e[i].name));
      ret = rc;
      if (pas == 1 && rc == NCOK) nx++;
    }
    if (ret == NCOK && nw == 0 && getc(v->f) != EOF) {
      ncmsg("vault", "%s: bytes after the last file: refused",
            ncesc(path));
      ret = NCBAD;
    }
    if (pas == 0 && ret == NCBAD && i <= v->ne)
      ncmsg("vault", "%s: the vault's body is changed or cut: nothing was "
            "written", ncesc(path));
  }
  if (ret == NCOK) printf("%lu extracted\n", (unsigned long)nx);
  return ret;
}

/* ---- the command ---- */

static int nopen(const vopen *o) {
  return o->u.kf == NULL && o->u.pinfd == NULL && o->u.fdev == NULL &&
         o->u.fpinfd == NULL;
}

static int nenrol(const ncuo *u) {
  return u->kf == NULL && u->mod == NULL && u->slot == NULL &&
         u->label == NULL && u->id == NULL && u->pinfd == NULL && !u->fido &&
         u->fdev == NULL && u->fpinfd == NULL && u->mib == NULL &&
         u->ms == NULL;
}

static void when(int64_t t, char *o, size_t cap) {
  struct tm tm;
  if (ncgmtime(t, &tm) != NCOK ||
      strftime(o, cap, "%Y-%m-%d %H:%M", &tm) == 0)
    snprintf(o, cap, "%16s", "?");
}

int ncvault(int argc, char **argv) {
  const char *sub, *dir = NULL, *as = NULL, *rpub = NULL;
  int help = 0, np, force = 0, json = 0, ret = NCUSE, rc, keep = 0;
  uint8_t ok[32] = {0};
  vopen o;
  ncuo nu;
  ncpw npw = {NULL, NULL};
  vlt v;
  size_t cap = 0, nold = 0, i;
  /* the vault key and passphrase: no core file, no ptrace */
  ncnocore();
  memset(&o, 0, sizeof o);
  memset(&nu, 0, sizeof nu);
  memset(&v, 0, sizeof v);
  {
    ncopt op[] = {
      {'\0', "pass-fd", 1, &o.pw.fd, NULL},
      {'\0', "pass-env", 1, &o.pw.env, NULL},
      {'\0', "new-pass-fd", 1, &npw.fd, NULL},
      {'\0', "new-pass-env", 1, &npw.env, NULL},
      {'\0', "keep-key", 0, NULL, &keep},
      {'\0', "recovery-key", 1, &o.rkey, NULL},
      {'\0', "recovery-pub", 1, &rpub, NULL},
      {'C', "dir", 1, &dir, NULL},
      {'\0', "as", 1, &as, NULL},
      {'\0', "json", 0, NULL, &json},
      {'\0', "allow-rollback", 0, NULL, &o.rb},
      {'\0', "weak", 0, NULL, &o.u.weak},
      {'\0', "gpus", 1, &o.u.gpus, NULL},
      {'f', "force", 0, NULL, &force},
      NCUEN(o.u, ""),
      NCUEN(nu, "new-")
    };
    if (argc < 2 || strcmp(argv[1], "-h") == 0 ||
        strcmp(argv[1], "--help") == 0) {
      ncuse(argc < 2 ? stderr : stdout, "vault");
      return argc < 2 ? NCUSE : NCOK;
    }
    sub = argv[1];
    if (ncargs("vault", argc - 1, argv + 1, op, sizeof op / sizeof op[0], &np,
               &help) != NCOK)
      return NCUSE;
  }
  argv++;
  if (help) {
    ncuse(stdout, "vault");
    return NCOK;
  }
  if (np < 1) {
    ncuse(stderr, "vault");
    return NCUSE;
  }
  nu.weak = o.u.weak;
  nu.gpus = o.u.gpus;
  /* the options each subcommand takes */
  {
    int isc = strcmp(sub, "create") == 0, isr = strcmp(sub, "rekey") == 0,
        isv = strcmp(sub, "recover") == 0, isa = strcmp(sub, "add") == 0,
        isl = strcmp(sub, "list") == 0, ise = strcmp(sub, "extract") == 0;
    int enr = o.u.mod != NULL || o.u.slot != NULL || o.u.label != NULL ||
              o.u.id != NULL || o.u.fido || o.u.mib != NULL ||
              o.u.ms != NULL;
    int bad = 0;
    if (!(isc || isr || isv || isa || isl || ise)) {
      ncmsg("vault", "unknown subcommand %s (create, add, list, extract, "
            "rekey, recover)", ncesc(sub));
      return NCUSE;
    }
    bad |= !isc && enr;                        /* enrolling: create only */
    bad |= isv && !nopen(&o);                  /* recover: no old factors */
    bad |= !(isr || isv) &&
           (!nenrol(&nu) || npw.fd != NULL || npw.env != NULL || keep);
    bad |= (isr || isv) && npw.fd == NULL && npw.env == NULL;
    bad |= !(isc || isr || isv) && rpub != NULL;
    bad |= isv != (o.rkey != NULL);
    bad |= !ise && dir != NULL;
    bad |= !isa && as != NULL;
    bad |= !isl && json;
    bad |= isc && o.rb;
    bad |= !(isa || ise || isc) && force;
    bad |= !(isc || isr || isv) && o.u.gpus != NULL;
    bad |= (isc || isl || isr || isv) && np != 1;
    bad |= isa && (np < 2 || (as != NULL && np != 2));
    if (bad) {
      ncuse(stderr, "vault");
      return NCUSE;
    }
  }
  if (strcmp(sub, "create") == 0) {
    if (!force && ncexist(argv[0])) return ncwfail("vault", argv[0], force);
    if (nqrand(v.vk, 32) != NQOK || nqrand(v.id, 16) != NQOK)
      return nclib("vault", "random", NQERNG);
    if (enrol("vault", &v, &o.pw, "pass", &o.u, rpub) != NCOK) goto done;
    if (vwrite("vault", argv[0], 1, &v, 0, NULL, NULL) != NCOK) goto done;
    printf("vault %s: created, empty%s\n", argv[0],
           rpub != NULL ? ", with a recovery key" : "");
    ret = NCOK;
    goto done;
  }
  rc = vhead("vault", argv[0], &v,
             strcmp(sub, "list") != 0 && strcmp(sub, "extract") != 0);
  if (rc != NCOK) {
    ret = rc;
    goto done;
  }
  rc = vunlock("vault", argv[0], &o, &v);
  if (rc != NCOK) {
    ret = rc;
    goto done;
  }
  nold = cap = v.ne;
  if (strcmp(sub, "list") == 0) {
    if (json) printf("[");
    for (i = 0; i < v.ne; i++) {
      char t[32];
      when(v.e[i].mtime, t, sizeof t);
      if (json) {
        printf("%s{\"name\":", i ? "," : "");
        ncjs(stdout, v.e[i].name);
        printf(",\"size\":%llu,\"mtime\":%lld}",
               (unsigned long long)v.e[i].size, (long long)v.e[i].mtime);
      } else {
        printf("%12llu  %s  %s\n", (unsigned long long)v.e[i].size, t,
               ncesc(v.e[i].name));
      }
    }
    if (json) printf("]\n");
    ret = NCOK;
    goto done;
  }
  if (strcmp(sub, "extract") == 0) {
    ret = extract(argv[0], &v, dir != NULL ? dir : ".", argv + 1,
                  (size_t)np - 1, force);
    goto done;
  }
  if (strcmp(sub, "add") == 0) {
    int k;
    for (k = 1; k < np; k++) {
      const char *src = argv[k];
      if (as != NULL)
        rc = addone("vault", &v, &cap, src, 0, as, force);
      else if (ncisdir(src))
        rc = adddir("vault", &v, &cap, src, force);
      else
        rc = addone("vault", &v, &cap, src, 0, base(src), force);
      if (rc != NCOK) goto done;
    }
    if (dup(v.e, v.ne)) {
      ncmsg("vault", "two files would have one name in the vault");
      goto done;
    }
  } else if (keep) {
    /* rekey and recover --keep-key: a new record (and wrapping) for the
     * same key; the bodies are copied as they are */
    if (enrol("vault", &v, &npw, "new-pass", &nu, rpub) != NCOK) goto done;
  } else {
    /* rekey and recover: a new vault key, every body sealed again under
     * it, so that an old header and the old secrets open no later copy */
    if (v.rcvn > 0 && rpub == NULL) {
      ncmsg("vault", "%s has a recovery key: a new vault key must be sealed "
            "to it again, give --recovery-pub (the same key's .pub or a "
            "new one), or --keep-key", ncesc(argv[0]));
      goto done;
    }
    memcpy(ok, v.vk, 32);
    if (nqrand(v.vk, 32) != NQOK) {
      nclib("vault", "random", NQERNG);
      goto done;
    }
    if (enrol("vault", &v, &npw, "new-pass", &nu, rpub) != NCOK) goto done;
  }
  ret = vwrite("vault", argv[0], 1, &v, nold, v.f,
               strcmp(sub, "add") != 0 && !keep ? ok : NULL);
  if (ret == NCOK && strcmp(sub, "add") != 0 && !keep) {
    /* the write noted under the old key too: a copy from before the
     * rekey is still an older copy */
    vlt t;
    memset(&t, 0, sizeof t);
    memcpy(t.id, v.id, 16);
    memcpy(t.vk, ok, 32);
    t.ver = v.ver;
    (void)stcheck("vault", argv[0], &t, 1);
    nqwipe(t.vk, sizeof t.vk);
  }
  if (ret == NCOK) {
    if (strcmp(sub, "add") == 0)
      printf("vault %s: %lu added\n", argv[0],
             (unsigned long)(v.ne - nold));
    else
      printf("vault %s: %s%s\n", argv[0],
             strcmp(sub, "rekey") == 0 ? "rekeyed" : "recovered, rekeyed",
             keep ? ", the vault key kept" : ", a new vault key");
  }
done:
  nqwipe(ok, sizeof ok);
  vfree(&v);
  return ret;
}
