/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The token's JSON (nqlk.h), read with the library's strict JSON reader:
 * exactly the fields of version 1, each of its type, base64 that is
 * strict, a record that parses. Built into the token plugin and
 * fuzz/fluks.c. */
#include <string.h>

#include "noqtis.h"
#include "cap/cap.h"
#include "core/int.h"
#include "core/json.h"
#include "nqlk.h"

#define RECMAX 65536u
#define RCVMAX 65536u

void nqlkfree(nqlktok *t) {
  if (t == NULL) return;
  if (t->rec != NULL) nqfree(t->rec, t->recn > 0 ? t->recn : 1);
  if (t->rcv != NULL) nqfree(t->rcv, t->rcvn > 0 ? t->rcvn : 1);
  memset(t, 0, sizeof *t);
  t->slot = -1;
}

/* the base64 string v, decoded into a new buffer of at most max bytes */
static int b64(const nqjs *v, size_t max, uint8_t **out, size_t *n) {
  const char *s = nqjstr(v);
  size_t l, cap;
  int rc;
  if (s == NULL) return NQEDEC;
  l = strlen(s);
  if (l == 0 || l % 4 != 0 || l / 4 * 3 > max + 2) return NQEDEC;
  cap = l / 4 * 3;
  if ((*out = (uint8_t *)nqmal(cap)) == NULL) return NQEMEM;
  rc = nqb64d(s, l, *out, cap, n);
  if (rc != NQOK || *n == 0 || *n > max) {
    nqfree(*out, cap);
    *out = NULL;
    return NQEDEC;
  }
  /* kept at its size: nqlkfree frees what was allocated */
  if (*n != cap) {
    uint8_t *b = (uint8_t *)nqmal(*n);
    if (b == NULL) {
      nqfree(*out, cap);
      *out = NULL;
      return NQEMEM;
    }
    memcpy(b, *out, *n);
    nqfree(*out, cap);
    *out = b;
  }
  return NQOK;
}

int nqlkparse(const char *json, size_t n, nqlktok *t) {
  nqjs *j = NULL;
  const nqjs *ks, *v;
  nqukinf in;
  int64_t ver = 0;
  size_t i;
  int rc;
  if (t == NULL) return NQEARG;
  memset(t, 0, sizeof *t);
  t->slot = -1;
  if (json == NULL) return NQEARG;
  rc = nqjparse(json, n, &j, NULL);
  if (rc != NQOK) return rc == NQEMEM ? rc : NQEDEC;
  rc = NQEDEC;
  if (j->type != NQJOBJ) goto done;
  for (i = 0; i < j->n; i++) {
    const char *k = j->keys[i];
    if (strlen(k) != j->klen[i]) goto done;
    if (strcmp(k, "type") != 0 && strcmp(k, "keyslots") != 0 &&
        strcmp(k, "noqtis-version") != 0 && strcmp(k, "noqtis-unlock") != 0 &&
        strcmp(k, "noqtis-recovery") != 0 &&
        strcmp(k, "noqtis-recovery-sha3") != 0 &&
        strcmp(k, "noqtis-key-file") != 0 && strcmp(k, "noqtis-pins") != 0)
      goto done;
  }
  v = nqjget(j, "type");
  if (v == NULL || nqjstr(v) == NULL || strcmp(nqjstr(v), NQLKTYPE) != 0)
    goto done;
  v = nqjget(j, "noqtis-version");
  if (v == NULL || nqjint(v, &ver) != NQOK || ver != 1) goto done;
  ks = nqjget(j, "keyslots");
  if (ks == NULL || ks->type != NQJARR || ks->n > 1) goto done;
  if (ks->n == 1) {
    const char *s = nqjstr(nqjat(ks, 0));
    long sl = 0;
    if (s == NULL || s[0] == '\0' || strlen(s) > 2) goto done;
    for (i = 0; s[i] != '\0'; i++) {
      if (s[i] < '0' || s[i] > '9') goto done;
      sl = sl * 10 + (s[i] - '0');
    }
    t->slot = (int)sl;
  }
  v = nqjget(j, "noqtis-unlock");
  if (v == NULL) goto done;
  rc = b64(v, RECMAX, &t->rec, &t->recn);
  if (rc != NQOK) goto done;
  rc = NQEDEC;
  if (nqukinfo(t->rec, t->recn, &in) != NQOK || in.klen != NQLKP) goto done;
  v = nqjget(j, "noqtis-recovery");
  if (v != NULL) {
    rc = b64(v, RCVMAX, &t->rcv, &t->rcvn);
    if (rc != NQOK) goto done;
    rc = NQEDEC;
    if (t->rcvn < 6 || memcmp(t->rcv, "NQKS", 4) != 0) goto done;
  }
  v = nqjget(j, "noqtis-recovery-sha3");
  if (v != NULL) {
    const char *h = nqjstr(v);
    size_t hn = 0;
    if (t->rcv != NULL || h == NULL || strlen(h) != 64 ||
        nqunhex(h, 64, t->rsha, 32, &hn) != NQOK || hn != 32)
      goto done;
    t->hrsha = 1;
  }
  v = nqjget(j, "noqtis-key-file");
  if (v != NULL) {
    const char *p = nqjstr(v);
    size_t pl = p != NULL ? strlen(p) : 0;
    /* absolute, no "." or ".." component, no empty one */
    if (p == NULL || pl < 2 || pl >= NQLKPATH || p[0] != '/' ||
        p[pl - 1] == '/' || strstr(p, "//") != NULL ||
        strstr(p, "/./") != NULL || strstr(p, "/../") != NULL ||
        (pl >= 2 && strcmp(p + pl - 2, "/.") == 0) ||
        (pl >= 3 && strcmp(p + pl - 3, "/..") == 0))
      goto done;
    memcpy(t->kf, p, pl + 1);
  }
  v = nqjget(j, "noqtis-pins");
  if (v != NULL) {
    if (v->type != NQJARR || v->n < 1 || v->n > 2) goto done;
    for (i = 0; i < v->n; i++) {
      const char *s = nqjstr(nqjat(v, i));
      int k = s == NULL ? 0
              : strcmp(s, "pkcs11") == 0 ? NQUKP11
              : strcmp(s, "fido2") == 0  ? NQUKFIDO
                                         : 0;
      /* each at most once, PKCS #11 before FIDO2 (the record's order) */
      if (k == 0 || (i == 1 && (t->pins[0] != NQUKP11 || k != NQUKFIDO)))
        goto done;
      t->pins[i] = k;
    }
    t->npins = (int)v->n;
  }
  rc = NQOK;
done:
  nqjfree(j);
  if (rc != NQOK) nqlkfree(t);
  return rc;
}
