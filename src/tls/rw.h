/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Reading and writing TLS structures (RFC 8446 section 3), shared by the
 * TLS 1.3 handshake (hs.c) and the TLS 1.2 one (t12.c); internal. */
#ifndef NQTLRW_H
#define NQTLRW_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---- reading ---- */

typedef struct {
  const uint8_t *p;
  size_t n;
} cur;

static inline int g8(cur *c, unsigned *v) {
  if (c->n < 1) return 0;
  *v = c->p[0];
  c->p++;
  c->n--;
  return 1;
}

static inline int g16(cur *c, unsigned *v) {
  if (c->n < 2) return 0;
  *v = ((unsigned)c->p[0] << 8) | c->p[1];
  c->p += 2;
  c->n -= 2;
  return 1;
}

static inline int gb(cur *c, size_t n, const uint8_t **p) {
  if (c->n < n) return 0;
  *p = c->p;
  c->p += n;
  c->n -= n;
  return 1;
}

/* a vector with an lb-byte length (1, 2 or 3) into v */
static inline int gv(cur *c, int lb, cur *v) {
  size_t n = 0;
  int i;
  if (c->n < (size_t)lb) return 0;
  for (i = 0; i < lb; i++) n = (n << 8) | c->p[i];
  c->p += lb;
  c->n -= (size_t)lb;
  v->p = c->p;
  v->n = n;
  return gb(c, n, &v->p);
}

/* ---- writing ---- */

typedef struct {
  uint8_t *b;
  size_t cap, n;
  int bad;
} wbuf;

static inline void p8(wbuf *w, unsigned v) {
  if (w->n + 1 > w->cap) {
    w->bad = 1;
    return;
  }
  w->b[w->n++] = (uint8_t)v;
}

static inline void p16(wbuf *w, unsigned v) {
  p8(w, (v >> 8) & 0xff);
  p8(w, v & 0xff);
}

static inline void pb(wbuf *w, const uint8_t *p, size_t n) {
  /* w->n <= w->cap always, so this cannot wrap as w->n + n could */
  if (n > w->cap - w->n) {
    w->bad = 1;
    return;
  }
  if (n > 0) memcpy(w->b + w->n, p, n);
  w->n += n;
}

/* opens a vector with an lb-byte length; close it with vclose */
static inline size_t vopen(wbuf *w, int lb) {
  size_t at = w->n;
  int i;
  for (i = 0; i < lb; i++) p8(w, 0);
  return at;
}

static inline void vclose(wbuf *w, size_t at, int lb) {
  size_t n;
  int i;
  if (w->bad) return;
  n = w->n - at - (size_t)lb;
  if (lb < 3 && n >> (8 * lb) != 0) {
    w->bad = 1;
    return;
  }
  for (i = 0; i < lb; i++) {
    w->b[at + (size_t)i] = (uint8_t)(n >> (8 * (lb - 1 - i)));
  }
}

static inline int has16(const uint16_t *a, size_t n, unsigned v) {
  size_t i;
  for (i = 0; i < n; i++) {
    if (a[i] == v) return 1;
  }
  return 0;
}

#endif /* NQTLRW_H */
