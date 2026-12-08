/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The TLS presentation language as RFC 9420 section 2.1 uses it:
 * big-endian integers, and vectors prefixed by a variable-length size
 * (1, 2 or 4 bytes, the top two bits giving which; section 2.1.2).
 * A reader refuses a size that is not in its shortest form and the
 * 8-byte form, as that section requires. */
#include <string.h>

#include "core/int.h"
#include "mls/mls.h"

#define VMAX ((size_t)1 << 30) /* the largest size a vector can have */

void nqlwfree(nqlw *w) {
  if (w->p != NULL) nqfree(w->p, w->cap);
  w->p = NULL;
  w->n = w->cap = 0;
}

static int grow(nqlw *w, size_t add) {
  uint8_t *q;
  size_t c;
  if (w->err != NQOK) return 0;
  /* VMAX * 2, not more: the limit must fit a 32-bit size_t */
  if (w->n > VMAX * 2 || add > VMAX * 2 - w->n) {
    w->err = NQELIM;
    return 0;
  }
  if (w->n + add <= w->cap) return 1;
  c = w->cap < 256 ? 256 : w->cap;
  while (c < w->n + add) c *= 2;
  if ((q = nqmal(c)) == NULL) {
    w->err = NQEMEM;
    return 0;
  }
  if (w->n > 0) memcpy(q, w->p, w->n);
  if (w->p != NULL) nqfree(w->p, w->cap);
  w->p = q;
  w->cap = c;
  return 1;
}

void nqlwput(nqlw *w, const void *b, size_t n) {
  if (n == 0 || !grow(w, n)) return;
  memcpy(w->p + w->n, b, n);
  w->n += n;
}

void nqlw8(nqlw *w, uint8_t v) { nqlwput(w, &v, 1); }

void nqlw16(nqlw *w, uint16_t v) {
  uint8_t b[2] = {(uint8_t)(v >> 8), (uint8_t)v};
  nqlwput(w, b, 2);
}

void nqlw32(nqlw *w, uint32_t v) {
  uint8_t b[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8),
                  (uint8_t)v};
  nqlwput(w, b, 4);
}

void nqlw64(nqlw *w, uint64_t v) {
  nqlw32(w, (uint32_t)(v >> 32));
  nqlw32(w, (uint32_t)v);
}

/* the size prefix's length for n */
static size_t vlen(size_t n) { return n < 64 ? 1 : n < 16384 ? 2 : 4; }

static void vput(uint8_t *p, size_t n) {
  if (n < 64) {
    p[0] = (uint8_t)n;
  } else if (n < 16384) {
    p[0] = (uint8_t)(0x40 | (n >> 8));
    p[1] = (uint8_t)n;
  } else {
    p[0] = (uint8_t)(0x80 | (n >> 24));
    p[1] = (uint8_t)(n >> 16);
    p[2] = (uint8_t)(n >> 8);
    p[3] = (uint8_t)n;
  }
}

void nqlwv(nqlw *w, const void *b, size_t n) {
  uint8_t p[4];
  if (n >= VMAX) {
    if (w->err == NQOK) w->err = NQELIM;
    return;
  }
  vput(p, n);
  nqlwput(w, p, vlen(n));
  nqlwput(w, b, n);
}

size_t nqlwbeg(nqlw *w) {
  static const uint8_t z[4] = {0};
  nqlwput(w, z, 4);
  return w->n;
}

void nqlwend(nqlw *w, size_t mark) {
  size_t n, l;
  if (w->err != NQOK) return;
  n = w->n - mark;
  if (n >= VMAX) {
    w->err = NQELIM;
    return;
  }
  l = vlen(n);
  /* the content moves left over the unused part of the 4 bytes */
  memmove(w->p + mark - 4 + l, w->p + mark, n);
  vput(w->p + mark - 4, n);
  w->n = mark - 4 + l + n;
}

const uint8_t *nqlrn(nqlr *r, size_t n) {
  const uint8_t *p;
  if (r->err != NQOK) return NULL;
  if (n > r->n) {
    r->err = NQEDEC;
    return NULL;
  }
  p = r->p;
  r->p += n;
  r->n -= n;
  return p;
}

static uint64_t rbe(nqlr *r, size_t n) {
  const uint8_t *p = nqlrn(r, n);
  uint64_t v = 0;
  size_t i;
  if (p == NULL) return 0;
  for (i = 0; i < n; i++) v = v << 8 | p[i];
  return v;
}

uint8_t nqlr8(nqlr *r) { return (uint8_t)rbe(r, 1); }
uint16_t nqlr16(nqlr *r) { return (uint16_t)rbe(r, 2); }
uint32_t nqlr32(nqlr *r) { return (uint32_t)rbe(r, 4); }
uint64_t nqlr64(nqlr *r) { return rbe(r, 8); }

nqlr nqlrv(nqlr *r) {
  nqlr v = {NULL, 0, NQEDEC};
  const uint8_t *p;
  size_t n, l;
  if (r->err != NQOK || r->n == 0) {
    r->err = NQEDEC;
    return v;
  }
  l = (size_t)1 << (r->p[0] >> 6);
  if (l == 8 || (p = nqlrn(r, l)) == NULL) {
    r->err = NQEDEC;
    return v;
  }
  n = p[0] & 0x3f;
  for (size_t i = 1; i < l; i++) n = n << 8 | p[i];
  /* the shortest form only */
  if (vlen(n) != l || (p = nqlrn(r, n)) == NULL) {
    r->err = NQEDEC;
    return v;
  }
  v.p = p;
  v.n = n;
  v.err = NQOK;
  return v;
}

int nqlrend(const nqlr *r) {
  return r->err == NQOK && r->n == 0 ? NQOK : NQEDEC;
}
