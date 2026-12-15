/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The ratchet tree of RFC 9420: the array tree math of appendix C,
 * nodes (section 7.1, 7.2), extending and truncating (7.7), tree hashes
 * (7.8), parent hashes and their verification (7.9), resolutions and
 * filtered direct paths (4.1.2), the ratchet_tree encoding (12.4.3.3).
 * Every tree has a power of two leaves. Nothing here is secret: the
 * tree holds public keys only (the private keys live in grp.c). */
#include <string.h>

#include "core/int.h"
#include "mls/mls.h"

/* ---- tree math, appendix C ---- */

uint32_t nqltlvl(uint32_t x) {
  uint32_t k = 0;
  while ((x >> k) & 1) k++;
  return k;
}

uint32_t nqltwid(uint32_t n) { return n == 0 ? 0 : 2 * (n - 1) + 1; }

uint32_t nqltroot(uint32_t n) {
  uint32_t w = nqltwid(n), k = 0;
  while ((1u << (k + 1)) <= w) k++;
  return (1u << k) - 1;
}

uint32_t nqltleft(uint32_t x) {
  const uint32_t k = nqltlvl(x);
  return k == 0 ? 0 : x ^ (1u << (k - 1));
}

uint32_t nqltright(uint32_t x) {
  const uint32_t k = nqltlvl(x);
  return k == 0 ? 0 : x ^ (3u << (k - 1));
}

uint32_t nqltpar(uint32_t x) {
  uint32_t k = nqltlvl(x), b = (x >> (k + 1)) & 1;
  return (x | (1u << k)) ^ (b << (k + 1));
}

uint32_t nqltsib(uint32_t x) {
  uint32_t p = nqltpar(x);
  return x < p ? nqltright(p) : nqltleft(p);
}

/* whether y is in the subtree under x */
static int under(uint32_t x, uint32_t y) {
  uint32_t h = (1u << nqltlvl(x)) - 1;
  return y + h >= x && y <= x + h;
}

/* ---- nodes ---- */

int nqlleafp(nqlr *r, nqlleaf *l) {
  const uint8_t *st = r->p;
  nqlr v, c;
  memset(l, 0, sizeof *l);
  v = nqlrv(r);
  l->enc = v.p;
  l->encn = v.n;
  v = nqlrv(r);
  l->spk = v.p;
  l->spkn = v.n;
  l->cred = r->p;
  l->ctype = nqlr16(r);
  if (l->ctype == 1) {
    v = nqlrv(r);
    l->ident = v.p;
    l->identn = v.n;
  } else if (l->ctype == 2) {
    c = nqlrv(r);
    while (c.err == NQOK && c.n > 0) (void)nqlrv(&c);
    if (c.err != NQOK) r->err = NQEDEC;
  } else {
    r->err = NQEDEC;
  }
  l->credn = (size_t)(r->p - l->cred);
  l->caps = r->p;
  for (int i = 0; i < 5; i++) (void)nqlrv(r);
  l->capsn = (size_t)(r->p - l->caps);
  l->src = nqlr8(r);
  if (l->src == 1) {
    l->nbf = nqlr64(r);
    l->naf = nqlr64(r);
  } else if (l->src == 3) {
    v = nqlrv(r);
    l->ph = v.p;
    l->phn = v.n;
  } else if (l->src != 2) {
    r->err = NQEDEC;
  }
  c = nqlrv(r); /* extensions */
  l->ext = c.p;
  l->extn = c.n;
  while (c.err == NQOK && c.n > 0) {
    (void)nqlr16(&c);
    (void)nqlrv(&c);
  }
  if (c.err != NQOK) r->err = NQEDEC;
  l->tbs = st;
  l->tbsn = (size_t)(r->p - st);
  v = nqlrv(r);
  l->sig = v.p;
  l->sign = v.n;
  return r->err;
}

void nqlnclr(nqlnode *n) {
  if (n->raw != NULL) nqfree(n->raw, n->rawn + 1);
  if (n->enc != NULL) nqfree(n->enc, n->encn + 1);
  if (n->ph != NULL) nqfree(n->ph, n->phn + 1);
  if (n->um != NULL) nqfree(n->um, n->umn * sizeof *n->um);
  memset(n, 0, sizeof *n);
}

/* a copy in n + 1 bytes (never a zero-byte allocation) */
static uint8_t *dup(const uint8_t *p, size_t n) {
  uint8_t *q = nqmal(n + 1);
  if (q != NULL) memset(q, 0, n + 1);
  if (q != NULL && n > 0) memcpy(q, p, n);
  return q;
}

int nqlnleaf(nqlnode *n, const uint8_t *raw, size_t rawn) {
  nqlr r;
  nqlnclr(n);
  if ((n->raw = dup(raw, rawn)) == NULL) return NQEMEM;
  n->rawn = rawn;
  r.p = n->raw;
  r.n = rawn;
  r.err = NQOK;
  if (nqlleafp(&r, &n->l) != NQOK || nqlrend(&r) != NQOK) {
    nqlnclr(n);
    return NQEDEC;
  }
  n->t = 1;
  return NQOK;
}

int nqlnpar(nqlnode *n, const uint8_t *enc, size_t encn, const uint8_t *ph,
            size_t phn) {
  nqlnclr(n);
  n->enc = dup(enc, encn);
  n->encn = encn;
  n->ph = dup(ph, phn);
  n->phn = phn;
  if (n->enc == NULL || n->ph == NULL) {
    nqlnclr(n);
    return NQEMEM;
  }
  n->t = 2;
  return NQOK;
}

int nqlnsetph(nqlnode *n, const uint8_t *ph, size_t phn) {
  uint8_t *q = dup(ph, phn);
  if (q == NULL) return NQEMEM;
  if (n->ph != NULL) nqfree(n->ph, n->phn + 1);
  n->ph = q;
  n->phn = phn;
  return NQOK;
}

void nqltfree(nqltree *t) {
  uint32_t w = nqltwid(t->nl);
  if (t->nd != NULL) {
    for (uint32_t i = 0; i < w; i++) nqlnclr(&t->nd[i]);
    nqfree(t->nd, w * sizeof *t->nd);
  }
  t->nd = NULL;
  t->nl = 0;
}

static int ncopy(nqlnode *d, const nqlnode *s) {
  int rc = NQOK;
  if (s->t == 1) rc = nqlnleaf(d, s->raw, s->rawn);
  if (s->t == 2) {
    rc = nqlnpar(d, s->enc, s->encn, s->ph, s->phn);
    if (rc == NQOK && s->umn > 0) {
      if ((d->um = nqmal(s->umn * sizeof *d->um)) == NULL) return NQEMEM;
      memcpy(d->um, s->um, s->umn * sizeof *d->um);
      d->umn = s->umn;
    }
  }
  return rc;
}

int nqltcopy(nqltree *d, const nqltree *s) {
  uint32_t w = nqltwid(s->nl);
  int rc = NQOK;
  memset(d, 0, sizeof *d);
  if (w == 0) return NQOK;
  if ((d->nd = nqmal(w * sizeof *d->nd)) == NULL) return NQEMEM;
  memset(d->nd, 0, w * sizeof *d->nd);
  d->nl = s->nl;
  for (uint32_t i = 0; i < w && rc == NQOK; i++) rc = ncopy(&d->nd[i], &s->nd[i]);
  if (rc != NQOK) nqltfree(d);
  return rc;
}

int nqltgrow(nqltree *t, uint32_t nl) {
  uint32_t n = t->nl == 0 ? 1 : t->nl, ow = nqltwid(t->nl), w;
  nqlnode *nd;
  if (nl > NQLMAXL) return NQELIM;
  while (n < nl) n *= 2;
  if (n == t->nl) return NQOK;
  w = nqltwid(n);
  if ((nd = nqmal(w * sizeof *nd)) == NULL) return NQEMEM;
  memset(nd, 0, w * sizeof *nd);
  if (ow > 0) {
    memcpy(nd, t->nd, ow * sizeof *nd);
    nqfree(t->nd, ow * sizeof *nd);
  }
  t->nd = nd;
  t->nl = n;
  return NQOK;
}

void nqlttrunc(nqltree *t) {
  while (t->nl > 1) {
    uint32_t h = t->nl / 2, w = nqltwid(t->nl), i;
    for (i = 2 * h; i < w; i++)
      if (t->nd[i].t != 0) return;
    /* the root and the right half go */
    nqlnode *nd = nqmal(nqltwid(h) * sizeof *nd);
    if (nd == NULL) return; /* the larger tree is still correct */
    for (i = nqltwid(h); i < w; i++) nqlnclr(&t->nd[i]);
    memcpy(nd, t->nd, nqltwid(h) * sizeof *nd);
    nqfree(t->nd, w * sizeof *nd);
    t->nd = nd;
    t->nl = h;
  }
}

/* ParentNode (optionally without the leaves in ex) */
static void wpar(nqlw *w, const nqlnode *n, const uint32_t *ex, size_t nex) {
  size_t m;
  nqlwv(w, n->enc, n->encn);
  nqlwv(w, n->ph, n->phn);
  m = nqlwbeg(w);
  for (size_t i = 0; i < n->umn; i++) {
    int skip = 0;
    for (size_t j = 0; j < nex; j++) skip |= n->um[i] == ex[j];
    if (!skip) nqlw32(w, n->um[i]);
  }
  nqlwend(w, m);
}

int nqltenc(const nqltree *t, nqlw *w) {
  uint32_t wd = nqltwid(t->nl), last = 0, i;
  size_t m;
  for (i = 0; i < wd; i++)
    if (t->nd[i].t != 0) last = i + 1;
  m = nqlwbeg(w);
  for (i = 0; i < last; i++) {
    const nqlnode *n = &t->nd[i];
    nqlw8(w, n->t != 0);
    if (n->t == 0) continue;
    nqlw8(w, n->t);
    if (n->t == 1)
      nqlwput(w, n->raw, n->rawn);
    else
      wpar(w, n, NULL, 0);
  }
  nqlwend(w, m);
  return w->err;
}

int nqltdec(nqltree *t, nqlr *r) {
  nqlr v = nqlrv(r), c;
  uint32_t i = 0, last = 0;
  int rc = NQOK;
  memset(t, 0, sizeof *t);
  if (v.err != NQOK) return NQEDEC;
  /* count the nodes first */
  c = v;
  while (c.err == NQOK && c.n > 0) {
    uint8_t pr = nqlr8(&c), ty;
    nqlleaf l;
    if (pr > 1) c.err = NQEDEC;
    i++;
    if (pr == 0) continue;
    last = i;
    ty = nqlr8(&c);
    if (ty == 1) {
      (void)nqlleafp(&c, &l);
    } else if (ty == 2) {
      (void)nqlrv(&c);
      (void)nqlrv(&c);
      nqlr u = nqlrv(&c);
      if (u.n % 4 != 0) c.err = NQEDEC;
    } else {
      c.err = NQEDEC;
    }
  }
  if (c.err != NQOK || i == 0 || last != i) return NQEDEC;
  if (i > nqltwid(NQLMAXL)) return NQELIM;
  if ((rc = nqltgrow(t, (i + 2) / 2)) != NQOK) return rc;
  for (i = 0; v.n > 0 && rc == NQOK; i++) {
    uint8_t pr = nqlr8(&v), ty;
    if (pr == 0) continue;
    ty = nqlr8(&v);
    if ((ty == 1) != (i % 2 == 0)) {
      rc = NQEDEC;
    } else if (ty == 1) {
      const uint8_t *s = v.p;
      nqlleaf l;
      (void)nqlleafp(&v, &l);
      rc = nqlnleaf(&t->nd[i], s, (size_t)(v.p - s));
    } else {
      nqlr e = nqlrv(&v), p = nqlrv(&v), u = nqlrv(&v);
      rc = nqlnpar(&t->nd[i], e.p, e.n, p.p, p.n);
      if (rc == NQOK && u.n > 0) {
        size_t k = u.n / 4;
        if ((t->nd[i].um = nqmal(k * 4)) == NULL) rc = NQEMEM;
        for (size_t j = 0; rc == NQOK && j < k; j++) {
          t->nd[i].um[j] = nqlr32(&u);
          /* increasing (section 7.1), and leaves under the node: a
           * resolution then never holds more than the tree's nodes */
          if ((j > 0 && t->nd[i].um[j] <= t->nd[i].um[j - 1]) ||
              t->nd[i].um[j] >= t->nl || !under(i, 2 * t->nd[i].um[j]))
            rc = NQEDEC;
        }
        t->nd[i].umn = k;
      }
    }
  }
  if (rc != NQOK) nqltfree(t);
  return rc;
}

/* ---- hashes ---- */

static int inex(uint32_t l, const uint32_t *ex, size_t nex) {
  for (size_t j = 0; j < nex; j++)
    if (ex[j] == l) return 1;
  return 0;
}

int nqlthash(const nqlcs *c, const nqltree *t, uint32_t x, const uint32_t *ex,
             size_t nex, uint8_t *out) {
  nqlw w = {0};
  const nqlnode *n = &t->nd[x];
  int rc;
  if (x % 2 == 0) {
    int on = n->t == 1 && !inex(x / 2, ex, nex);
    nqlw8(&w, 1);
    nqlw32(&w, x / 2);
    nqlw8(&w, (uint8_t)on);
    if (on) nqlwput(&w, n->raw, n->rawn);
  } else {
    uint8_t lh[NQLHMAX], rh[NQLHMAX];
    rc = nqlthash(c, t, nqltleft(x), ex, nex, lh);
    if (rc == NQOK) rc = nqlthash(c, t, nqltright(x), ex, nex, rh);
    if (rc != NQOK) return rc;
    nqlw8(&w, 2);
    nqlw8(&w, n->t == 2);
    if (n->t == 2) wpar(&w, n, ex, nex);
    nqlwv(&w, lh, c->nh);
    nqlwv(&w, rh, c->nh);
  }
  rc = w.err != NQOK ? w.err : nqlhash(c, w.p, w.n, out);
  nqlwfree(&w);
  return rc;
}

void nqltres(const nqltree *t, uint32_t x, uint32_t *res, size_t *n) {
  const nqlnode *d = &t->nd[x];
  if (d->t != 0) {
    res[(*n)++] = x;
    for (size_t i = 0; i < d->umn; i++) res[(*n)++] = 2 * d->um[i];
    return;
  }
  if (x % 2 == 0) return;
  nqltres(t, nqltleft(x), res, n);
  nqltres(t, nqltright(x), res, n);
}

int nqltph(const nqlcs *c, const nqltree *t, uint32_t p, uint32_t s,
           uint8_t *out) {
  const nqlnode *n = &t->nd[p];
  uint8_t th[NQLHMAX];
  nqlw w = {0};
  int rc = nqlthash(c, t, s, n->um, n->umn, th);
  if (rc != NQOK) return rc;
  nqlwv(&w, n->enc, n->encn);
  nqlwv(&w, n->ph, n->phn);
  nqlwv(&w, th, c->nh);
  rc = w.err != NQOK ? w.err : nqlhash(c, w.p, w.n, out);
  nqlwfree(&w);
  return rc;
}

/* the parent_hash a node carries, or NULL */
static const uint8_t *nph(const nqlnode *d, size_t *n) {
  if (d->t == 2) {
    *n = d->phn;
    return d->ph;
  }
  if (d->t == 1 && d->l.src == 3) {
    *n = d->l.phn;
    return d->l.ph;
  }
  return NULL;
}

int nqltphok(const nqlcs *c, const nqltree *t) {
  uint32_t w = nqltwid(t->nl), *res;
  size_t rn = 0;
  int rc = NQOK;
  if (w == 0) return NQOK;
  if ((res = nqmal(w * sizeof *res)) == NULL) return NQEMEM;
  for (uint32_t p = 1; p < w && rc == NQOK; p += 2) {
    const nqlnode *P = &t->nd[p];
    int cnt = 0;
    if (P->t == 0) continue;
    for (int side = 0; side < 2 && rc == NQOK; side++) {
      uint32_t C = side ? nqltright(p) : nqltleft(p);
      uint32_t S = side ? nqltleft(p) : nqltright(p);
      uint8_t ph[NQLHMAX];
      rc = nqltph(c, t, p, S, ph);
      rn = 0;
      nqltres(t, C, res, &rn);
      for (size_t i = 0; i < rn && rc == NQOK; i++) {
        size_t dn = 0, k, um = 0, ok = 1;
        const uint8_t *dp = nph(&t->nd[res[i]], &dn);
        if (dp == NULL || dn != c->nh || !nqcteq(dp, ph, dn)) continue;
        /* P's unmerged leaves under C are the rest of the resolution */
        for (k = 0; k < P->umn; k++) {
          uint32_t y = 2 * P->um[k];
          if (!under(C, y)) continue;
          um++;
          size_t j;
          for (j = 0; j < rn; j++)
            if (j != i && res[j] == y) break;
          if (j == rn) ok = 0;
        }
        if (ok && um == rn - 1) cnt++;
      }
    }
    if (rc == NQOK && cnt != 1) rc = NQEVRFY;
  }
  nqfree(res, w * sizeof *res);
  return rc;
}

void nqltfdp(const nqltree *t, uint32_t l, uint32_t *fdp, size_t *n) {
  uint32_t x = 2 * l, r = nqltroot(t->nl);
  *n = 0;
  while (x != r) {
    uint32_t p = nqltpar(x), s = nqltsib(x);
    /* the copath child's resolution is empty when no node under it is
     * non-blank */
    uint32_t h = (1u << nqltlvl(s)) - 1, y;
    int on = 0;
    for (y = s - h; y <= s + h; y++) on |= t->nd[y].t != 0;
    if (on) fdp[(*n)++] = p;
    x = p;
  }
}

int nqltum(nqltree *t, uint32_t l) {
  uint32_t x = 2 * l, r = nqltroot(t->nl);
  while (x != r) {
    nqlnode *p;
    uint32_t *um;
    size_t i;
    x = nqltpar(x);
    p = &t->nd[x];
    if (p->t == 0) continue;
    if ((um = nqmal((p->umn + 1) * sizeof *um)) == NULL) return NQEMEM;
    /* kept increasing */
    for (i = 0; i < p->umn && p->um[i] < l; i++) um[i] = p->um[i];
    um[i] = l;
    for (; i < p->umn; i++) um[i + 1] = p->um[i];
    if (p->um != NULL) nqfree(p->um, p->umn * sizeof *um);
    p->um = um;
    p->umn++;
  }
  return NQOK;
}
