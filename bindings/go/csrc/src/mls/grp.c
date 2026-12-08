/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The group messaging API of noqtis.h (nqid*, nqgr*) on RFC 9420:
 * identities, KeyPackages (section 10), group creation (11), Commits
 * with Add and Remove proposals and an UpdatePath (12.4, 7.5, 7.9),
 * Welcome (12.4.3.1), PrivateMessage framing (6.3), saved state.
 * docs/spec/msg.md says which parts of RFC 9420 are left out.
 *
 * Every message is checked whole before the group's state changes: a
 * Commit is applied to a copy, which replaces the state only when the
 * signature, the tree, the path secrets and the confirmation tag all
 * hold; a ratchet moves only after its message opened and verified. */
#include <string.h>

#include "core/int.h"
#include "mls/mls.h"

#define PAD 32           /* PrivateMessageContent padded to this */
#define WPRIV 2          /* wire format mls_private_message */
#define NAMEMAX 255
#define SKEW 3600u       /* a KeyPackage is valid from an hour before */

struct nqgr {
  const nqlcs *c;
  uint8_t gid[NAMEMAX];
  size_t gidn;
  uint64_t epoch;
  uint32_t me;
  nqltree t;
  uint8_t **nsk;        /* per node: the HPKE secret key, or NULL */
  uint32_t nskw;
  uint8_t *ssk;         /* the signature secret key */
  uint8_t cth[NQLHMAX], ith[NQLHMAX];
  size_t cthn, ithn;
  nqlep e;
  nqlst st;
  int gone;
  uint8_t thx[NQLHMAX];  /* the test hooks' tree hash (hasthx) */
  int hasthx;
  nqgr *pend;
  nqlw out[2];
};

static size_t vl(size_t n) { return n < 64 ? 1 : n < 16384 ? 2 : 4; }

/* ---- identities ---- */

typedef struct {
  const nqlcs *c;
  const uint8_t *name, *spk, *ssk;
  size_t nn;
} ident;

static int idp(const uint8_t *id, size_t n, ident *d) {
  nqlr r = {id, n, NQOK}, v;
  const uint8_t *m;
  if (id == NULL) return NQEARG;
  m = nqlrn(&r, 4);
  if (m == NULL || memcmp(m, "NQID", 4) != 0 || nqlr8(&r) != 1)
    return NQEDEC;
  d->c = nqlcs_(nqlr16(&r));
  v = nqlrv(&r);
  d->name = v.p;
  d->nn = v.n;
  nqlr s = nqlrv(&r), k = nqlrv(&r);
  if (nqlrend(&r) != NQOK || d->c == NULL || d->c->kem == 0 ||
      d->c->sig == 0 || d->nn == 0 || d->nn > NAMEMAX ||
      s.n != d->c->spk || k.n != d->c->ssk)
    return NQEDEC;
  d->spk = s.p;
  d->ssk = k.p;
  return NQOK;
}

static int usable(uint16_t cs) {
  const nqlcs *c = nqlcs_(cs);
  return c != NULL && c->kem != 0 && c->sig != 0;
}

NQAPI int nqidkg(uint16_t cs, const uint8_t *name, size_t nlen, uint8_t *id,
                 size_t cap, size_t *len) {
  const nqlcs *c = nqlcs_(cs);
  nqlw w = {0};
  uint8_t *pk, *sk;
  int rc;
  if (len == NULL || name == NULL || nlen == 0 || nlen > NAMEMAX)
    return NQEARG;
  if (!usable(cs)) return NQENOSUP;
  *len = 4 + 1 + 2 + vl(nlen) + nlen + vl(c->spk) + c->spk + vl(c->ssk) +
         c->ssk;
  if (id == NULL || cap < *len) return id == NULL ? NQEARG : NQEBUF;
  pk = nqmal(c->spk + c->ssk);
  if (pk == NULL) return NQEMEM;
  sk = pk + c->spk;
  rc = nqlskg(c, pk, sk);
  nqlwput(&w, "NQID", 4);
  nqlw8(&w, 1);
  nqlw16(&w, cs);
  nqlwv(&w, name, nlen);
  nqlwv(&w, pk, c->spk);
  nqlwv(&w, sk, c->ssk);
  if (rc == NQOK) rc = w.err;
  if (rc == NQOK && w.n != *len) rc = NQESTATE;
  if (rc == NQOK) memcpy(id, w.p, w.n);
  nqlwfree(&w);
  nqfree(pk, c->spk + c->ssk);
  return rc;
}

/* 30 digits from the name and key: SHA-512 iterated 5200 times, as
 * Signal's safety numbers are made; docs/spec/msg.md section 7 */
static int fpr(const nqlcs *c, const uint8_t *name, size_t nn,
               const uint8_t *spk, size_t spkn, char *out) {
  uint8_t h[64];
  nqlw w = {0};
  int rc;
  nqlwput(&w, "noqtis-msg-fp-1", 15);
  nqlw16(&w, c->id);
  nqlwv(&w, spk, spkn);
  nqlwv(&w, name, nn);
  rc = w.err != NQOK ? w.err : nqhash(NQS512, w.p, w.n, h, 64);
  for (int i = 0; i < 5200 && rc == NQOK; i++) {
    w.n = 0;
    nqlwput(&w, h, 64);
    nqlwput(&w, spk, spkn);
    rc = w.err != NQOK ? w.err : nqhash(NQS512, w.p, w.n, h, 64);
  }
  for (int i = 0; i < 6 && rc == NQOK; i++) {
    uint64_t v = 0;
    for (int j = 0; j < 5; j++) v = v << 8 | h[5 * i + j];
    v %= 100000;
    for (int j = 4; j >= 0; j--) {
      out[5 * i + j] = (char)('0' + v % 10);
      v /= 10;
    }
  }
  out[30] = 0;
  nqlwfree(&w);
  return rc;
}

NQAPI int nqidfp(const uint8_t *id, size_t idn, char fp[NQFPLEN]) {
  ident d;
  int rc;
  if (fp == NULL) return NQEARG;
  if ((rc = idp(id, idn, &d)) != NQOK) return rc;
  return fpr(d.c, d.name, d.nn, d.spk, d.c->spk, fp);
}

/* ---- leaf nodes ---- */

/* LeafNode (section 7.2), signed; dry: zero keys and signature, for
 * sizes */
static int mkleaf(nqlw *w, const ident *d, const uint8_t *enc, uint8_t src,
                  uint64_t nbf, uint64_t naf, const uint8_t *ph, size_t phn,
                  const uint8_t *gid, size_t gidn, uint32_t leaf, int dry) {
  const nqlcs *c = d->c;
  size_t st = w->n, m;
  int rc = NQOK;
  nqlwv(w, enc, c->npk);
  nqlwv(w, d->spk, c->spk);
  nqlw16(w, 1); /* basic credential */
  nqlwv(w, d->name, d->nn);
  m = nqlwbeg(w);
  nqlw16(w, 1); /* versions: mls10 */
  nqlwend(w, m);
  m = nqlwbeg(w);
  nqlw16(w, c->id);
  nqlwend(w, m);
  nqlwv(w, NULL, 0); /* extensions */
  nqlwv(w, NULL, 0); /* proposals */
  m = nqlwbeg(w);
  nqlw16(w, 1); /* credentials: basic */
  nqlwend(w, m);
  nqlw8(w, src);
  if (src == 1) {
    nqlw64(w, nbf);
    nqlw64(w, naf);
  } else if (src == 3) {
    nqlwv(w, ph, phn);
  }
  nqlwv(w, NULL, 0); /* extensions */
  if (w->err != NQOK) return w->err;
  {
    size_t tb = w->n;
    uint8_t *sig = nqmal(c->ssig);
    if (sig == NULL) return NQEMEM;
    memset(sig, 0, c->ssig);
    if (src != 1) {
      nqlwv(w, gid, gidn);
      nqlw32(w, leaf);
    }
    if (!dry && w->err == NQOK)
      rc = nqlswl(c, d->ssk, "LeafNodeTBS", w->p + st, w->n - st, sig);
    w->n = tb;
    nqlwv(w, sig, c->ssig);
    nqfree(sig, c->ssig);
  }
  return rc != NQOK ? rc : w->err;
}

static int has16(const uint8_t *p, size_t n, uint16_t v) {
  for (size_t i = 0; i + 1 < n; i += 2)
    if ((uint16_t)(p[i] << 8 | p[i + 1]) == v) return 1;
  return 0;
}

/* section 7.3, but for the lifetime and uniqueness, checked apart */
static int leafok(const nqlcs *c, const nqlleaf *l, const uint8_t *gid,
                  size_t gidn, uint32_t leaf) {
  nqlr r = {l->caps, l->capsn, NQOK}, ve, cs, ex, pr, cr, e;
  nqlw w = {0};
  int rc;
  ve = nqlrv(&r);
  cs = nqlrv(&r);
  ex = nqlrv(&r);
  pr = nqlrv(&r);
  cr = nqlrv(&r);
  (void)pr;
  if (r.err != NQOK || l->encn != c->npk || l->spkn != c->spk ||
      l->ctype != 1 || l->identn == 0 || l->identn > NAMEMAX ||
      !has16(ve.p, ve.n, 1) || !has16(cs.p, cs.n, c->id) ||
      !has16(cr.p, cr.n, 1))
    return NQEVRFY;
  /* every extension of the leaf listed in its capabilities */
  e.p = l->ext;
  e.n = l->extn;
  e.err = NQOK;
  while (e.n > 0 && e.err == NQOK) {
    uint16_t t = nqlr16(&e);
    (void)nqlrv(&e);
    if (!has16(ex.p, ex.n, t)) return NQEVRFY;
  }
  nqlwput(&w, l->tbs, l->tbsn);
  if (l->src != 1) {
    nqlwv(&w, gid, gidn);
    nqlw32(&w, leaf);
  }
  rc = w.err != NQOK ? w.err
                     : nqlvwl(c, l->spk, l->spkn, "LeafNodeTBS", w.p, w.n,
                              l->sig, l->sign);
  nqlwfree(&w);
  return rc;
}

/* whether the public key k (n bytes) is in a node of t other than skip */
static int inuse(const nqltree *t, const uint8_t *k, size_t n, uint32_t skip) {
  uint32_t w = nqltwid(t->nl);
  for (uint32_t x = 0; x < w; x++) {
    const nqlnode *d = &t->nd[x];
    if (x == skip || d->t == 0) continue;
    if (d->t == 1 && ((d->l.encn == n && memcmp(d->l.enc, k, n) == 0) ||
                      (d->l.spkn == n && memcmp(d->l.spk, k, n) == 0)))
      return 1;
    if (d->t == 2 && d->encn == n && memcmp(d->enc, k, n) == 0) return 1;
  }
  return 0;
}

/* ---- KeyPackages ---- */

typedef struct {
  const uint8_t *raw, *init, *leaf;
  size_t rawn, initn, leafn;
  nqlleaf l;
} kpv;

/* a KeyPackage, checked (section 10.1); mls: inside an MLSMessage */
static int kpp(const nqlcs *c, const uint8_t *p, size_t n, int mls,
               uint64_t now, int life, kpv *k) {
  nqlr r = {p, n, NQOK}, v, s;
  int rc;
  if (p == NULL) return NQEARG;
  if (mls && (nqlr16(&r) != 1 || nqlr16(&r) != 5)) return NQEDEC;
  k->raw = r.p;
  if (nqlr16(&r) != 1 || nqlr16(&r) != c->id) return NQEVRFY;
  v = nqlrv(&r);
  k->init = v.p;
  k->initn = v.n;
  k->leaf = r.p;
  if (nqlleafp(&r, &k->l) != NQOK) return NQEDEC;
  k->leafn = (size_t)(r.p - k->leaf);
  (void)nqlrv(&r); /* extensions */
  size_t tbs = (size_t)(r.p - k->raw);
  s = nqlrv(&r);
  k->rawn = (size_t)(r.p - k->raw);
  if (nqlrend(&r) != NQOK) return NQEDEC;
  if (k->initn != c->npk || k->l.src != 1 ||
      (k->l.encn == k->initn && memcmp(k->l.enc, k->init, k->initn) == 0))
    return NQEVRFY;
  if (life && (now + SKEW < k->l.nbf || now > k->l.naf)) return NQEVRFY;
  if ((rc = leafok(c, &k->l, NULL, 0, 0)) != NQOK) return rc;
  return nqlvwl(c, k->l.spk, k->l.spkn, "KeyPackageTBS", k->raw, tbs, s.p,
                s.n);
}

static int mkkp(nqlw *kp, nqlw *sec, const ident *d, uint64_t now,
                uint32_t days, int dry) {
  const nqlcs *c = d->c;
  uint8_t *b = nqmal(2 * c->npk + 2 * c->nsk), ikm[2][NQLHMAX];
  uint8_t *ipk, *epk, *isk, *esk;
  size_t st, tb;
  int rc = NQOK;
  /* no arithmetic on the pointer before it is known not to be NULL */
  if (b == NULL) return NQEMEM;
  ipk = b;
  epk = b + c->npk;
  isk = epk + c->npk;
  esk = isk + c->nsk;
  memset(b, 0, 2 * c->npk + 2 * c->nsk);
  if (!dry) {
    rc = nqrand(ikm[0], 2 * NQLHMAX);
    if (rc == NQOK) rc = nqlkdkp(c, ikm[0], c->nh, ipk, isk);
    if (rc == NQOK) rc = nqlkdkp(c, ikm[1], c->nh, epk, esk);
  }
  nqlw16(kp, 1);
  nqlw16(kp, 5);
  st = kp->n;
  nqlw16(kp, 1);
  nqlw16(kp, c->id);
  nqlwv(kp, ipk, c->npk);
  if (rc == NQOK)
    rc = mkleaf(kp, d, epk, 1, now - SKEW, now + (uint64_t)days * 86400u,
                NULL, 0, NULL, 0, 0, dry);
  nqlwv(kp, NULL, 0);
  tb = kp->n;
  {
    uint8_t *sig = nqmal(c->ssig);
    if (sig == NULL) {
      rc = NQEMEM;
    } else {
      memset(sig, 0, c->ssig);
      if (rc == NQOK && !dry && kp->err == NQOK)
        rc = nqlswl(c, d->ssk, "KeyPackageTBS", kp->p + st, tb - st, sig);
      nqlwv(kp, sig, c->ssig);
      nqfree(sig, c->ssig);
    }
  }
  nqlwput(sec, "NQKP", 4);
  nqlw8(sec, 1);
  nqlw16(sec, c->id);
  nqlwv(sec, isk, c->nsk);
  nqlwv(sec, esk, c->nsk);
  if (kp->err == NQOK) nqlwv(sec, kp->p + st, kp->n - st);
  nqwipe(ikm, sizeof ikm);
  nqfree(b, 2 * c->npk + 2 * c->nsk);
  if (rc == NQOK) rc = kp->err != NQOK ? kp->err : sec->err;
  return rc;
}

NQAPI int nqidkp(const uint8_t *id, size_t idn, uint64_t now, uint32_t days,
                 uint8_t *kp, size_t kpcap, size_t *kpn, uint8_t *sec,
                 size_t scap, size_t *secn) {
  ident d;
  nqlw a = {0}, b = {0};
  int rc;
  if (kpn == NULL || secn == NULL || days < 1 || days > 365 || now < SKEW)
    return NQEARG;
  if ((rc = idp(id, idn, &d)) != NQOK) return rc;
  rc = mkkp(&a, &b, &d, now, days, 1);
  *kpn = a.n;
  *secn = b.n;
  nqlwfree(&a);
  nqlwfree(&b);
  if (rc != NQOK) return rc;
  if (kp == NULL || sec == NULL) return NQEARG;
  if (kpcap < *kpn || scap < *secn) return NQEBUF;
  rc = mkkp(&a, &b, &d, now, days, 0);
  if (rc == NQOK && (a.n != *kpn || b.n != *secn)) rc = NQESTATE;
  if (rc == NQOK) {
    memcpy(kp, a.p, a.n);
    memcpy(sec, b.p, b.n);
  }
  nqlwfree(&a);
  nqlwfree(&b);
  return rc;
}

NQAPI int nqidkpi(const uint8_t *kp, size_t n, uint16_t *cs, uint8_t *name,
                  size_t cap, size_t *len, char *fp) {
  const nqlcs *c;
  kpv k;
  int rc;
  if (kp == NULL || cs == NULL || len == NULL || (name == NULL && cap > 0))
    return NQEARG;
  if (n < 8) return NQEDEC;
  *cs = (uint16_t)(kp[6] << 8 | kp[7]);
  c = nqlcs_(*cs);
  if (c == NULL || c->kem == 0 || c->sig == 0) return NQENOSUP;
  if ((rc = kpp(c, kp, n, 1, 0, 0, &k)) != NQOK) return rc;
  *len = k.l.identn;
  if (cap < k.l.identn) return NQEBUF;
  if (k.l.identn > 0) memcpy(name, k.l.ident, k.l.identn);
  return fp != NULL ? fpr(c, k.l.ident, k.l.identn, k.l.spk, k.l.spkn, fp)
                    : NQOK;
}

/* ---- the group state ---- */

static void nskclr(nqgr *g, uint32_t x) {
  if (x < g->nskw && g->nsk[x] != NULL) {
    nqfree(g->nsk[x], g->c->nsk);
    g->nsk[x] = NULL;
  }
}

/* the private-key array to the tree's width */
static int nskfit(nqgr *g) {
  uint32_t w = nqltwid(g->t.nl);
  uint8_t **n;
  if (w == g->nskw) return NQOK;
  if ((n = nqmal((w ? w : 1) * sizeof *n)) == NULL) return NQEMEM;
  memset(n, 0, (w ? w : 1) * sizeof *n);
  for (uint32_t x = 0; x < g->nskw; x++) {
    if (x < w)
      n[x] = g->nsk[x];
    else
      nskclr(g, x);
  }
  if (g->nsk != NULL) nqfree(g->nsk, (g->nskw ? g->nskw : 1) * sizeof *n);
  g->nsk = n;
  g->nskw = w;
  return NQOK;
}

static int nskset(nqgr *g, uint32_t x, const uint8_t *sk) {
  nskclr(g, x);
  if ((g->nsk[x] = nqmal(g->c->nsk)) == NULL) return NQEMEM;
  memcpy(g->nsk[x], sk, g->c->nsk);
  return NQOK;
}

static void gfree(nqgr *g);

/* frees and wipes what g holds, not g itself */
static void gclr(nqgr *g) {
  if (g->pend != NULL) gfree(g->pend);
  for (uint32_t x = 0; x < g->nskw; x++) nskclr(g, x);
  if (g->nsk != NULL) nqfree(g->nsk, (g->nskw ? g->nskw : 1) * sizeof *g->nsk);
  if (g->ssk != NULL) nqfree(g->ssk, g->c->ssk);
  nqltfree(&g->t);
  nqlstfree(&g->st);
  nqlwfree(&g->out[0]);
  nqlwfree(&g->out[1]);
  nqwipe(g, sizeof *g);
}

static void gfree(nqgr *g) {
  if (g == NULL) return;
  gclr(g);
  nqfree(g, sizeof *g);
}

NQAPI void nqgrfree(nqgr *g) { gfree(g); }

static nqgr *galloc(const nqlcs *c) {
  nqgr *g = nqmal(sizeof *g);
  if (g == NULL) return NULL;
  memset(g, 0, sizeof *g);
  g->c = c;
  return g;
}

/* GroupContext (section 8.1) */
static void wgc(nqlw *w, const nqgr *g, uint64_t ep, const uint8_t *th,
                const uint8_t *cth, size_t cthn) {
  nqlw16(w, 1);
  nqlw16(w, g->c->id);
  nqlwv(w, g->gid, g->gidn);
  nqlw64(w, ep);
  nqlwv(w, th, g->c->nh);
  nqlwv(w, cth, cthn);
  nqlwv(w, NULL, 0);
}

static int curgc(const nqgr *g, nqlw *w) {
  uint8_t th[NQLHMAX];
  int rc = NQOK;
  if (g->hasthx)
    memcpy(th, g->thx, g->c->nh);
  else
    rc = nqlthash(g->c, &g->t, nqltroot(g->t.nl), NULL, 0, th);
  if (rc == NQOK) wgc(w, g, g->epoch, th, g->cth, g->cthn);
  return rc != NQOK ? rc : w->err;
}

/* the interim transcript hash from the confirmed one and the tag */
static int interim(nqgr *g, const uint8_t *tag) {
  nqlw w = {0};
  int rc;
  nqlwput(&w, g->cth, g->cthn);
  nqlwv(&w, tag, g->c->nh);
  rc = w.err != NQOK ? w.err : nqlhash(g->c, w.p, w.n, g->ith);
  g->ithn = g->c->nh;
  nqlwfree(&w);
  return rc;
}

/* the epoch's secret tree, and the joiner and welcome secrets gone */
static int epstart(nqgr *g) {
  nqlstfree(&g->st);
  nqwipe(g->e.join, sizeof g->e.join);
  nqwipe(g->e.welc, sizeof g->e.welc);
  int rc = nqlstini(&g->st, g->c, g->e.enc, g->t.nl);
  nqwipe(g->e.enc, sizeof g->e.enc);
  return rc;
}

/* ---- saving, and copies ---- */

static void ser(const nqgr *g, nqlw *w) {
  const nqlcs *c = g->c;
  uint32_t wd = nqltwid(g->t.nl), n = 0;
  nqlw16(w, c->id);
  nqlwv(w, g->gid, g->gidn);
  nqlw64(w, g->epoch);
  nqlw32(w, g->me);
  nqlw32(w, g->t.nl);
  nqlwv(w, g->ssk, c->ssk);
  if (w->err == NQOK) w->err = nqltenc(&g->t, w);
  for (uint32_t x = 0; x < g->nskw; x++) n += g->nsk[x] != NULL;
  nqlw32(w, n);
  for (uint32_t x = 0; x < g->nskw; x++) {
    if (g->nsk[x] == NULL) continue;
    nqlw32(w, x);
    nqlwput(w, g->nsk[x], c->nsk);
  }
  nqlwv(w, g->cth, g->cthn);
  nqlwv(w, g->ith, g->ithn);
  nqlwput(w, g->e.init, c->nh);
  nqlwput(w, g->e.sds, c->nh);
  nqlwput(w, g->e.exp, c->nh);
  nqlwput(w, g->e.ext, c->nh);
  nqlwput(w, g->e.conf, c->nh);
  nqlwput(w, g->e.memb, c->nh);
  nqlwput(w, g->e.res, c->nh);
  nqlwput(w, g->e.auth, c->nh);
  for (uint32_t x = 0; x < wd; x++) {
    nqlw8(w, g->st.has[x]);
    if (g->st.has[x]) nqlwput(w, g->st.ns[x], c->nh);
  }
  for (uint32_t l = 0; l < g->t.nl; l++) {
    const nqlrat *r[2] = {&g->st.hs[l], &g->st.app[l]};
    for (int i = 0; i < 2; i++) {
      nqlw8(w, r[i]->on);
      nqlw32(w, r[i]->gen);
      nqlwput(w, r[i]->s, c->nh);
    }
  }
  nqlw8(w, (uint8_t)g->gone);
}

static int des(nqgr **out, nqlr *r) {
  const nqlcs *c = nqlcs_(nqlr16(r));
  nqgr *g;
  nqlr v;
  uint32_t nl, n, wd;
  const uint8_t *p;
  int rc = NQOK;
  *out = NULL;
  if (r->err != NQOK || c == NULL || c->kem == 0 || c->sig == 0)
    return NQEDEC;
  if ((g = galloc(c)) == NULL) return NQEMEM;
  v = nqlrv(r);
  if (v.n == 0 || v.n > NAMEMAX) r->err = NQEDEC;
  if (r->err == NQOK) memcpy(g->gid, v.p, v.n);
  g->gidn = v.n;
  g->epoch = nqlr64(r);
  g->me = nqlr32(r);
  nl = nqlr32(r);
  v = nqlrv(r);
  if (r->err == NQOK && v.n == c->ssk && (g->ssk = nqmal(c->ssk)) != NULL)
    memcpy(g->ssk, v.p, c->ssk);
  else
    rc = NQEDEC;
  if (rc == NQOK) rc = nqltdec(&g->t, r);
  if (rc == NQOK && (nl < g->t.nl || nl > NQLMAXL || g->me >= nl))
    rc = NQEDEC;
  if (rc == NQOK) rc = nqltgrow(&g->t, nl);
  if (rc == NQOK) rc = nskfit(g);
  wd = nqltwid(g->t.nl);
  n = nqlr32(r);
  for (uint32_t i = 0; i < n && rc == NQOK; i++) {
    uint32_t x = nqlr32(r);
    p = nqlrn(r, c->nsk);
    if (p == NULL || x >= wd) rc = NQEDEC;
    if (rc == NQOK) rc = nskset(g, x, p);
  }
  v = nqlrv(r);
  if (rc == NQOK && (r->err != NQOK || v.n > c->nh)) rc = NQEDEC;
  if (rc == NQOK) memcpy(g->cth, v.p, v.n), g->cthn = v.n;
  v = nqlrv(r);
  if (rc == NQOK && (r->err != NQOK || v.n > c->nh)) rc = NQEDEC;
  if (rc == NQOK) memcpy(g->ith, v.p, v.n), g->ithn = v.n;
  uint8_t *f[8] = {g->e.init, g->e.sds, g->e.exp, g->e.ext,
                   g->e.conf, g->e.memb, g->e.res, g->e.auth};
  for (int i = 0; i < 8 && rc == NQOK; i++) {
    p = nqlrn(r, c->nh);
    if (p == NULL) rc = NQEDEC;
    else memcpy(f[i], p, c->nh);
  }
  if (rc == NQOK) rc = nqlstini(&g->st, c, g->e.init, g->t.nl);
  for (uint32_t x = 0; x < wd && rc == NQOK; x++) {
    g->st.has[x] = nqlr8(r);
    if (g->st.has[x] > 1) rc = NQEDEC;
    if (g->st.has[x] && rc == NQOK) {
      p = nqlrn(r, c->nh);
      if (p == NULL) rc = NQEDEC;
      else memcpy(g->st.ns[x], p, c->nh);
    } else {
      nqwipe(g->st.ns[x], NQLHMAX);
    }
  }
  for (uint32_t l = 0; l < g->t.nl && rc == NQOK; l++) {
    nqlrat *q[2] = {&g->st.hs[l], &g->st.app[l]};
    for (int i = 0; i < 2 && rc == NQOK; i++) {
      q[i]->on = nqlr8(r);
      q[i]->gen = nqlr32(r);
      p = nqlrn(r, c->nh);
      if (p == NULL || q[i]->on > 1) rc = NQEDEC;
      else memcpy(q[i]->s, p, c->nh);
    }
  }
  g->gone = nqlr8(r);
  if (rc == NQOK && (r->err != NQOK || g->t.nd[2 * g->me].t != 1))
    rc = NQEDEC;
  if (rc != NQOK) {
    gfree(g);
    return rc;
  }
  *out = g;
  return NQOK;
}

static int clone(const nqgr *g, nqgr **out) {
  nqlw w = {0};
  nqlr r;
  int rc;
  ser(g, &w);
  if (w.err != NQOK) {
    rc = w.err;
  } else {
    r.p = w.p, r.n = w.n, r.err = NQOK;
    rc = des(out, &r);
    if (rc == NQOK && nqlrend(&r) != NQOK) {
      gfree(*out);
      *out = NULL;
      rc = NQEDEC;
    }
  }
  nqlwfree(&w);
  return rc;
}

static const uint8_t svhdr[5] = {'N', 'Q', 'G', 'S', 1};

NQAPI int nqgrsave(const nqgr *g, const uint8_t key[32], uint8_t *out,
                   size_t cap, size_t *len) {
  const nqlcs *a = nqlcs_(0x0022); /* AES-256-GCM */
  nqlw w = {0};
  int rc;
  if (g == NULL || key == NULL || len == NULL) return NQEARG;
  /* a removed member's state holds no secret tree: nothing to save */
  if (g->pend != NULL || g->gone) return NQESTATE;
  ser(g, &w);
  if ((rc = w.err) == NQOK) {
    *len = sizeof svhdr + NQLNN + w.n + NQLTAG;
    if (out == NULL || cap < *len) {
      rc = out == NULL ? NQEARG : NQEBUF;
    } else {
      memcpy(out, svhdr, sizeof svhdr);
      rc = nqrand(out + sizeof svhdr, NQLNN);
      if (rc == NQOK)
        rc = nqlseal(a, key, out + sizeof svhdr, svhdr, sizeof svhdr, w.p,
                     w.n, out + sizeof svhdr + NQLNN);
    }
  }
  nqlwfree(&w);
  return rc;
}

NQAPI int nqgrload(nqgr **g, const uint8_t key[32], const uint8_t *in,
                   size_t n) {
  const nqlcs *a = nqlcs_(0x0022);
  size_t h = sizeof svhdr + NQLNN;
  nqlw w = {0};
  nqlr r;
  int rc;
  if (g == NULL || key == NULL || in == NULL) return NQEARG;
  *g = NULL;
  if (n < h + NQLTAG || memcmp(in, svhdr, sizeof svhdr) != 0) return NQEDEC;
  nqlwput(&w, in + h, n - h);
  if ((rc = w.err) == NQOK)
    rc = nqlopen(a, key, in + sizeof svhdr, svhdr, sizeof svhdr, in + h,
                 n - h, w.p);
  if (rc == NQOK) {
    r.p = w.p, r.n = n - h - NQLTAG, r.err = NQOK;
    rc = des(g, &r);
    if (rc == NQOK && nqlrend(&r) != NQOK) {
      gfree(*g);
      *g = NULL;
      rc = NQEDEC;
    }
  }
  nqlwfree(&w);
  return rc;
}

/* ---- creating a group (section 11) ---- */

NQAPI int nqgrnew(nqgr **out, const uint8_t *id, size_t idn,
                  const uint8_t *gid, size_t gidn) {
  ident d;
  nqgr *g;
  nqlw w = {0};
  uint8_t ikm[NQLHMAX], ep[NQLHMAX], tag[NQLHMAX], *pk = NULL, *sk = NULL;
  int rc;
  if (out == NULL || gid == NULL || gidn == 0 || gidn > NAMEMAX)
    return NQEARG;
  *out = NULL;
  if ((rc = idp(id, idn, &d)) != NQOK) return rc;
  if ((g = galloc(d.c)) == NULL) return NQEMEM;
  memcpy(g->gid, gid, gidn);
  g->gidn = gidn;
  pk = nqmal(d.c->npk + d.c->nsk);
  g->ssk = nqmal(d.c->ssk);
  rc = pk == NULL || g->ssk == NULL ? NQEMEM : NQOK;
  if (rc == NQOK) {
    sk = pk + d.c->npk;
    memcpy(g->ssk, d.ssk, d.c->ssk);
    rc = nqrand(ikm, sizeof ikm);
  }
  if (rc == NQOK) rc = nqlkdkp(d.c, ikm, d.c->nh, pk, sk);
  if (rc == NQOK) rc = nqltgrow(&g->t, 1);
  if (rc == NQOK) rc = nskfit(g);
  if (rc == NQOK)
    rc = mkleaf(&w, &d, pk, 1, 0, UINT64_MAX, NULL, 0, NULL, 0, 0, 0);
  if (rc == NQOK) rc = nqlnleaf(&g->t.nd[0], w.p, w.n);
  if (rc == NQOK) rc = nskset(g, 0, sk);
  /* epoch 0: a random epoch secret, the empty confirmed transcript */
  if (rc == NQOK) rc = nqrand(ep, sizeof ep);
  if (rc == NQOK) rc = nqlkse(d.c, ep, &g->e);
  if (rc == NQOK) rc = nqlmac(d.c, g->e.conf, d.c->nh, NULL, 0, tag);
  if (rc == NQOK) rc = interim(g, tag);
  if (rc == NQOK) rc = epstart(g);
  nqwipe(ikm, sizeof ikm);
  nqwipe(ep, sizeof ep);
  if (pk != NULL) nqfree(pk, d.c->npk + d.c->nsk);
  nqlwfree(&w);
  if (rc != NQOK) {
    gfree(g);
    return rc;
  }
  *out = g;
  return NQOK;
}

/* ---- tree changes ---- */

static void blank(nqgr *g, uint32_t x) {
  nqlnclr(&g->t.nd[x]);
  nskclr(g, x);
}

static void blankpath(nqgr *g, uint32_t l) {
  uint32_t x = 2 * l, r = nqltroot(g->t.nl);
  while (x != r) {
    x = nqltpar(x);
    blank(g, x);
  }
}

static int rmleaf(nqgr *g, uint32_t l) {
  blank(g, 2 * l);
  blankpath(g, l);
  nqlttrunc(&g->t);
  return nskfit(g);
}

/* the leftmost blank leaf, or a new one */
static int addleaf(nqgr *g, const uint8_t *raw, size_t n, uint32_t *l) {
  uint32_t i;
  int rc;
  for (i = 0; i < g->t.nl; i++)
    if (g->t.nd[2 * i].t == 0) break;
  if (i == g->t.nl && (rc = nqltgrow(&g->t, i + 1)) != NQOK) return rc;
  if ((rc = nskfit(g)) != NQOK) return rc;
  if ((rc = nqlnleaf(&g->t.nd[2 * i], raw, n)) != NQOK) return rc;
  *l = i;
  return nqltum(&g->t, i);
}

static uint32_t members(const nqltree *t) {
  uint32_t n = 0;
  for (uint32_t i = 0; i < t->nl; i++) n += t->nd[2 * i].t == 1;
  return n;
}

/* the child of p that is not above leaf l */
static uint32_t copath(uint32_t p, uint32_t l) {
  return 2 * l < p ? nqltright(p) : nqltleft(p);
}

/* parent hashes down the filtered direct path fdp (n nodes) of leaf l;
 * the leaf's into lph */
static int setph(const nqlcs *c, nqltree *t, const uint32_t *fdp, size_t n,
                 uint32_t l, uint8_t *lph, size_t *lphn) {
  uint8_t ph[NQLHMAX];
  int rc;
  *lphn = 0;
  if (n == 0) return NQOK;
  if ((rc = nqlnsetph(&t->nd[fdp[n - 1]], NULL, 0)) != NQOK) return rc;
  for (size_t i = n; i-- > 0;) {
    rc = nqltph(c, t, fdp[i], copath(fdp[i], l), ph);
    if (rc != NQOK) return rc;
    if (i > 0) {
      rc = nqlnsetph(&t->nd[fdp[i - 1]], ph, c->nh);
      if (rc != NQOK) return rc;
    } else {
      memcpy(lph, ph, c->nh);
      *lphn = c->nh;
    }
  }
  return NQOK;
}

/* a parent node with key pk; its parent hash comes later (setph) */
static int setpar(const nqlcs *c, nqltree *t, uint32_t x, const uint8_t *pk) {
  return nqlnpar(&t->nd[x], pk, c->npk, NULL, 0);
}

/* ---- framing (section 6) ---- */

/* FramedContent of a member sender */
static void wfc(nqlw *w, const nqgr *g, uint32_t s, uint8_t ct,
                const uint8_t *ad, size_t adn, const uint8_t *content,
                size_t cn) {
  nqlwv(w, g->gid, g->gidn);
  nqlw64(w, g->epoch);
  nqlw8(w, 1);
  nqlw32(w, s);
  nqlwv(w, ad, adn);
  nqlw8(w, ct);
  nqlwput(w, content, cn);
}

/* FramedContentTBS: version, wire format, content, the GroupContext */
static int tbs(const nqgr *g, uint32_t s, uint8_t ct, const uint8_t *ad,
               size_t adn, const uint8_t *content, size_t cn, nqlw *w) {
  nqlw16(w, 1);
  nqlw16(w, WPRIV);
  wfc(w, g, s, ct, ad, adn, content, cn);
  return curgc(g, w);
}

/* the PrivateMessageContent's padded size */
static size_t ptlen(size_t body) { return (body + PAD - 1) / PAD * PAD; }

/* a PrivateMessage of content (signature sig, tag for a Commit) */
static int pmenc(nqgr *g, uint8_t ct, const uint8_t *content, size_t cn,
                 const uint8_t *sig, const uint8_t *tag, nqlw *out) {
  const nqlcs *c = g->c;
  uint8_t key[NQLKMAX], nonce[NQLNN], rg[4], sk[NQLKMAX], sn[NQLNN];
  nqlw pt = {0}, aad = {0};
  uint32_t gen = 0;
  int app = ct == 1, rc;
  size_t body, m;
  nqlwput(&pt, content, cn);
  nqlwv(&pt, sig, c->ssig);
  if (tag != NULL) nqlwv(&pt, tag, c->nh);
  body = pt.n;
  while (pt.n < ptlen(body) && pt.err == NQOK) nqlw8(&pt, 0);
  for (int i = 0; i < NQLTAG; i++) nqlw8(&pt, 0); /* room for the tag */
  rc = pt.err;
  if (rc == NQOK) rc = nqlstnext(&g->st, c, g->me, app, &gen);
  if (rc == NQOK) rc = nqlstkey(&g->st, c, g->me, app, gen, key, nonce);
  if (rc == NQOK) rc = nqrand(rg, 4);
  for (int i = 0; i < 4 && rc == NQOK; i++) nonce[i] ^= rg[i];
  nqlwv(&aad, g->gid, g->gidn);
  nqlw64(&aad, g->epoch);
  nqlw8(&aad, ct);
  nqlwv(&aad, NULL, 0);
  if (rc == NQOK) rc = aad.err;
  nqlw16(out, 1);
  nqlw16(out, WPRIV);
  nqlwput(out, aad.p, aad.n);
  /* the content's ciphertext goes last; its sample keys the sender
   * data, so it is made first, in place at the end of out */
  size_t pn = ptlen(body), cl = pn + NQLTAG, esd = out->n;
  {
    uint8_t z[1 + 12 + NQLTAG] = {0};
    z[0] = 12 + NQLTAG;
    nqlwput(out, z, sizeof z);
  }
  m = out->n;
  for (size_t i = 0; i < vl(cl); i++) nqlw8(out, 0);
  size_t at = out->n;
  nqlwput(out, pt.p, cl);
  if (rc == NQOK) rc = out->err;
  if (rc == NQOK) {
    uint8_t *q = out->p + m;
    /* the size prefix of ciphertext<V> */
    if (vl(cl) == 1) q[0] = (uint8_t)cl;
    else if (vl(cl) == 2) q[0] = (uint8_t)(0x40 | cl >> 8), q[1] = (uint8_t)cl;
    else q[0] = (uint8_t)(0x80 | cl >> 24), q[1] = (uint8_t)(cl >> 16),
         q[2] = (uint8_t)(cl >> 8), q[3] = (uint8_t)cl;
    rc = nqlseal(c, key, nonce, aad.p, aad.n, out->p + at, pn, out->p + at);
  }
  if (rc == NQOK) {
    size_t smp = cl < c->nh ? cl : c->nh;
    uint8_t s[12];
    rc = nqlxwl(c, g->e.sds, c->nh, "key", out->p + at, smp, sk, c->nk);
    if (rc == NQOK)
      rc = nqlxwl(c, g->e.sds, c->nh, "nonce", out->p + at, smp, sn, NQLNN);
    s[0] = (uint8_t)(g->me >> 24), s[1] = (uint8_t)(g->me >> 16);
    s[2] = (uint8_t)(g->me >> 8), s[3] = (uint8_t)g->me;
    s[4] = (uint8_t)(gen >> 24), s[5] = (uint8_t)(gen >> 16);
    s[6] = (uint8_t)(gen >> 8), s[7] = (uint8_t)gen;
    memcpy(s + 8, rg, 4);
    aad.n = 0;
    nqlwv(&aad, g->gid, g->gidn);
    nqlw64(&aad, g->epoch);
    nqlw8(&aad, ct);
    if (rc == NQOK) rc = aad.err;
    if (rc == NQOK)
      rc = nqlseal(c, sk, sn, aad.p, aad.n, s, 12, out->p + esd + 1);
  }
  if (rc == NQOK) rc = nqlstadv(&g->st, c, g->me, app, gen);
  nqwipe(key, sizeof key);
  nqwipe(sk, sizeof sk);
  nqlwfree(&pt);
  nqlwfree(&aad);
  return rc;
}

/* a parsed PrivateMessage, opened */
typedef struct {
  uint8_t ct;
  uint32_t s, gen;
  nqlw pt;               /* the PrivateMessageContent */
  const uint8_t *cont;   /* the content within it */
  size_t contn;
  const uint8_t *sig, *tag;
  size_t sign, tagn;
  const uint8_t *ad;     /* authenticated_data, in the caller's input */
  size_t adn;
} pmv;

/* reads a Commit's end: proposals<V>, optional<UpdatePath> */
static void skipcmt(nqlr *r) {
  nqlleaf l;
  (void)nqlrv(r);
  uint8_t on = nqlr8(r);
  if (on == 1) {
    (void)nqlleafp(r, &l);
    (void)nqlrv(r);
  } else if (on != 0) {
    r->err = NQEDEC;
  }
}

static int pmparse(const nqlcs *c, pmv *m);

static int pmdec(nqgr *g, const uint8_t *in, size_t n, pmv *m) {
  const nqlcs *c = g->c;
  nqlr r = {in, n, NQOK}, gid, ad, esd, ct;
  uint8_t sk[NQLKMAX], sn[NQLNN], s[12], key[NQLKMAX], nonce[NQLNN];
  nqlw aad = {0};
  uint64_t ep;
  int rc;
  memset(m, 0, sizeof *m);
  if (in == NULL) return NQEARG;
  if (nqlr16(&r) != 1) return NQEDEC;
  if (nqlr16(&r) != WPRIV) return r.err != NQOK ? NQEDEC : NQENOSUP;
  gid = nqlrv(&r);
  ep = nqlr64(&r);
  m->ct = nqlr8(&r);
  ad = nqlrv(&r);
  esd = nqlrv(&r);
  ct = nqlrv(&r);
  if (nqlrend(&r) != NQOK || m->ct < 1 || m->ct > 3) return NQEDEC;
  m->ad = ad.p;
  m->adn = ad.n;
  if (gid.n != g->gidn || memcmp(gid.p, g->gid, gid.n) != 0 ||
      ep != g->epoch)
    return NQESTATE;
  if (esd.n != 12 + NQLTAG || ct.n < NQLTAG) return NQEVRFY;
  {
    size_t smp = ct.n < c->nh ? ct.n : c->nh;
    rc = nqlxwl(c, g->e.sds, c->nh, "key", ct.p, smp, sk, c->nk);
    if (rc == NQOK) rc = nqlxwl(c, g->e.sds, c->nh, "nonce", ct.p, smp, sn,
                                NQLNN);
  }
  nqlwv(&aad, gid.p, gid.n);
  nqlw64(&aad, ep);
  nqlw8(&aad, m->ct);
  if (rc == NQOK) rc = aad.err;
  if (rc == NQOK) rc = nqlopen(c, sk, sn, aad.p, aad.n, esd.p, esd.n, s);
  nqwipe(sk, sizeof sk);
  if (rc != NQOK) goto end;
  m->s = (uint32_t)s[0] << 24 | (uint32_t)s[1] << 16 | (uint32_t)s[2] << 8 | s[3];
  m->gen = (uint32_t)s[4] << 24 | (uint32_t)s[5] << 16 | (uint32_t)s[6] << 8 | s[7];
  if (m->s == g->me) goto end; /* our own: the caller says so */
  if (m->s >= g->t.nl || g->t.nd[2 * m->s].t != 1) {
    rc = NQEVRFY;
    goto end;
  }
  rc = nqlstkey(&g->st, c, m->s, m->ct == 1, m->gen, key, nonce);
  if (rc == NQELIM || rc == NQEVRFY) rc = NQEVRFY;
  for (int i = 0; i < 4 && rc == NQOK; i++) nonce[i] ^= s[8 + i];
  aad.n = 0;
  nqlwv(&aad, gid.p, gid.n);
  nqlw64(&aad, ep);
  nqlw8(&aad, m->ct);
  nqlwv(&aad, ad.p, ad.n);
  if (rc == NQOK) rc = aad.err;
  nqlwput(&m->pt, ct.p, ct.n);
  if (rc == NQOK) rc = m->pt.err;
  if (rc == NQOK)
    rc = nqlopen(c, key, nonce, aad.p, aad.n, ct.p, ct.n, m->pt.p);
  nqwipe(key, sizeof key);
  if (rc != NQOK) goto end;
  m->pt.n = ct.n - NQLTAG;
  rc = pmparse(c, m);
end:
  if (rc != NQOK) nqlwfree(&m->pt);
  nqlwfree(&aad);
  return rc;
}

/* the PrivateMessageContent in m->pt: the content, the auth data, then
 * zeros */
static int pmparse(const nqlcs *c, pmv *m) {
  nqlr p;
  int rc = NQOK;
  p.p = m->pt.p, p.n = m->pt.n, p.err = NQOK;
  m->cont = p.p;
  if (m->ct == 1) {
    (void)nqlrv(&p);
  } else if (m->ct == 3) {
    skipcmt(&p);
  } else {
    /* a Proposal on its own: read (Remove, Add) for its signature, then
     * refused by nqgrdec */
    uint16_t t = nqlr16(&p);
    nqlleaf l;
    if (t == 3) {
      (void)nqlr32(&p);
    } else if (t == 1) {
      (void)nqlr16(&p), (void)nqlr16(&p), (void)nqlrv(&p);
      (void)nqlleafp(&p, &l);
      (void)nqlrv(&p), (void)nqlrv(&p);
    } else {
      rc = NQENOSUP;
    }
  }
  m->contn = (size_t)(p.p - m->cont);
  {
    nqlr v = nqlrv(&p);
    m->sig = v.p, m->sign = v.n;
  }
  if (m->ct == 3) {
    nqlr v = nqlrv(&p);
    m->tag = v.p, m->tagn = v.n;
    if (v.n != c->nh) p.err = NQEDEC;
  }
  if (p.err != NQOK && rc == NQOK) rc = NQEVRFY;
  for (size_t i = 0; i < p.n && rc == NQOK; i++)
    if (p.p[i] != 0) rc = NQEVRFY;
  return rc;
}

static int vsig(const nqgr *g, const pmv *m) {
  const nqlnode *d = &g->t.nd[2 * m->s];
  nqlw w = {0};
  int rc = tbs(g, m->s, m->ct, m->ad, m->adn, m->cont, m->contn, &w);
  if (rc == NQOK)
    rc = nqlvwl(g->c, d->l.spk, d->l.spkn, "FramedContentTBS", w.p, w.n,
                m->sig, m->sign);
  nqlwfree(&w);
  return rc;
}

NQAPI int nqgrenc(nqgr *g, const uint8_t *msg, size_t n, uint8_t *out,
                  size_t cap, size_t *len) {
  const nqlcs *c;
  nqlw cont = {0}, t = {0}, o = {0};
  uint8_t *sig = NULL;
  size_t body, cl;
  int rc;
  if (g == NULL || len == NULL || (msg == NULL && n > 0)) return NQEARG;
  if (g->gone || g->pend != NULL) return NQESTATE;
  c = g->c;
  if (n > (1u << 24)) return NQELIM;
  body = vl(n) + n + vl(c->ssig) + c->ssig;
  cl = ptlen(body) + NQLTAG;
  *len = 4 + vl(g->gidn) + g->gidn + 8 + 1 + 1 + 1 + 12 + NQLTAG + vl(cl) + cl;
  if (out == NULL) return NQEARG;
  if (cap < *len) return NQEBUF;
  nqlwv(&cont, msg, n);
  rc = cont.err;
  if (rc == NQOK) rc = tbs(g, g->me, 1, NULL, 0, cont.p, cont.n, &t);
  if (rc == NQOK && (sig = nqmal(c->ssig)) == NULL) rc = NQEMEM;
  if (rc == NQOK) rc = nqlswl(c, g->ssk, "FramedContentTBS", t.p, t.n, sig);
  if (rc == NQOK) rc = pmenc(g, 1, cont.p, cont.n, sig, NULL, &o);
  if (rc == NQOK && o.n != *len) rc = NQESTATE;
  if (rc == NQOK) memcpy(out, o.p, o.n);
  if (sig != NULL) nqfree(sig, c->ssig);
  nqlwfree(&cont);
  nqlwfree(&t);
  nqlwfree(&o);
  return rc;
}

/* ---- Commit ---- */

/* applies the proposals of a Commit (removes, then adds) to g; adds'
 * leaf indices to al, KeyPackage views to kv */
typedef struct {
  uint32_t rm[256];
  size_t nrm;
  kpv kv[256];
  uint32_t al[256];
  size_t nadd;
} props;

static int apply(nqgr *g, props *p, uint32_t sender) {
  for (size_t i = 0; i < p->nrm; i++) {
    uint32_t l = p->rm[i];
    if (l >= g->t.nl || g->t.nd[2 * l].t != 1 || l == sender) return NQEVRFY;
    for (size_t j = 0; j < i; j++)
      if (p->rm[j] == l) return NQEVRFY;
  }
  for (size_t i = 0; i < p->nrm; i++) {
    int rc = rmleaf(g, p->rm[i]);
    if (rc != NQOK) return rc;
  }
  for (size_t i = 0; i < p->nadd; i++) {
    const kpv *k = &p->kv[i];
    int rc;
    if (inuse(&g->t, k->l.enc, k->l.encn, UINT32_MAX) ||
        inuse(&g->t, k->l.spk, k->l.spkn, UINT32_MAX))
      return NQEVRFY;
    if ((rc = addleaf(g, k->leaf, k->leafn, &p->al[i])) != NQOK) return rc;
  }
  return NQOK;
}

/* whether node x is in the added leaves */
static int added(const props *p, uint32_t x) {
  for (size_t i = 0; i < p->nadd; i++)
    if (2 * p->al[i] == x) return 1;
  return 0;
}

/* the resolution of x without the added leaves */
static void resx(const nqltree *t, uint32_t x, const props *p, uint32_t *res,
                 size_t *n) {
  size_t k = 0;
  *n = 0;
  nqltres(t, x, res, n);
  for (size_t i = 0; i < *n; i++)
    if (!added(p, res[i])) res[k++] = res[i];
  *n = k;
}

static void wgi(nqlw *w, const nqgr *n, const uint8_t *gc, size_t gcn,
                const uint8_t *tag) {
  size_t m;
  nqlwput(w, gc, gcn);
  m = nqlwbeg(w);
  nqlw16(w, 2); /* ratchet_tree */
  size_t m2 = nqlwbeg(w);
  if (w->err == NQOK) w->err = nqltenc(&n->t, w);
  nqlwend(w, m2);
  nqlwend(w, m);
  nqlwv(w, tag, n->c->nh);
  nqlw32(w, n->me);
}

NQAPI int nqgrcmt(nqgr *g, const uint8_t *const *kp, const size_t *kpn,
                  size_t nadd, const uint32_t *rm, size_t nrm, uint64_t now) {
  const nqlcs *c;
  nqgr *n = NULL;
  props *p = NULL;
  uint8_t ps[33][NQLHMAX], ikm[NQLHMAX], th[NQLHMAX], tag[NQLHMAX],
      lph[NQLHMAX], *pk = NULL, *sk = NULL, *sig = NULL;
  uint32_t fdp[32];
  size_t nf = 0, lphn = 0;
  nqlw cm = {0}, w = {0}, gc = {0}, pgc = {0};
  int rc = NQOK;
  if (g == NULL || (nadd > 0 && (kp == NULL || kpn == NULL)) ||
      (nrm > 0 && rm == NULL))
    return NQEARG;
  if (g->gone || g->pend != NULL) return NQESTATE;
  if (nadd > 256 || nrm > 256) return NQELIM;
  c = g->c;
  if ((p = nqmal(sizeof *p)) == NULL) return NQEMEM;
  memset(p, 0, sizeof *p);
  p->nrm = nrm;
  if (nrm > 0) memcpy(p->rm, rm, nrm * sizeof *rm);
  p->nadd = nadd;
  for (size_t i = 0; i < nadd && rc == NQOK; i++)
    rc = kpp(c, kp[i], kpn[i], 1, now, 1, &p->kv[i]);
  if (rc == NQOK) rc = clone(g, &n);
  if (rc == NQOK) rc = apply(n, p, g->me);
  /* the UpdatePath (section 7.5) */
  if (rc == NQOK) {
    blankpath(n, n->me);
    nqltfdp(&n->t, n->me, fdp, &nf);
    pk = nqmal(c->npk + c->nsk);
    sig = nqmal(c->ssig);
    if (pk == NULL || sig == NULL) rc = NQEMEM;
    else sk = pk + c->npk;
  }
  if (rc == NQOK) rc = nqrand(ps[0], c->nh);
  for (size_t i = 0; i < nf && rc == NQOK; i++) {
    rc = nqlds(c, ps[i], "node", ikm);
    if (rc == NQOK) rc = nqlkdkp(c, ikm, c->nh, pk, sk);
    if (rc == NQOK) rc = setpar(c, &n->t, fdp[i], pk);
    if (rc == NQOK) rc = nskset(n, fdp[i], sk);
    if (rc == NQOK) rc = nqlds(c, ps[i], "path", ps[i + 1]);
  }
  if (rc == NQOK) rc = setph(c, &n->t, fdp, nf, n->me, lph, &lphn);
  /* the new leaf */
  if (rc == NQOK) rc = nqrand(ikm, c->nh);
  if (rc == NQOK) rc = nqlkdkp(c, ikm, c->nh, pk, sk);
  if (rc == NQOK) {
    const nqlleaf *ol = &g->t.nd[2 * g->me].l;
    ident d = {c, ol->ident, ol->spk, g->ssk, ol->identn};
    rc = mkleaf(&w, &d, pk, 3, 0, 0, lph, lphn, g->gid, g->gidn, g->me, 0);
  }
  if (rc == NQOK) rc = nqlnleaf(&n->t.nd[2 * n->me], w.p, w.n);
  if (rc == NQOK) rc = nskset(n, 2 * n->me, sk);
  if (rc == NQOK)
    rc = nqlthash(c, &n->t, nqltroot(n->t.nl), NULL, 0, th);
  /* the provisional GroupContext: new epoch and tree, old transcript */
  if (rc == NQOK) {
    wgc(&pgc, g, g->epoch + 1, th, g->cth, g->cthn);
    rc = pgc.err;
  }
  /* Commit: proposals, then the path */
  if (rc == NQOK) {
    size_t m = nqlwbeg(&cm);
    for (size_t i = 0; i < nrm; i++) {
      nqlw8(&cm, 1);
      nqlw16(&cm, 3);
      nqlw32(&cm, rm[i]);
    }
    for (size_t i = 0; i < nadd; i++) {
      nqlw8(&cm, 1);
      nqlw16(&cm, 1);
      nqlwput(&cm, p->kv[i].raw, p->kv[i].rawn);
    }
    nqlwend(&cm, m);
    nqlw8(&cm, 1);
    nqlwput(&cm, w.p, w.n);
    m = nqlwbeg(&cm);
    for (size_t i = 0; i < nf && rc == NQOK; i++) {
      uint32_t res[1u << 11];
      size_t rn = 0;
      nqlwv(&cm, n->t.nd[fdp[i]].enc, c->npk);
      size_t m2 = nqlwbeg(&cm);
      if (nqltwid(n->t.nl) > (1u << 11)) rc = NQELIM;
      if (rc == NQOK) resx(&n->t, copath(fdp[i], n->me), p, res, &rn);
      for (size_t k = 0; k < rn && rc == NQOK; k++) {
        const nqlnode *d = &n->t.nd[res[k]];
        const uint8_t *e = d->t == 1 ? d->l.enc : d->enc;
        rc = nqlewl(c, &cm, e, c->npk, "UpdatePathNode", pgc.p, pgc.n,
                    ps[i], c->nh);
      }
      nqlwend(&cm, m2);
    }
    nqlwend(&cm, m);
    if (rc == NQOK) rc = cm.err;
  }
  /* sign with the old context; the new epoch from the transcript */
  if (rc == NQOK) {
    w.n = 0;
    rc = tbs(g, g->me, 3, NULL, 0, cm.p, cm.n, &w);
  }
  if (rc == NQOK) rc = nqlswl(c, g->ssk, "FramedContentTBS", w.p, w.n, sig);
  if (rc == NQOK) {
    w.n = 0;
    nqlwput(&w, g->ith, g->ithn);
    nqlw16(&w, WPRIV);
    wfc(&w, g, g->me, 3, NULL, 0, cm.p, cm.n);
    nqlwv(&w, sig, c->ssig);
    rc = w.err != NQOK ? w.err : nqlhash(c, w.p, w.n, n->cth);
    n->cthn = c->nh;
  }
  if (rc == NQOK) {
    n->epoch = g->epoch + 1;
    wgc(&gc, n, n->epoch, th, n->cth, n->cthn);
    rc = gc.err;
  }
  if (rc == NQOK) rc = nqlks(c, g->e.init, ps[nf], NULL, gc.p, gc.n, &n->e);
  if (rc == NQOK) rc = nqlmac(c, n->e.conf, c->nh, n->cth, c->nh, tag);
  if (rc == NQOK) rc = interim(n, tag);
  if (rc == NQOK) rc = pmenc(g, 3, cm.p, cm.n, sig, tag, &g->out[0]);
  /* Welcome (section 12.4.3.1) */
  if (rc == NQOK && nadd > 0) {
    nqlw gi = {0}, egi = {0};
    uint8_t wk[NQLKMAX], wn[NQLNN];
    wgi(&gi, n, gc.p, gc.n, tag);
    rc = gi.err;
    if (rc == NQOK) rc = nqlswl(c, n->ssk, "GroupInfoTBS", gi.p, gi.n, sig);
    nqlwv(&gi, sig, c->ssig);
    if (rc == NQOK) rc = nqlxwl(c, n->e.welc, c->nh, "key", NULL, 0, wk, c->nk);
    if (rc == NQOK) rc = nqlxwl(c, n->e.welc, c->nh, "nonce", NULL, 0, wn, NQLNN);
    nqlwput(&egi, gi.p, gi.n);
    for (int i = 0; i < NQLTAG; i++) nqlw8(&egi, 0);
    if (rc == NQOK) rc = egi.err;
    if (rc == NQOK) rc = nqlseal(c, wk, wn, NULL, 0, gi.p, gi.n, egi.p);
    nqlw *o = &g->out[1];
    nqlw16(o, 1);
    nqlw16(o, 3);
    nqlw16(o, c->id);
    size_t m = nqlwbeg(o);
    for (size_t i = 0; i < nadd && rc == NQOK; i++) {
      const kpv *k = &p->kv[i];
      uint8_t ref[NQLHMAX];
      nqlw gs = {0};
      rc = nqlref(c, "MLS 1.0 KeyPackage Reference", k->raw, k->rawn, ref);
      nqlwv(o, ref, c->nh);
      nqlwv(&gs, n->e.join, c->nh);
      /* the path secret of the lowest common ancestor */
      size_t j;
      for (j = 0; j < nf; j++) {
        uint32_t h = (1u << nqltlvl(fdp[j])) - 1;
        if (2 * p->al[i] + h >= fdp[j] && 2 * p->al[i] <= fdp[j] + h) break;
      }
      if (j < nf) {
        nqlw8(&gs, 1);
        nqlwv(&gs, ps[j], c->nh);
      } else {
        nqlw8(&gs, 0);
      }
      nqlwv(&gs, NULL, 0);
      if (rc == NQOK) rc = gs.err;
      if (rc == NQOK)
        rc = nqlewl(c, o, k->init, k->initn, "Welcome", egi.p, egi.n, gs.p,
                    gs.n);
      nqlwfree(&gs);
    }
    nqlwend(o, m);
    nqlwv(o, egi.p, egi.n);
    if (rc == NQOK) rc = o->err;
    nqwipe(wk, sizeof wk);
    nqlwfree(&gi);
    nqlwfree(&egi);
  }
  if (rc == NQOK) rc = epstart(n);
  if (rc == NQOK) {
    g->pend = n;
    n = NULL;
  } else {
    nqlwfree(&g->out[0]);
    nqlwfree(&g->out[1]);
  }
  gfree(n);
  nqwipe(ps, sizeof ps);
  nqwipe(ikm, sizeof ikm);
  if (pk != NULL) nqfree(pk, c->npk + c->nsk);
  if (sig != NULL) nqfree(sig, c->ssig);
  if (p != NULL) nqfree(p, sizeof *p);
  nqlwfree(&cm);
  nqlwfree(&w);
  nqlwfree(&gc);
  nqlwfree(&pgc);
  return rc;
}

NQAPI int nqgrout(const nqgr *g, int which, uint8_t *out, size_t cap,
                  size_t *len) {
  const nqlw *w;
  if (g == NULL || len == NULL || (which != NQGRCOMMIT && which != NQGRWELCOME))
    return NQEARG;
  if (g->pend == NULL) return NQESTATE;
  w = &g->out[which - 1];
  *len = w->n;
  if (w->n == 0) return NQOK;
  if (out == NULL) return NQEARG;
  if (cap < w->n) return NQEBUF;
  memcpy(out, w->p, w->n);
  return NQOK;
}

/* g takes n's state; n is freed */
static void take(nqgr *g, nqgr *n) {
  nqgr t = *g;
  t.pend = NULL;
  *g = *n;
  g->pend = NULL;
  memset(g->out, 0, sizeof g->out);
  /* what g held, wiped and freed; no allocation, so nothing is left
   * unwiped when memory runs out */
  gclr(&t);
  nqfree(n, sizeof *n);
}

NQAPI int nqgrmerge(nqgr *g) {
  if (g == NULL) return NQEARG;
  if (g->pend == NULL) return NQESTATE;
  take(g, g->pend);
  return NQOK;
}

NQAPI int nqgrdrop(nqgr *g) {
  if (g == NULL) return NQEARG;
  if (g->pend == NULL) return NQESTATE;
  gfree(g->pend);
  g->pend = NULL;
  nqlwfree(&g->out[0]);
  nqlwfree(&g->out[1]);
  return NQOK;
}

/* Merges the UpdatePath of sender s (its leaf lraw, parsed nl, and
 * nodes) into n's tree, whose proposals p are applied, and decrypts it
 * with n's private keys: the commit secret to cs, the path secret
 * decrypted to dps (when not NULL). The provisional GroupContext has
 * epoch ep and confirmed transcript hash cth (section 12.4.2). */
static int papply(nqgr *n, uint32_t s, const uint8_t *lraw, size_t lrawn,
                  const nqlleaf *nlp, nqlr nodes, const props *p, uint64_t ep,
                  const uint8_t *cth, size_t cthn, uint8_t *cs, uint8_t *dps) {
  const nqlcs *c = n->c;
  uint8_t ps[NQLHMAX], ikm[NQLHMAX], th[NQLHMAX], lph[NQLHMAX], *pk = NULL,
      *sk = NULL;
  uint32_t fdp[32];
  size_t nf = 0, lphn = 0;
  nqlw w = {0};
  nqlleaf nl = *nlp;
  int rc = NQOK;
  {
    nqlr nr = nodes, e[32];
    size_t k = 0;
    blankpath(n, s);
    nqltfdp(&n->t, s, fdp, &nf);
    while (nr.n > 0 && nr.err == NQOK && k < 32) {
      nqlr pkv = nqlrv(&nr);
      e[k] = nqlrv(&nr);
      if (pkv.n != c->npk || inuse(&n->t, pkv.p, pkv.n, UINT32_MAX))
        nr.err = NQEVRFY;
      if (nr.err == NQOK && k < nf) rc = setpar(c, &n->t, fdp[k], pkv.p);
      k++;
    }
    if (rc == NQOK && (nr.err != NQOK || nr.n != 0 || k != nf)) rc = NQEVRFY;
    if (rc == NQOK) rc = nqlnleaf(&n->t.nd[2 * s], lraw, lrawn);
    if (rc == NQOK && inuse(&n->t, nl.enc, nl.encn, 2 * s)) rc = NQEVRFY;
    if (rc == NQOK) rc = setph(c, &n->t, fdp, nf, s, lph, &lphn);
    if (rc == NQOK && (lphn != nl.phn || !nqcteq(lph, nl.ph, lphn)))
      rc = NQEVRFY;
    if (rc == NQOK)
      rc = nqlthash(c, &n->t, nqltroot(n->t.nl), NULL, 0, th);
    if (rc == NQOK) {
      wgc(&w, n, ep, th, cth, cthn);
      rc = w.err;
    }
    /* our path secret: the node of the filtered path above us */
    size_t i;
    for (i = 0; i < nf && rc == NQOK; i++) {
      uint32_t x = copath(fdp[i], s), h = (1u << nqltlvl(x)) - 1;
      if (2 * n->me + h >= x && 2 * n->me <= x + h) break;
    }
    if (rc == NQOK && i == nf) rc = NQEVRFY;
    if (rc == NQOK && nqltwid(n->t.nl) > (1u << 11)) rc = NQELIM;
    /* every node's encrypted_path_secret: one well-formed HPKECiphertext
     * per node of its copath child's resolution (section 12.4.2), so
     * that every member accepts or refuses the same Commit */
    for (size_t q = 0; q < nf && rc == NQOK; q++) {
      uint32_t res[1u << 11];
      size_t rn = 0, cnt = 0;
      nqlr cv = e[q];
      resx(&n->t, copath(fdp[q], s), p, res, &rn);
      while (cv.n > 0 && cv.err == NQOK) {
        nqlr kem = nqlrv(&cv), ct = nqlrv(&cv);
        if (kem.n != c->nenc || ct.n < NQLTAG) cv.err = NQEVRFY;
        cnt++;
      }
      if (cv.err != NQOK || cnt != rn) rc = NQEVRFY;
    }
    if (rc == NQOK) {
      uint32_t res[1u << 11];
      size_t rn = 0, j;
      nqlr cv = e[i];
      resx(&n->t, copath(fdp[i], s), p, res, &rn);
      for (j = 0; j < rn && rc == NQOK; j++) {
        nqlr kem = nqlrv(&cv), ct = nqlrv(&cv);
        if (cv.err != NQOK) {
          rc = NQEVRFY;
          break;
        }
        if (res[j] < n->nskw && n->nsk[res[j]] != NULL) {
          nqlw o = {0};
          rc = nqldwl(c, n->nsk[res[j]], "UpdatePathNode", w.p, w.n, kem.p,
                      kem.n, ct.p, ct.n, &o);
          if (rc == NQOK && o.n == c->nh) memcpy(ps, o.p, c->nh);
          else rc = NQEVRFY;
          if (rc == NQOK && dps != NULL) memcpy(dps, ps, c->nh);
          nqlwfree(&o);
          break;
        }
      }
      if (rc == NQOK && (j == rn || cv.err != NQOK)) rc = NQEVRFY;
    }
    pk = nqmal(c->npk + c->nsk);
    if (rc == NQOK && pk == NULL) rc = NQEMEM;
    if (pk != NULL) sk = pk + c->npk;
    for (; i < nf && rc == NQOK; i++) {
      rc = nqlds(c, ps, "node", ikm);
      if (rc == NQOK) rc = nqlkdkp(c, ikm, c->nh, pk, sk);
      if (rc == NQOK && memcmp(pk, n->t.nd[fdp[i]].enc, c->npk) != 0)
        rc = NQEVRFY;
      if (rc == NQOK) rc = nskset(n, fdp[i], sk);
      if (rc == NQOK) rc = nqlds(c, ps, "path", ps);
    }
    if (rc == NQOK) memcpy(cs, ps, c->nh);
  }
  nqwipe(ps, sizeof ps);
  nqwipe(ikm, sizeof ikm);
  if (pk != NULL) nqfree(pk, c->npk + c->nsk);
  nqlwfree(&w);
  return rc;
}

/* a received Commit (section 12.4.2), from member s */
static int pcommit(nqgr *g, const pmv *m, int *gone) {
  const nqlcs *c = g->c;
  nqlr r = {m->cont, m->contn, NQOK}, pv, nodes = {NULL, 0, NQOK};
  props *p;
  nqgr *n = NULL;
  uint8_t cs[NQLHMAX], th[NQLHMAX], tag[NQLHMAX];
  uint32_t s = m->s;
  nqlw w = {0}, gc = {0};
  nqlleaf nl = {0};
  const uint8_t *lraw = NULL;
  size_t lrawn = 0;
  int rc = NQOK, path;
  *gone = 0;
  if ((p = nqmal(sizeof *p)) == NULL) return NQEMEM;
  memset(p, 0, sizeof *p);
  pv = nqlrv(&r);
  while (pv.n > 0 && pv.err == NQOK && rc == NQOK) {
    if (nqlr8(&pv) != 1) {
      rc = NQENOSUP; /* by reference */
      break;
    }
    uint16_t t = nqlr16(&pv);
    if (t == 3) {
      if (p->nrm == 256) rc = NQELIM;
      else p->rm[p->nrm++] = nqlr32(&pv);
    } else if (t == 1) {
      const uint8_t *st = pv.p;
      /* the KeyPackage's end, then check it as an MLSMessage would be */
      nqlleaf l;
      (void)nqlr16(&pv), (void)nqlr16(&pv), (void)nqlrv(&pv);
      (void)nqlleafp(&pv, &l);
      (void)nqlrv(&pv), (void)nqlrv(&pv);
      if (p->nadd == 256) rc = NQELIM;
      if (rc == NQOK && pv.err == NQOK)
        rc = kpp(c, st, (size_t)(pv.p - st), 0, 0, 0, &p->kv[p->nadd++]);
    } else {
      rc = NQENOSUP;
    }
  }
  if (rc == NQOK && pv.err != NQOK) rc = NQEVRFY;
  path = nqlr8(&r);
  if (rc == NQOK && path == 1) {
    lraw = r.p;
    if (nqlleafp(&r, &nl) != NQOK) rc = NQEVRFY;
    lrawn = (size_t)(r.p - lraw);
    nodes = nqlrv(&r);
  }
  if (rc == NQOK && (nqlrend(&r) != NQOK || path > 1)) rc = NQEVRFY;
  if (rc == NQOK && path == 0 && (p->nrm > 0 || p->nadd == 0)) rc = NQEVRFY;
  for (size_t i = 0; i < p->nrm && rc == NQOK; i++)
    if (p->rm[i] == g->me) *gone = 1;
  if (rc == NQOK && *gone) {
    /* removed: nothing more to learn; the signature was checked */
    nqfree(p, sizeof *p);
    return NQOK;
  }
  if (rc == NQOK) rc = clone(g, &n);
  if (rc == NQOK) rc = apply(n, p, s);
  memset(cs, 0, sizeof cs);
  if (rc == NQOK && path == 1) {
    const nqlleaf *ol = &g->t.nd[2 * s].l;
    if (nl.src != 3 || leafok(c, &nl, g->gid, g->gidn, s) != NQOK ||
        (nl.encn == ol->encn && memcmp(nl.enc, ol->enc, nl.encn) == 0) ||
        nl.spkn != ol->spkn || memcmp(nl.spk, ol->spk, nl.spkn) != 0 ||
        nl.credn != ol->credn || memcmp(nl.cred, ol->cred, nl.credn) != 0)
      rc = NQEVRFY;
  }
  if (rc == NQOK && path == 1) {
    rc = papply(n, s, lraw, lrawn, &nl, nodes, p, g->epoch + 1, g->cth,
                g->cthn, cs, NULL);
    if (rc == NQOK)
      rc = nqlthash(c, &n->t, nqltroot(n->t.nl), NULL, 0, th);
  } else if (rc == NQOK) {
    rc = nqlthash(c, &n->t, nqltroot(n->t.nl), NULL, 0, th);
  }
  /* the transcript, the key schedule, the confirmation tag */
  if (rc == NQOK) {
    w.n = 0;
    nqlwput(&w, g->ith, g->ithn);
    nqlw16(&w, WPRIV);
    wfc(&w, g, s, 3, m->ad, m->adn, m->cont, m->contn);
    nqlwv(&w, m->sig, m->sign);
    rc = w.err != NQOK ? w.err : nqlhash(c, w.p, w.n, n->cth);
    n->cthn = c->nh;
  }
  if (rc == NQOK) {
    n->epoch = g->epoch + 1;
    wgc(&gc, n, n->epoch, th, n->cth, n->cthn);
    rc = gc.err;
  }
  if (rc == NQOK) rc = nqlks(c, g->e.init, cs, NULL, gc.p, gc.n, &n->e);
  if (rc == NQOK) rc = nqlmac(c, n->e.conf, c->nh, n->cth, c->nh, tag);
  if (rc == NQOK && !nqcteq(tag, m->tag, c->nh)) rc = NQEVRFY;
  if (rc == NQOK) rc = interim(n, tag);
  if (rc == NQOK) rc = epstart(n);
  if (rc == NQOK) {
    take(g, n);
    n = NULL;
  }
  gfree(n);
  nqwipe(cs, sizeof cs);
  nqfree(p, sizeof *p);
  nqlwfree(&w);
  nqlwfree(&gc);
  return rc;
}

static void wipeall(nqgr *g) {
  for (uint32_t x = 0; x < g->nskw; x++) nskclr(g, x);
  nqlstfree(&g->st);
  nqwipe(&g->e, sizeof g->e);
  if (g->ssk != NULL) nqwipe(g->ssk, g->c->ssk);
  g->gone = 1;
}

static int pmdo(nqgr *g, pmv *m, int *kind, uint8_t *out, size_t *len);

NQAPI int nqgrdec(nqgr *g, const uint8_t *in, size_t n, int *kind,
                  uint32_t *sender, uint8_t *out, size_t cap, size_t *len) {
  pmv m;
  int rc;
  if (g == NULL || kind == NULL || sender == NULL || len == NULL ||
      (out == NULL && cap > 0))
    return NQEARG;
  *kind = 0;
  *len = 0;
  if (g->gone || g->pend != NULL) return NQESTATE;
  if (cap < n) {
    *len = n;
    return NQEBUF;
  }
  if ((rc = pmdec(g, in, n, &m)) != NQOK) return rc;
  *sender = m.s;
  if (m.s == g->me) {
    *kind = NQGROWN;
    nqlwfree(&m.pt);
    return NQOK;
  }
  return pmdo(g, &m, kind, out, len);
}

/* an opened message m of another member: verified, then acted on */
static int pmdo(nqgr *g, pmv *m, int *kind, uint8_t *out, size_t *len) {
  int rc, gone = 0;
  rc = vsig(g, m);
  if (rc == NQOK && m->ct == 1) {
    nqlr r = {m->cont, m->contn, NQOK};
    nqlr d = nqlrv(&r);
    rc = nqlstadv(&g->st, g->c, m->s, 1, m->gen);
    if (rc == NQOK) {
      memcpy(out, d.p, d.n);
      *len = d.n;
      *kind = NQGRAPP;
    }
  } else if (rc == NQOK && m->ct == 2) {
    rc = NQENOSUP;
  } else if (rc == NQOK) {
    rc = pcommit(g, m, &gone);
    if (rc == NQOK) *kind = gone ? NQGRGONE : NQGREPOCH;
    if (rc == NQOK && gone) wipeall(g);
  }
  nqlwfree(&m->pt);
  return rc;
}

/* ---- joining (section 12.4.3.1) ---- */

/* Opens a Welcome with the init key isk of the KeyPackage of reference
 * ref: the GroupSecrets to dg, the GroupInfo to gi, the welcome secret
 * into e. NQEARG when no entry is for ref. */
static int wopen(const nqlcs *c, const uint8_t *isk, const uint8_t *ref,
                 const uint8_t *wel, size_t wn, nqlw *dg, nqlw *gi, nqlr *gs,
                 nqlep *e) {
  nqlr wr = {wel, wn, NQOK}, ss, egi, kem = {0}, ct = {0}, js;
  uint8_t wk[NQLKMAX], wnn[NQLNN];
  int rc = NQOK, found = 0;
  if (nqlr16(&wr) != 1 || nqlr16(&wr) != 3) return NQEDEC;
  if (nqlr16(&wr) != c->id) return NQEARG;
  ss = nqlrv(&wr);
  egi = nqlrv(&wr);
  if (nqlrend(&wr) != NQOK) return NQEDEC;
  while (ss.n > 0) {
    /* EncryptedGroupSecrets: new_member<V>, then HPKECiphertext */
    nqlr nm = nqlrv(&ss), k = nqlrv(&ss), t = nqlrv(&ss);
    if (ss.err != NQOK) return NQEDEC;
    if (nm.n == c->nh && memcmp(nm.p, ref, c->nh) == 0) {
      kem = k;
      ct = t;
      found = 1;
      break;
    }
  }
  if (!found) return NQEARG;
  if (nqldwl(c, isk, "Welcome", egi.p, egi.n, kem.p, kem.n, ct.p, ct.n,
             dg) != NQOK)
    return NQEVRFY;
  gs->p = dg->p, gs->n = dg->n, gs->err = NQOK;
  js = nqlrv(gs);
  if (js.err != NQOK || js.n != c->nh) return NQEVRFY;
  rc = nqlksj(c, js.p, NULL, NULL, 0, e);
  if (rc == NQOK) rc = nqlxwl(c, e->welc, c->nh, "key", NULL, 0, wk, c->nk);
  if (rc == NQOK) rc = nqlxwl(c, e->welc, c->nh, "nonce", NULL, 0, wnn, NQLNN);
  nqlwput(gi, egi.p, egi.n);
  if (rc == NQOK) rc = gi->err;
  if (rc == NQOK)
    rc = nqlopen(c, wk, wnn, NULL, 0, egi.p, egi.n, gi->p) == NQOK ? NQOK
                                                                   : NQEVRFY;
  if (rc == NQOK) gi->n = egi.n - NQLTAG;
  nqwipe(wk, sizeof wk);
  return rc;
}

/* a GroupInfo (and the GroupSecrets before it in dg's reader) */
typedef struct {
  nqlr js, pse, gid, th, cth, ext, tag, sig;
  int hasps;
  const uint8_t *gc;
  size_t gcn, tbs;
  uint64_t epoch;
  uint32_t signer;
} giv;

static int gip(const nqlcs *c, const nqlw *gi, giv *v) {
  nqlr r = {gi->p, gi->n, NQOK}, gx;
  v->gc = r.p;
  if (nqlr16(&r) != 1 || nqlr16(&r) != c->id) return NQEVRFY;
  v->gid = nqlrv(&r);
  v->epoch = nqlr64(&r);
  v->th = nqlrv(&r);
  v->cth = nqlrv(&r);
  gx = nqlrv(&r);
  v->gcn = (size_t)(r.p - v->gc);
  v->ext = nqlrv(&r);
  v->tag = nqlrv(&r);
  v->signer = nqlr32(&r);
  v->tbs = (size_t)(r.p - v->gc);
  v->sig = nqlrv(&r);
  if (nqlrend(&r) != NQOK || v->gid.n == 0 || v->gid.n > NAMEMAX ||
      v->th.n != c->nh || v->cth.n != c->nh || v->tag.n != c->nh)
    return NQEVRFY;
  return gx.n != 0 ? NQENOSUP : NQOK;
}

/* the rest of the GroupSecrets: optional path secret, no PSKs */
static int gsp(const nqlcs *c, nqlr *gs, giv *v) {
  nqlr pk;
  v->hasps = nqlr8(gs);
  if (v->hasps == 1) v->pse = nqlrv(gs);
  pk = nqlrv(gs);
  if (nqlrend(gs) != NQOK || v->hasps > 1 ||
      (v->hasps && v->pse.n != c->nh))
    return NQEVRFY;
  return pk.n != 0 ? NQENOSUP : NQOK;
}

/* the GroupSecrets fgs and GroupInfo fgi as if opened from a Welcome
 * (fuzz/fmlw.c): what wopen gives */
static int wfz(const nqlcs *c, const uint8_t *fgs, size_t fgsn,
               const uint8_t *fgi, size_t fgin, nqlw *dg, nqlw *gi, nqlr *gs,
               nqlep *e) {
  nqlr js;
  nqlwput(dg, fgs, fgsn);
  nqlwput(gi, fgi, fgin);
  if (dg->err != NQOK || gi->err != NQOK) return NQEMEM;
  gs->p = dg->p, gs->n = dg->n, gs->err = NQOK;
  js = nqlrv(gs);
  if (js.err != NQOK || js.n != c->nh) return NQEVRFY;
  return nqlksj(c, js.p, NULL, NULL, 0, e);
}

/* nqgrjoin; with wel NULL, past the Welcome's decryption (fgs, fgi) */
static int join(nqgr **out, const uint8_t *id, size_t idn,
                const uint8_t *sec, size_t secn, const uint8_t *wel,
                size_t wn, const uint8_t *fgs, size_t fgsn,
                const uint8_t *fgi, size_t fgin) {
  ident d;
  const nqlcs *c;
  nqlr r = {sec, secn, NQOK}, isk, esk, kraw, gs;
  uint8_t ref[NQLHMAX], tag[NQLHMAX], th[NQLHMAX];
  nqlw dg = {0}, ginfo = {0}, w = {0};
  nqgr *g = NULL;
  kpv kv;
  int rc;
  if (out == NULL || sec == NULL) return NQEARG;
  *out = NULL;
  if ((rc = idp(id, idn, &d)) != NQOK) return rc;
  c = d.c;
  {
    const uint8_t *m = nqlrn(&r, 4);
    if (m == NULL || memcmp(m, "NQKP", 4) != 0 || nqlr8(&r) != 1 ||
        nqlr16(&r) != c->id)
      return NQEDEC;
  }
  isk = nqlrv(&r);
  esk = nqlrv(&r);
  kraw = nqlrv(&r);
  if (nqlrend(&r) != NQOK || isk.n != c->nsk || esk.n != c->nsk)
    return NQEDEC;
  /* the KeyPackage, as nqidkp made it */
  if ((rc = kpp(c, kraw.p, kraw.n, 0, 0, 0, &kv)) != NQOK)
    return rc == NQEVRFY ? NQEVRFY : NQEDEC;
  rc = nqlref(c, "MLS 1.0 KeyPackage Reference", kraw.p, kraw.n, ref);
  if (rc == NQOK && (g = galloc(c)) == NULL) rc = NQEMEM;
  if (rc == NQOK && wel != NULL)
    rc = wopen(c, isk.p, ref, wel, wn, &dg, &ginfo, &gs, &g->e);
  else if (rc == NQOK)
    rc = wfz(c, fgs, fgsn, fgi, fgin, &dg, &ginfo, &gs, &g->e);
  giv v = {0};
  memset(&v, 0, sizeof v);
  if (rc == NQOK) rc = gip(c, &ginfo, &v);
  if (rc == NQOK) rc = gsp(c, &gs, &v);
  if (rc == NQOK) {
    nqlr t0 = {dg.p, dg.n, NQOK};
    v.js = nqlrv(&t0);
  }
  if (rc == NQOK) {
    nqlr js = v.js, pse = v.pse, gcv = v.gid, thv = v.th, tg = v.tag,
         sg = v.sig, ex = v.ext;
    int hasps = v.hasps;
    const uint8_t *gcs = v.gc;
    size_t gcn = v.gcn, gtbs = v.tbs;
    uint32_t signer = v.signer;
    g->epoch = v.epoch;
    (void)gs;
    int got = 0;
    while (rc == NQOK && ex.n > 0) {
      uint16_t t = nqlr16(&ex);
      nqlr x = nqlrv(&ex);
      if (ex.err != NQOK) rc = NQEVRFY;
      if (t == 2 && rc == NQOK && got) rc = NQEVRFY; /* only once */
      if (t == 2 && rc == NQOK && !got) {
        rc = nqltdec(&g->t, &x) == NQOK && nqlrend(&x) == NQOK ? NQOK
                                                               : NQEVRFY;
        got = 1;
      }
    }
    if (rc == NQOK && !got) rc = NQENOSUP; /* no tree, no way to get one */
    if (rc == NQOK) {
      memcpy(g->gid, gcv.p, gcv.n);
      g->gidn = gcv.n;
      memcpy(g->cth, v.cth.p, c->nh);
      g->cthn = c->nh;
      rc = nskfit(g);
      if (rc == NQOK && (signer >= g->t.nl || g->t.nd[2 * signer].t != 1))
        rc = NQEVRFY;
    }
    if (rc == NQOK) {
      const nqlleaf *sl = &g->t.nd[2 * signer].l;
      rc = nqlvwl(c, sl->spk, sl->spkn, "GroupInfoTBS", gcs, gtbs, sg.p, sg.n);
    }
    /* the tree: its hash, parent hashes, leaves, unmerged leaves, keys */
    if (rc == NQOK) rc = nqlthash(c, &g->t, nqltroot(g->t.nl), NULL, 0, th);
    if (rc == NQOK && !nqcteq(th, thv.p, c->nh)) rc = NQEVRFY;
    if (rc == NQOK) rc = nqltphok(c, &g->t);
    uint32_t wd = nqltwid(g->t.nl);
    for (uint32_t x = 0; x < wd && rc == NQOK; x++) {
      const nqlnode *q = &g->t.nd[x];
      if (q->t == 1) {
        if (leafok(c, &q->l, g->gid, g->gidn, x / 2) != NQOK ||
            inuse(&g->t, q->l.enc, q->l.encn, x) ||
            inuse(&g->t, q->l.spk, q->l.spkn, x))
          rc = NQEVRFY;
      } else if (q->t == 2) {
        if (q->encn != c->npk || inuse(&g->t, q->enc, q->encn, x))
          rc = NQEVRFY;
        for (size_t k = 0; k < q->umn && rc == NQOK; k++) {
          uint32_t y = 2 * q->um[k], h = (1u << nqltlvl(x)) - 1;
          if (y >= wd || g->t.nd[y].t != 1 || y + h < x || y > x + h)
            rc = NQEVRFY;
          /* and every non-blank node between has it too */
          for (uint32_t z = nqltpar(y); z != x && rc == NQOK; z = nqltpar(z)) {
            const nqlnode *b = &g->t.nd[z];
            size_t u;
            if (b->t == 0) continue;
            for (u = 0; u < b->umn && b->um[u] != q->um[k]; u++) {
            }
            if (u == b->umn) rc = NQEVRFY;
          }
        }
      }
    }
    /* our leaf: the KeyPackage's */
    uint32_t me;
    for (me = 0; me < g->t.nl && rc == NQOK; me++) {
      const nqlnode *q = &g->t.nd[2 * me];
      if (q->t == 1 && q->rawn == kv.leafn &&
          memcmp(q->raw, kv.leaf, kv.leafn) == 0)
        break;
    }
    if (rc == NQOK && me == g->t.nl) rc = NQEVRFY;
    g->me = me;
    if (rc == NQOK) rc = nskset(g, 2 * me, esk.p);
    /* the path secret, from the common ancestor with the signer up */
    if (rc == NQOK && hasps) {
      uint8_t ps[NQLHMAX], ikm[NQLHMAX];
      uint8_t *pk = nqmal(c->npk + c->nsk);
      uint32_t x = 2 * me, root = nqltroot(g->t.nl);
      if (pk == NULL) rc = NQEMEM;
      memcpy(ps, pse.p, c->nh);
      /* up to the lowest node above both */
      while (rc == NQOK && x != root) {
        uint32_t h;
        x = nqltpar(x);
        h = (1u << nqltlvl(x)) - 1;
        if (2 * signer + h >= x && 2 * signer <= x + h) break;
      }
      int first = 1;
      while (rc == NQOK) {
        if (g->t.nd[x].t == 2) {
          if (!first) rc = nqlds(c, ps, "path", ps);
          first = 0;
          if (rc == NQOK) rc = nqlds(c, ps, "node", ikm);
          if (rc == NQOK) rc = nqlkdkp(c, ikm, c->nh, pk, pk + c->npk);
          if (rc == NQOK && memcmp(pk, g->t.nd[x].enc, c->npk) != 0)
            rc = NQEVRFY;
          if (rc == NQOK) rc = nskset(g, x, pk + c->npk);
        } else if (first) {
          rc = NQEVRFY;
        }
        if (x == root) break;
        x = nqltpar(x);
      }
      nqwipe(ps, sizeof ps);
      nqwipe(ikm, sizeof ikm);
      if (pk != NULL) nqfree(pk, c->npk + c->nsk);
    }
    if (rc == NQOK) rc = nqlksj(c, js.p, NULL, gcs, gcn, &g->e);
    if (rc == NQOK) rc = nqlmac(c, g->e.conf, c->nh, g->cth, c->nh, tag);
    if (rc == NQOK && !nqcteq(tag, tg.p, c->nh)) rc = NQEVRFY;
    if (rc == NQOK) rc = interim(g, tag);
  }
  if (rc == NQOK && (g->ssk = nqmal(c->ssk)) == NULL) rc = NQEMEM;
  if (rc == NQOK) {
    memcpy(g->ssk, d.ssk, c->ssk);
    /* the identity must be the KeyPackage's */
    if (kv.l.spkn != c->spk || memcmp(kv.l.spk, d.spk, c->spk) != 0)
      rc = NQEARG;
  }
  if (rc == NQOK) rc = epstart(g);
  nqlwfree(&dg);
  nqlwfree(&ginfo);
  nqlwfree(&w);
  if (rc != NQOK) {
    gfree(g);
    return rc;
  }
  *out = g;
  return NQOK;
}

NQAPI int nqgrjoin(nqgr **out, const uint8_t *id, size_t idn,
                   const uint8_t *sec, size_t secn, const uint8_t *wel,
                   size_t wn) {
  if (wel == NULL) return NQEARG;
  return join(out, id, idn, sec, secn, wel, wn, NULL, 0, NULL, 0);
}

/* ---- queries ---- */

NQAPI int nqgrinfo(const nqgr *g, nqgrinf *i) {
  if (g == NULL || i == NULL) return NQEARG;
  memset(i, 0, sizeof *i);
  i->cs = g->c->id;
  i->epoch = g->epoch;
  i->me = g->me;
  i->leaves = g->t.nl;
  i->members = members(&g->t);
  i->pending = g->pend != NULL;
  i->gone = g->gone;
  if (!g->gone) {
    memcpy(i->auth, g->e.auth, g->c->nh);
    i->authn = g->c->nh;
  }
  memcpy(i->gid, g->gid, g->gidn);
  i->gidn = g->gidn;
  return NQOK;
}

NQAPI int nqgrmem(const nqgr *g, uint32_t leaf, uint8_t *name, size_t cap,
                  size_t *len, char *fp) {
  const nqlleaf *l;
  if (g == NULL || len == NULL) return NQEARG;
  if (leaf >= g->t.nl || g->t.nd[2 * leaf].t != 1) return NQEARG;
  l = &g->t.nd[2 * leaf].l;
  *len = l->identn;
  if (name == NULL && cap > 0) return NQEARG;
  if (cap < l->identn) return NQEBUF;
  if (name != NULL) memcpy(name, l->ident, l->identn);
  return fp != NULL ? fpr(g->c, l->ident, l->identn, l->spk, l->spkn, fp)
                    : NQOK;
}

NQAPI int nqgrxp(const nqgr *g, const char *label, const uint8_t *ctx,
                 size_t cn, uint8_t *out, size_t len) {
  if (g == NULL || label == NULL || out == NULL || (ctx == NULL && cn > 0) ||
      len == 0 || len > 255 * g->c->nh)
    return NQEARG;
  if (g->gone) return NQESTATE;
  return nqlexp(g->c, g->e.exp, (const uint8_t *)label, strlen(label), ctx,
                cn, out, len);
}

/* ---- test hooks (tests/tmlsv.c), for the RFC 9420 vectors ---- */

/* message-protection: opens the PrivateMessage msg of content type ct
 * from leaf 1 of a two-member group whose context is given, checks its
 * signature with spk and that its content is want; then, with ssk,
 * protects want again and opens that too */
int nqlmpt(uint16_t cs, const uint8_t *gid, size_t gn, uint64_t ep,
           const uint8_t *th, const uint8_t *cth, const uint8_t *spk,
           const uint8_t *ssk, const uint8_t *encs, const uint8_t *sds,
           const uint8_t *msg, size_t n, uint8_t ct, const uint8_t *want,
           size_t wn) {
  const nqlcs *c = nqlcs_(cs);
  nqgr *g[2] = {NULL, NULL};
  nqlw lf = {0}, o = {0}, cont = {0};
  int rc = NQOK;
  if (c == NULL || c->sig == 0 || gn > NAMEMAX) return NQENOSUP;
  /* the sender's leaf: only its signature key matters */
  nqlwv(&lf, NULL, 0);
  nqlwv(&lf, spk, c->spk);
  nqlw16(&lf, 1);
  nqlwv(&lf, "x", 1);
  for (int i = 0; i < 5; i++) nqlwv(&lf, NULL, 0);
  nqlw8(&lf, 2);
  nqlwv(&lf, NULL, 0);
  nqlwv(&lf, NULL, 0);
  if (ct == 1) nqlwv(&cont, want, wn);
  else nqlwput(&cont, want, wn);
  for (int k = 0; k < 2 && rc == NQOK; k++) {
    if ((g[k] = galloc(c)) == NULL) rc = NQEMEM;
    if (rc == NQOK) {
      memcpy(g[k]->gid, gid, gn);
      g[k]->gidn = gn;
      g[k]->epoch = ep;
      memcpy(g[k]->cth, cth, c->nh);
      g[k]->cthn = c->nh;
      memcpy(g[k]->thx, th, c->nh);
      g[k]->hasthx = 1;
      memcpy(g[k]->e.sds, sds, c->nh);
      g[k]->me = (uint32_t)k;
      rc = nqltgrow(&g[k]->t, 2);
    }
    if (rc == NQOK) rc = nqlnleaf(&g[k]->t.nd[2], lf.p, lf.n);
    if (rc == NQOK) rc = nqlstini(&g[k]->st, c, encs, 2);
  }
  /* theirs, at member 0 */
  for (int pass = 0; pass < 2 && rc == NQOK; pass++) {
    pmv m;
    const uint8_t *in = pass == 0 ? msg : o.p;
    size_t inn = pass == 0 ? n : o.n;
    if (pass == 1) {
      /* ours: member 1 signs and protects the same content */
      uint8_t *sig = nqmal(c->ssig), tag[NQLHMAX] = {0};
      nqlw t = {0};
      if (sig == NULL) {
        rc = NQEMEM;
        break;
      }
      g[1]->ssk = nqmal(c->ssk);
      if (g[1]->ssk == NULL) rc = NQEMEM;
      else memcpy(g[1]->ssk, ssk, c->ssk);
      if (rc == NQOK) rc = tbs(g[1], 1, ct, NULL, 0, cont.p, cont.n, &t);
      if (rc == NQOK) rc = nqlswl(c, ssk, "FramedContentTBS", t.p, t.n, sig);
      if (rc == NQOK)
        rc = pmenc(g[1], ct, cont.p, cont.n, sig, ct == 3 ? tag : NULL, &o);
      in = o.p, inn = o.n;
      /* a fresh receiver: the first pass used generation 0 */
      nqlstfree(&g[0]->st);
      if (rc == NQOK) rc = nqlstini(&g[0]->st, c, encs, 2);
      nqfree(sig, c->ssig);
      nqlwfree(&t);
      if (rc != NQOK) break;
    }
    rc = pmdec(g[0], in, inn, &m);
    if (rc == NQOK && m.s != 1) rc = NQEVRFY;
    if (rc == NQOK) rc = vsig(g[0], &m);
    if (rc == NQOK && (m.contn != cont.n || memcmp(m.cont, cont.p, cont.n)))
      rc = NQEVRFY;
    if (rc == NQOK) rc = nqlstadv(&g[0]->st, c, 1, ct == 1, m.gen);
    nqlwfree(&m.pt);
  }
  gfree(g[0]);
  gfree(g[1]);
  nqlwfree(&lf);
  nqlwfree(&o);
  nqlwfree(&cont);
  return rc;
}

/* welcome: opens wel with init key isk for the KeyPackage kp (an
 * MLSMessage), checks the GroupInfo's signature with spk and its
 * confirmation tag */
int nqlwvt(uint16_t cs, const uint8_t *isk, const uint8_t *kp, size_t kpn,
           const uint8_t *spk, const uint8_t *wel, size_t wn) {
  const nqlcs *c = nqlcs_(cs);
  uint8_t ref[NQLHMAX], tag[NQLHMAX];
  nqlw dg = {0}, gi = {0};
  nqlr gs, t0;
  nqlep e;
  giv v = {0};
  int rc;
  if (c == NULL || c->kem == 0 || c->sig == 0 || kpn < 4) return NQENOSUP;
  rc = nqlref(c, "MLS 1.0 KeyPackage Reference", kp + 4, kpn - 4, ref);
  if (rc == NQOK) rc = wopen(c, isk, ref, wel, wn, &dg, &gi, &gs, &e);
  if (rc == NQOK) rc = gip(c, &gi, &v);
  if (rc == NQOK) rc = gsp(c, &gs, &v);
  if (rc == NQOK)
    rc = nqlvwl(c, spk, c->spk, "GroupInfoTBS", v.gc, v.tbs, v.sig.p,
                v.sig.n);
  t0.p = dg.p, t0.n = dg.n, t0.err = NQOK;
  v.js = nqlrv(&t0);
  if (rc == NQOK) rc = nqlksj(c, v.js.p, NULL, v.gc, v.gcn, &e);
  if (rc == NQOK) rc = nqlmac(c, e.conf, c->nh, v.cth.p, c->nh, tag);
  if (rc == NQOK && !nqcteq(tag, v.tag.p, c->nh)) rc = NQEVRFY;
  nqwipe(&e, sizeof e);
  nqlwfree(&dg);
  nqlwfree(&gi);
  return rc;
}

/* treekem: n holds tree t (taken) and the private keys of leaf me; the
 * UpdatePath up of sender s is merged and decrypted as section 12.4.2
 * says: the decrypted path secret to dps, the commit secret to cs, the
 * tree hash after to th */
int nqltkt(uint16_t cs_, const uint8_t *gid, size_t gn, uint64_t ep,
           const uint8_t *cth, nqltree *t, uint32_t me, const uint8_t *lsk,
           const uint32_t *pn, const uint8_t *const *pss, size_t np,
           uint32_t s, const uint8_t *up, size_t upn, uint8_t *dps,
           uint8_t *cs, uint8_t *th) {
  const nqlcs *c = nqlcs_(cs_);
  nqgr *n;
  props *p;
  nqlr r = {up, upn, NQOK}, nodes;
  nqlleaf nl = {0};
  const uint8_t *lraw = up;
  int rc = NQOK;
  if (c == NULL || c->kem == 0 || gn > NAMEMAX) return NQENOSUP;
  if ((n = galloc(c)) == NULL) return NQEMEM;
  if ((p = nqmal(sizeof *p)) == NULL) {
    gfree(n);
    return NQEMEM;
  }
  memset(p, 0, sizeof *p);
  n->t = *t;
  memset(t, 0, sizeof *t);
  memcpy(n->gid, gid, gn);
  n->gidn = gn;
  n->me = me;
  rc = nskfit(n);
  if (rc == NQOK) rc = nskset(n, 2 * me, lsk);
  /* the private keys from the path secrets, checked against the tree */
  for (size_t i = 0; i < np && rc == NQOK; i++) {
    uint8_t ikm[NQLHMAX], *pk = nqmal(c->npk + c->nsk);
    if (pk == NULL) {
      rc = NQEMEM;
      break;
    }
    rc = nqlds(c, pss[i], "node", ikm);
    if (rc == NQOK) rc = nqlkdkp(c, ikm, c->nh, pk, pk + c->npk);
    if (rc == NQOK && (pn[i] >= nqltwid(n->t.nl) || n->t.nd[pn[i]].t != 2 ||
                       memcmp(pk, n->t.nd[pn[i]].enc, c->npk) != 0))
      rc = NQEVRFY;
    if (rc == NQOK) rc = nskset(n, pn[i], pk + c->npk);
    nqfree(pk, c->npk + c->nsk);
    nqwipe(ikm, sizeof ikm);
  }
  if (rc == NQOK && nqlleafp(&r, &nl) != NQOK) rc = NQEDEC;
  size_t lrawn = (size_t)(r.p - lraw);
  nodes = nqlrv(&r);
  if (rc == NQOK && nqlrend(&r) != NQOK) rc = NQEDEC;
  if (rc == NQOK && nl.src != 3) rc = NQEVRFY;
  if (rc == NQOK && c->sig != 0) rc = leafok(c, &nl, gid, gn, s);
  if (rc == NQOK)
    rc = papply(n, s, lraw, lrawn, &nl, nodes, p, ep, cth, c->nh, cs, dps);
  if (rc == NQOK) rc = nqlthash(c, &n->t, nqltroot(n->t.nl), NULL, 0, th);
  nqfree(p, sizeof *p);
  gfree(n);
  return rc;
}

#ifdef NQTEST
/* ---- fuzzing hooks (fuzz/fml*.c), with nqlfzsig set ---- */

/* nqgrjoin with the GroupSecrets fgs and GroupInfo fgi as decrypted */
int nqlfzj(nqgr **g, const uint8_t *id, size_t idn, const uint8_t *sec,
           size_t secn, const uint8_t *fgs, size_t fgsn, const uint8_t *fgi,
           size_t fgin) {
  return join(g, id, idn, sec, secn, NULL, 0, fgs, fgsn, fgi, fgin);
}

/* nqgrdec past the decryption: pt, a PrivateMessageContent of type ct
 * from leaf s at generation gen */
int nqlfzm(nqgr *g, uint32_t s, uint32_t gen, uint8_t ct, const uint8_t *pt,
           size_t n, int *kind, uint8_t *out, size_t cap, size_t *len) {
  pmv m;
  int rc;
  memset(&m, 0, sizeof m);
  *kind = 0;
  *len = 0;
  if (g->gone || g->pend != NULL) return NQESTATE;
  if (cap < n) return NQEBUF;
  if (ct < 1 || ct > 3 || s >= g->t.nl || g->t.nd[2 * s].t != 1 ||
      s == g->me)
    return NQEARG;
  m.ct = ct, m.s = s, m.gen = gen;
  nqlwput(&m.pt, pt, n);
  rc = m.pt.err != NQOK ? m.pt.err : pmparse(g->c, &m);
  if (rc != NQOK) {
    nqlwfree(&m.pt);
    return rc;
  }
  return pmdo(g, &m, kind, out, len);
}

/* a message opened and parsed, not acted on: its PrivateMessageContent
 * to pt, its type and sender (for the seeds of fuzz/fmlm.c) */
int nqlfzp(nqgr *g, const uint8_t *in, size_t n, uint8_t *pt, size_t cap,
           size_t *ptn, uint8_t *ct, uint32_t *s) {
  pmv m;
  int rc = pmdec(g, in, n, &m);
  if (rc == NQOK && m.pt.n > cap) rc = NQEBUF;
  if (rc == NQOK) {
    if (m.pt.n > 0) memcpy(pt, m.pt.p, m.pt.n);
    *ptn = m.pt.n, *ct = m.ct, *s = m.s;
  }
  nqlwfree(&m.pt);
  return rc;
}

/* nqgrload past the decryption: a state from in */
int nqlfzs(nqgr **g, const uint8_t *in, size_t n) {
  nqlr r = {in, n, NQOK};
  int rc = des(g, &r);
  if (rc == NQOK && nqlrend(&r) != NQOK) {
    gfree(*g);
    *g = NULL;
    rc = NQEDEC;
  }
  return rc;
}
#endif
