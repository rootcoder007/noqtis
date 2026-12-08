/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The key schedule (RFC 9420 section 8) and the secret tree with its
 * ratchets (section 9), with the deletion schedule of section 9.2: a
 * tree node's secret is wiped once both its children's are derived, a
 * leaf's once its two ratchets start, and a ratchet's secret once the
 * next generation's is derived. No key of an earlier generation is
 * kept: a message at a generation below the ratchet's cannot be opened
 * (a replay, or a message that arrives after a later one). */
#include <string.h>

#include "core/int.h"
#include "mls/mls.h"

int nqlkse(const nqlcs *c, const uint8_t *ep, nqlep *e) {
  int rc = nqlds(c, ep, "sender data", e->sds);
  if (rc == NQOK) rc = nqlds(c, ep, "encryption", e->enc);
  if (rc == NQOK) rc = nqlds(c, ep, "exporter", e->exp);
  if (rc == NQOK) rc = nqlds(c, ep, "external", e->ext);
  if (rc == NQOK) rc = nqlds(c, ep, "confirm", e->conf);
  if (rc == NQOK) rc = nqlds(c, ep, "membership", e->memb);
  if (rc == NQOK) rc = nqlds(c, ep, "resumption", e->res);
  if (rc == NQOK) rc = nqlds(c, ep, "authentication", e->auth);
  if (rc == NQOK) rc = nqlds(c, ep, "init", e->init);
  return rc;
}

int nqlksj(const nqlcs *c, const uint8_t *join, const uint8_t *psk,
           const uint8_t *gc, size_t gcn, nqlep *e) {
  static const uint8_t zero[NQLHMAX] = {0};
  uint8_t m[NQLHMAX], ep[NQLHMAX];
  size_t nh = c->nh;
  int rc;
  if (join != e->join) memcpy(e->join, join, nh);
  rc = nqlext(c, join, nh, psk != NULL ? psk : zero, nh, m);
  if (rc == NQOK) rc = nqlds(c, m, "welcome", e->welc);
  if (rc == NQOK && gc != NULL)
    rc = nqlxwl(c, m, nh, "epoch", gc, gcn, ep, nh);
  if (rc == NQOK && gc != NULL) rc = nqlkse(c, ep, e);
  nqwipe(m, sizeof m);
  nqwipe(ep, sizeof ep);
  return rc;
}

int nqlks(const nqlcs *c, const uint8_t *init, const uint8_t *cs,
          const uint8_t *psk, const uint8_t *gc, size_t gcn, nqlep *e) {
  uint8_t prk[NQLHMAX], j[NQLHMAX];
  /* KDF.Extract: the salt from above (init_secret), the IKM from the
   * left (commit_secret) */
  int rc = nqlext(c, init, c->nh, cs, c->nh, prk);
  if (rc == NQOK) rc = nqlxwl(c, prk, c->nh, "joiner", gc, gcn, j, c->nh);
  if (rc == NQOK) rc = nqlksj(c, j, psk, gc, gcn, e);
  nqwipe(prk, sizeof prk);
  nqwipe(j, sizeof j);
  return rc;
}

/* ---- the secret tree ---- */

void nqlstfree(nqlst *s) {
  uint32_t w = nqltwid(s->nl);
  if (s->ns != NULL) nqfree(s->ns, w * sizeof *s->ns);
  if (s->has != NULL) nqfree(s->has, w);
  if (s->hs != NULL) nqfree(s->hs, s->nl * sizeof *s->hs);
  if (s->app != NULL) nqfree(s->app, s->nl * sizeof *s->app);
  memset(s, 0, sizeof *s);
}

int nqlstini(nqlst *s, const nqlcs *c, const uint8_t *enc, uint32_t nl) {
  uint32_t w = nqltwid(nl), r = nqltroot(nl);
  memset(s, 0, sizeof *s);
  s->nl = nl;
  s->ns = nqmal(w * sizeof *s->ns);
  s->has = nqmal(w);
  s->hs = nqmal(nl * sizeof *s->hs);
  s->app = nqmal(nl * sizeof *s->app);
  if (s->ns == NULL || s->has == NULL || s->hs == NULL || s->app == NULL) {
    nqlstfree(s);
    return NQEMEM;
  }
  memset(s->has, 0, w);
  memset(s->hs, 0, nl * sizeof *s->hs);
  memset(s->app, 0, nl * sizeof *s->app);
  memcpy(s->ns[r], enc, c->nh);
  s->has[r] = 1;
  return NQOK;
}

int nqlstleaf(nqlst *s, const nqlcs *c, uint32_t leaf) {
  uint32_t x, tg = 2 * leaf;
  int rc = NQOK;
  if (leaf >= s->nl) return NQEARG;
  if (s->hs[leaf].on) return NQOK;
  /* up from the leaf to the nearest node whose secret is still here */
  x = tg;
  while (!s->has[x]) {
    if (x == nqltroot(s->nl)) return NQESTATE;
    x = nqltpar(x);
  }
  /* down again, deriving both children and wiping the parent */
  while (x != tg && rc == NQOK) {
    uint32_t l = nqltleft(x), r = nqltright(x);
    rc = nqlxwl(c, s->ns[x], c->nh, "tree", (const uint8_t *)"left", 4,
                s->ns[l], c->nh);
    if (rc == NQOK)
      rc = nqlxwl(c, s->ns[x], c->nh, "tree", (const uint8_t *)"right", 5,
                  s->ns[r], c->nh);
    if (rc != NQOK) break;
    s->has[l] = s->has[r] = 1;
    nqwipe(s->ns[x], NQLHMAX);
    s->has[x] = 0;
    x = tg < x ? l : r;
  }
  if (rc == NQOK)
    rc = nqlxwl(c, s->ns[tg], c->nh, "handshake", NULL, 0, s->hs[leaf].s,
                c->nh);
  if (rc == NQOK)
    rc = nqlxwl(c, s->ns[tg], c->nh, "application", NULL, 0,
                s->app[leaf].s, c->nh);
  if (rc == NQOK) {
    nqwipe(s->ns[tg], NQLHMAX);
    s->has[tg] = 0;
    s->hs[leaf].on = s->app[leaf].on = 1;
    s->hs[leaf].gen = s->app[leaf].gen = 0;
  }
  return rc;
}

/* the secret of generation gen from r, into out */
static int at(const nqlcs *c, const nqlrat *r, uint32_t gen, uint8_t *out) {
  uint32_t g = r->gen;
  int rc = NQOK;
  if (gen < g) return NQEVRFY;
  /* the last generation: the ratchet could not move past it (gen + 1
   * would wrap to 0) */
  if (gen == UINT32_MAX) return NQELIM;
  if (gen - g > NQLSKIP) return NQELIM;
  memcpy(out, r->s, c->nh);
  while (g < gen && rc == NQOK) {
    rc = nqldts(c, out, "secret", g, out, c->nh);
    g++;
  }
  return rc;
}

int nqlstkey(nqlst *s, const nqlcs *c, uint32_t leaf, int app, uint32_t gen,
             uint8_t *key, uint8_t *nonce) {
  uint8_t sec[NQLHMAX];
  int rc = nqlstleaf(s, c, leaf);
  const nqlrat *r = app ? &s->app[leaf] : &s->hs[leaf];
  if (rc == NQOK) rc = at(c, r, gen, sec);
  if (rc == NQOK) rc = nqldts(c, sec, "key", gen, key, c->nk);
  if (rc == NQOK) rc = nqldts(c, sec, "nonce", gen, nonce, NQLNN);
  nqwipe(sec, sizeof sec);
  return rc;
}

int nqlstadv(nqlst *s, const nqlcs *c, uint32_t leaf, int app, uint32_t gen) {
  uint8_t sec[NQLHMAX];
  nqlrat *r;
  int rc = nqlstleaf(s, c, leaf);
  if (rc != NQOK) return rc;
  r = app ? &s->app[leaf] : &s->hs[leaf];
  rc = at(c, r, gen, sec);
  if (rc == NQOK) rc = nqldts(c, sec, "secret", gen, r->s, c->nh);
  if (rc == NQOK) r->gen = gen + 1;
  nqwipe(sec, sizeof sec);
  return rc;
}

int nqlstnext(nqlst *s, const nqlcs *c, uint32_t leaf, int app,
              uint32_t *gen) {
  int rc = nqlstleaf(s, c, leaf);
  if (rc == NQOK) *gen = app ? s->app[leaf].gen : s->hs[leaf].gen;
  return rc;
}
