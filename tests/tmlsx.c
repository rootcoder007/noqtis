/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Group messaging (src/mls): hostile inputs, each a regression test for
 * a fault the review of the branch found. A Welcome is taken apart and
 * put together again here (its GroupInfo changed, signed again with the
 * committer's key, sealed again under the welcome key), so that a
 * change reaches the checks after the signature, as an attacker who
 * holds a KeyPackage and a signing key can make it do. */
#include <stdlib.h>

#include "core/int.h"
#include "mls/mls.h"
#include "nqt.h"

#define NOW ((uint64_t)1796000000)
#define CS NQGRX25519

typedef struct {
  uint8_t id[4096];
  size_t idn;
  const uint8_t *spk, *ssk;
} who;

static void mkwho(who *w, const char *name) {
  nqlr r, v;
  NQTEQI(nqidkg(CS, (const uint8_t *)name, strlen(name), w->id,
                sizeof w->id, &w->idn),
         NQOK);
  /* "NQID" 1 suite name<V> spk<V> ssk<V> */
  r.p = w->id + 7, r.n = w->idn - 7, r.err = NQOK;
  (void)nqlrv(&r);
  v = nqlrv(&r);
  w->spk = v.p;
  v = nqlrv(&r);
  w->ssk = v.p;
  NQTEQI(r.err, NQOK);
}

/* a KeyPackage of w, and its secret */
static void mkkp(const who *w, uint8_t *kp, size_t *kpn, uint8_t *sec,
                 size_t *secn) {
  NQTEQI(nqidkp(w->id, w->idn, NOW, 28, kp, *kpn, kpn, sec, *secn, secn),
         NQOK);
}

/* a group of alice, bob and carol: alice's Welcome, bob's KeyPackage
 * secret */
typedef struct {
  who a, b, c;
  uint8_t bsec[512], wel[8192];
  size_t bsecn, weln;
} fix;

static void mkfix(fix *f) {
  uint8_t kb[1024], kc[1024], csec[512];
  size_t kbn = sizeof kb, kcn = sizeof kc, cn = sizeof csec;
  const uint8_t *kp[2] = {kb, kc};
  size_t kpn[2];
  nqgr *g = NULL;
  mkwho(&f->a, "alice");
  mkwho(&f->b, "bob");
  mkwho(&f->c, "carol");
  f->bsecn = sizeof f->bsec;
  mkkp(&f->b, kb, &kbn, f->bsec, &f->bsecn);
  mkkp(&f->c, kc, &kcn, csec, &cn);
  kpn[0] = kbn, kpn[1] = kcn;
  NQTEQI(nqgrnew(&g, f->a.id, f->a.idn, (const uint8_t *)"g", 1), NQOK);
  NQTEQI(nqgrcmt(g, kp, kpn, 2, NULL, 0, NOW), NQOK);
  NQTEQI(nqgrout(g, NQGRWELCOME, f->wel, sizeof f->wel, &f->weln), NQOK);
  nqgrfree(g);
}

/* the parts of a GroupInfo */
typedef struct {
  nqlr gid, th, cth, ext, tag;
  uint64_t ep;
  uint32_t signer;
} gin;

/* changes a GroupInfo's extensions (ext, its content), or its tree */
typedef void (*modfn)(const nqlcs *c, gin *g, nqlw *ext, uint8_t *th);

/* f's Welcome with its GroupInfo changed by mod; then bob joins with it */
static int rejoin(const fix *f, modfn mod) {
  const nqlcs *c = nqlcs_(CS);
  nqlr r = {f->wel, f->weln, NQOK}, ss, egi, br = {f->bsec, f->bsecn, NQOK},
       isk;
  nqlw gs = {0}, gi = {0}, ngi = {0}, ext = {0}, egn = {0}, wel = {0};
  nqlep e;
  uint8_t wk[NQLKMAX], wn[NQLNN], th[NQLHMAX], *sig = malloc(c->ssig);
  gin v;
  nqgr *g = NULL;
  int rc;
  (void)nqlrn(&br, 7);
  isk = nqlrv(&br);
  (void)nqlrn(&r, 6);
  ss = nqlrv(&r);
  egi = nqlrv(&r);
  NQTEQI(nqlrend(&r), NQOK);
  /* bob's GroupSecrets: the joiner secret, then the welcome key */
  {
    nqlr s = ss;
    rc = NQEVRFY;
    while (s.n > 0 && s.err == NQOK && rc != NQOK) {
      nqlr ref = nqlrv(&s), k = nqlrv(&s), t = nqlrv(&s);
      (void)ref;
      rc = nqldwl(c, isk.p, "Welcome", egi.p, egi.n, k.p, k.n, t.p, t.n, &gs);
    }
    NQTEQI(rc, NQOK);
  }
  r.p = gs.p, r.n = gs.n, r.err = NQOK;
  {
    nqlr js = nqlrv(&r);
    NQTEQI(nqlksj(c, js.p, NULL, NULL, 0, &e), NQOK);
  }
  NQTEQI(nqlxwl(c, e.welc, c->nh, "key", NULL, 0, wk, c->nk), NQOK);
  NQTEQI(nqlxwl(c, e.welc, c->nh, "nonce", NULL, 0, wn, NQLNN), NQOK);
  nqlwput(&gi, egi.p, egi.n);
  NQTEQI(nqlopen(c, wk, wn, NULL, 0, egi.p, egi.n, gi.p), NQOK);
  gi.n = egi.n - NQLTAG;
  /* the GroupInfo, apart */
  r.p = gi.p, r.n = gi.n, r.err = NQOK;
  (void)nqlr16(&r), (void)nqlr16(&r);
  v.gid = nqlrv(&r);
  v.ep = nqlr64(&r);
  v.th = nqlrv(&r);
  v.cth = nqlrv(&r);
  (void)nqlrv(&r);
  v.ext = nqlrv(&r);
  v.tag = nqlrv(&r);
  v.signer = nqlr32(&r);
  (void)nqlrv(&r);
  NQTEQI(nqlrend(&r), NQOK);
  memcpy(th, v.th.p, c->nh);
  mod(c, &v, &ext, th);
  /* together again, signed by alice and sealed */
  nqlw16(&ngi, 1);
  nqlw16(&ngi, CS);
  nqlwv(&ngi, v.gid.p, v.gid.n);
  nqlw64(&ngi, v.ep);
  nqlwv(&ngi, th, c->nh);
  nqlwv(&ngi, v.cth.p, v.cth.n);
  nqlwv(&ngi, NULL, 0);
  nqlwv(&ngi, ext.p, ext.n);
  nqlwv(&ngi, v.tag.p, v.tag.n);
  nqlw32(&ngi, v.signer);
  NQTEQI(ngi.err, NQOK);
  NQTEQI(nqlswl(c, f->a.ssk, "GroupInfoTBS", ngi.p, ngi.n, sig), NQOK);
  nqlwv(&ngi, sig, c->ssig);
  nqlwput(&egn, ngi.p, ngi.n);
  for (int i = 0; i < NQLTAG; i++) nqlw8(&egn, 0);
  NQTEQI(nqlseal(c, wk, wn, NULL, 0, ngi.p, ngi.n, egn.p), NQOK);
  /* the secrets were encrypted with the old GroupInfo as context:
   * encrypt bob's again with the new one */
  nqlw16(&wel, 1);
  nqlw16(&wel, 3);
  nqlw16(&wel, CS);
  {
    size_t m = nqlwbeg(&wel);
    uint8_t ref[NQLHMAX];
    nqlr kr = {f->bsec, f->bsecn, NQOK};
    (void)nqlrn(&kr, 7);
    (void)nqlrv(&kr), (void)nqlrv(&kr);
    {
      nqlr kp = nqlrv(&kr);
      NQTEQI(nqlref(c, "MLS 1.0 KeyPackage Reference", kp.p, kp.n, ref),
             NQOK);
      /* bob's init key: the KeyPackage's after version and suite */
      nqlr kq = {kp.p + 4, kp.n - 4, NQOK}, ik = nqlrv(&kq);
      nqlwv(&wel, ref, c->nh);
      NQTEQI(nqlewl(c, &wel, ik.p, ik.n, "Welcome", egn.p, egn.n, gs.p,
                    gs.n),
             NQOK);
    }
    nqlwend(&wel, m);
  }
  nqlwv(&wel, egn.p, egn.n);
  NQTEQI(wel.err, NQOK);
  rc = nqgrjoin(&g, f->b.id, f->b.idn, f->bsec, f->bsecn, wel.p, wel.n);
  nqgrfree(g);
  nqwipe(&e, sizeof e);
  free(sig);
  nqlwfree(&gs), nqlwfree(&gi), nqlwfree(&ngi), nqlwfree(&ext);
  nqlwfree(&egn), nqlwfree(&wel);
  return rc;
}

static void same(const nqlcs *c, gin *g, nqlw *ext, uint8_t *th) {
  (void)c, (void)th;
  nqlwput(ext, g->ext.p, g->ext.n);
}

/* the ratchet_tree extension twice */
static void twice(const nqlcs *c, gin *g, nqlw *ext, uint8_t *th) {
  (void)c, (void)th;
  nqlwput(ext, g->ext.p, g->ext.n);
  nqlwput(ext, g->ext.p, g->ext.n);
}

/* the first non-blank parent below the root (alice's, over her leaf)
 * given 200 unmerged leaves that are not leaves of the tree; alice's
 * leaf's parent hash and the tree hash to match, so that the tree
 * passes the checks before the parent-hash check of the root, whose
 * resolution of that parent then holds 201 nodes */
static void badum(const nqlcs *c, gin *g, nqlw *ext, uint8_t *th) {
  nqlr r = g->ext, x;
  nqltree t;
  uint32_t k, x0 = 0;
  (void)nqlr16(&r);
  x = nqlrv(&r);
  NQTEQI(nqltdec(&t, &x), NQOK);
  for (k = 1; k < nqltwid(t.nl); k += 2)
    if (t.nd[k].t == 2 && k != nqltroot(t.nl)) {
      x0 = k;
      break;
    }
  NQTCHK(x0 != 0);
  nqfree(t.nd[x0].um, t.nd[x0].umn * sizeof(uint32_t));
  t.nd[x0].um = nqmal(200 * sizeof(uint32_t));
  /* leaves 2 to 201: under neither child, so the parent stays
   * parent-hash valid once alice's leaf carries its new parent hash */
  for (k = 0; k < 200; k++) t.nd[x0].um[k] = k + 2;
  t.nd[x0].umn = 200;
  {
    uint8_t ph[NQLHMAX];
    nqlnode *l = &t.nd[nqltleft(x0)];
    NQTEQI(l->l.src, 3);
    NQTEQI(nqltph(c, &t, x0, nqltright(x0), ph), NQOK);
    memcpy(l->raw + (l->l.ph - l->raw), ph, c->nh);
  }
  NQTEQI(nqlthash(c, &t, nqltroot(t.nl), NULL, 0, th), NQOK);
  nqlw16(ext, 2);
  {
    size_t m = nqlwbeg(ext);
    NQTEQI(nqltenc(&t, ext), NQOK);
    nqlwend(ext, m);
  }
  nqltfree(&t);
}

/* a tree whose encoding is n nodes, only the last non-blank */
static int bign(uint32_t n) {
  nqlw w = {0};
  nqltree t;
  nqlr r;
  int rc;
  size_t m = nqlwbeg(&w);
  for (uint32_t i = 0; i + 1 < n; i++) nqlw8(&w, 0);
  /* a leaf of the right form: keys, basic credential, capabilities,
   * source update, no extensions, a signature */
  nqlw8(&w, 1);
  nqlw8(&w, 1);
  nqlwv(&w, "k", 1);
  nqlwv(&w, "s", 1);
  nqlw16(&w, 1);
  nqlwv(&w, "x", 1);
  for (int i = 0; i < 5; i++) nqlwv(&w, NULL, 0);
  nqlw8(&w, 2);
  nqlwv(&w, NULL, 0);
  nqlwv(&w, "g", 1);
  nqlwend(&w, m);
  r.p = w.p, r.n = w.n, r.err = NQOK;
  rc = nqltdec(&t, &r);
  if (rc == NQOK) nqltfree(&t);
  nqlwfree(&w);
  return rc;
}

/* a parent's unmerged leaf outside it, or past the tree, is refused when
 * the tree is read: a resolution would otherwise outgrow its array */
static void umleaf(void) {
  /* leaves 0 and 1 and their parent, which lists leaf 5 and leaf 1 */
  static const uint32_t bad[2][2] = {{5, 0}, {0, 1}};
  for (int b = 0; b < 2; b++) {
    nqlw w = {0};
    nqltree t;
    nqlr r;
    size_t m = nqlwbeg(&w);
    for (int i = 0; i < 3; i++) {
      nqlw8(&w, 1);
      if (i == 1) {
        size_t u;
        nqlw8(&w, 2);
        nqlwv(&w, "p", 1);
        nqlwv(&w, NULL, 0);
        u = nqlwbeg(&w);
        nqlw32(&w, bad[b][0]);
        if (b == 1) nqlw32(&w, bad[b][1]);
        nqlwend(&w, u);
        continue;
      }
      nqlw8(&w, 1);
      nqlwv(&w, "k", 1);
      nqlwv(&w, "s", 1);
      nqlw16(&w, 1);
      nqlwv(&w, "x", 1);
      for (int j = 0; j < 5; j++) nqlwv(&w, NULL, 0);
      nqlw8(&w, 2);
      nqlwv(&w, NULL, 0);
      nqlwv(&w, "g", 1);
    }
    nqlwend(&w, m);
    r.p = w.p, r.n = w.n, r.err = NQOK;
    /* b 0: leaf 5 of a two-leaf tree; b 1: leaves 0 and 1, both under
     * the parent: well formed */
    if (b == 0) {
      NQTCHK(nqltdec(&t, &r) != NQOK);
    } else {
      NQTEQI(nqltdec(&t, &r), NQOK);
      nqltfree(&t);
    }
    nqlwfree(&w);
  }
}

/* the last generation of a ratchet: no key for it, so the ratchet never
 * wraps to generation 0 */
static void lastgen(void) {
  const nqlcs *c = nqlcs_(CS);
  uint8_t enc[NQLHMAX] = {1}, key[NQLKMAX], nonce[NQLNN];
  nqlst s;
  NQTEQI(nqlstini(&s, c, enc, 2), NQOK);
  NQTEQI(nqlstkey(&s, c, 1, 1, 0, key, nonce), NQOK);
  s.app[1].gen = UINT32_MAX - 1;
  NQTEQI(nqlstkey(&s, c, 1, 1, UINT32_MAX - 1, key, nonce), NQOK);
  NQTEQI(nqlstadv(&s, c, 1, 1, UINT32_MAX - 1), NQOK);
  NQTEQI(s.app[1].gen, UINT32_MAX);
  NQTEQI(nqlstkey(&s, c, 1, 1, UINT32_MAX, key, nonce), NQELIM);
  NQTEQI(nqlstadv(&s, c, 1, 1, UINT32_MAX), NQELIM);
  NQTEQI(s.app[1].gen, UINT32_MAX);
  NQTCHK(nqlstkey(&s, c, 1, 1, 0, key, nonce) != NQOK);
  nqlstfree(&s);
}

int main(void) {
  fix f;
  mkfix(&f);
  /* the round trip itself joins */
  NQTEQI(rejoin(&f, same), NQOK);
  /* a GroupInfo with two ratchet_tree extensions */
  NQTEQI(rejoin(&f, twice), NQEVRFY);
  /* unmerged leaves that are not the parent's: refused, not a heap
   * overflow in the parent-hash check */
  NQTEQI(rejoin(&f, badum), NQEVRFY);
  umleaf();
  /* trees past NQLMAXL leaves are refused before anything is allocated
   * for them; the largest allowed is read */
  NQTEQI(bign(2 * NQLMAXL - 1), NQOK);
  NQTCHK(bign(2 * NQLMAXL + 1) != NQOK);
  NQTCHK(bign((1u << 20) + 1) != NQOK);
  lastgen();
  return nqtdone("tmlsx");
}
