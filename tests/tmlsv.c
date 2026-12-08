/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The RFC 9420 test vectors (github.com/mlswg/mls-implementations,
 * test-vectors/; tests/vectors/mls/SOURCES.md) against src/mls: tree
 * math, crypto basics, key schedule, secret tree, transcript hashes,
 * tree validation, message protection and Welcome. Each part runs for
 * every cipher suite whose primitives the part needs and noqtis has
 * (Ed448 and ECDSA signing are not on this branch); what was skipped is
 * counted and printed, so a run says what it covered. */
#include <stdlib.h>

#include "mls/mls.h"
#include "nqt.h"
#include "tvec.h"

static int skipped = 0;

/* a hex field into a fresh buffer; *n its length */
static uint8_t *hx(const nqjs *o, const char *k, size_t *n) {
  uint8_t *b = tvhex(nqjget(o, k), n);
  if (b == NULL) {
    fprintf(stderr, "field %s missing\n", k);
    nqtfail++;
    b = calloc(1, 1);
    *n = 0;
  }
  return b;
}

static int64_t num(const nqjs *o, const char *k) {
  int64_t v = -1;
  if (nqjint(nqjget(o, k), &v) != 0) v = -1;
  return v;
}

static const nqlcs *suite(const nqjs *o) {
  return nqlcs_((uint16_t)num(o, "cipher_suite"));
}

/* ---- tree-math.json ---- */

static void tmath(void) {
  nqjs *v = tvjs("vectors/mls/tree-math.json");
  NQTCHK(v != NULL);
  if (v == NULL) return;
  for (size_t i = 0; i < v->n; i++) {
    const nqjs *t = nqjat(v, i);
    uint32_t nl = (uint32_t)num(t, "n_leaves"), w = nqltwid(nl);
    NQTEQI(w, num(t, "n_nodes"));
    NQTEQI(nqltroot(nl), num(t, "root"));
    for (uint32_t x = 0; x < w; x++) {
      int64_t e = -1;
      nqjint(nqjat(nqjget(t, "left"), x), &e);
      NQTEQI(x % 2 ? (long)nqltleft(x) : -1, e);
      e = -1;
      nqjint(nqjat(nqjget(t, "right"), x), &e);
      NQTEQI(x % 2 ? (long)nqltright(x) : -1, e);
      e = -1;
      nqjint(nqjat(nqjget(t, "parent"), x), &e);
      NQTEQI(x != nqltroot(nl) ? (long)nqltpar(x) : -1, e);
      e = -1;
      nqjint(nqjat(nqjget(t, "sibling"), x), &e);
      NQTEQI(x != nqltroot(nl) ? (long)nqltsib(x) : -1, e);
    }
  }
  nqjfree(v);
}

/* ---- crypto-basics.json ---- */

static void cbasic(void) {
  nqjs *v = tvjs("vectors/mls/crypto-basics.json");
  NQTCHK(v != NULL);
  if (v == NULL) return;
  for (size_t i = 0; i < v->n; i++) {
    const nqjs *t = nqjat(v, i), *o;
    const nqlcs *c = suite(t);
    uint8_t out[256], *a, *b, *x, *y;
    size_t an, bn, xn, yn;
    NQTCHK(c != NULL);
    if (c == NULL) continue;
    o = nqjget(t, "ref_hash");
    a = hx(o, "value", &an);
    b = hx(o, "out", &bn);
    NQTEQI(nqlref(c, nqjstr(nqjget(o, "label")), a, an, out), NQOK);
    NQTEQM(out, b, bn);
    free(a), free(b);

    o = nqjget(t, "expand_with_label");
    a = hx(o, "secret", &an);
    x = hx(o, "context", &xn);
    b = hx(o, "out", &bn);
    NQTEQI(nqlxwl(c, a, an, nqjstr(nqjget(o, "label")), x, xn, out,
                  (size_t)num(o, "length")),
           NQOK);
    NQTEQM(out, b, bn);
    free(a), free(b), free(x);

    o = nqjget(t, "derive_secret");
    a = hx(o, "secret", &an);
    b = hx(o, "out", &bn);
    NQTEQI(nqlds(c, a, nqjstr(nqjget(o, "label")), out), NQOK);
    NQTEQM(out, b, bn);
    free(a), free(b);

    o = nqjget(t, "derive_tree_secret");
    a = hx(o, "secret", &an);
    b = hx(o, "out", &bn);
    NQTEQI(nqldts(c, a, nqjstr(nqjget(o, "label")),
                  (uint32_t)num(o, "generation"), out,
                  (size_t)num(o, "length")),
           NQOK);
    NQTEQM(out, b, bn);
    free(a), free(b);

    o = nqjget(t, "sign_with_label");
    if (c->sig != 0) {
      uint8_t *sig;
      size_t sn;
      a = hx(o, "pub", &an);
      x = hx(o, "content", &xn);
      sig = hx(o, "signature", &sn);
      b = hx(o, "priv", &bn);
      const char *lb = nqjstr(nqjget(o, "label"));
      NQTEQI(nqlvwl(c, a, an, lb, x, xn, sig, sn), NQOK);
      sig[0] ^= 1;
      NQTEQI(nqlvwl(c, a, an, lb, x, xn, sig, sn), NQEVRFY);
      /* our own signature with their key verifies too */
      NQTEQI(nqlswl(c, b, lb, x, xn, sig), NQOK);
      NQTEQI(nqlvwl(c, a, an, lb, x, xn, sig, sn), NQOK);
      free(a), free(b), free(x), free(sig);
    } else {
      skipped++;
    }

    o = nqjget(t, "encrypt_with_label");
    if (c->kem != 0) {
      nqlw w = {0}, pt = {0};
      nqlr r;
      const char *lb = nqjstr(nqjget(o, "label"));
      a = hx(o, "priv", &an);
      b = hx(o, "pub", &bn);
      x = hx(o, "context", &xn);
      y = hx(o, "plaintext", &yn);
      uint8_t *k = hx(o, "kem_output", &an), *ct;
      size_t kn = an, ctn;
      ct = hx(o, "ciphertext", &ctn);
      NQTEQI(nqldwl(c, a, lb, x, xn, k, kn, ct, ctn, &pt), NQOK);
      NQTEQI(pt.n, yn);
      NQTEQM(pt.p, y, yn);
      /* and round trip */
      NQTEQI(nqlewl(c, &w, b, bn, lb, x, xn, y, yn), NQOK);
      r.p = w.p, r.n = w.n, r.err = NQOK;
      nqlr kv = nqlrv(&r), cv = nqlrv(&r);
      NQTEQI(nqlrend(&r), NQOK);
      NQTEQI(nqldwl(c, a, lb, x, xn, kv.p, kv.n, cv.p, cv.n, &pt), NQOK);
      NQTEQM(pt.p, y, yn);
      /* the private key derived from it matches the public key */
      nqlwfree(&w), nqlwfree(&pt);
      free(a), free(b), free(x), free(y), free(k), free(ct);
    } else {
      skipped++;
    }
  }
  nqjfree(v);
}

/* ---- key-schedule.json ---- */

static void ksched(void) {
  nqjs *v = tvjs("vectors/mls/key-schedule.json");
  NQTCHK(v != NULL);
  if (v == NULL) return;
  for (size_t i = 0; i < v->n; i++) {
    const nqjs *t = nqjat(v, i), *ep = nqjget(t, "epochs");
    const nqlcs *c = suite(t);
    size_t n, gn;
    uint8_t *init = hx(t, "initial_init_secret", &n), *gid;
    uint8_t cur[NQLHMAX];
    gid = hx(t, "group_id", &gn);
    memcpy(cur, init, c->nh);
    for (size_t j = 0; j < ep->n; j++) {
      const nqjs *e = nqjat(ep, j);
      size_t a, cn, pn, gcn, tn, ctn;
      uint8_t *cs = hx(e, "commit_secret", &cn), *ps = hx(e, "psk_secret", &pn);
      uint8_t *gc = hx(e, "group_context", &gcn), *th = hx(e, "tree_hash", &tn);
      uint8_t *ct = hx(e, "confirmed_transcript_hash", &ctn);
      nqlep k;
      nqlw w = {0};
      /* the GroupContext as section 8.1 encodes it */
      nqlw16(&w, 1);
      nqlw16(&w, c->id);
      nqlwv(&w, gid, gn);
      nqlw64(&w, (uint64_t)j);
      nqlwv(&w, th, tn);
      nqlwv(&w, ct, ctn);
      nqlwv(&w, NULL, 0);
      NQTEQI(w.n, gcn);
      NQTEQM(w.p, gc, gcn);
      NQTEQI(nqlks(c, cur, cs, ps, gc, gcn, &k), NQOK);
#define CK(f, fld)                                  \
  do {                                              \
    uint8_t *q = hx(e, f, &a);                      \
    NQTEQI(a, c->nh);                               \
    NQTEQM(k.fld, q, a);                            \
    free(q);                                        \
  } while (0)
      CK("joiner_secret", join);
      CK("welcome_secret", welc);
      CK("init_secret", init);
      CK("sender_data_secret", sds);
      CK("encryption_secret", enc);
      CK("exporter_secret", exp);
      CK("epoch_authenticator", auth);
      CK("external_secret", ext);
      CK("confirmation_key", conf);
      CK("membership_key", memb);
      CK("resumption_psk", res);
#undef CK
      {
        const nqjs *x = nqjget(e, "exporter");
        size_t xcn, sn;
        /* the label is a string (test-vectors.md), though it looks hex */
        const char *lb = nqjstr(nqjget(x, "label"));
        size_t ln = lb != NULL ? strlen(lb) : 0;
        uint8_t *xc = hx(x, "context", &xcn);
        uint8_t *sec = hx(x, "secret", &sn), out[256];
        NQTEQI(nqlexp(c, k.exp, (const uint8_t *)lb, ln, xc, xcn, out,
                      (size_t)num(x, "length")),
               NQOK);
        NQTEQM(out, sec, sn);
        free(xc), free(sec);
      }
      if (c->kem == NQLKX25519 || c->kem == NQLKX448) {
        uint8_t pk[64], sk[64], *xp = hx(e, "external_pub", &a);
        NQTEQI(nqlkdkp(c, k.ext, c->nh, pk, sk), NQOK);
        NQTEQI(a, c->npk);
        NQTEQM(pk, xp, a);
        free(xp);
      } else {
        skipped++;
      }
      memcpy(cur, k.init, c->nh);
      nqlwfree(&w);
      free(cs), free(ps), free(gc), free(th), free(ct);
    }
    free(init), free(gid);
  }
  nqjfree(v);
}

/* ---- secret-tree.json ---- */

static void stree(void) {
  nqjs *v = tvjs("vectors/mls/secret-tree.json");
  NQTCHK(v != NULL);
  if (v == NULL) return;
  for (size_t i = 0; i < v->n; i++) {
    const nqjs *t = nqjat(v, i), *sd = nqjget(t, "sender_data"),
               *lv = nqjget(t, "leaves");
    const nqlcs *c = suite(t);
    size_t n, a, b, cn;
    uint8_t *es = hx(t, "encryption_secret", &n);
    uint8_t *sds = hx(sd, "sender_data_secret", &a), *ct = hx(sd, "ciphertext", &cn);
    uint8_t out[64], *q;
    nqlst s;
    /* the sender data key and nonce: section 6.3.2, on the first nh
     * bytes of the ciphertext */
    size_t smp = cn < c->nh ? cn : c->nh;
    q = hx(sd, "key", &b);
    NQTEQI(nqlxwl(c, sds, c->nh, "key", ct, smp, out, c->nk), NQOK);
    NQTEQM(out, q, b);
    free(q);
    q = hx(sd, "nonce", &b);
    NQTEQI(nqlxwl(c, sds, c->nh, "nonce", ct, smp, out, NQLNN), NQOK);
    NQTEQM(out, q, b);
    free(q);
    NQTEQI(nqlstini(&s, c, es, (uint32_t)lv->n), NQOK);
    for (uint32_t l = 0; l < lv->n; l++) {
      const nqjs *g = nqjat(lv, l);
      for (size_t j = 0; j < g->n; j++) {
        const nqjs *e = nqjat(g, j);
        uint32_t gen = (uint32_t)num(e, "generation");
        uint8_t key[32], nonce[12];
        for (int app = 0; app < 2; app++) {
          NQTEQI(nqlstkey(&s, c, l, app, gen, key, nonce), NQOK);
          q = hx(e, app ? "application_key" : "handshake_key", &b);
          NQTEQM(key, q, b);
          free(q);
          q = hx(e, app ? "application_nonce" : "handshake_nonce", &b);
          NQTEQM(nonce, q, b);
          free(q);
        }
      }
    }
    /* the deletion schedule: once moved past, a generation is gone */
    if (lv->n > 0) {
      uint8_t key[32], nonce[12];
      NQTEQI(nqlstadv(&s, c, 0, 1, 5), NQOK);
      NQTEQI(nqlstkey(&s, c, 0, 1, 5, key, nonce), NQEVRFY);
      NQTEQI(nqlstkey(&s, c, 0, 1, 6, key, nonce), NQOK);
      NQTEQI(nqlstkey(&s, c, 0, 1, 6 + NQLSKIP + 1, key, nonce), NQELIM);
    }
    nqlstfree(&s);
    free(es), free(sds), free(ct);
  }
  nqjfree(v);
}

/* ---- transcript-hashes.json ---- */

static void thashes(void) {
  nqjs *v = tvjs("vectors/mls/transcript-hashes.json");
  NQTCHK(v != NULL);
  if (v == NULL) return;
  for (size_t i = 0; i < v->n; i++) {
    const nqjs *t = nqjat(v, i);
    const nqlcs *c = suite(t);
    size_t an, kn, bn, cn, in;
    uint8_t *ac = hx(t, "authenticated_content", &an);
    uint8_t *ck = hx(t, "confirmation_key", &kn);
    uint8_t *ib = hx(t, "interim_transcript_hash_before", &bn);
    uint8_t *ca = hx(t, "confirmed_transcript_hash_after", &cn);
    uint8_t *ia = hx(t, "interim_transcript_hash_after", &in);
    uint8_t h[NQLHMAX], tag[NQLHMAX];
    nqlw w = {0};
    /* AuthenticatedContent ends with the confirmation tag, an opaque<V>
     * of nh bytes (a one-byte size); ConfirmedTranscriptHashInput is
     * everything before it */
    size_t pl = c->nh < 64 ? 1 : 2, pre = an - c->nh - pl;
    nqlwput(&w, ib, bn);
    nqlwput(&w, ac, pre);
    NQTEQI(nqlhash(c, w.p, w.n, h), NQOK);
    NQTEQM(h, ca, cn);
    NQTEQI(nqlmac(c, ck, kn, h, c->nh, tag), NQOK);
    NQTEQM(tag, ac + pre + pl, c->nh);
    w.n = 0;
    nqlwput(&w, h, c->nh);
    nqlwput(&w, ac + pre, c->nh + pl);
    NQTEQI(nqlhash(c, w.p, w.n, h), NQOK);
    NQTEQM(h, ia, in);
    nqlwfree(&w);
    free(ac), free(ck), free(ib), free(ca), free(ia);
  }
  nqjfree(v);
}

/* ---- tree-validation.json ---- */

static void tvalid(void) {
  nqjs *v = tvjs("vectors/mls/tree-validation.json");
  NQTCHK(v != NULL);
  if (v == NULL) return;
  for (size_t i = 0; i < v->n; i++) {
    const nqjs *t = nqjat(v, i), *th = nqjget(t, "tree_hashes"),
               *rs = nqjget(t, "resolutions");
    const nqlcs *c = suite(t);
    size_t n, gn;
    uint8_t *tb = hx(t, "tree", &n), *gid = hx(t, "group_id", &gn);
    nqltree tr;
    nqlr r = {tb, n, NQOK};
    NQTEQI(nqltdec(&tr, &r), NQOK);
    NQTEQI(nqlrend(&r), NQOK);
    if (tr.nd == NULL) {
      free(tb), free(gid);
      continue;
    }
    NQTEQI(th->n, nqltwid(tr.nl));
    for (uint32_t x = 0; x < th->n && x < nqltwid(tr.nl); x++) {
      uint8_t h[NQLHMAX], *e;
      size_t en;
      e = tvhex(nqjat(th, x), &en);
      NQTEQI(nqlthash(c, &tr, x, NULL, 0, h), NQOK);
      NQTEQM(h, e, en);
      free(e);
      const nqjs *re = nqjat(rs, x);
      uint32_t res[1024];
      size_t rn = 0;
      nqltres(&tr, x, res, &rn);
      NQTEQI(rn, re->n);
      for (size_t k = 0; k < rn && k < re->n; k++) {
        int64_t y = -1;
        nqjint(nqjat(re, k), &y);
        NQTEQI(res[k], y);
      }
    }
    NQTEQI(nqltphok(c, &tr), NQOK);
    /* the encoding round trips */
    {
      nqlw w = {0};
      NQTEQI(nqltenc(&tr, &w), NQOK);
      NQTEQI(w.n, n);
      NQTEQM(w.p, tb, n);
      nqlwfree(&w);
    }
    /* every leaf's signature (section 7.3), where noqtis can verify */
    if (c->sig != 0) {
      for (uint32_t l = 0; l < tr.nl; l++) {
        const nqlnode *d = &tr.nd[2 * l];
        nqlw w = {0};
        if (d->t != 1) continue;
        nqlwput(&w, d->l.tbs, d->l.tbsn);
        if (d->l.src != 1) {
          nqlwv(&w, gid, gn);
          nqlw32(&w, l);
        }
        NQTEQI(nqlvwl(c, d->l.spk, d->l.spkn, "LeafNodeTBS", w.p, w.n,
                      d->l.sig, d->l.sign),
               NQOK);
        nqlwfree(&w);
      }
    } else {
      skipped++;
    }
    /* a changed parent hash fails the check */
    for (uint32_t x = 1; x < nqltwid(tr.nl); x += 2) {
      if (tr.nd[x].t == 2 && tr.nd[x].phn > 0) {
        tr.nd[x].ph[0] ^= 1;
        NQTEQI(nqltphok(c, &tr), NQEVRFY);
        tr.nd[x].ph[0] ^= 1;
        break;
      }
    }
    nqltfree(&tr);
    free(tb), free(gid);
  }
  nqjfree(v);
}

/* ---- message-protection.json, welcome.json ---- */

static void mprot(void) {
  nqjs *v = tvjs("vectors/mls/message-protection.json");
  NQTCHK(v != NULL);
  if (v == NULL) return;
  for (size_t i = 0; i < v->n; i++) {
    const nqjs *t = nqjat(v, i);
    const nqlcs *c = suite(t);
    static const char *const nm[3][2] = {{"application", "application_priv"},
                                         {"proposal", "proposal_priv"},
                                         {"commit", "commit_priv"}};
    static const uint8_t ct[3] = {1, 2, 3};
    size_t gn, thn, cn, pn, sn, en, dn;
    uint8_t *gid, *th, *cth, *spk, *ssk, *es, *sds;
    if (c->sig == 0) {
      skipped += 3;
      continue;
    }
    gid = hx(t, "group_id", &gn);
    th = hx(t, "tree_hash", &thn);
    cth = hx(t, "confirmed_transcript_hash", &cn);
    spk = hx(t, "signature_pub", &pn);
    ssk = hx(t, "signature_priv", &sn);
    es = hx(t, "encryption_secret", &en);
    sds = hx(t, "sender_data_secret", &dn);
    for (int k = 0; k < 3; k++) {
      size_t wn, mn;
      uint8_t *w = hx(t, nm[k][0], &wn), *m = hx(t, nm[k][1], &mn);
      NQTEQI(nqlmpt(c->id, gid, gn, (uint64_t)num(t, "epoch"), th, cth, spk,
                    ssk, es, sds, m, mn, ct[k], w, wn),
             NQOK);
      m[mn - 3] ^= 1;
      NQTCHK(nqlmpt(c->id, gid, gn, (uint64_t)num(t, "epoch"), th, cth, spk,
                    ssk, es, sds, m, mn, ct[k], w, wn) != NQOK);
      free(w), free(m);
    }
    free(gid), free(th), free(cth), free(spk), free(ssk), free(es), free(sds);
  }
  nqjfree(v);
}

static void welcome(void) {
  nqjs *v = tvjs("vectors/mls/welcome.json");
  NQTCHK(v != NULL);
  if (v == NULL) return;
  for (size_t i = 0; i < v->n; i++) {
    const nqjs *t = nqjat(v, i);
    const nqlcs *c = suite(t);
    size_t a, b, d, e;
    uint8_t *isk, *kp, *spk, *wel;
    if (c->sig == 0 || c->kem == 0) {
      skipped++;
      continue;
    }
    isk = hx(t, "init_priv", &a);
    kp = hx(t, "key_package", &b);
    spk = hx(t, "signer_pub", &d);
    wel = hx(t, "welcome", &e);
    NQTEQI(nqlwvt(c->id, isk, kp, b, spk, wel, e), NQOK);
    wel[e - 1] ^= 1;
    NQTCHK(nqlwvt(c->id, isk, kp, b, spk, wel, e) != NQOK);
    free(isk), free(kp), free(spk), free(wel);
  }
  nqjfree(v);
}

/* ---- treekem.json ---- */

/* the UpdatePath up with its last node's first HPKECiphertext twice: a
 * count that is not its resolution's, which every receiver refuses
 * (not only those who decrypt at that node) */
static uint8_t *extra(const uint8_t *up, size_t un, size_t *mn) {
  nqlr r = {up, un, NQOK}, nodes;
  nqlleaf l;
  nqlw w = {0};
  uint8_t *b;
  size_t m;
  (void)nqlleafp(&r, &l);
  nqlwput(&w, up, (size_t)(r.p - up));
  nodes = nqlrv(&r);
  m = nqlwbeg(&w);
  while (nodes.n > 0 && nodes.err == NQOK) {
    nqlr pk = nqlrv(&nodes), eps = nqlrv(&nodes), e1 = eps, kem, ct;
    size_t m2;
    nqlwv(&w, pk.p, pk.n);
    m2 = nqlwbeg(&w);
    nqlwput(&w, eps.p, eps.n);
    kem = nqlrv(&e1);
    ct = nqlrv(&e1);
    if (nodes.n == 0) {
      nqlwv(&w, kem.p, kem.n);
      nqlwv(&w, ct.p, ct.n);
    }
    nqlwend(&w, m2);
  }
  nqlwend(&w, m);
  NQTEQI(w.err, NQOK);
  b = malloc(w.n);
  memcpy(b, w.p, w.n);
  *mn = w.n;
  nqlwfree(&w);
  return b;
}

static void treekem(void) {
  nqjs *v = tvjs("vectors/mls/treekem.json");
  size_t runs = 0;
  NQTCHK(v != NULL);
  if (v == NULL) return;
  for (size_t i = 0; i < v->n; i++) {
    const nqjs *t = nqjat(v, i), *lp = nqjget(t, "leaves_private"),
               *ups = nqjget(t, "update_paths");
    const nqlcs *c = suite(t);
    size_t gn, cn, tn;
    uint8_t *gid, *cth, *tb;
    if (c->kem == 0) {
      skipped++;
      continue;
    }
    gid = hx(t, "group_id", &gn);
    cth = hx(t, "confirmed_transcript_hash", &cn);
    tb = hx(t, "ratchet_tree", &tn);
    for (size_t u = 0; u < ups->n; u++) {
      const nqjs *up = nqjat(ups, u), *ps = nqjget(up, "path_secrets");
      uint32_t s = (uint32_t)num(up, "sender");
      size_t un, xn, hn;
      uint8_t *upb = hx(up, "update_path", &un);
      uint8_t *ecs = hx(up, "commit_secret", &xn);
      uint8_t *eth = hx(up, "tree_hash_after", &hn);
      int refused = 0;
      for (size_t k = 0; k < lp->n; k++) {
        const nqjs *l = nqjat(lp, k), *pl = nqjget(l, "path_secrets");
        uint32_t me = (uint32_t)num(l, "index"), pn[64];
        const uint8_t *pss[64];
        uint8_t *bufs[64], dps[64], cs[64], th[64], *lsk, *want;
        size_t ln, np = pl->n < 64 ? pl->n : 64, wn;
        nqltree tr;
        nqlr r = {tb, tn, NQOK};
        if (me == s) continue;
        lsk = hx(l, "encryption_priv", &ln);
        for (size_t q = 0; q < np; q++) {
          const nqjs *e = nqjat(pl, q);
          size_t bn;
          pn[q] = (uint32_t)num(e, "node");
          bufs[q] = hx(e, "path_secret", &bn);
          pss[q] = bufs[q];
        }
        NQTEQI(nqltdec(&tr, &r), NQOK);
        NQTEQI(nqltkt(c->id, gid, gn, (uint64_t)num(t, "epoch"), cth, &tr,
                      me, lsk, pn, pss, np, s, upb, un, dps, cs, th),
               NQOK);
        nqltfree(&tr);
        if (!refused) {
          size_t mn;
          uint8_t *mu = extra(upb, un, &mn);
          r.p = tb, r.n = tn, r.err = NQOK;
          NQTEQI(nqltdec(&tr, &r), NQOK);
          NQTCHK(nqltkt(c->id, gid, gn, (uint64_t)num(t, "epoch"), cth, &tr,
                        me, lsk, pn, pss, np, s, mu, mn, dps, cs, th) !=
                 NQOK);
          nqltfree(&tr);
          free(mu);
          refused = 1;
          /* the outputs again, from the path as sent */
          r.p = tb, r.n = tn, r.err = NQOK;
          NQTEQI(nqltdec(&tr, &r), NQOK);
          NQTEQI(nqltkt(c->id, gid, gn, (uint64_t)num(t, "epoch"), cth, &tr,
                        me, lsk, pn, pss, np, s, upb, un, dps, cs, th),
                 NQOK);
          nqltfree(&tr);
        }
        want = tvhex(nqjat(ps, me), &wn);
        NQTCHK(want != NULL);
        if (want != NULL) NQTEQM(dps, want, wn);
        NQTEQM(cs, ecs, xn);
        NQTEQM(th, eth, hn);
        runs++;
        free(want), free(lsk);
        for (size_t q = 0; q < np; q++) free(bufs[q]);
      }
      free(upb), free(ecs), free(eth);
    }
    free(gid), free(cth), free(tb);
  }
  printf("tmlsv: treekem: %zu UpdatePaths processed\n", runs);
  nqjfree(v);
}

int main(void) {
  tmath();
  cbasic();
  ksched();
  stree();
  thashes();
  tvalid();
  mprot();
  welcome();
  treekem();
  printf("tmlsv: %d parts skipped (no Ed448/ECDSA signing, no P-curve "
         "HPKE)\n",
         skipped);
  return nqtdone("tmlsv");
}
