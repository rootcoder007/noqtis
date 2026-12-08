/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Group messaging (nqid*, nqgr*) through the public API, as members
 * see it: a group of three, messages each way, removal (the removed
 * member cannot read on), an update after a leaked state (the leaked
 * copy cannot read on), tampered, replayed and reordered messages
 * refused with the state unchanged, saved state, Welcome checks.
 * Runs for the default suite (NQGRPQ) and for 0x0022 and 0x0001; with
 * the argument "all", NQGRPQS too (SLH-DSA: about 20 s a signature). */
#include <stdlib.h>
#include <time.h>

#include "noqtis.h"
#include "nqt.h"

#define NOW ((uint64_t)1796000000) /* 2026-11 */

typedef struct {
  uint8_t id[40000];
  size_t idn;
  nqgr *g;
} mem;

static void mkid(mem *m, uint16_t cs, const char *name) {
  NQTEQI(nqidkg(cs, (const uint8_t *)name, strlen(name), m->id,
                sizeof m->id, &m->idn),
         NQOK);
  m->g = NULL;
}

/* a KeyPackage of m: public kp, secret sec (malloc'd) */
static void mkkp(mem *m, uint8_t **kp, size_t *kpn, uint8_t **sec,
                 size_t *secn) {
  NQTEQI(nqidkp(m->id, m->idn, NOW, 28, NULL, 0, kpn, NULL, 0, secn),
         NQEARG);
  *kp = malloc(*kpn);
  *sec = malloc(*secn);
  NQTEQI(nqidkp(m->id, m->idn, NOW, 28, *kp, *kpn, kpn, *sec, *secn, secn),
         NQOK);
}

/* the pending Commit or Welcome of g, malloc'd */
static uint8_t *out(nqgr *g, int which, size_t *n) {
  uint8_t *b;
  int rc = nqgrout(g, which, NULL, 0, n);
  NQTCHK(rc == NQOK || rc == NQEARG);
  b = malloc(*n + 1);
  NQTEQI(nqgrout(g, which, b, *n, n), NQOK);
  return b;
}

static uint8_t *enc(nqgr *g, const char *s, size_t *n) {
  uint8_t *b;
  NQTEQI(nqgrenc(g, (const uint8_t *)s, strlen(s), NULL, 0, n), NQEARG);
  b = malloc(*n);
  NQTEQI(nqgrenc(g, (const uint8_t *)s, strlen(s), b, *n, n), NQOK);
  return b;
}

/* opens in at g; the kind, and for an application message checks text */
static int dec(nqgr *g, const uint8_t *in, size_t n, const char *text,
               int *kind) {
  uint8_t *o = malloc(n + 1);
  uint32_t s;
  size_t l = 0;
  int rc = nqgrdec(g, in, n, kind, &s, o, n, &l);
  if (rc == NQOK && text != NULL && *kind == NQGRAPP) {
    NQTEQI(l, strlen(text));
    NQTEQM(o, text, l);
  }
  free(o);
  return rc;
}

static void sameauth(nqgr *a, nqgr *b) {
  nqgrinf x, y;
  NQTEQI(nqgrinfo(a, &x), NQOK);
  NQTEQI(nqgrinfo(b, &y), NQOK);
  NQTEQI(x.epoch, y.epoch);
  NQTEQI(x.authn, y.authn);
  NQTEQM(x.auth, y.auth, x.authn);
  NQTEQI(x.members, y.members);
}

static void group(uint16_t cs) {
  mem a, b, c;
  uint8_t *kp, *sec, *cm, *wel, *msg, *msg2, *kp2, *sec2;
  size_t kpn, secn, cmn, weln, mn, mn2, kp2n, sec2n;
  int kind;
  char fp[NQFPLEN], fp2[NQFPLEN];
  uint8_t key[32] = {1}, *sv;
  size_t svn;
  clock_t t0 = clock();

  mkid(&a, cs, "alice");
  mkid(&b, cs, "bob");
  mkid(&c, cs, "carol");
  NQTEQI(nqidfp(a.id, a.idn, fp), NQOK);
  NQTEQI(nqidfp(a.id, a.idn, fp2), NQOK);
  NQTEQM(fp, fp2, NQFPLEN);
  NQTEQI(strlen(fp), 30);
  NQTEQI(nqgrnew(&a.g, a.id, a.idn, (const uint8_t *)"g1", 2), NQOK);

  /* alice adds bob */
  mkkp(&b, &kp, &kpn, &sec, &secn);
  {
    uint16_t s;
    uint8_t nm[16];
    size_t nl;
    char f[NQFPLEN], g[NQFPLEN];
    NQTEQI(nqidkpi(kp, kpn, &s, nm, sizeof nm, &nl, f), NQOK);
    NQTEQI(s, cs);
    NQTEQI(nl, 3);
    NQTEQM(nm, "bob", 3);
    NQTEQI(nqidfp(b.id, b.idn, g), NQOK);
    NQTEQM(f, g, NQFPLEN);
    kp[kpn - 1] ^= 1;
    NQTEQI(nqidkpi(kp, kpn, &s, nm, sizeof nm, &nl, f), NQEVRFY);
    kp[kpn - 1] ^= 1;
  }
  {
    const uint8_t *k[1] = {kp};
    /* a KeyPackage out of its lifetime is refused */
    NQTEQI(nqgrcmt(a.g, k, &kpn, 1, NULL, 0, NOW + 40 * 86400), NQEVRFY);
    NQTEQI(nqgrcmt(a.g, k, &kpn, 1, NULL, 0, NOW), NQOK);
    NQTEQI(nqgrcmt(a.g, k, &kpn, 1, NULL, 0, NOW), NQESTATE);
  }
  cm = out(a.g, NQGRCOMMIT, &cmn);
  wel = out(a.g, NQGRWELCOME, &weln);
  NQTEQI(nqgrenc(a.g, (const uint8_t *)"x", 1, NULL, 0, &mn), NQESTATE);
  NQTEQI(nqgrmerge(a.g), NQOK);
  /* a Welcome for another KeyPackage, and a changed one */
  mkkp(&c, &kp2, &kp2n, &sec2, &sec2n);
  NQTEQI(nqgrjoin(&b.g, b.id, b.idn, sec2, sec2n, wel, weln), NQEARG);
  NQTEQI(nqgrjoin(&c.g, c.id, c.idn, sec2, sec2n, wel, weln), NQEARG);
  wel[weln - 5] ^= 1;
  NQTEQI(nqgrjoin(&b.g, b.id, b.idn, sec, secn, wel, weln), NQEVRFY);
  wel[weln - 5] ^= 1;
  NQTEQI(nqgrjoin(&b.g, b.id, b.idn, sec, secn, wel, weln), NQOK);
  free(cm), free(wel), free(kp), free(sec);
  if (b.g == NULL) return;
  sameauth(a.g, b.g);

  msg = enc(a.g, "hello bob", &mn);
  NQTEQI(dec(b.g, msg, mn, "hello bob", &kind), NQOK);
  NQTEQI(kind, NQGRAPP);
  /* replayed */
  NQTEQI(dec(b.g, msg, mn, NULL, &kind), NQEVRFY);
  /* our own message back from the relay */
  NQTEQI(dec(a.g, msg, mn, NULL, &kind), NQOK);
  NQTEQI(kind, NQGROWN);
  free(msg);
  msg = enc(b.g, "hi alice", &mn);
  NQTEQI(dec(a.g, msg, mn, "hi alice", &kind), NQOK);
  free(msg);

  /* tampered: every refused, the state unchanged after */
  msg = enc(a.g, "tamper", &mn);
  for (size_t i = 0; i < mn; i += mn / 17 + 1) {
    msg[i] ^= 0x20;
    NQTCHK(dec(b.g, msg, mn, NULL, &kind) != NQOK);
    msg[i] ^= 0x20;
  }
  NQTEQI(dec(b.g, msg, mn, "tamper", &kind), NQOK);
  free(msg);
  /* reordered: the later one first, then the earlier is gone */
  msg = enc(a.g, "first", &mn);
  msg2 = enc(a.g, "second", &mn2);
  NQTEQI(dec(b.g, msg2, mn2, "second", &kind), NQOK);
  NQTEQI(dec(b.g, msg, mn, NULL, &kind), NQEVRFY);
  free(msg), free(msg2);

  /* bob adds carol: alice follows the commit */
  {
    const uint8_t *k[1] = {kp2};
    NQTEQI(nqgrcmt(b.g, k, &kp2n, 1, NULL, 0, NOW), NQOK);
  }
  cm = out(b.g, NQGRCOMMIT, &cmn);
  wel = out(b.g, NQGRWELCOME, &weln);
  NQTEQI(nqgrmerge(b.g), NQOK);
  /* a changed commit is refused and changes nothing */
  cm[cmn / 2] ^= 1;
  NQTEQI(dec(a.g, cm, cmn, NULL, &kind), NQEVRFY);
  cm[cmn / 2] ^= 1;
  NQTEQI(dec(a.g, cm, cmn, NULL, &kind), NQOK);
  NQTEQI(kind, NQGREPOCH);
  NQTEQI(nqgrjoin(&c.g, c.id, c.idn, sec2, sec2n, wel, weln), NQOK);
  free(cm), free(wel), free(kp2), free(sec2);
  if (c.g == NULL) return;
  sameauth(a.g, b.g);
  sameauth(a.g, c.g);
  {
    nqgrinf i;
    uint8_t nm[64];
    size_t nl;
    NQTEQI(nqgrinfo(c.g, &i), NQOK);
    NQTEQI(i.members, 3);
    NQTEQI(nqgrmem(c.g, 0, nm, sizeof nm, &nl, fp2), NQOK);
    NQTEQI(nl, 5);
    NQTEQM(nm, "alice", 5);
    NQTEQM(fp, fp2, NQFPLEN);
  }
  /* exporter agrees */
  {
    uint8_t x1[32], x2[32];
    NQTEQI(nqgrxp(a.g, "test", (const uint8_t *)"c", 1, x1, 32), NQOK);
    NQTEQI(nqgrxp(c.g, "test", (const uint8_t *)"c", 1, x2, 32), NQOK);
    NQTEQM(x1, x2, 32);
  }
  msg = enc(c.g, "hi all", &mn);
  NQTEQI(dec(a.g, msg, mn, "hi all", &kind), NQOK);
  NQTEQI(dec(b.g, msg, mn, "hi all", &kind), NQOK);
  free(msg);

  /* saved and loaded state */
  NQTEQI(nqgrsave(c.g, key, NULL, 0, &svn), NQEARG);
  sv = malloc(svn);
  NQTEQI(nqgrsave(c.g, key, sv, svn, &svn), NQOK);
  {
    nqgr *l = NULL;
    uint8_t k2[32] = {2};
    NQTEQI(nqgrload(&l, k2, sv, svn), NQEVRFY);
    NQTEQI(nqgrload(&l, key, sv, svn), NQOK);
    nqgrfree(c.g);
    c.g = l;
  }

  /* carol's state leaks (sv); carol updates; the leaked copy reads
   * nothing of the new epoch */
  NQTEQI(nqgrcmt(c.g, NULL, NULL, 0, NULL, 0, NOW), NQOK);
  cm = out(c.g, NQGRCOMMIT, &cmn);
  NQTEQI(nqgrmerge(c.g), NQOK);
  NQTEQI(dec(a.g, cm, cmn, NULL, &kind), NQOK);
  NQTEQI(kind, NQGREPOCH);
  NQTEQI(dec(b.g, cm, cmn, NULL, &kind), NQOK);
  sameauth(a.g, c.g);
  sameauth(b.g, c.g);
  {
    nqgr *lk = NULL;
    NQTEQI(nqgrload(&lk, key, sv, svn), NQOK);
    msg = enc(a.g, "after update", &mn);
    NQTEQI(dec(c.g, msg, mn, "after update", &kind), NQOK);
    NQTEQI(dec(lk, msg, mn, NULL, &kind), NQESTATE);
    free(msg);
    /* an attacker with the leaked state cannot follow alice's next
     * commit either: the path secret went to carol's new leaf key */
    NQTEQI(nqgrcmt(a.g, NULL, NULL, 0, NULL, 0, NOW), NQOK);
    msg = out(a.g, NQGRCOMMIT, &mn);
    NQTEQI(nqgrmerge(a.g), NQOK);
    NQTEQI(dec(lk, msg, mn, NULL, &kind), NQESTATE);
    NQTEQI(dec(b.g, msg, mn, NULL, &kind), NQOK);
    NQTEQI(dec(c.g, msg, mn, NULL, &kind), NQOK);
    free(msg);
    nqgrfree(lk);
  }
  free(cm), free(sv);

  /* alice removes bob; carol follows; bob learns he is out */
  {
    uint32_t r = 1;
    NQTEQI(nqgrcmt(a.g, NULL, NULL, 0, &r, 1, NOW), NQOK);
  }
  cm = out(a.g, NQGRCOMMIT, &cmn);
  NQTEQI(nqgrmerge(a.g), NQOK);
  NQTEQI(dec(c.g, cm, cmn, NULL, &kind), NQOK);
  NQTEQI(kind, NQGREPOCH);
  NQTEQI(dec(b.g, cm, cmn, NULL, &kind), NQOK);
  NQTEQI(kind, NQGRGONE);
  sameauth(a.g, c.g);
  msg = enc(a.g, "bob is gone", &mn);
  NQTEQI(dec(c.g, msg, mn, "bob is gone", &kind), NQOK);
  NQTCHK(dec(b.g, msg, mn, NULL, &kind) != NQOK);
  free(msg), free(cm);
  {
    nqgrinf i;
    NQTEQI(nqgrinfo(a.g, &i), NQOK);
    NQTEQI(i.members, 2);
    NQTEQI(nqgrinfo(b.g, &i), NQOK);
    NQTEQI(i.gone, 1);
  }
  {
    /* a removed member's state has nothing to save (its secret tree is
     * gone): refused, not a crash */
    size_t n = 0;
    NQTEQI(nqgrsave(b.g, key, NULL, 0, &n), NQESTATE);
  }
  nqgrfree(a.g), nqgrfree(b.g), nqgrfree(c.g);
  printf("suite 0x%04x: %.1f s\n", cs,
         (double)(clock() - t0) / CLOCKS_PER_SEC);
}

int main(int argc, char **argv) {
  group(NQGRX25519);
  group(NQGRMLKEM);
  group(NQGRPQ);
  if (argc > 1 && strcmp(argv[1], "all") == 0) group(NQGRPQS);
  return nqtdone("tmls");
}
