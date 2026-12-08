/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* WOTS+, XMSS, FORS and the hypertree: FIPS 205 sections 5 to 8.
 *
 * Trees are built bottom-up with an explicit stack (treehash), not the
 * recursive xmss_node / fors_node of the standard; the nodes are the same.
 * Every branch and index here depends on loop counters or on tree and
 * leaf indices, which come from the published randomiser R, never on
 * secret key material. */
#include <string.h>

#include "slh/in.h"

/* base_2b (algorithm 4): outlen b-bit digits of x, most significant
 * first. */
static void b2b(const uint8_t *x, unsigned b, unsigned outlen,
                uint32_t *out) {
  unsigned i, in = 0, bits = 0;
  uint32_t tot = 0;
  for (i = 0; i < outlen; i++) {
    while (bits < b) {
      tot = (tot << 8) | x[in++];
      bits += 8;
    }
    bits -= b;
    out[i] = (tot >> bits) & ((1u << b) - 1u);
    tot &= (1u << bits) - 1u;
  }
}

/* The WOTS+ digits of an n-byte message and its checksum (algorithms 7
 * and 10): len1 = 2n message digits, then len2 = 3. */
static void wdig(const nqslp *p, const uint8_t *msg, uint32_t *dig) {
  unsigned i, l1 = 2 * p->n;
  uint32_t cs = 0;
  uint8_t cb[2];
  b2b(msg, 4, l1, dig);
  for (i = 0; i < l1; i++) cs += 15u - dig[i];
  /* len2 * lg(w) = 12 bits: shift 4 to fill two bytes */
  cs <<= 4;
  cb[0] = (uint8_t)(cs >> 8);
  cb[1] = (uint8_t)cs;
  b2b(cb, 4, 3, dig + l1);
}

/* The address of chain i of key pair kp, type WOTS_HASH. */
static void wha(const uint8_t *a, uint32_t kp, uint32_t i, uint8_t *h) {
  memcpy(h, a, 32);
  nqsatype(h, NQSLWH);
  nqsakp(h, kp);
  nqsaw2(h, i);
}

/* chain (algorithm 5) for all len chains of key pair kp at once: chain
 * i, x + n i, takes the steps st[i] .. st[i] + ns[i] - 1. The chains go
 * in lockstep, a step of every chain that has one in a batch of F
 * (nqslfp), eight at a time. */
static void chns(const nqslc *c, const uint8_t *a, uint32_t kp, uint8_t *x,
                 const uint32_t *st, const uint32_t *ns) {
  uint8_t ad[8][32], *xp[8];
  const uint8_t *ap[8];
  unsigned i, m;
  uint32_t j;
  for (j = 0; j < 15; j++) {
    for (i = 0, m = 0; i < c->p->len; i++) {
      if (j < st[i] || j >= st[i] + ns[i]) continue;
      wha(a, kp, i, ad[m]);
      nqsaw3(ad[m], j);
      ap[m] = ad[m];
      xp[m] = x + (size_t)i * c->p->n;
      if (++m == 8) {
        nqslfp(c, ap, xp, m);
        m = 0;
      }
    }
    if (m > 0) nqslfp(c, ap, xp, m);
  }
}

/* T_len over the chain ends: the compressed WOTS+ public key. */
static void wcmp(const nqslc *c, const uint8_t *a, uint32_t kp,
                 const uint8_t *tops, uint8_t *out) {
  uint8_t q[32];
  memcpy(q, a, 32);
  nqsatype(q, NQSLWPK);
  nqsakp(q, kp);
  nqslth(c, q, tops, c->p->len, out);
}

/* The WOTS+ secrets of every chain of key pair kp, in one batch. */
static void wsks(const nqslc *c, const uint8_t *a, uint32_t kp,
                 uint8_t *out) {
  uint8_t *const s = c->w->adr;
  unsigned i;
  for (i = 0; i < c->p->len; i++) {
    uint8_t *q = s + 32 * (size_t)i;
    memcpy(q, a, 32);
    nqsatype(q, NQSLWPR);
    nqsakp(q, kp);
    nqsaw2(q, i);
  }
  nqslprfn(c, s, c->p->len, out);
}

/* The WOTS+ secrets of key pairs kp .. kp + nk - 1, chain-major per key
 * pair, in batches of NQMSBL addresses. */
static void wskg(const nqslc *c, const uint8_t *a, uint32_t kp,
                 unsigned nk, uint8_t *out) {
  uint8_t *const s = c->w->adr;
  const unsigned len = c->p->len, n = c->p->n, tot = nk * len;
  unsigned at, j;
  for (at = 0; at < tot; at += NQMSBL) {
    const unsigned m = tot - at < NQMSBL ? tot - at : NQMSBL;
    for (j = 0; j < m; j++) {
      uint8_t *q = s + 32 * (size_t)j;
      memcpy(q, a, 32);
      nqsatype(q, NQSLWPR);
      nqsakp(q, kp + (at + j) / len);
      nqsaw2(q, (at + j) % len);
    }
    nqslprfn(c, s, m, out + (size_t)at * n);
  }
}

/* wots_pkGen (algorithm 6), from the key pair's secrets sec. */
static void wpks(const nqslc *c, const uint8_t *a, uint32_t kp,
                 const uint8_t *sec, uint8_t *out) {
  uint8_t *const tops = c->v->tops;
  uint32_t *const st = c->v->st, *const ns = c->v->dig;
  unsigned i;
  memcpy(tops, sec, (size_t)c->p->len * c->p->n);
  for (i = 0; i < c->p->len; i++) {
    st[i] = 0;
    ns[i] = 15;
  }
  chns(c, a, kp, tops, st, ns);
  wcmp(c, a, kp, tops, out);
  nqwipe(tops, sizeof c->v->tops);
}

/* wots_sign (algorithm 10). */
static void wsg(const nqslc *c, const uint8_t *a, uint32_t kp,
                const uint8_t *msg, uint8_t *sig) {
  uint32_t *const dig = c->v->dig, *const st = c->v->st;
  unsigned i;
  wdig(c->p, msg, dig);
  wsks(c, a, kp, sig);
  for (i = 0; i < c->p->len; i++) st[i] = 0;
  chns(c, a, kp, sig, st, dig);
}

/* wots_pkFromSig (algorithm 8). */
static void wfs(const nqslc *c, const uint8_t *a, uint32_t kp,
                const uint8_t *sig, const uint8_t *msg, uint8_t *out) {
  uint8_t *const tops = c->v->tops;
  uint32_t *const dig = c->v->dig, *const ns = c->v->st;
  unsigned i;
  wdig(c->p, msg, dig);
  memcpy(tops, sig, (size_t)c->p->len * c->p->n);
  for (i = 0; i < c->p->len; i++) ns[i] = 15u - dig[i];
  chns(c, a, kp, tops, dig, ns);
  wcmp(c, a, kp, tops, out);
}

/* The address of the interior nodes: TREE for XMSS, FORS_TREE (keeping
 * the key pair) for FORS. */
static void nda(const uint8_t *a, int fors, uint8_t *na) {
  uint32_t kp = nqsagkp(a);
  memcpy(na, a, 32);
  nqsatype(na, fors ? NQSLFT : NQSLTR);
  if (fors) nqsakp(na, kp);
}

/* The FORS secrets at indices g .. g + cnt - 1, in one batch. */
static void fsks(const nqslc *c, const uint8_t *a, uint32_t g,
                 unsigned cnt, uint8_t *out) {
  uint8_t *const s = c->w->adr;
  uint32_t kp = nqsagkp(a);
  unsigned i;
  for (i = 0; i < cnt; i++) {
    uint8_t *q = s + 32 * (size_t)i;
    memcpy(q, a, 32);
    nqsatype(q, NQSLFPR);
    nqsakp(q, kp);
    nqsaw3(q, g + i);
  }
  nqslprfn(c, s, cnt, out);
}

/* A FORS leaf: F of the FORS secret sec at index g (algorithms 14, 15). */
static void flf(const nqslc *c, const uint8_t *a, uint32_t g,
                const uint8_t *sec, uint8_t *out) {
  uint8_t s[32];
  uint32_t kp = nqsagkp(a);
  memcpy(s, a, 32);
  memcpy(out, sec, c->p->n);
  nqsatype(s, NQSLFT);
  nqsakp(s, kp);
  nqsaw3(s, g);
  nqslth(c, s, out, 1, out);
}

void nqsltrh(const nqslc *c, int fors, const uint8_t *a, uint32_t base,
             unsigned ht, uint32_t leaf, uint8_t *root, uint8_t *auth) {
  uint8_t stk[(NQSLHMX + 1) * NQSLNMX], buf[2 * NQSLNMX], na[32];
  uint8_t *const sec = c->w->sec, *const wsec = c->w->b;
  unsigned sh[NQSLHMX + 1], sp = 0, z, n = c->p->n;
  uint32_t i, nl = (uint32_t)1 << ht;
  if (n == 0 || n > NQSLNMX) return; /* table rows have n <= NQSLNMX */
  nda(a, fors, na);
  for (i = 0; i < nl; i++) {
    uint32_t g = base + i;
    uint8_t *node = buf + n;
    if (fors) {
      /* the FORS secrets come in batches of NQMSBL */
      if (i % NQMSBL == 0) {
        fsks(c, a, g, nl - i < NQMSBL ? nl - i : NQMSBL, sec);
      }
      flf(c, a, g, sec + (size_t)(i % NQMSBL) * n, node);
    } else {
      /* the WOTS+ secrets come for NQSLWG key pairs at a time */
      if (i % NQSLWG == 0) {
        wskg(c, a, g, nl - i < NQSLWG ? nl - i : NQSLWG, wsec);
      }
      wpks(c, a, g,
           wsec + (size_t)(i % NQSLWG) * c->p->len * n, node);
    }
    z = 0;
    for (;;) {
      /* this node, at height z, is the sibling on the leaf's path */
      if (auth != NULL && (((g >> z) ^ 1u) == (leaf >> z))) {
        memcpy(auth + (size_t)z * n, node, n);
      }
      if (sp == 0 || sh[sp - 1] != z) break;
      sp--;
      memcpy(buf, stk + (size_t)sp * n, n);
      z++;
      nqsaw2(na, z);
      nqsaw3(na, g >> z);
      nqslth(c, na, buf, 2, node);
    }
    memcpy(stk + (size_t)sp * n, node, n);
    sh[sp++] = z;
  }
  memcpy(root, stk, n);
  nqwipe(stk, sizeof stk);
  nqwipe(buf, sizeof buf);
  if (fors) {
    nqwipe(sec, sizeof c->w->sec);
  } else {
    nqwipe(wsec, sizeof c->w->b);
  }
}

/* The root from a node at height 0, index g, and its authentication path
 * (xmss_pkFromSig, algorithm 11; the loop of fors_pkFromSig, 17). */
static void aup(const nqslc *c, int fors, const uint8_t *a, uint32_t g,
                const uint8_t *node, const uint8_t *auth, unsigned ht,
                uint8_t *root) {
  uint8_t buf[2 * NQSLNMX], na[32], cur[NQSLNMX];
  unsigned z, n = c->p->n;
  if (n == 0 || n > NQSLNMX) return; /* table rows have n <= NQSLNMX */
  nda(a, fors, na);
  memcpy(cur, node, n);
  for (z = 0; z < ht; z++) {
    if (((g >> z) & 1u) == 0) {
      memcpy(buf, cur, n);
      memcpy(buf + n, auth + (size_t)z * n, n);
    } else {
      memcpy(buf, auth + (size_t)z * n, n);
      memcpy(buf + n, cur, n);
    }
    nqsaw2(na, z + 1);
    nqsaw3(na, g >> (z + 1));
    nqslth(c, na, buf, 2, cur);
  }
  memcpy(root, cur, n);
}

void nqslfsg(const nqslc *c, const uint8_t *md, const uint8_t *a,
             uint8_t *sig, uint8_t *pk) {
  const nqslp *p = c->p;
  uint32_t *const idx = c->v->idx;
  uint8_t *const roots = c->v->roots, s[32];
  unsigned i, n = p->n;
  uint32_t kp = nqsagkp(a);
  b2b(md, p->a, p->k, idx);
  for (i = 0; i < p->k; i++) {
    uint32_t base = (uint32_t)i << p->a, g = base + idx[i];
    /* fors_skGen (algorithm 14) */
    memcpy(s, a, 32);
    nqsatype(s, NQSLFPR);
    nqsakp(s, kp);
    nqsaw3(s, g);
    nqslprf(c, s, sig);
    nqsltrh(c, 1, a, base, p->a, g, roots + (size_t)i * n, sig + n);
    sig += (size_t)(p->a + 1) * n;
  }
  memcpy(s, a, 32);
  nqsatype(s, NQSLFR);
  nqsakp(s, kp);
  nqslth(c, s, roots, p->k, pk);
  nqwipe(roots, sizeof c->v->roots);
}

void nqslffs(const nqslc *c, const uint8_t *sig, const uint8_t *md,
             const uint8_t *a, uint8_t *pk) {
  const nqslp *p = c->p;
  uint32_t *const idx = c->v->idx;
  uint8_t *const roots = c->v->roots, s[32], lf[NQSLNMX];
  unsigned i, n = p->n;
  uint32_t kp = nqsagkp(a);
  b2b(md, p->a, p->k, idx);
  for (i = 0; i < p->k; i++) {
    uint32_t g = ((uint32_t)i << p->a) + idx[i];
    memcpy(s, a, 32);
    nqsatype(s, NQSLFT);
    nqsakp(s, kp);
    nqsaw3(s, g);
    nqslth(c, s, sig, 1, lf);
    aup(c, 1, a, g, lf, sig + n, p->a, roots + (size_t)i * n);
    sig += (size_t)(p->a + 1) * n;
  }
  memcpy(s, a, 32);
  nqsatype(s, NQSLFR);
  nqsakp(s, kp);
  nqslth(c, s, roots, p->k, pk);
}

void nqslhsg(const nqslc *c, const uint8_t *msg, uint64_t tree,
             uint32_t leaf, uint8_t *sig) {
  const nqslp *p = c->p;
  uint8_t root[NQSLNMX], a[32];
  unsigned j, n = p->n;
  memcpy(root, msg, n);
  for (j = 0; j < p->d; j++) {
    memset(a, 0, sizeof a);
    nqsalay(a, j);
    nqsatree(a, tree);
    /* xmss_sign (algorithm 10): the WOTS+ signature of the layer below's
     * root, then the authentication path; the tree's root is the next
     * layer's message */
    wsg(c, a, leaf, root, sig);
    sig += (size_t)p->len * n;
    nqsltrh(c, 0, a, 0, p->hp, leaf, root, sig);
    NQSLDECL(root, n);
    sig += (size_t)p->hp * n;
    leaf = (uint32_t)(tree & (((uint64_t)1 << p->hp) - 1u));
    tree >>= p->hp;
    nqpstep(1);
  }
}

int nqslhvf(const nqslc *c, const uint8_t *msg, const uint8_t *sig,
            uint64_t tree, uint32_t leaf, const uint8_t *root) {
  const nqslp *p = c->p;
  uint8_t node[NQSLNMX], lf[NQSLNMX], a[32];
  unsigned j, n = p->n;
  memcpy(node, msg, n);
  for (j = 0; j < p->d; j++) {
    memset(a, 0, sizeof a);
    nqsalay(a, j);
    nqsatree(a, tree);
    wfs(c, a, leaf, sig, node, lf);
    sig += (size_t)p->len * n;
    aup(c, 0, a, leaf, lf, sig, p->hp, node);
    sig += (size_t)p->hp * n;
    leaf = (uint32_t)(tree & (((uint64_t)1 << p->hp) - 1u));
    tree >>= p->hp;
  }
  return nqcteq(node, root, n);
}
