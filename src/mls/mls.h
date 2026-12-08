/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Messaging Layer Security (RFC 9420) for the group messaging API of
 * noqtis.h (nqid*, nqgr*); internal, not part of noqtis.h.
 * docs/spec/msg.md says what is implemented and what is not.
 *
 *   cod.c  the TLS presentation language of RFC 9420 section 2.1
 *          (QUIC-style variable-length vectors)
 *   cs.c   the cipher suites: labeled KDF, AEAD, HPKE (RFC 9180 base
 *          mode) over the KEMs, signatures with labels
 *   mk.c   the multi-KEM X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE
 *          behind nqlmk (the combiner's interface)
 *   tree.c tree math (appendix C), the ratchet tree, tree and parent
 *          hashes, resolutions
 *   ks.c   the key schedule, the secret tree and its ratchets
 *   grp.c  key packages, groups, commits, Welcome, framing
 */
#ifndef NQLS_H
#define NQLS_H

#include <stddef.h>
#include <stdint.h>

#include "noqtis.h"

#define NQLHMAX 64     /* the largest hash (SHA-512) */
#define NQLKMAX 32     /* the largest AEAD key */
#define NQLNN 12       /* every AEAD's nonce */
#define NQLTAG 16      /* every AEAD's tag */

/* ---- codec (cod.c) ---- */

/* A growing buffer. err sticks: once set, writes do nothing, and the
 * caller checks it at the end. Freed with nqlwfree, which wipes. */
typedef struct {
  uint8_t *p;
  size_t n, cap;
  int err;
} nqlw;

void nqlwfree(nqlw *w);
void nqlwput(nqlw *w, const void *b, size_t n);
void nqlw8(nqlw *w, uint8_t v);
void nqlw16(nqlw *w, uint16_t v);
void nqlw32(nqlw *w, uint32_t v);
void nqlw64(nqlw *w, uint64_t v);
/* opaque x<V>: the variable-length size, then the bytes */
void nqlwv(nqlw *w, const void *b, size_t n);
/* A vector whose size is not known yet: nqlwbeg reserves its prefix,
 * nqlwend writes it (in the shortest form, as section 2.1.2 asks). */
size_t nqlwbeg(nqlw *w);
void nqlwend(nqlw *w, size_t mark);

/* A reader over bytes it does not own. err sticks as in nqlw. */
typedef struct {
  const uint8_t *p;
  size_t n;
  int err;
} nqlr;

uint8_t nqlr8(nqlr *r);
uint16_t nqlr16(nqlr *r);
uint32_t nqlr32(nqlr *r);
uint64_t nqlr64(nqlr *r);
/* n bytes in place; NULL (and err) when fewer remain */
const uint8_t *nqlrn(nqlr *r, size_t n);
/* opaque x<V>: a reader over the vector's bytes */
nqlr nqlrv(nqlr *r);
/* NQOK when r was read to its end without error, NQEDEC otherwise */
int nqlrend(const nqlr *r);

/* ---- the multi-KEM (mk.c) ----
 *
 * The interface the hybrid cipher suites see. The combiner behind it is
 * src/xdh/kc.c's max profile KEM (NQKCMAX): sizes, a
 * public key from a secret-key seed, encapsulation and decapsulation. */
typedef struct {
  size_t npk, nsk, nct, nss;
  /* the public key of the secret key sk, a seed of nsk bytes that
   * HPKE's DeriveKeyPair gives */
  int (*kg)(const uint8_t *sk, uint8_t *pk);
  /* encapsulation with nrnd bytes of randomness rnd */
  size_t nrnd;
  int (*encd)(const uint8_t *pk, const uint8_t *rnd, uint8_t *ct,
              uint8_t *ss);
  int (*dec)(const uint8_t *sk, const uint8_t *ct, uint8_t *ss);
} nqlmk;

extern const nqlmk nqlmk3;

/* ---- cipher suites (cs.c) ---- */

/* the KEMs under HPKE */
#define NQLKX25519 1   /* DHKEM(X25519, HKDF-SHA256), 0x0020 */
#define NQLKX448 2     /* DHKEM(X448, HKDF-SHA512), 0x0021 */
#define NQLKMLKEM 3    /* ML-KEM-1024, 0x0042 (draft-ietf-hpke-pq-05) */
#define NQLKMK 4       /* nqlmk3, private */
/* the signatures */
#define NQLSED 1       /* Ed25519 */
#define NQLSMLDSA 2    /* ML-DSA-87, pure, empty context */
#define NQLSSLH 3      /* SLH-DSA-SHAKE-256s, pure, empty context */

typedef struct {
  uint16_t id;
  nqhalg h;
  size_t nh;
  uint16_t kdfid;
  int aead;            /* 1: AES-GCM, 3: ChaCha20-Poly1305 */
  uint16_t aeadid;
  size_t nk;
  int kem;             /* NQLK*, 0: none (hashes only, for vectors) */
  uint16_t kemid;
  size_t npk, nsk, nenc;
  int sig;             /* NQLS*, 0: none */
  nqsalg salg;
  size_t spk, ssk, ssig;
} nqlcs;

/* NULL for an unknown suite. Suites with kem or sig 0 exist for the
 * test vectors' hash-only parts; groups refuse them. */
const nqlcs *nqlcs_(uint16_t id);

int nqlhash(const nqlcs *c, const uint8_t *in, size_t n, uint8_t *out);
int nqlmac(const nqlcs *c, const uint8_t *key, size_t kn, const uint8_t *in,
           size_t n, uint8_t *out);
int nqlext(const nqlcs *c, const uint8_t *salt, size_t sn,
           const uint8_t *ikm, size_t in, uint8_t *prk);
/* ExpandWithLabel(secret, label, context, len), section 5.1 */
int nqlxwl(const nqlcs *c, const uint8_t *sec, size_t sn, const char *label,
           const uint8_t *ctx, size_t cn, uint8_t *out, size_t len);
/* the same with a label of ln bytes */
int nqlxwlb(const nqlcs *c, const uint8_t *sec, size_t sn,
            const uint8_t *label, size_t ln, const uint8_t *ctx, size_t cn,
            uint8_t *out, size_t len);
/* MLS-Exporter(label, context, len) from exporter_secret (section 8.5) */
int nqlexp(const nqlcs *c, const uint8_t *exp, const uint8_t *label,
           size_t ln, const uint8_t *ctx, size_t cn, uint8_t *out,
           size_t len);
/* DeriveSecret(secret, label): nh bytes */
int nqlds(const nqlcs *c, const uint8_t *sec, const char *label,
          uint8_t *out);
/* DeriveTreeSecret(secret, label, generation, len) */
int nqldts(const nqlcs *c, const uint8_t *sec, const char *label,
           uint32_t gen, uint8_t *out, size_t len);
/* RefHash(label, value) */
int nqlref(const nqlcs *c, const char *label, const uint8_t *v, size_t n,
           uint8_t *out);

/* the suite's AEAD: out holds n + NQLTAG bytes (seal) or n - NQLTAG
 * (open); NQEVRFY when the tag fails */
int nqlseal(const nqlcs *c, const uint8_t *key, const uint8_t *nonce,
            const uint8_t *aad, size_t an, const uint8_t *in, size_t n,
            uint8_t *out);
int nqlopen(const nqlcs *c, const uint8_t *key, const uint8_t *nonce,
            const uint8_t *aad, size_t an, const uint8_t *in, size_t n,
            uint8_t *out);

/* HPKE: a key pair from ikm (DeriveKeyPair), pk npk bytes, sk nsk */
int nqlkdkp(const nqlcs *c, const uint8_t *ikm, size_t n, uint8_t *pk,
            uint8_t *sk);
/* EncryptWithLabel (section 5.1.3): appends HPKECiphertext to w. */
int nqlewl(const nqlcs *c, nqlw *w, const uint8_t *pk, size_t pkn,
           const char *label, const uint8_t *ctx, size_t cn,
           const uint8_t *pt, size_t n);
/* DecryptWithLabel: kem_output and ciphertext as read; plaintext to a
 * new buffer in *out (wiped and freed with nqlwfree) */
int nqldwl(const nqlcs *c, const uint8_t *sk, const char *label,
           const uint8_t *ctx, size_t cn, const uint8_t *kem, size_t kn,
           const uint8_t *ct, size_t ctn, nqlw *out);

/* SignWithLabel / VerifyWithLabel (section 5.1.2) */
int nqlswl(const nqlcs *c, const uint8_t *sk, const char *label,
           const uint8_t *m, size_t n, uint8_t *sig);
int nqlvwl(const nqlcs *c, const uint8_t *pk, size_t pkn, const char *label,
           const uint8_t *m, size_t n, const uint8_t *sig, size_t sn);
/* a signature key pair: pk spk bytes, sk ssk */
int nqlskg(const nqlcs *c, uint8_t *pk, uint8_t *sk);

/* ---- tree (tree.c) ---- */

/* appendix C, for a tree of n leaves (a power of two) */
uint32_t nqltlvl(uint32_t x);
uint32_t nqltwid(uint32_t n);
uint32_t nqltroot(uint32_t n);
uint32_t nqltleft(uint32_t x);
uint32_t nqltright(uint32_t x);
uint32_t nqltpar(uint32_t x);
uint32_t nqltsib(uint32_t x);

/* A parsed LeafNode: views into raw. */
typedef struct {
  const uint8_t *enc, *spk, *cred, *ph, *ident;
  size_t encn, spkn, credn, phn, identn;
  uint16_t ctype;     /* credential type */
  uint8_t src;        /* 1 key_package, 2 update, 3 commit */
  uint64_t nbf, naf;  /* lifetime (key_package) */
  const uint8_t *caps; size_t capsn;
  const uint8_t *ext; size_t extn;   /* extensions<V>, its contents */
  const uint8_t *tbs; size_t tbsn;   /* everything before the signature */
  const uint8_t *sig; size_t sign;
} nqlleaf;

/* A node of the tree: blank (t 0), leaf (1) or parent (2). */
typedef struct {
  uint8_t t;
  uint8_t *raw;       /* leaf: the LeafNode's encoding */
  size_t rawn;
  nqlleaf l;
  uint8_t *enc;       /* parent: encryption key, parent hash */
  size_t encn;
  uint8_t *ph;
  size_t phn;
  uint32_t *um;       /* parent: unmerged leaves, ascending */
  size_t umn;
} nqlnode;

/* the most leaves a tree may have: a Commit's resolutions are sized for
 * it, and it bounds the work a received tree can cause */
#define NQLMAXL 1024u

typedef struct {
  uint32_t nl;        /* leaves: a power of two up to NQLMAXL, or 0 */
  nqlnode *nd;        /* 2 nl - 1 nodes */
} nqltree;

/* parses a LeafNode at r (moving past it), checking its form only */
int nqlleafp(nqlr *r, nqlleaf *l);
void nqltfree(nqltree *t);
int nqltcopy(nqltree *dst, const nqltree *src);
void nqlnclr(nqlnode *n);
int nqlnleaf(nqlnode *n, const uint8_t *raw, size_t rawn);
int nqlnpar(nqlnode *n, const uint8_t *enc, size_t encn, const uint8_t *ph,
            size_t phn);
/* replaces a parent node's parent hash */
int nqlnsetph(nqlnode *n, const uint8_t *ph, size_t phn);
/* grows to at least nl leaves (doubling), or truncates blank right halves */
int nqltgrow(nqltree *t, uint32_t nl);
void nqlttrunc(nqltree *t);
/* the ratchet_tree extension's encoding: optional<Node> nodes<V> */
int nqltenc(const nqltree *t, nqlw *w);
int nqltdec(nqltree *t, nqlr *r);
/* the tree hash of node x (with leaves in ex[0..nex) blanked) */
int nqlthash(const nqlcs *c, const nqltree *t, uint32_t x, const uint32_t *ex,
             size_t nex, uint8_t *out);
/* the resolution of x: node indices to res (up to 2 nl), *n of them */
void nqltres(const nqltree *t, uint32_t x, uint32_t *res, size_t *n);
/* the parent hash of p with copath child s */
int nqltph(const nqlcs *c, const nqltree *t, uint32_t p, uint32_t s,
           uint8_t *out);
/* every non-blank parent parent-hash valid (section 7.9.2) */
int nqltphok(const nqlcs *c, const nqltree *t);
/* the filtered direct path of leaf l: node indices to fdp, *n */
void nqltfdp(const nqltree *t, uint32_t l, uint32_t *fdp, size_t *n);
/* adds leaf index l to the unmerged leaves of its non-blank ancestors */
int nqltum(nqltree *t, uint32_t l);

/* ---- key schedule and secret tree (ks.c) ---- */

typedef struct {
  uint8_t init[NQLHMAX], sds[NQLHMAX], enc[NQLHMAX], exp[NQLHMAX],
      ext[NQLHMAX], conf[NQLHMAX], memb[NQLHMAX], res[NQLHMAX],
      auth[NQLHMAX], join[NQLHMAX], welc[NQLHMAX];
} nqlep;

/* from init_secret[n-1], commit_secret, psk_secret (NULL: zero) and
 * GroupContext[n] */
int nqlks(const nqlcs *c, const uint8_t *init, const uint8_t *cs,
          const uint8_t *psk, const uint8_t *gc, size_t gcn, nqlep *e);
/* the same from the joiner_secret, as a new member does; with gc NULL
 * only the welcome_secret */
int nqlksj(const nqlcs *c, const uint8_t *join, const uint8_t *psk,
           const uint8_t *gc, size_t gcn, nqlep *e);

/* the secrets of an epoch_secret (a new group's is random) */
int nqlkse(const nqlcs *c, const uint8_t *ep, nqlep *e);

/* one ratchet: the secret for generation gen */
typedef struct {
  uint8_t s[NQLHMAX];
  uint32_t gen;
  uint8_t on;
} nqlrat;

/* The secret tree of one epoch. Node secrets are deleted once used
 * (section 9.2); a leaf's two ratchets start when first asked for. */
typedef struct {
  uint32_t nl;
  uint8_t (*ns)[NQLHMAX];   /* 2 nl - 1 node secrets */
  uint8_t *has;             /* which are present */
  nqlrat *hs, *app;         /* per leaf */
} nqlst;

int nqlstini(nqlst *s, const nqlcs *c, const uint8_t *enc, uint32_t nl);
void nqlstfree(nqlst *s);
/* The key and nonce of leaf's ratchet (app 1: application, 0:
 * handshake) at generation gen; the ratchet does not move (nqlstadv
 * moves it, once the message is known good). A generation below the
 * ratchet's is gone (NQEVRFY); one more than NQLSKIP ahead is refused
 * (NQELIM). */
#define NQLSKIP 1024u
int nqlstkey(nqlst *s, const nqlcs *c, uint32_t leaf, int app, uint32_t gen,
             uint8_t *key, uint8_t *nonce);
/* moves the ratchet past gen: its key, and every earlier, is gone */
int nqlstadv(nqlst *s, const nqlcs *c, uint32_t leaf, int app, uint32_t gen);
/* the ratchet's next generation, for a sender */
int nqlstnext(nqlst *s, const nqlcs *c, uint32_t leaf, int app,
              uint32_t *gen);
/* a leaf's ratchet secret (section 9), for the test vectors */
int nqlstleaf(nqlst *s, const nqlcs *c, uint32_t leaf);

/* ---- test hooks (grp.c) for tests/tmlsv.c ---- */
int nqlmpt(uint16_t cs, const uint8_t *gid, size_t gn, uint64_t ep,
           const uint8_t *th, const uint8_t *cth, const uint8_t *spk,
           const uint8_t *ssk, const uint8_t *encs, const uint8_t *sds,
           const uint8_t *msg, size_t n, uint8_t ct, const uint8_t *want,
           size_t wn);
int nqlwvt(uint16_t cs, const uint8_t *isk, const uint8_t *kp, size_t kpn,
           const uint8_t *spk, const uint8_t *wel, size_t wn);
int nqltkt(uint16_t csid, const uint8_t *gid, size_t gn, uint64_t ep,
           const uint8_t *cth, nqltree *t, uint32_t me, const uint8_t *lsk,
           const uint32_t *pn, const uint8_t *const *pss, size_t np,
           uint32_t s, const uint8_t *up, size_t upn, uint8_t *dps,
           uint8_t *cs, uint8_t *th);

#ifdef NQTEST
/* fuzzing (fuzz/fml*.c): with nqlfzsig set, every signature of the
 * right length verifies, so that a fuzzer reaches the checks after one;
 * the hooks enter grp.c past the decryption of a message */
extern int nqlfzsig;
int nqlfzj(nqgr **g, const uint8_t *id, size_t idn, const uint8_t *sec,
           size_t secn, const uint8_t *fgs, size_t fgsn, const uint8_t *fgi,
           size_t fgin);
int nqlfzm(nqgr *g, uint32_t s, uint32_t gen, uint8_t ct, const uint8_t *pt,
           size_t n, int *kind, uint8_t *out, size_t cap, size_t *len);
int nqlfzs(nqgr **g, const uint8_t *in, size_t n);
int nqlfzp(nqgr *g, const uint8_t *in, size_t n, uint8_t *pt, size_t cap,
           size_t *ptn, uint8_t *ct, uint32_t *s);
#endif

#endif /* NQLS_H */
