/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* Capsules (docs/spec/capsule.md): the manifest
 * noqtis.json, the seal noqtis.sig, the canonical JSON writer (RFC 8785),
 * base64, path rules and the portable folder walk. Internal.
 *
 * Every allocation goes through nqmal/nqfree (the nqsetal hook). */
#ifndef NQCAP_H
#define NQCAP_H

#include <stddef.h>
#include <stdint.h>

#include "noqtis.h"
#include "core/json.h"
#include "der/x509.h"
#include "api/sx.h"

#define NQCMAN "noqtis.json"
#define NQCSIG "noqtis.sig"
#define NQCERS "noqtis.ers" /* an RFC 4998 evidence record (ers.c) */
#define NQCFMT "noqtis-capsule-1"
#define NQCSFMT "noqtis-seal-1"
#define NQCCTX "noqtis-capsule-1"
/* format 2: a Merkle tree over the entries, the inputs, a signed head */
#define NQCFMT2 "noqtis-capsule-2"
#define NQCSFMT2 "noqtis-seal-2"
#define NQCCTX2 "noqtis-capsule-2"
/* format 3: format 2 with a secret salt in every Merkle leaf */
#define NQCFMT3 "noqtis-capsule-3"
#define NQCSFMT3 "noqtis-seal-3"
#define NQCCTX3 "noqtis-capsule-3"
#define NQCINMAX 1024 /* inputs of one capsule */
#define NQCKFMT "noqtis-keys-1" /* key statements, and their context */
#define NQCKMAX 32 /* key statements in one check, and rotations followed */
#define NQCDFMT "noqtis-idcard-1" /* identity cards, and their context */
#define NQCNAMEMAX 255 /* bytes in one input's name */
#define NQCMDEPTH 64  /* the deepest audit path (2^64 leaves) */

#define NQCMANMAX ((size_t)512 << 20) /* noqtis.json */
#define NQCSIGMAX ((size_t)1 << 20)  /* noqtis.sig */
#define NQCERSMAX ((size_t)1 << 20)  /* noqtis.ers */
#define NQCMETAMAX ((size_t)1 << 20) /* the meta text given to nqseal */
#define NQCPATHMAX 4096              /* bytes in one relative path */
#define NQCDEPTH 64                  /* directory levels below the top */
#define NQCFILES 2000000             /* entries in one capsule */
#define NQCNUMMAX 512                /* bytes in one JSON number */
#define NQCANC 32                    /* TSA anchors given to nqchkt */
#define NQCMAXINT 9007199254740991ull /* 2^53 - 1: exact in a double */

/* The limits in force: the constants above, lowered only by the tests
 * (not thread safe; never raised past the constants). */
typedef struct {
  size_t man;   /* NQCMANMAX */
  size_t files; /* NQCFILES */
  size_t path;  /* NQCPATHMAX */
  size_t depth; /* NQCDEPTH */
} nqclimt;
extern nqclimt nqclim;

/* which limit a walk or seal ran into (nqclist.lim, nqcseal's *why) */
enum { NQCLFILES = 1, NQCLPATH, NQCLDEPTH, NQCLMAN, NQCLMETA, NQCLSEC };

/* ---- growable buffer: an error sticks (err) and later puts do nothing */

typedef struct {
  char *p;
  size_t n;
  size_t cap;
  int err;
} nqcbuf;

void nqcput(nqcbuf *b, const char *s, size_t n);
void nqcputs(nqcbuf *b, const char *s);
void nqcbfree(nqcbuf *b);

/* ---- canonical JSON (RFC 8785) ---- */

/* A string, quoted and escaped; s is UTF-8 (may hold NUL). */
void nqcjstr(nqcbuf *b, const char *s, size_t n);
/* A JSON number given as its text, in ECMAScript Number form. NQEDEC for
 * text that is not a finite number, NQELIM over NQCNUMMAX bytes. */
int nqcjnum(nqcbuf *b, const char *txt, size_t n);
/* A non-negative integer up to NQCMAXINT. */
void nqcjint(nqcbuf *b, uint64_t v);
/* A whole parsed value, keys sorted by UTF-16 code units, no recursion. */
int nqcjval(nqcbuf *b, const nqjs *v);
/* <0, 0, >0: the RFC 8785 key order of two UTF-8 strings. */
int nqcjcmp(const char *a, size_t an, const char *b, size_t bn);
/* key statements (ks.c): the signed body, and a strict time reader
 * (YYYY-MM-DDTHH:MM:SSZ, 1970 or later; 0 otherwise) */
int nqckbody(nqcbuf *b, const char *an, const char *at, const char *pkb,
             int kind, const char *nan, const char *npkb,
             const char *reason, const char *nsig, const char *sig);
#define NQCKREV 0 /* the kinds of statement: revoke, rotate, expire */
#define NQCKROT 1
#define NQCKEXP 2
/* SOURCE_DATE_EPOCH when set, else the clock (seal.c); -1 when
 * SOURCE_DATE_EPOCH is not a plain decimal number */
int64_t nqcnow(void);
/* the system clock: what every check decides by (a certificate's or a
 * key's validity "now"); SOURCE_DATE_EPOCH sets only times written */
int64_t nqcreal(void);
int nqctparse(const char *s, size_t n, int64_t *t);
/* identity cards (idc.c): the canonical card, with sig NULL its signed
 * part (every member but the signature; a field NULL is left out), and
 * whether s (n bytes) is a bare ORCID iD with its check digit right */
int nqcdbody(nqcbuf *b, const char *an, const char *at, const char *pkb,
             const char *name, const char *orc, const char *email,
             const char *url, const char *affil, const char *sig);
int nqcorcid(const char *s, size_t n);
/* 1 when name (1 to 255 bytes) and email (NULL for none) are what a card
 * may hold */
int nqcdok(const char *name, const char *email);

/* ---- base64 (RFC 4648 section 4, padded, strict) ---- */

size_t nqb64n(size_t n); /* encoded length, without the NUL */
void nqb64e(const uint8_t *in, size_t n, char *out);
int nqb64d(const char *s, size_t n, uint8_t *out, size_t cap,
           size_t *outlen);
/* the same, reading the standard or the URL-safe alphabet (RFC 4648
 * section 5), padded, one alphabet per text (DSSE allows either) */
int nqb64du(const char *s, size_t n, uint8_t *out, size_t cap,
            size_t *outlen);

/* ---- sorting: a stable merge sort of an index array ---- */

typedef int (*nqccmp)(const void *ctx, size_t a, size_t b);
int nqcsort(size_t *idx, size_t n, nqccmp cmp, const void *ctx);

/* ---- paths ---- */

/* 1 when the UTF-8 bytes are valid (no overlongs, no surrogates). */
int nqcutf8(const char *s, size_t n);
/* 1 when one name (a segment) may appear in a capsule: valid UTF-8, no
 * control character, no '/', '\\' or ':', not "." or "..", not empty. */
int nqcname(const char *s, size_t n);
/* Normalises a manifest path: drops empty and "." segments; NQEDEC for
 * a leading '/', "..", NUL, or a segment nqcname refuses. out holds cap
 * bytes; *outlen excludes the NUL written after it. */
int nqcnorm(const char *p, size_t n, char *out, size_t cap,
            size_t *outlen);
/* ASCII case-folded comparison (case collisions). */
int nqcfold(const char *a, size_t an, const char *b, size_t bn);

/* ---- RFC 3339 times ---- */

/* "YYYY-MM-DDTHH:MM:SSZ" (21 bytes with the NUL), years 1970-9999. */
int nqctime(int64_t t, char out[21]);
/* 1 when s is an RFC 3339 UTC date-time: the form above, optionally
 * with fractional seconds before the 'Z'. */
int nqctchk(const char *s, size_t n);

/* ---- the folder ---- */

enum { NQCREG = 1, NQCLNK, NQCODD, NQCBAD };

typedef struct {
  char *path;   /* relative, '/' separated, NUL-terminated */
  size_t len;
  int kind;     /* NQCREG, NQCLNK (symlink, reparse point), NQCODD (not a
                 * regular file or folder), NQCBAD (name refused) */
  uint64_t size;
} nqcent;

typedef struct {
  nqcent *e;
  size_t n;
  size_t cap;
  int lim; /* NQCL* when the walk stopped at a limit (NQELIM) */
} nqclist;

/* Lists every entry under dir without following links, sorted by path
 * bytes, leaving out noqtis.json and noqtis.sig at the top. Folders are
 * walked, not listed; a link or a refused name is listed, not entered. */
int nqcwalk(const char *dir, nqclist *l);
void nqclfree(nqclist *l);
/* *sec = whether dir/rel starts like a noqtis secret key ("noqtis-key-1
 * <alg> sec" or "noqtis-key-2 <alg> sec"), as nqcdigx decides it */
int nqcsec(const char *dir, const char *rel, int *sec);
/* Streams dir/rel (a regular file, never through a link) into SHA-256
 * and SHA3-256. */
int nqcdig(const char *dir, const char *rel, uint64_t *size,
           uint8_t s2[32], uint8_t s3[32]);
/* nqcdig that stops after max + 1 bytes (*size then exceeds max, the
 * digests are not of the whole file), and sets *sec (when not NULL) to
 * whether the file starts with a noqtis secret key header
 * ("noqtis-key-1 <alg> sec" or "noqtis-key-2 <alg> sec"). */
int nqcdigx(const char *dir, const char *rel, uint64_t max, uint64_t *size,
            uint8_t s2[32], uint8_t s3[32], int *sec);
/* Reads dir/name (at most max bytes, never through a link) into a fresh
 * NUL-terminated buffer; free with nqfree(*buf, *n + 1). The size is
 * checked before anything is read, and again if the file grows while it
 * is read (NQELIM either way). */
int nqcread(const char *dir, const char *name, size_t max, char **buf,
            size_t *n);
/* Writes n bytes to dir/name, replacing it, through the temporary file
 * .<name>.<pid>.<k>.tmp (k 0 to 15) beside it. */
int nqcwrite(const char *dir, const char *name, const char *buf, size_t n);
/* nqcwrite of two files, both written whole under their temporary names
 * before the first is renamed into place and then the second; on
 * failure no temporary file is left. */
int nqcwrite2(const char *dir, const char *n1, const char *b1, size_t l1,
              const char *n2, const char *b2, size_t l2);
/* 1 when the path p (n bytes) is exactly a temporary name nqcwrite
 * gives a capsule's own file at the top of its folder:
 * .noqtis.json.<pid>.<k>.tmp, and the same of noqtis.sig and noqtis.ers,
 * <pid> 1 to 20 decimal digits, <k> 0 to 15; or, in any folder, one the
 * tool and nqd write their files through: .noqtis.<16 hex digits>.tmp
 * (lowercase) */
int nqctmpnm(const char *p, size_t n);
/* 1 when dir/name opens for reading (never through a link), else 0. */
int nqchas(const char *dir, const char *name);

/* ---- RFC 3161 requests and RFC 4998 evidence records (ts.c, ers.c) */

/* A TimeStampReq (version 1, the imprint dig of hash h, the nonce when
 * not NULL, certReq TRUE) to req (reqlen bytes, 128 are enough); h is
 * NQS256, NQS384 or NQS512. */
int nqtsmk(nqhalg h, const uint8_t *dig, const uint8_t *nonce,
           size_t noncelen, uint8_t *req, size_t reqlen, size_t *outlen);
/* The "ers" row of a check: *present is 0 when dir has no noqtis.ers
 * (no row then); otherwise NQOK when the record verifies under the
 * anchors now, NQEVRFY when it does not, and msg (cap bytes) says what
 * was found. NQEMEM alone is an error of the check itself. */
int nqcersck(const char *dir, const uint8_t *const *anc,
             const size_t *anclen, size_t nanc, int *present, char *msg,
             size_t cap);

/* ---- the Merkle tree of format 2 (src/cap/mk.c, RFC 6962) ---- */

/* SHA-256(0x00 || e): the leaf of one entry's canonical bytes */
void nqcmleaf(const char *e, size_t n, uint8_t out[32]);
/* SHA-256(0x02 || salt || e): the leaf of a format 3 entry */
void nqcmleaf3(const uint8_t salt[32], const char *e, size_t n,
               uint8_t out[32]);
/* SHA3-256("noqtis-salt-3" || 0x00 || key || path): the salt of the entry
 * at path under the salt key key (32 bytes), for reproducible capsules */
int nqcsaltk(const uint8_t key[32], const char *path, size_t n,
             uint8_t out[32]);
/* the root of n leaves (32 bytes each, in order); SHA-256("") for none */
void nqcmroot(const uint8_t *lv, size_t n, uint8_t out[32]);
/* the audit path of leaf m: *len sibling hashes, leaf upward, into path
 * (cap hashes of 32 bytes) */
int nqcmpath(const uint8_t *lv, size_t n, size_t m, uint8_t *path,
             size_t cap, size_t *len);
/* 1 when path proves leaf is number m of n leaves under root */
int nqcmvrfy(const uint8_t leaf[32], size_t m, size_t n,
             const uint8_t *path, size_t len, const uint8_t root[32]);
/* 1 when s may name an input: 1 to NQCNAMEMAX bytes of UTF-8, no
 * control character */
int nqcinok(const char *s, size_t n);

/* ---- seal ---- */

/* nqseal with the creation time given and, when rnd is not NULL, the
 * signing randomness (nqsignd), for reproducible capsules and tests.
 * When it returns NQELIM, *why (if not NULL) is the NQCL* limit hit. */
int nqcseal(const char *dir, nqsalg alg, const uint8_t *sk, size_t sklen,
            const uint8_t *pk, size_t pklen, const char *meta,
            const char *tsa, int64_t created, const uint8_t *rnd,
            size_t rndlen, int *why);
/* nqcseal writing format ver (1, 2 or 3), with nin inputs (formats 2 and
 * 3 only). */
/* What signs a seal: the signature of msg under the context ctx, as
 * nqsign makes it, written to sig (cap bytes), its length to *siglen. */
typedef int (*nqcsg)(void *u, const uint8_t *msg, size_t n,
                     const uint8_t *ctx, size_t cl, uint8_t *sig, size_t cap,
                     size_t *siglen);
/* nqcsealx with the signature made by sg(u, ...): the secret key need
 * not be in memory (a key on a token). sklen is the length of the secret
 * key the caller holds, checked against the algorithm's as nqcsealx
 * always did, or NQCNOSK when there is none to check. */
#define NQCNOSK ((size_t)-1)
int nqcsealsg(const char *dir, nqsalg alg, nqcsg sg, void *u, size_t sklen,
              const uint8_t *pk, size_t pklen, const char *meta,
              const char *tsa, int64_t created, int ver, const nqcin *in,
              size_t nin, const uint8_t *skey, int *why);
int nqcsealx(const char *dir, nqsalg alg, const uint8_t *sk, size_t sklen,
             const uint8_t *pk, size_t pklen, const char *meta,
             const char *tsa, int64_t created, const uint8_t *rnd,
             size_t rndlen, int ver, const nqcin *in, size_t nin,
             int *why);
/* nqcsealx with, for format 3, the 32-byte salt key skey (NULL: fresh
 * salts from nqrand) */
int nqcsealk(const char *dir, nqsalg alg, const uint8_t *sk, size_t sklen,
             const uint8_t *pk, size_t pklen, const char *meta,
             const char *tsa, int64_t created, const uint8_t *rnd,
             size_t rndlen, int ver, const nqcin *in, size_t nin,
             const uint8_t *skey, int *why);
/* "too many files", "path too long", ... for an NQCL* code; NULL for 0. */
const char *nqclwhy(int lim);

/* ---- timestamps ---- */

/* The nqxops src/der uses to check a TSA's token and certificates. */
const nqxops *nqcxops(void);

#endif /* NQCAP_H */
