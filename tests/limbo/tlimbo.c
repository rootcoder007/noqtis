/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* C2SP x509-limbo against noqtis's path validation.
 *
 * The corpus is limbo.json, converted by tools/limbo2txt.py to the
 * line-based format tests/conformance/README.md describes; nothing here
 * reads JSON and nothing of the corpus is committed. Each case is the
 * chain nqchain is given in src/tls (nqtlpath): the leaf, the untrusted
 * intermediates as the pool, the trusted certificates as the anchors,
 * the case's time, and serverAuth as the purpose. A case whose expected
 * result is SUCCESS must also match its expected peer name, through the
 * same nqtlname the TLS client uses (a path that validates for another
 * host is a failure for a client).
 *
 * Scope is explicit. A case is not run when it needs an input or a check
 * this validator does not have, and every one of those is counted and
 * named in the report: client-certificate validation (expected_peer_names
 * is a server-side input), a caller's key-usage or signature-algorithm
 * constraint, a chain-depth limit, CRL revocation, certificate policy
 * processing, the WebPKI subscriber key profile, public-suffix wildcard
 * policy, and the WebPKI profile as a whole (the webpki group tests the
 * CA/Browser Forum rules, not RFC 5280, which is what noqtis implements).
 * Nothing is skipped silently: the report gives, per top-level group,
 * the cases seen, run, passed, failed and not applicable, and why.
 * --webpki runs that group anyway, for a developer who wants to see the
 * profile's differences; its failures then count like any other.
 *
 * A certificate in the pool or the anchor set that does not parse is
 * left out, as nqtlca leaves out a PEM block that is not a certificate:
 * an unrelated malformed certificate must not decide a case. The count
 * of those is reported as well.
 *
 * Usage:
 *
 *   tlimbo <records> [--failures <file>] [--baseline <file>] [--webpki]
 *
 * --failures writes one "id<TAB>group<TAB>reason" line per failure.
 * --baseline names the failures already known to be library defects:
 * then an unlisted failure, or a listed case that now passes, is an
 * error (exit 1), so a baseline cannot hide a regression or a fix.
 * Exit 0 when every run case agrees with limbo, 1 when one does not,
 * 2 for a harness error (a record it cannot read, a peer name it cannot
 * express) which is never counted as a library result.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>

#include "cap/cap.h"
#include "core/int.h"
#include "der/x509.h"
#include "tls/tls.h"

#define MAXC 128 /* certificates in one case: limbo's largest chain is 100 */
#define MAXG 32
#define MAXR 16
#define MAXID 512

typedef struct {
  char id[MAXID];
  char group[64];
  char kind[8];
  char features[256];
  char sigalgs[256];
  char keyusage[256];
  char eku[256];
  char peerkind[8];
  char *peername;
  int maxdepth;
  int ncrls;
  int64_t when;
  int now;
  int want;
  char *anch[MAXC];
  char *inter[MAXC];
  char *leaf;
  size_t nanc, nint;
} rec;

typedef struct {
  char name[64];
  size_t n, run, pass, fail, na;
} gstat;

typedef struct {
  char group[64];
  char reason[128];
  size_t n;
} rstat;

static gstat gs[MAXG];
static size_t ngs;
static rstat rs[MAXR];
static size_t nrs;
static int webpki_on;
static size_t dropped;

static char *dupstr(const char *s) {
  size_t n = strlen(s);
  char *p = malloc(n + 1);
  if (p != NULL) memcpy(p, s, n + 1);
  return p;
}

static void clearrec(rec *r) {
  size_t i;
  free(r->peername);
  for (i = 0; i < r->nanc; i++) free(r->anch[i]);
  for (i = 0; i < r->nint; i++) free(r->inter[i]);
  free(r->leaf);
  memset(r, 0, sizeof *r);
  r->maxdepth = -1;
}

static void setstr(char *dst, size_t cap, const char *s) {
  size_t n = strlen(s);
  if (n >= cap) n = cap - 1;
  memcpy(dst, s, n);
  dst[n] = 0;
}

/* 1 when the comma-separated list a holds the token t */
static int hasfeat(const char *a, const char *t) {
  size_t tl = strlen(t);
  const char *p = a;
  while (*p != 0) {
    const char *c = strchr(p, ',');
    size_t n = c == NULL ? strlen(p) : (size_t)(c - p);
    if (n == tl && memcmp(p, t, tl) == 0) return 1;
    if (c == NULL) break;
    p = c + 1;
  }
  return 0;
}

static int addcert(char **v, size_t *nv, const char *hex) {
  char *p;
  if (*nv >= MAXC) return 0;
  p = dupstr(hex);
  if (p == NULL) return 0;
  v[(*nv)++] = p;
  return 1;
}

/* reads one record; 1 when one was read, 0 at the end, -1 on a bad line */
static int getrec(FILE *f, rec *r) {
  char *line = NULL;
  size_t cap = 0;
  ssize_t len;
  int in = 0, rc = 0;
  clearrec(r);
  while ((len = getline(&line, &cap, f)) > 0) {
    char *val, *sp;
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
      line[--len] = 0;
    }
    if (!in) {
      if (strcmp(line, "record x509-limbo") == 0) {
        in = 1;
      }
      continue;
    }
    if (strcmp(line, "end") == 0) {
      rc = 1;
      goto done;
    }
    sp = strchr(line, ' ');
    if (sp == NULL) {
      rc = -1;
      goto done;
    }
    *sp = 0;
    val = sp + 1;
    if (strcmp(line, "id") == 0) {
      setstr(r->id, sizeof r->id, val);
    } else if (strcmp(line, "group") == 0) {
      setstr(r->group, sizeof r->group, val);
    } else if (strcmp(line, "kind") == 0) {
      setstr(r->kind, sizeof r->kind, val);
    } else if (strcmp(line, "features") == 0) {
      setstr(r->features, sizeof r->features, val);
    } else if (strcmp(line, "sigalgs") == 0) {
      setstr(r->sigalgs, sizeof r->sigalgs, val);
    } else if (strcmp(line, "keyusage") == 0) {
      setstr(r->keyusage, sizeof r->keyusage, val);
    } else if (strcmp(line, "eku") == 0) {
      setstr(r->eku, sizeof r->eku, val);
    } else if (strcmp(line, "maxdepth") == 0) {
      r->maxdepth = strcmp(val, "-") == 0 ? -1 : atoi(val);
    } else if (strcmp(line, "crls") == 0) {
      r->ncrls = atoi(val);
    } else if (strcmp(line, "time") == 0) {
      if (strcmp(val, "now") == 0) {
        r->now = 1;
      } else {
        r->when = (int64_t)strtoll(val, NULL, 10);
      }
    } else if (strcmp(line, "want") == 0) {
      r->want = atoi(val);
    } else if (strcmp(line, "peer") == 0) {
      if (strcmp(val, "none") != 0) {
        char *nm = strchr(val, ' ');
        if (nm == NULL) {
          rc = -1;
          goto done;
        }
        *nm = 0;
        setstr(r->peerkind, sizeof r->peerkind, val);
        r->peername = dupstr(nm + 1);
        if (r->peername == NULL) {
          rc = -1;
          goto done;
        }
      }
    } else if (strcmp(line, "anchor") == 0) {
      if (!addcert(r->anch, &r->nanc, val)) {
        rc = -1;
        goto done;
      }
    } else if (strcmp(line, "inter") == 0) {
      if (!addcert(r->inter, &r->nint, val)) {
        rc = -1;
        goto done;
      }
    } else if (strcmp(line, "leaf") == 0) {
      free(r->leaf);
      r->leaf = dupstr(val);
      if (r->leaf == NULL) {
        rc = -1;
        goto done;
      }
    }
  }
  if (in) rc = -1;
done:
  free(line);
  if (rc == -1) clearrec(r);
  return rc;
}

static const char *nareason(const rec *r) {
  if (!webpki_on && strcmp(r->group, "webpki") == 0) {
    return "WebPKI profile (not RFC 5280 path validation)";
  }
  if (strcmp(r->kind, "SERVER") != 0) {
    return "client-certificate validation (expected_peer_names)";
  }
  if (r->maxdepth >= 0) return "caller chain-depth limit (max_chain_depth)";
  if (r->ncrls > 0) return "CRL revocation";
  if (strcmp(r->sigalgs, "-") != 0) return "signature-algorithm constraint";
  if (strcmp(r->keyusage, "-") != 0) return "caller key-usage constraint";
  if (strcmp(r->eku, "-") != 0 && strcmp(r->eku, "serverAuth") != 0) {
    return "certificate purpose other than serverAuth";
  }
  if (hasfeat(r->features, "has-policy-constraints")) {
    return "certificate policy processing (RFC 5280 6.1)";
  }
  if (hasfeat(r->features, "pedantic-webpki-subscriber-key")) {
    return "WebPKI subscriber key profile";
  }
  if (hasfeat(r->features, "pedantic-public-suffix-wildcard")) {
    return "public suffix list (WebPKI wildcard policy)";
  }
  if (hasfeat(r->features, "pedantic-webpki-eku")) {
    return "WebPKI extended key usage profile";
  }
  return NULL;
}

static const char *errname(int rc) {
  switch (rc) {
  case NQOK: return "NQOK";
  case NQEARG: return "NQEARG";
  case NQEBUF: return "NQEBUF";
  case NQEVRFY: return "NQEVRFY";
  case NQEDEC: return "NQEDEC";
  case NQERNG: return "NQERNG";
  case NQEMEM: return "NQEMEM";
  case NQEIO: return "NQEIO";
  case NQENOSUP: return "NQENOSUP";
  case NQELIM: return "NQELIM";
  default: return "error";
  }
}

static int decode(const char *hex, uint8_t **p, size_t *n) {
  size_t hn = strlen(hex), got = 0;
  uint8_t *b = malloc(hn / 2 + 1);
  if (b == NULL) return 0;
  if (nqunhex(hex, hn, b, hn / 2 + 1, &got) != NQOK) {
    free(b);
    return 0;
  }
  *p = b;
  *n = got;
  return 1;
}

/* 1 pass, 0 fail, -1 harness error. why says what happened. */
static int runrec(const rec *r, char *why, size_t whyn) {
  nqcert anc[MAXC], pool[MAXC], leaf;
  const nqcert *path[NQXMAXPATH];
  nqxchk k;
  uint8_t *ab[MAXC], *pb[MAXC], *lb = NULL;
  size_t an[MAXC], pn[MAXC], ln = 0, np = 0, i;
  size_t nanc = r->nanc, npool = r->nint;
  int64_t t = r->now ? (int64_t)time(NULL) : r->when;
  int rc, ok = 0;

  memset(ab, 0, sizeof ab);
  memset(pb, 0, sizeof pb);
  if (!decode(r->leaf, &lb, &ln)) {
    snprintf(why, whyn, "harness: the leaf's hex does not decode");
    return -1;
  }
  for (i = 0; i < r->nanc; i++) {
    if (!decode(r->anch[i], &ab[i], &an[i])) {
      snprintf(why, whyn, "harness: an anchor's hex does not decode");
      goto bad_args;
    }
  }
  for (i = 0; i < r->nint; i++) {
    if (!decode(r->inter[i], &pb[i], &pn[i])) {
      snprintf(why, whyn, "harness: an intermediate's hex does not decode");
      goto bad_args;
    }
  }
  rc = nqcprs(lb, ln, &leaf);
  if (rc != NQOK) {
    snprintf(why, whyn, "the leaf does not parse (%d)", rc);
    goto out;
  }
  /* a certificate that does not parse is left out of the pool, as
   * nqtlca leaves out a PEM block that is not a certificate: it may be
   * an unrelated malformed certificate, and it must not decide a case */
  nanc = 0;
  for (i = 0; i < r->nanc; i++) {
    if (nqcprsa(ab[i], an[i], &anc[nanc]) == NQOK) {
      ab[nanc] = ab[i];
      an[nanc] = an[i];
      nanc++;
    } else {
      fprintf(stderr, "tlimbo: %s: an anchor does not parse, left out\n",
              r->id);
      free(ab[i]);
      dropped++;
    }
  }
  npool = 0;
  for (i = 0; i < r->nint; i++) {
    if (nqcprs(pb[i], pn[i], &pool[npool]) == NQOK) {
      pb[npool] = pb[i];
      pn[npool] = pn[i];
      npool++;
    } else {
      fprintf(stderr, "tlimbo: %s: an intermediate does not parse, "
              "left out\n", r->id);
      free(pb[i]);
      dropped++;
    }
  }
  k.anc = anc;
  k.nanc = nanc;
  k.pool = pool;
  k.npool = npool;
  k.t = t;
  k.eku = NQXEKUSRV;
  k.ops = nqcxops();
  rc = nqchain(&leaf, &k, path, NQXMAXPATH, &np);
  if (rc != NQOK) {
    snprintf(why, whyn, "nqchain: %s (%d)", errname(rc), rc);
    ok = 0;
  } else if (r->peername == NULL) {
    snprintf(why, whyn, "nqchain NQOK, no peer name");
    ok = 1;
  } else if (strcmp(r->peerkind, "DNS") == 0) {
    ok = nqtlname(&leaf, r->peername, 0, NULL);
    snprintf(why, whyn, ok ? "nqchain NQOK, DNS name matches"
                           : "nqchain NQOK, DNS name differs");
  } else if (strcmp(r->peerkind, "IP") == 0) {
    uint8_t ipb[16];
    int ipn = nqtlip(r->peername, ipb);
    if (ipn == 0) {
      snprintf(why, whyn, "harness: the peer address does not parse");
      goto bad_args;
    }
    ok = nqtlname(&leaf, r->peername, ipn, ipb);
    snprintf(why, whyn, ok ? "nqchain NQOK, IP name matches"
                           : "nqchain NQOK, IP name differs");
  } else {
    snprintf(why, whyn, "harness: peer kind %s is not handled", r->peerkind);
    goto bad_args;
  }
  goto out;

bad_args:
  for (i = 0; i < nanc; i++) free(ab[i]);
  for (i = 0; i < npool; i++) free(pb[i]);
  free(lb);
  return -1;

out:
  for (i = 0; i < nanc; i++) free(ab[i]);
  for (i = 0; i < npool; i++) free(pb[i]);
  free(lb);
  return ok == r->want ? 1 : 0;
}

static gstat *group(const char *name) {
  size_t i;
  for (i = 0; i < ngs; i++) {
    if (strcmp(gs[i].name, name) == 0) return &gs[i];
  }
  if (ngs == MAXG) return &gs[0];
  setstr(gs[ngs].name, sizeof gs[ngs].name, name);
  return &gs[ngs++];
}

static void countna(const char *group, const char *reason) {
  size_t i;
  for (i = 0; i < nrs; i++) {
    if (strcmp(rs[i].group, group) == 0 &&
        strcmp(rs[i].reason, reason) == 0) {
      rs[i].n++;
      return;
    }
  }
  if (nrs == MAXR) return;
  setstr(rs[nrs].group, sizeof rs[nrs].group, group);
  setstr(rs[nrs].reason, sizeof rs[nrs].reason, reason);
  rs[nrs].n = 1;
  nrs++;
}

static int narscmp(const void *a, const void *b) {
  const rstat *x = a, *y = b;
  int c = strcmp(x->group, y->group);
  return c != 0 ? c : strcmp(x->reason, y->reason);
}

#define MAXBASE 8192
static char (*baseline)[MAXID];
static size_t nbase;

static int readbase(const char *path) {
  FILE *f = fopen(path, "r");
  char *line = NULL;
  size_t cap = 0;
  ssize_t len;
  if (f == NULL) return 0;
  baseline = calloc(MAXBASE, sizeof *baseline);
  if (baseline == NULL) {
    fclose(f);
    return 0;
  }
  while (nbase < MAXBASE && (len = getline(&line, &cap, f)) > 0) {
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
      line[--len] = 0;
    }
    if (len == 0 || line[0] == '#') continue;
    setstr(baseline[nbase], MAXID, line);
    nbase++;
  }
  free(line);
  fclose(f);
  return 1;
}

int main(int argc, char **argv) {
  FILE *f, *ff = NULL;
  rec r;
  char why[160];
  const char *recp = NULL, *failp = NULL, *basep = NULL;
  size_t total = 0, ran = 0, pass = 0, fail = 0, na = 0, harn = 0;
  size_t unexpected = 0, stale = 0, known = 0;
  char (*failed)[MAXID] = NULL;
  size_t nfailed = 0;
  int i, rc;

  memset(&r, 0, sizeof r);
  r.maxdepth = -1;
  for (i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--failures") == 0 && i + 1 < argc) {
      failp = argv[++i];
    } else if (strcmp(argv[i], "--baseline") == 0 && i + 1 < argc) {
      basep = argv[++i];
    } else if (strcmp(argv[i], "--webpki") == 0) {
      webpki_on = 1;
    } else if (argv[i][0] != '-' && recp == NULL) {
      recp = argv[i];
    } else {
      fprintf(stderr, "usage: tlimbo <records> [--failures <file>] "
                      "[--baseline <file>] [--webpki]\n");
      return 2;
    }
  }
  if (recp == NULL) {
    fprintf(stderr, "usage: tlimbo <records> [--failures <file>] "
                    "[--baseline <file>] [--webpki]\n");
    return 2;
  }
  if (basep != NULL && !readbase(basep)) {
    fprintf(stderr, "tlimbo: cannot read baseline %s\n", basep);
    return 2;
  }
  failed = calloc(MAXBASE, sizeof *failed);
  if (failed == NULL) {
    fprintf(stderr, "tlimbo: out of memory\n");
    return 2;
  }
  f = fopen(recp, "rb");
  if (f == NULL) {
    fprintf(stderr, "tlimbo: cannot read %s\n", recp);
    return 2;
  }
  if (failp != NULL) {
    ff = fopen(failp, "wb");
    if (ff == NULL) {
      fprintf(stderr, "tlimbo: cannot write %s\n", failp);
      fclose(f);
      return 2;
    }
  }
  while ((rc = getrec(f, &r)) == 1) {
    const char *nr;
    gstat *g;
    total++;
    g = group(r.group);
    g->n++;
    nr = nareason(&r);
    if (nr != NULL) {
      na++;
      g->na++;
      countna(r.group, nr);
      clearrec(&r);
      continue;
    }
    rc = runrec(&r, why, sizeof why);
    if (rc < 0) {
      harn++;
      fprintf(stderr, "harness %s: %s\n", r.id, why);
      clearrec(&r);
      continue;
    }
    ran++;
    g->run++;
    if (rc == 1) {
      pass++;
      g->pass++;
    } else {
      int listed = 0;
      size_t b;
      fail++;
      g->fail++;
      if (nfailed < MAXBASE) setstr(failed[nfailed++], MAXID, r.id);
      for (b = 0; b < nbase; b++) {
        if (strcmp(baseline[b], r.id) == 0) {
          listed = 1;
          break;
        }
      }
      if (basep == NULL) {
        unexpected++;
      } else if (listed) {
        known++;
      } else {
        unexpected++;
      }
      printf("fail %s: got %s, want %s: %s\n", r.id,
             rc == 1 ? "SUCCESS" : "FAILURE", r.want ? "SUCCESS" : "FAILURE",
             why);
      if (ff != NULL) fprintf(ff, "%s\t%s\t%s\n", r.id, r.group, why);
    }
    clearrec(&r);
  }
  if (rc < 0) {
    fprintf(stderr, "tlimbo: a record could not be read\n");
    harn++;
  }
  fclose(f);
  if (ff != NULL) fclose(ff);
  clearrec(&r);

  printf("\n%-16s %7s %7s %7s %7s %7s\n", "group", "cases", "run", "pass",
         "fail", "n/a");
  for (i = 0; (size_t)i < ngs; i++) {
    printf("%-16s %7zu %7zu %7zu %7zu %7zu\n", gs[i].name, gs[i].n, gs[i].run,
           gs[i].pass, gs[i].fail, gs[i].na);
  }
  qsort(rs, nrs, sizeof rs[0], narscmp);
  for (i = 0; (size_t)i < nrs; i++) {
    printf("not applicable: %-16s %7zu  %s\n", rs[i].group, rs[i].n,
           rs[i].reason);
  }
  printf("\nlimbo: %zu cases, %zu run, %zu pass, %zu fail, %zu not "
         "applicable", total, ran, pass, fail, na);
  if (harn > 0) printf(", %zu harness errors", harn);
  printf("\n");
  if (dropped > 0) {
    printf("limbo: %zu certificate%s did not parse and were left out of a "
           "pool or anchor set\n", dropped, dropped == 1 ? "" : "s");
  }
  if (basep != NULL) {
    size_t b;
    for (b = 0; b < nbase; b++) {
      size_t s;
      int hit = 0;
      for (s = 0; s < nfailed; s++) {
        if (strcmp(failed[s], baseline[b]) == 0) {
          hit = 1;
          break;
        }
      }
      if (!hit) {
        fprintf(stderr, "baseline: %s now passes or was not run\n",
                baseline[b]);
        stale++;
      }
    }
    printf("limbo: %zu known failures, %zu unexpected, %zu stale\n", known,
           unexpected, stale);
  }
  free(failed);
  free(baseline);
  if (harn > 0) return 2;
  if (unexpected > 0 || stale > 0) return 1;
  if (basep == NULL && fail > 0) return 1;
  return 0;
}
