/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis get: one HTTPS request with the library's client (nqhreq), the
 * body to standard output or a file. */
#include "cli.h"

#include <stdlib.h>
#include <string.h>

/* the body as it arrives, to standard output */
static int out1(void *u, const uint8_t *b, size_t n) {
  (void)u;
  return fwrite(b, 1, n, stdout) == n ? 0 : 1;
}

/* the header lines -H gave, each made "Name: value\r\n" */
static char *hdrs(const char **v, int n) {
  size_t k = 0, i;
  char *h;
  for (i = 0; i < (size_t)n; i++) k += strlen(v[i]) + 2;
  if ((h = (char *)malloc(k + 1)) == NULL) return NULL;
  k = 0;
  for (i = 0; i < (size_t)n; i++) {
    size_t l = strlen(v[i]);
    memcpy(h + k, v[i], l);
    memcpy(h + k + l, "\r\n", 2);
    k += l + 2;
  }
  h[k] = '\0';
  return h;
}

int nchget(int argc, char **argv) {
  const char *outp = NULL, *cap = NULL, *secs = NULL, *max = NULL,
             *pxy = NULL, *nop = NULL, *hv[NCMAXV];
  int np = 0, help = 0, nh = 0, plain = 0, any = 0, v13 = 0, ems = 0,
      head = 0, info = 0, rc, ret;
  uint8_t *ca = NULL;
  size_t can = 0;
  char *h = NULL, *end;
  nqhopt o;
  nqhres r;
  ncopt op[] = {{'o', "out", 1, &outp, NULL},
                {0, "ca", 1, &cap, NULL},
                {'H', "header", NCMANY, hv, &nh},
                {0, "secs", 1, &secs, NULL},
                {0, "max", 1, &max, NULL},
                {'I', "head", 0, NULL, &head},
                {'i', "info", 0, NULL, &info},
                {0, "plain", 0, NULL, &plain},
                {0, "any-host", 0, NULL, &any},
                {0, "no-fallback", 0, NULL, &v13},
                {0, "ems", 0, NULL, &ems},
                {0, "proxy", 1, &pxy, NULL},
                {0, "noproxy", 1, &nop, NULL}};
  if (ncargs("get", argc, argv, op, sizeof op / sizeof op[0], &np, &help) !=
      NCOK) {
    return NCUSE;
  }
  if (help) {
    ncuse(stdout, "get");
    return NCOK;
  }
  if (np != 1) {
    ncmsg("get", "give one URL");
    return NCUSE;
  }
  memset(&o, 0, sizeof o);
  if (secs != NULL) {
    long s = strtol(secs, &end, 10);
    if (*secs == '\0' || *end != '\0' || s < 1 || s > 1000000) {
      ncmsg("get", "--secs: a number of seconds from 1 to 1000000");
      return NCUSE;
    }
    o.secs = (int)s;
  }
  if (max != NULL) {
    unsigned long long m = strtoull(max, &end, 10);
    if (*max < '0' || *max > '9' || *end != '\0' || m == 0) {
      ncmsg("get", "--max: a number of bytes over 0");
      return NCUSE;
    }
    o.max = (uint64_t)m;
  }
  if (cap != NULL && ncrdx(cap, 0, (size_t)16 << 20, &ca, &can) != NCOK) {
    ncmsg("get", "cannot read %s%s", ncesc(cap), ncwhy());
    return NCUSE;
  }
  if (nh > 0 && (h = hdrs(hv, nh)) == NULL) {
    ncfree(ca, can, 0);
    return nclib("get", "header lines", NQEMEM);
  }
  o.meth = head ? "HEAD" : NULL;
  o.hdr = h;
  o.ca = ca;
  o.can = can;
  /* the tool, unlike the library, follows https_proxy, http_proxy and
   * no_proxy unless --proxy and --noproxy say otherwise */
  o.proxy = pxy;
  o.noproxy = nop;
  o.fl = (plain ? NQHPLAIN : 0u) | (any ? NQHANY : 0u) |
         (v13 ? NQHV13 : 0u) | (ems ? NQHEMS : 0u) | NQHENV;
  if (outp == NULL && !head) {
    ncbin();
    o.sink = out1;
  }
  rc = nqhreq(argv[0], &o, &r);
  if (fflush(stdout) != 0 && rc == NQOK) rc = NQEIO;
  free(h);
  ncfree(ca, can, 0);
  if (info || head) {
    /* the head, and what TLS was used, to standard error */
    if (r.h != NULL) {
      char *l = r.h, *e;
      while ((e = strstr(l, "\r\n")) != NULL && e != l) {
        *e = '\0';
        fprintf(stderr, "%s\n", ncesc(l));
        *e = '\r';
        l = e + 2;
      }
    }
    if (r.tlsv != 0) {
      fprintf(stderr, "tls %04x suite %04x group %04x ems %d\n", r.tlsv,
              r.suite, r.grp, r.ems);
    }
    fprintf(stderr, "url %s\n", ncesc(r.url));
  }
  if (rc != NQOK) {
    ncmsg("get", "%s: %s", ncesc(argv[0]),
          r.why[0] != '\0' ? ncesc(r.why) : nqerr(rc));
    nqhfree(&r);
    return rc == NQEARG ? NCUSE : NCBAD;
  }
  ret = NCOK;
  if (r.code < 200 || r.code > 299) {
    ncmsg("get", "%s: HTTP %d", ncesc(r.url), r.code);
    ret = NCBAD;
  } else if (outp != NULL && !head) {
    ret = ncwr(outp, r.b != NULL ? r.b : (const uint8_t *)"", r.n, 1, 0) ==
                  NCOK
              ? NCOK
              : ncwfail("get", outp, 1);
  }
  nqhfree(&r);
  return ret;
}
