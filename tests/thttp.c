/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The HTTPS client's HTTP layer (src/web/http.c) over a scripted
 * transport: each host gives a canned reply, the request sent is kept,
 * and replies can be read a byte at a time. Framing (Content-Length,
 * chunked, to the end), what is refused (smuggling forms, bad lines,
 * oversized heads and bodies), redirects and their rules, the sink, the
 * caller's header lines and URLs. TLS itself is tested by ttls*.c and
 * tests/tls/srv.sh. */
#define _POSIX_C_SOURCE 200809L /* setenv */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/int.h"
#include "core/json.h"
#include "nqt.h"
#include "tls/tls.h"
#include "web/web.h"

typedef struct {
  const char *host, *port;
  const char *rep;
  size_t repn; /* 0: strlen(rep) */
} site;

typedef struct {
  const site *s;
  size_t ns;
  size_t step;      /* bytes per read; 0: all there is */
  char req[8][4096]; /* the requests sent, in order */
  size_t nreq;
  int opens;
} script;

typedef struct {
  script *sc;
  const site *s;
  size_t at;
  size_t k; /* index of its request */
} sconn;

static int sopen(void *ctx, const char *host, const char *port,
                 const nqhtime *tm, void **c, char *why, size_t wn) {
  script *sc = (script *)ctx;
  size_t i;
  sconn *k;
  (void)tm;
  sc->opens++;
  for (i = 0; i < sc->ns; i++) {
    if (strcmp(sc->s[i].host, host) == 0 && strcmp(sc->s[i].port, port) == 0) {
      break;
    }
  }
  if (i == sc->ns || sc->nreq == 8) {
    snprintf(why, wn, "no such test host %s:%s", host, port);
    return NQEIO;
  }
  k = (sconn *)calloc(1, sizeof *k);
  if (k == NULL) return NQEMEM;
  k->sc = sc;
  k->s = &sc->s[i];
  k->k = sc->nreq++;
  sc->req[k->k][0] = '\0';
  *c = k;
  return NQOK;
}

static int swr(void *c, const uint8_t *b, size_t n) {
  sconn *k = (sconn *)c;
  char *r = k->sc->req[k->k];
  size_t l = strlen(r);
  if (l + n >= sizeof k->sc->req[0]) n = sizeof k->sc->req[0] - 1 - l;
  memcpy(r + l, b, n);
  r[l + n] = '\0';
  return NQOK;
}

static int srd(void *c, uint8_t *b, size_t cap, size_t *got) {
  sconn *k = (sconn *)c;
  size_t n = k->s->repn != 0 ? k->s->repn : strlen(k->s->rep), m;
  m = n - k->at;
  if (m > cap) m = cap;
  if (k->sc->step != 0 && m > k->sc->step) m = k->sc->step;
  memcpy(b, k->s->rep + k->at, m);
  k->at += m;
  *got = m;
  return NQOK;
}

static void sclose(void *c) {
  free(c);
}

/* runs url against the sites with options o (fl |= NQHPLAIN) */
static int run(const site *s, size_t ns, size_t step, const char *url,
               nqhopt *o, nqhres *r, script *sc) {
  nqhnet net;
  nqhopt d;
  memset(sc, 0, sizeof *sc);
  sc->s = s;
  sc->ns = ns;
  sc->step = step;
  net.open = sopen;
  net.wr = swr;
  net.rd = srd;
  net.close = sclose;
  net.ctx = sc;
  if (o == NULL) {
    memset(&d, 0, sizeof d);
    o = &d;
  }
  o->fl |= NQHPLAIN;
  return nqhrun(url, o, r, &net);
}

/* one host, one reply: the return code, body checked when want != NULL */
static int one(const char *rep, size_t step, const char *want, int *code) {
  site s;
  script sc;
  nqhres r;
  int rc;
  s.host = "a.test";
  s.port = "80";
  s.rep = rep;
  s.repn = 0;
  rc = run(&s, 1, step, "http://a.test/x", NULL, &r, &sc);
  if (code != NULL) *code = r.code;
  if (rc == NQOK && want != NULL) {
    NQTEQI(r.n, strlen(want));
    if (r.n == strlen(want)) NQTEQM(r.b, want, r.n);
  }
  nqhfree(&r);
  return rc;
}

static int sinkn;
static char sinkb[64];
static int sink(void *u, const uint8_t *b, size_t n) {
  (void)u;
  if (sinkn + (int)n < (int)sizeof sinkb) memcpy(sinkb + sinkn, b, n);
  sinkn += (int)n;
  return 0;
}
static int stop(void *u, const uint8_t *b, size_t n) {
  (void)u;
  (void)b;
  (void)n;
  return 1;
}

static int putc1(void *u, const uint8_t *b, size_t n) {
  char *o = (char *)u;
  size_t l = strlen(o);
  memcpy(o + l, b, n);
  o[l + n] = '\0';
  return NQOK;
}

static void tchunk(void) {
  static const char in[] = "5;a=b\r\nhello\r\n0006\r\n world\r\n0\r\n"
                           "X-T: 1\r\n\r\n";
  char out[64];
  nqhchk k;
  size_t used, i, n = sizeof in - 1;
  int done = 0, rc;
  /* whole, then a byte at a time: the same */
  memset(&k, 0, sizeof k);
  out[0] = '\0';
  rc = nqhunch(&k, (const uint8_t *)in, n, &used, &done, putc1, out);
  NQTEQI(rc, NQOK);
  NQTEQI(done, 1);
  NQTEQI(used, n);
  NQTCHK(strcmp(out, "hello world") == 0);
  memset(&k, 0, sizeof k);
  out[0] = '\0';
  done = 0;
  for (i = 0; i < n && !done; i++) {
    rc = nqhunch(&k, (const uint8_t *)in + i, 1, &used, &done, putc1, out);
    NQTEQI(rc, NQOK);
  }
  NQTEQI(done, 1);
  NQTEQI(i, n);
  NQTCHK(strcmp(out, "hello world") == 0);
  /* refused forms */
  {
    static const char *const bad[] = {
        "5\nhello\r\n0\r\n\r\n",       /* bare LF after the size */
        "5\r\nhelloX\r\n0\r\n\r\n",    /* data longer than its size */
        "\r\nhello\r\n0\r\n\r\n",      /* no size */
        "-5\r\nhello\r\n0\r\n\r\n",    /* a sign */
        "0x5\r\nhello\r\n0\r\n\r\n",   /* a prefix */
        "5\r\nhello\n0\r\n\r\n",       /* bare LF after the data */
        "0\r\nX-T: 1\n\r\n",           /* bare LF in a trailer */
        "0\r\n: x\r\n\r\n",            /* a trailer without a name */
        "5 ;\x01\r\nhello\r\n0\r\n\r\n", /* a control in an extension */
    };
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
      memset(&k, 0, sizeof k);
      out[0] = '\0';
      done = 0;
      rc = nqhunch(&k, (const uint8_t *)bad[i], strlen(bad[i]), &used,
                   &done, putc1, out);
      NQTCHK(rc == NQEDEC || (rc == NQOK && !done));
      if (rc == NQOK && done) fprintf(stderr, "bad chunk %u taken\n",
                                      (unsigned)i);
    }
  }
  memset(&k, 0, sizeof k);
  out[0] = '\0';
  rc = nqhunch(&k, (const uint8_t *)"fffffffffffffffff\r\n", 19, &used,
               &done, putc1, out);
  NQTEQI(rc, NQELIM);
  memset(&k, 0, sizeof k);
  rc = nqhunch(&k, (const uint8_t *)"1000000000000001\r\n", 18, &used,
               &done, putc1, out);
  NQTEQI(rc, NQELIM);
}

static void tframe(void) {
  int code = 0;
  size_t step;
  char *big;
  for (step = 0; step <= 1; step++) {
    NQTEQI(one("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA", step,
               "hello", &code), NQOK);
    NQTEQI(code, 200);
    NQTEQI(one("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
               "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", step, "hello world",
               NULL), NQOK);
    NQTEQI(one("HTTP/1.0 200 OK\r\nServer: x\r\n\r\nto the end", step,
               "to the end", NULL), NQOK);
    NQTEQI(one("HTTP/1.1 200\r\ncontent-length:  3 \r\n\r\nabc", step, "abc",
               NULL), NQOK);
    /* the same Content-Length twice is one */
    NQTEQI(one("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3"
               "\r\n\r\nabc", step, "abc", NULL), NQOK);
    /* interim replies */
    NQTEQI(one("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early\r\nLink: x"
               "\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", step,
               "ok", &code), NQOK);
    NQTEQI(code, 200);
  }
  /* no body */
  NQTEQI(one("HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n", 0, "",
             &code), NQOK);
  NQTEQI(code, 204);
  NQTEQI(one("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\ngone", 0,
             "gone", &code), NQOK);
  NQTEQI(code, 404);
  /* smuggling forms and ambiguity */
  NQTEQI(one("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: "
             "chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", 0, NULL, NULL), NQEDEC);
  NQTEQI(one("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-"
             "Length: 3\r\n\r\n3\r\nabc\r\n0\r\n\r\n", 0, NULL, NULL), NQEDEC);
  NQTEQI(one("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n"
             "\r\nabcd", 0, NULL, NULL), NQEDEC);
  NQTEQI(one("HTTP/1.1 200 OK\r\nContent-Length: 3, 3\r\n\r\nabc", 0, NULL,
             NULL), NQEDEC);
  NQTEQI(one("HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc", 0, NULL,
             NULL), NQEDEC);
  NQTEQI(one("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-"
             "Encoding: chunked\r\n\r\n0\r\n\r\n", 0, NULL, NULL), NQEDEC);
  NQTEQI(one("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
             "0\r\n\r\n", 0, NULL, NULL), NQEDEC);
  NQTEQI(one("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
             "0\r\n\r\n", 0, NULL, NULL), NQENOSUP);
  NQTEQI(one("HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\n"
             "0\r\n\r\n", 0, NULL, NULL), NQENOSUP);
  NQTEQI(one("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: "
             "1\r\n\r\nx", 0, NULL, NULL), NQENOSUP);
  /* bad lines */
  NQTEQI(one("HTTP/1.1 200 OK\r\nContent-Length : 3\r\n\r\nabc", 0, NULL,
             NULL), NQEDEC);
  NQTEQI(one("HTTP/1.1 200 OK\r\nX: a\r\n b\r\nContent-Length: 3\r\n\r\nabc",
             0, NULL, NULL), NQEDEC);
  NQTEQI(one("HTTP/1.1 200 OK\r\nX: a\nContent-Length: 3\r\n\r\nabc", 0,
             NULL, NULL), NQEDEC);
  NQTEQI(one("HTTP/1.1 200 OK\nContent-Length: 3\r\n\r\nabc", 0, NULL, NULL),
         NQEDEC);
  NQTEQI(one("HTTP/2 200 OK\r\nContent-Length: 3\r\n\r\nabc", 0, NULL, NULL),
         NQEDEC);
  NQTEQI(one("HTTP/1.1 20 OK\r\n\r\n", 0, NULL, NULL), NQEDEC);
  NQTEQI(one("HTTP/1.1 101 Switching\r\n\r\n", 0, NULL, NULL), NQEDEC);
  NQTEQI(one("garbage\r\n\r\n", 0, NULL, NULL), NQEDEC);
  {
    static const char nul[] = "HTTP/1.1 200 OK\r\nX: a\0b\r\nContent-Length:"
                              " 1\r\n\r\nx";
    site s;
    script sc;
    nqhres r;
    s.host = "a.test";
    s.port = "80";
    s.rep = nul;
    s.repn = sizeof nul - 1;
    NQTEQI(run(&s, 1, 0, "http://a.test/", NULL, &r, &sc), NQEDEC);
    nqhfree(&r);
  }
  /* cut short */
  NQTEQI(one("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", 0, NULL,
             NULL), NQEIO);
  NQTEQI(one("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
             0, NULL, NULL), NQEIO);
  NQTEQI(one("HTTP/1.1 200 OK\r\nContent-Le", 0, NULL, NULL), NQEIO);
  NQTEQI(one("", 0, NULL, NULL), NQEIO);
  /* a head over 32 KiB */
  big = (char *)malloc(40000);
  NQTCHK(big != NULL);
  if (big != NULL) {
    size_t i;
    static const char st[] = "HTTP/1.1 200 OK\r\n",
                      pad[] = "X-Pad: 0123456789012345678901234567890123456789\r\n";
    size_t at = sizeof st - 1;
    memcpy(big, st, at);
    for (i = 0; i < 700; i++, at += sizeof pad - 1) memcpy(big + at, pad, sizeof pad - 1);
    memcpy(big + at, "\r\n", 3);
    NQTEQI(one(big, 0, NULL, NULL), NQELIM);
    free(big);
  }
}

static void tlimits(void) {
  site s;
  script sc;
  nqhres r;
  nqhopt o;
  s.host = "a.test";
  s.port = "80";
  s.rep = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789";
  s.repn = 0;
  memset(&o, 0, sizeof o);
  o.max = 5;
  NQTEQI(run(&s, 1, 0, "http://a.test/", &o, &r, &sc), NQELIM);
  NQTCHK(r.b == NULL);
  nqhfree(&r);
  memset(&o, 0, sizeof o);
  o.max = 10;
  NQTEQI(run(&s, 1, 0, "http://a.test/", &o, &r, &sc), NQOK);
  nqhfree(&r);
  s.rep = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "6\r\n012345\r\n0\r\n\r\n";
  memset(&o, 0, sizeof o);
  o.max = 5;
  NQTEQI(run(&s, 1, 0, "http://a.test/", &o, &r, &sc), NQELIM);
  nqhfree(&r);
  s.rep = "HTTP/1.0 200 OK\r\n\r\n012345";
  NQTEQI(run(&s, 1, 0, "http://a.test/", &o, &r, &sc), NQELIM);
  nqhfree(&r);
  /* the sink: a 2xx body goes to it, not kept */
  s.rep = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
  memset(&o, 0, sizeof o);
  o.sink = sink;
  sinkn = 0;
  NQTEQI(run(&s, 1, 1, "http://a.test/", &o, &r, &sc), NQOK);
  NQTEQI(sinkn, 5);
  NQTEQM(sinkb, "abcde", 5);
  NQTCHK(r.b == NULL);
  NQTEQI(r.got, 5);
  nqhfree(&r);
  o.sink = stop;
  NQTEQI(run(&s, 1, 0, "http://a.test/", &o, &r, &sc), NQESTOP);
  nqhfree(&r);
  /* any other status: kept, not sunk */
  s.rep = "HTTP/1.1 500 Oops\r\nContent-Length: 4\r\n\r\nfail";
  o.sink = sink;
  sinkn = 0;
  NQTEQI(run(&s, 1, 0, "http://a.test/", &o, &r, &sc), NQOK);
  NQTEQI(r.code, 500);
  NQTEQI(sinkn, 0);
  NQTEQI(r.n, 4);
  nqhfree(&r);
  /* HEAD: no body read */
  s.rep = "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n";
  memset(&o, 0, sizeof o);
  o.meth = "HEAD";
  NQTEQI(run(&s, 1, 0, "http://a.test/", &o, &r, &sc), NQOK);
  NQTEQI(r.n, 0);
  NQTCHK(strncmp(sc.req[0], "HEAD / HTTP/1.1\r\n", 17) == 0);
  nqhfree(&r);
}

static void treq(void) {
  site s;
  script sc;
  nqhres r;
  nqhopt o;
  const char *v;
  size_t vl;
  s.host = "a.test";
  s.port = "8080";
  s.rep = "HTTP/1.1 200 OK\r\nX-Thing:  some value \t\r\nContent-Length: 0"
          "\r\n\r\n";
  s.repn = 0;
  memset(&o, 0, sizeof o);
  o.hdr = "Accept: text/csv\r\nX-Api-Key: k\r\n";
  NQTEQI(run(&s, 1, 0, "http://a.test:8080?q=1#frag", &o, &r, &sc), NQOK);
  {
    static const char w[] = "GET /?q=1 HTTP/1.1\r\nHost: a.test:8080\r\n"
                            "User-Agent: noqtis/";
    NQTCHK(strncmp(sc.req[0], w, sizeof w - 1) == 0);
  }
  NQTCHK(strstr(sc.req[0], "\r\nAccept: text/csv\r\nX-Api-Key: k\r\n") != NULL);
  NQTCHK(strstr(sc.req[0], "Accept-Encoding: identity\r\nConnection: close"
                "\r\n\r\n") != NULL);
  NQTCHK(strstr(sc.req[0], "frag") == NULL);
  v = nqhhdr(&r, "x-THING", &vl);
  NQTCHK(v != NULL && vl == 10 && memcmp(v, "some value", 10) == 0);
  NQTCHK(nqhhdr(&r, "x-thin", &vl) == NULL);
  NQTCHK(nqhhdr(&r, "absent", &vl) == NULL && vl == 0);
  nqhfree(&r);
  /* the caller's User-Agent replaces noqtis's */
  o.hdr = "User-Agent: crimlab/0.1\r\n";
  NQTEQI(run(&s, 1, 0, "http://a.test:8080/p", &o, &r, &sc), NQOK);
  NQTCHK(strstr(sc.req[0], "noqtis/") == NULL);
  NQTCHK(strstr(sc.req[0], "User-Agent: crimlab/0.1\r\n") != NULL);
  nqhfree(&r);
  /* a POST body */
  memset(&o, 0, sizeof o);
  o.meth = "POST";
  o.body = (const uint8_t *)"a=1";
  o.bodyn = 3;
  o.hdr = "Content-Type: application/x-www-form-urlencoded\r\n";
  NQTEQI(run(&s, 1, 0, "http://a.test:8080/f", &o, &r, &sc), NQOK);
  NQTCHK(strstr(sc.req[0], "Content-Length: 3\r\n") != NULL);
  NQTCHK(strlen(sc.req[0]) > 3 &&
         strcmp(sc.req[0] + strlen(sc.req[0]) - 7, "\r\n\r\na=1") == 0);
  nqhfree(&r);
  /* refused header lines */
  {
    static const char *const bad[] = {
        "Host: b.test\r\n", "content-length: 1\r\n",
        "Transfer-Encoding: chunked\r\n", "Connection: keep-alive\r\n",
        "Accept-Encoding: gzip\r\n", "X: a\nb\r\n", "X: a\r\nY: b",
        "X : a\r\n", ": a\r\n", "X: a\rb\r\n", "X: \x01\r\n", "X\r\n",
    };
    size_t i;
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
      memset(&o, 0, sizeof o);
      o.hdr = bad[i];
      NQTEQI(run(&s, 1, 0, "http://a.test:8080/", &o, &r, &sc), NQEARG);
      NQTEQI(sc.opens, 0);
      nqhfree(&r);
    }
  }
  /* refused URLs and options */
  {
    static const char *const bad[] = {
        "ftp://a.test/", "http://", "http://user@a.test/", "http://a b/",
        "http://a.test:0/", "http://a.test:65536/", "http://a.test:x/",
        "http://[::1/", "http://a.test/\xc3\xa9", "http://a.test/a b",
        "http://a.test\\x/", "a.test/",
    };
    size_t i;
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
      NQTEQI(run(&s, 1, 0, bad[i], NULL, &r, &sc), NQEARG);
      nqhfree(&r);
    }
    memset(&o, 0, sizeof o);
    o.meth = "CONNECT";
    NQTEQI(run(&s, 1, 0, "http://a.test:8080/", &o, &r, &sc), NQEARG);
    nqhfree(&r);
    memset(&o, 0, sizeof o);
    o.fl = 64;
    NQTEQI(run(&s, 1, 0, "http://a.test:8080/", &o, &r, &sc), NQEARG);
    nqhfree(&r);
  }
  /* http:// needs NQHPLAIN (nqhrun is called directly, without run) */
  {
    nqhnet net;
    memset(&sc, 0, sizeof sc);
    net.open = sopen;
    net.wr = swr;
    net.rd = srd;
    net.close = sclose;
    net.ctx = &sc;
    NQTEQI(nqhrun("http://a.test:8080/", NULL, &r, &net), NQEARG);
    NQTEQI(sc.opens, 0);
    nqhfree(&r);
  }
}

static void tredir(void) {
  site s[3];
  script sc;
  nqhres r;
  nqhopt o;
  s[0].host = "a.test";
  s[0].port = "80";
  s[0].rep = "HTTP/1.1 302 Found\r\nLocation: next?x=1\r\nContent-Length: "
             "0\r\n\r\n";
  s[0].repn = 0;
  s[1] = s[0];
  s[1].host = "b.test";
  s[1].rep = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nB";
  s[2] = s[0];
  s[2].host = "c.test";
  s[2].rep = "HTTP/1.1 301 Moved\r\nLocation: http://b.test/elsewhere\r\n"
             "\r\n";
  /* relative, on the same host: followed back to a.test, which answers
   * 302 again: a loop, stopped */
  memset(&o, 0, sizeof o);
  o.hops = 3;
  NQTEQI(run(s, 3, 0, "http://a.test/dir/page", &o, &r, &sc), NQELIM);
  NQTEQI(sc.nreq, 4);
  NQTCHK(strncmp(sc.req[1], "GET /dir/next?x=1 HTTP/1.1\r\n", 28) == 0);
  nqhfree(&r);
  /* hops -1: the 302 itself is the reply */
  memset(&o, 0, sizeof o);
  o.hops = -1;
  NQTEQI(run(s, 3, 0, "http://a.test/", &o, &r, &sc), NQOK);
  NQTEQI(r.code, 302);
  NQTEQI(sc.nreq, 1);
  nqhfree(&r);
  /* another host: refused, then with NQHANY followed without the
   * caller's lines */
  memset(&o, 0, sizeof o);
  o.hdr = "Authorization: Bearer secret\r\n";
  NQTEQI(run(s, 3, 0, "http://c.test/", &o, &r, &sc), NQESTATE);
  NQTEQI(sc.nreq, 1);
  NQTCHK(strstr(r.why, "another server") != NULL);
  nqhfree(&r);
  o.fl = NQHANY;
  NQTEQI(run(s, 3, 0, "http://c.test/", &o, &r, &sc), NQOK);
  NQTEQI(r.code, 200);
  NQTEQI(sc.nreq, 2);
  NQTCHK(strstr(sc.req[0], "Authorization: Bearer secret") != NULL);
  NQTCHK(strstr(sc.req[1], "Authorization") == NULL);
  NQTCHK(strcmp(r.url, "http://b.test/elsewhere") == 0);
  NQTEQI(r.n, 1);
  nqhfree(&r);
  /* 303 after a POST: GET without the body */
  s[0].rep = "HTTP/1.1 303 See Other\r\nLocation: /done\r\n\r\n";
  s[1] = s[0];
  memset(&o, 0, sizeof o);
  o.meth = "POST";
  o.body = (const uint8_t *)"zz";
  o.bodyn = 2;
  o.hops = 1;
  NQTEQI(run(s, 1, 0, "http://a.test/form", &o, &r, &sc), NQELIM);
  NQTEQI(sc.nreq, 2);
  NQTCHK(strncmp(sc.req[0], "POST /form ", 11) == 0);
  NQTCHK(strncmp(sc.req[1], "GET /done ", 10) == 0);
  NQTCHK(strstr(sc.req[1], "Content-Length") == NULL);
  nqhfree(&r);
  /* 307 keeps the method and body */
  s[0].rep = "HTTP/1.1 307 Temporary\r\nLocation: /again\r\n\r\n";
  NQTEQI(run(s, 1, 0, "http://a.test/form", &o, &r, &sc), NQELIM);
  NQTCHK(strncmp(sc.req[1], "POST /again ", 12) == 0);
  NQTCHK(strstr(sc.req[1], "\r\n\r\nzz") != NULL);
  nqhfree(&r);
  /* a redirect without Location, or to a bad URL */
  s[0].rep = "HTTP/1.1 302 Found\r\n\r\n";
  NQTEQI(run(s, 1, 0, "http://a.test/", NULL, &r, &sc), NQEDEC);
  nqhfree(&r);
  s[0].rep = "HTTP/1.1 302 Found\r\nLocation: http://a.test/\xff\r\n\r\n";
  NQTEQI(run(s, 1, 0, "http://a.test/", NULL, &r, &sc), NQEDEC);
  nqhfree(&r);
  s[0].rep = "HTTP/1.1 302 Found\r\nLocation: ftp://a.test/\r\n\r\n";
  NQTEQI(run(s, 1, 0, "http://a.test/", NULL, &r, &sc), NQESTATE);
  nqhfree(&r);
  /* http on 80 to https on 443 of the same host is the same server; the
   * https side cannot be scripted here (no TLS peer), so only that it
   * is tried: the open of a.test:443 fails as no such test host */
  s[0].rep = "HTTP/1.1 301 Moved\r\nLocation: https://A.TEST/x\r\n\r\n";
  NQTEQI(run(s, 1, 0, "http://a.test/", NULL, &r, &sc), NQEIO);
  NQTCHK(strstr(r.why, ":443") != NULL);
  nqhfree(&r);
}

/* the review's findings (wnqtls.REVIEW.md L2-L4, ALPN) */
static void treview(void) {
  static const char *const badurl[] = {
      "http://[1]/", "http://[1.2.3.4]/", "http://[::g]/", "http://0x7f.1/",
      "http://2130706433/", "http://127.1/", "http://127.0.0.01/",
      "http://a.0x10/", "http://1.2.3.4./"};
  static const char *const okurl[] = {"http://a.test/", "http://1.2.3.4/",
                                      "http://a.b1/", "http://0xfg.test/"};
  site s[1];
  script sc;
  nqhres r;
  nqhopt o;
  size_t i, used;
  int done;
  s[0].host = "a.test";
  s[0].port = "80";
  s[0].rep = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
  s[0].repn = 0;
  for (i = 0; i < sizeof badurl / sizeof badurl[0]; i++) {
    NQTEQI(run(s, 1, 0, badurl[i], NULL, &r, &sc), NQEARG);
    NQTEQI(sc.opens, 0);
    nqhfree(&r);
  }
  for (i = 0; i < sizeof okurl / sizeof okurl[0]; i++) {
    /* parsed; only a.test is a test host */
    int rc = run(s, 1, 0, okurl[i], NULL, &r, &sc);
    NQTCHK(rc == NQOK || (rc == NQEIO && sc.opens == 1));
    nqhfree(&r);
  }
  /* Location twice */
  s[0].rep = "HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n";
  NQTEQI(run(s, 1, 0, "http://a.test/", NULL, &r, &sc), NQEDEC);
  NQTCHK(strstr(r.why, "twice") != NULL);
  nqhfree(&r);
  /* chunk extensions: BWS then ';' only */
  {
    static const char *const ck[] = {"5 junk\r\nhello\r\n0\r\n\r\n",
                                     "5 \r\nhello\r\n0\r\n\r\n",
                                     "5 ;a\r\nhello\r\n0\r\n\r\n",
                                     "5\t ;a=1\r\nhello\r\n0\r\n\r\n"};
    char out[64];
    for (i = 0; i < 4; i++) {
      nqhchk k;
      int rc;
      memset(&k, 0, sizeof k);
      out[0] = '\0';
      done = 0;
      rc = nqhunch(&k, (const uint8_t *)ck[i], strlen(ck[i]), &used, &done,
                   putc1, out);
      if (i < 2) {
        NQTEQI(rc, NQEDEC);
      } else {
        NQTEQI(rc, NQOK);
        NQTEQI(done, 1);
      }
    }
  }
  /* times over NQHSMAX are refused */
  memset(&o, 0, sizeof o);
  o.rsecs = NQHSMAX + 1;
  NQTEQI(run(s, 1, 0, "http://a.test/", &o, &r, &sc), NQEARG);
  nqhfree(&r);
  /* ALPN: the server's answer must be the one name offered */
  {
    static const uint8_t ok[] = {0, 9, 8, 'h', 't', 't', 'p', '/', '1', '.',
                                 '1'};
    static const uint8_t h2[] = {0, 3, 2, 'h', '2'};
    static const uint8_t two[] = {0, 12, 8, 'h', 't', 't', 'p', '/', '1',
                                  '.', '1', 2, 'h', '2'};
    NQTEQI(nqtlalpn(ok, sizeof ok), 1);
    NQTEQI(nqtlalpn(h2, sizeof h2), 0);
    NQTEQI(nqtlalpn(two, sizeof two), 0);
    NQTEQI(nqtlalpn(ok, sizeof ok - 1), 0);
  }
}

/* ---- proxies ---- */

/* r's why names neither the password nor its Basic form */
static void clean(const nqhres *r) {
  NQTCHK(strstr(r->why, "secret") == NULL);
  NQTCHK(strstr(r->why, "dTpzZWNyZXQ") == NULL);
}

/* sets the variable name to v, or removes it for NULL */
static void env(const char *name, const char *v) {
#ifdef _WIN32
  _putenv_s(name, v != NULL ? v : "");
#else
  if (v != NULL)
    setenv(name, v, 1);
  else
    unsetenv(name);
#endif
}

static void tproxy(void) {
  static const site s[] = {
      {"px.test", "3128", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 0},
      {"a.test", "80", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nd", 0}};
  static const site c407[] = {{"px.test", "3128",
                               "HTTP/1.1 407 Auth\r\nProxy-Authenticate: "
                               "Basic realm=x\r\nContent-Length: 0\r\n\r\n",
                               0}};
  static const site c403[] = {
      {"px.test", "3128", "HTTP/1.1 403 No\r\nContent-Length: 3\r\n\r\nno!", 0}};
  static const site cx[] = {
      {"px.test", "3128", "HTTP/1.1 200 OK\r\n\r\nX", 0}};
  static const site c200[] = {
      {"px.test", "1080", "HTTP/1.1 200 Connection established\r\n\r\n", 0}};
  static const site rd[] = {
      {"px.test", "3128", "HTTP/1.1 302 F\r\nLocation: http://b.test/\r\n"
                          "Content-Length: 0\r\n\r\n", 0},
      {"b.test", "80", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb", 0}};
  static const char pre[] = "CONNECT a.test:443 HTTP/1.1\r\nHost: "
                            "a.test:443\r\nUser-Agent: noqtis/";
  script sc;
  nqhres r;
  nqhopt o;
  nqhpx p;
  char why[256];
  /* plain http in absolute form, the credentials to the proxy */
  memset(&o, 0, sizeof o);
  o.proxy = "http://u:secret@px.test:3128";
  NQTEQI(run(s, 2, 0, "http://a.test/x?y", &o, &r, &sc), NQOK);
  NQTCHK(r.n == 2 && memcmp(r.b, "ok", 2) == 0);
  NQTCHK(strncmp(sc.req[0], "GET http://a.test/x?y HTTP/1.1\r\nHost: "
                 "a.test\r\n", 46) == 0);
  NQTCHK(strstr(sc.req[0], "\r\nProxy-Authorization: Basic dTpzZWNyZXQ=\r\n")
         != NULL);
  nqhfree(&r);
  /* a host in noproxy goes direct, and nothing of the proxy's is sent */
  o.noproxy = "z.test, .a.test";
  NQTEQI(run(s, 2, 0, "http://a.test/x?y", &o, &r, &sc), NQOK);
  NQTCHK(strncmp(sc.req[0], "GET /x?y HTTP/1.1\r\n", 19) == 0);
  NQTCHK(strstr(sc.req[0], "Proxy-") == NULL);
  nqhfree(&r);
  /* "" is no proxy */
  o.proxy = "";
  o.noproxy = NULL;
  NQTEQI(run(s, 2, 0, "http://a.test/", &o, &r, &sc), NQOK);
  NQTCHK(r.n == 1);
  nqhfree(&r);
  /* CONNECT refused: 407 without and with credentials, 403 */
  o.proxy = "px.test:3128";
  NQTEQI(run(c407, 1, 0, "https://a.test/", &o, &r, &sc), NQEIO);
  NQTCHK(strstr(r.why, "asks for a user name") != NULL && r.code == 0);
  NQTCHK(strncmp(sc.req[0], pre, sizeof pre - 1) == 0);
  NQTCHK(strstr(sc.req[0], "Proxy-Authorization") == NULL);
  nqhfree(&r);
  o.proxy = "http://u:secret@px.test:3128/";
  NQTEQI(run(c407, 1, 1, "https://a.test/", &o, &r, &sc), NQEIO);
  NQTCHK(strstr(r.why, "refused the user name") != NULL);
  NQTCHK(strstr(sc.req[0], "\r\nProxy-Authorization: Basic dTpzZWNyZXQ=\r\n"
                "\r\n") != NULL);
  clean(&r);
  nqhfree(&r);
  NQTEQI(run(c403, 1, 0, "https://a.test/", &o, &r, &sc), NQEIO);
  NQTCHK(strstr(r.why, "refused the tunnel (HTTP 403)") != NULL);
  clean(&r);
  nqhfree(&r);
  /* bytes after the 200 are refused: TLS starts on a clean stream */
  NQTEQI(run(cx, 1, 0, "https://a.test/", &o, &r, &sc), NQEDEC);
  NQTCHK(strstr(r.why, "bytes after") != NULL);
  nqhfree(&r);
  /* a tunnel up (port 1080 when none), then TLS: the ClientHello is the
   * next thing sent, after the CONNECT head; the proxy closes, which
   * TLS reports; the credentials sent once, in the CONNECT */
  o.proxy = "u:secret@px.test";
#ifdef NQTLSON
  {
    /* anchors of its own: where the system has none (Android), TLS
     * stops before its ClientHello */
    char *ca = NULL;
    size_t can = 0;
    const char *e;
    NQTEQI(nqreadf("vectors/tls/pki/root.pem", 1u << 20, &ca, &can), NQOK);
    o.ca = (const uint8_t *)ca;
    o.can = can;
    NQTCHK(run(c200, 1, 0, "https://a.test/", &o, &r, &sc) != NQOK);
    e = strstr(sc.req[0], "\r\n\r\n");
    NQTCHK(e != NULL && e[4] == 0x16); /* a TLS handshake record */
    o.ca = NULL;
    o.can = 0;
    if (ca != NULL) nqfree(ca, can + 1);
  }
#else
  NQTCHK(run(c200, 1, 0, "https://a.test/", &o, &r, &sc) != NQOK);
#endif
  NQTCHK(strncmp(sc.req[0], pre, sizeof pre - 1) == 0);
  NQTCHK(sc.opens == 1);
  clean(&r);
  nqhfree(&r);
  /* the proxy chosen again on each hop: b.test is in noproxy */
  o.proxy = "px.test:3128";
  o.noproxy = "b.test";
  o.fl = NQHANY;
  NQTEQI(run(rd, 2, 0, "http://a.test/", &o, &r, &sc), NQOK);
  NQTCHK(sc.nreq == 2 && strncmp(sc.req[1], "GET / HTTP/1.1\r\n", 16) == 0);
  NQTCHK(r.n == 1 && r.b[0] == 'b');
  nqhfree(&r);
  o.fl = 0;
  o.noproxy = NULL;
  /* proxy URLs refused, the password never in why */
  {
    static const char *const no[] = {"https://u:secret@px.test",
                                     "socks5://u:secret@px.test"};
    static const char *const bad[] = {
        "ftp://u:secret@px.test", "http://u:secret@px.test/p",
        "http://u:secret@", "http://:secret@px.test", "http://u:se%zzt@h",
        "http://u:se%0acret@h", "http://u:secret@px.test:0",
        "http://u:secret@a b", "http://u:secret@px.test?q"};
    size_t i;
    for (i = 0; i < sizeof no / sizeof no[0]; i++) {
      o.proxy = no[i];
      NQTEQI(run(s, 2, 0, "https://a.test/", &o, &r, &sc), NQENOSUP);
      NQTCHK(strncmp(r.why, "the proxy: ", 11) == 0);
      clean(&r);
      nqhfree(&r);
    }
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
      NQTEQI(nqhpxp(bad[i], &p, why, sizeof why), NQEARG);
      NQTCHK(strstr(why, "secret") == NULL && strstr(why, "se%") == NULL);
    }
  }
  NQTEQI(nqhpxp("http://[::1]", &p, why, sizeof why), NQOK);
  NQTCHK(strcmp(p.host, "::1") == 0 && strcmp(p.port, "1080") == 0 && p.v6);
  NQTEQI(nqhpxp("HTTP://[::1]:8080/", &p, why, sizeof why), NQOK);
  NQTCHK(strcmp(p.port, "8080") == 0 && p.auth[0] == '\0');
  /* "u@x:p:q" */
  NQTEQI(nqhpxp("u%40x:p%3aq@h:1", &p, why, sizeof why), NQOK);
  NQTCHK(strcmp(p.auth, "Proxy-Authorization: Basic dUB4OnA6cQ==\r\n") == 0);
  NQTCHK(strcmp(p.host, "h") == 0 && strcmp(p.port, "1") == 0);
  /* the no-proxy table */
  {
    static const struct {
      const char *l, *h;
      int m;
    } t[] = {{"*", "a.test", 1},
             {"a.test", "a.test", 1},
             {"a.test", "x.a.test", 1},
             {"a.test", "xa.test", 0},
             {".a.test", "a.test", 1},
             {"*.a.test", "y.x.a.test", 1},
             {"A.Test.", "a.TEST", 1},
             {"a.test", "a.test.", 1},
             {"b.test,a.test", "a.test", 1},
             {" b.test \t a.test ", "a.test", 1},
             {"b.test", "a.test", 0},
             {"", "a.test", 0},
             {",,", "a.test", 0},
             {"test", "a.test", 1},
             {"10.1.2.3", "10.1.2.3", 1},
             {"10.1.2.3", "10.1.2.4", 0},
             {"10.0.0.0/8", "10.200.1.1", 1},
             {"10.0.0.0/8", "11.0.0.1", 0},
             {"10.0.0.0/8", "ten.test", 0},
             {"192.168.4.0/22", "192.168.7.255", 1},
             {"192.168.4.0/22", "192.168.8.0", 0},
             {"0.0.0.0/0", "1.2.3.4", 1},
             {"10.0.0.0/33", "10.0.0.1", 0},
             {"10.0.0.0/", "10.0.0.1", 0},
             {"10.0.0.0/8x", "10.0.0.1", 0},
             {"::1", "::1", 1},
             {"[::1]", "::1", 1},
             {"fd00::/8", "fd12::5", 1},
             {"[fd00::]/8", "fe00::5", 0},
             {"fd00::/8", "10.0.0.1", 0},
             {"10.0.0.0/8", "::ffff:10.0.0.1", 0},
             {"a.test/8", "a.test", 0},
             {"*", "", 0}};
    size_t i;
    for (i = 0; i < sizeof t / sizeof t[0]; i++) {
      if (nqhnop(t[i].l, t[i].h) != t[i].m) {
        printf("nqhnop(\"%s\", \"%s\") != %d\n", t[i].l, t[i].h, t[i].m);
        NQTCHK(0);
      }
    }
    NQTEQI(nqhnop(NULL, "a.test"), 0);
  }
  /* the environment is read only with NQHENV, and only when proxy and
   * noproxy are NULL: http_proxy for http; https_proxy, then
   * HTTPS_PROXY for https; no_proxy, then NO_PROXY */
  o.proxy = NULL;
  o.noproxy = NULL;
  env("http_proxy", "px.test:3128");
  env("https_proxy", NULL);
  env("HTTPS_PROXY", "socks5://u:secret@px.test");
  env("no_proxy", NULL);
  env("NO_PROXY", NULL);
  NQTEQI(run(s, 2, 0, "http://a.test/", &o, &r, &sc), NQOK);
  NQTCHK(strncmp(sc.req[0], "GET / HTTP/1.1\r\n", 16) == 0);
  nqhfree(&r);
  o.fl = NQHENV;
  NQTEQI(run(s, 2, 0, "http://a.test/", &o, &r, &sc), NQOK);
  NQTCHK(strncmp(sc.req[0], "GET http://a.test/ HTTP/1.1\r\n", 29) == 0);
  nqhfree(&r);
  env("no_proxy", "a.test");
  NQTEQI(run(s, 2, 0, "http://a.test/", &o, &r, &sc), NQOK);
  NQTCHK(strncmp(sc.req[0], "GET / HTTP/1.1\r\n", 16) == 0);
  nqhfree(&r);
  env("no_proxy", "");
  env("NO_PROXY", "a.test");
  NQTEQI(run(s, 2, 0, "http://a.test/", &o, &r, &sc), NQOK);
  NQTCHK(strncmp(sc.req[0], "GET / HTTP/1.1\r\n", 16) == 0);
  nqhfree(&r);
  env("NO_PROXY", NULL);
  /* https: an empty https_proxy falls through to HTTPS_PROXY, named
   * (and its password not shown) when it is refused; Windows names
   * ignore case, so there the two are one variable, found as
   * https_proxy */
#ifdef _WIN32
  NQTEQI(run(s, 2, 0, "https://a.test/", &o, &r, &sc), NQENOSUP);
  NQTCHK(strncmp(r.why, "https_proxy: ", 13) == 0);
#else
  env("https_proxy", "");
  NQTEQI(run(s, 2, 0, "https://a.test/", &o, &r, &sc), NQENOSUP);
  NQTCHK(strncmp(r.why, "HTTPS_PROXY: ", 13) == 0);
#endif
  NQTCHK(strstr(r.why, "secret") == NULL);
  clean(&r);
  nqhfree(&r);
  env("https_proxy", "socks5://px.test");
  NQTEQI(run(s, 2, 0, "https://a.test/", &o, &r, &sc), NQENOSUP);
  NQTCHK(strncmp(r.why, "https_proxy: ", 13) == 0);
  clean(&r);
  nqhfree(&r);
  env("http_proxy", NULL);
  env("https_proxy", NULL);
  env("HTTPS_PROXY", NULL);
  env("no_proxy", NULL);
  o.fl = 0;
}

int main(void) {
  treview();
  tchunk();
  tframe();
  tlimits();
  treq();
  tredir();
  tproxy();
  return nqtdone("thttp");
}
