/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over the HTTPS client's HTTP layer (src/web/http.c):
 * the input is a server's whole reply to a GET over http://, read by
 * nqhrun through a transport that hands it out in pieces of one to
 * seven bytes (the first byte picks the piece size), with redirects to
 * the same host followed; then the reply's head alone (nqhhead) and the
 * rest as a chunked body (nqhunch). Any reply must give a defined
 * result, never a read past it; a body taken must be within the limit
 * and, read with a sink, the same bytes. */
#include "fz.h"
#include "web/web.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  fzinit(argv);
  return 0;
}

typedef struct {
  const uint8_t *b;
  size_t n, at, step;
} feed;

static int fopen1(void *ctx, const char *host, const char *port,
                  const nqhtime *tm, void **c, char *why, size_t wn) {
  feed *f = (feed *)ctx;
  (void)host;
  (void)port;
  (void)tm;
  (void)why;
  (void)wn;
  f->at = 0; /* each redirect gets the same reply again */
  *c = f;
  return NQOK;
}

static int fwr(void *c, const uint8_t *b, size_t n) {
  (void)c;
  (void)b;
  (void)n;
  return NQOK;
}

static int frd(void *c, uint8_t *b, size_t cap, size_t *got) {
  feed *f = (feed *)c;
  size_t m = f->n - f->at;
  if (m > cap) m = cap;
  if (m > f->step) m = f->step;
  memcpy(b, f->b + f->at, m);
  f->at += m;
  *got = m;
  return NQOK;
}

static void fclose1(void *c) {
  (void)c;
}

static uint8_t sk[4096];
static size_t skn;

static int sink(void *u, const uint8_t *b, size_t n) {
  (void)u;
  if (skn + n <= sizeof sk) memcpy(sk + skn, b, n);
  skn += n;
  return 0;
}

static int put(void *u, const uint8_t *b, size_t n) {
  (void)u;
  (void)b;
  (void)n;
  return NQOK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  feed f;
  nqhnet net;
  nqhopt o;
  nqhres r, r2;
  int rc, rc2, code, te, done;
  uint64_t cl;
  size_t i, used;
  char why[200];
  if (size < 1) return 0;
  f.b = data + 1;
  f.n = size - 1;
  f.step = 1 + data[0] % 7;
  net.open = fopen1;
  net.wr = fwr;
  net.rd = frd;
  net.close = fclose1;
  net.ctx = &f;
  memset(&o, 0, sizeof o);
  o.fl = NQHPLAIN;
  o.max = 4096;
  o.hops = 2;
  rc = nqhrun("http://a.test/p", &o, &r, &net);
  if (rc == NQOK && r.n > o.max) abort();
  /* the same reply into a sink: the same outcome and bytes */
  o.sink = sink;
  skn = 0;
  rc2 = nqhrun("http://a.test/p", &o, &r2, &net);
  if (rc != rc2 && rc2 != NQELIM && rc != NQELIM) abort();
  if (rc == NQOK && rc2 == NQOK && r.code >= 200 && r.code < 300 &&
      (skn != r.n || (r.n > 0 && memcmp(sk, r.b, r.n) != 0))) {
    abort();
  }
  nqhfree(&r);
  nqhfree(&r2);
  /* the head and a chunked body on their own */
  for (i = 0; i + 3 < f.n; i++) {
    if (memcmp(f.b + i, "\r\n\r\n", 4) == 0) break;
  }
  if (i + 3 < f.n) {
    nqhchk k;
    (void)nqhhead((const char *)f.b, i + 4, &code, &te, &cl, why,
                  sizeof why);
    memset(&k, 0, sizeof k);
    (void)nqhunch(&k, f.b + i + 4, f.n - i - 4, &used, &done, put, NULL);
    if (used > f.n - i - 4) abort();
  }
  return 0;
}
