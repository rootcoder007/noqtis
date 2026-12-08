/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over the proxy code of the HTTPS client
 * (src/web/pxy.c, the CONNECT in src/web/http.c): the input, after a
 * piece-size byte, is a proxy's reply to CONNECT, read by nqhrun through
 * a transport that hands it out in pieces of one to seven bytes (the
 * trust anchors given are not a certificate, so the request ends at TLS
 * when a tunnel opens); then the same bytes as a reply head (nqhpxr), a
 * proxy URL (nqhpxp) and a no-proxy list (nqhnop). Any input must give
 * a defined result; the password of the proxy URL never in why. */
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
  (void)tm;
  (void)why;
  (void)wn;
  /* only ever the proxy */
  if (strcmp(host, "p.test") != 0 || strcmp(port, "1080") != 0) abort();
  f->at = 0;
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static char s[4097];
  feed f;
  nqhnet net;
  nqhopt o;
  nqhres r;
  nqhpx p;
  int rc, code;
  size_t n;
  char why[256];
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
  o.proxy = "u:fzsecret@p.test";
  o.ca = (const uint8_t *)"x";
  o.can = 1;
  rc = nqhrun("https://a.test/p", &o, &r, &net);
  if (rc == NQOK || r.code != 0 || strstr(r.why, "fzsecret") != NULL) {
    abort();
  }
  nqhfree(&r);
  /* the bytes as a head, a proxy URL and a no-proxy list */
  n = f.n < sizeof s - 1 ? f.n : sizeof s - 1;
  memcpy(s, f.b, n);
  s[n] = '\0';
  n = strlen(s);
  (void)nqhpxr(s, n, data[0] & 1, &code, why, sizeof why);
  rc = nqhpxp(s, &p, why, sizeof why);
  if (rc == NQOK && (p.host[0] == '\0' || p.port[0] == '\0')) abort();
  if (memchr(why, '\0', sizeof why) == NULL) abort();
  (void)nqhnop(s, "a.example");
  (void)nqhnop(s, "10.1.2.3");
  (void)nqhnop(s, "fd00::1");
  return 0;
}
