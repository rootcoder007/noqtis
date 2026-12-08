/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The HTTPS client's deadline over real sockets (src/web/net.c), on the
 * loopback only: a peer that accepts and never answers, a peer that
 * never reads a large request body, and a name lookup that does not
 * answer (the test hook nqhdnsms holds the resolver thread) must each
 * end the request with NQEIO within the time allowed, plus a little.
 * POSIX and a build with NQTLS only; elsewhere the test says so and
 * passes. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <time.h>

#include "nqt.h"

#if defined(_WIN32) || defined(__wasi__) || defined(__EMSCRIPTEN__) || \
    !defined(NQTLSON)
int main(void) {
  puts("tnet: no sockets in this build, skipped");
  return 0;
}
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "web/web.h"

/* a listening socket on 127.0.0.1 that nobody serves; its port in p */
static int lsn(char *p, size_t pn) {
  struct sockaddr_in a;
  socklen_t al = (socklen_t)sizeof a;
  int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
  if (s < 0) return -1;
  (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  /* 127.0.0.1 (no INADDR_LOOPBACK in POSIX) */
  a.sin_addr.s_addr = htonl(0x7f000001u);
  if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 4) != 0 ||
      getsockname(s, (struct sockaddr *)&a, &al) != 0) {
    close(s);
    return -1;
  }
  snprintf(p, pn, "%u", (unsigned)ntohs(a.sin_port));
  return s;
}

/* one request; the return code, and in *ms how long it took */
static int req(const char *url, nqhopt *o, int64_t *ms, char *why,
               size_t wn) {
  nqhres r;
  int64_t t0 = nqhms();
  int rc;
  o->fl |= NQHPLAIN;
  rc = nqhreq(url, o, &r);
  *ms = nqhms() - t0;
  snprintf(why, wn, "%s", r.why);
  nqhfree(&r);
  return rc;
}

int main(void) {
  char port[8], url[64], why[256];
  nqhopt o;
  int64_t ms;
  int s = lsn(port, sizeof port), rc;
  if (s < 0) {
    puts("tnet: no loopback socket, skipped");
    return 0;
  }
  snprintf(url, sizeof url, "http://127.0.0.1:%s/", port);
  /* a peer that never answers: the read waits rsecs (1 s), not more */
  memset(&o, 0, sizeof o);
  o.rsecs = 1;
  rc = req(url, &o, &ms, why, sizeof why);
  NQTEQI(rc, NQEIO);
  NQTCHK(ms >= 900 && ms < 3000);
  /* the same, bounded by secs (1 s) below rsecs (30 s) */
  memset(&o, 0, sizeof o);
  o.secs = 1;
  rc = req(url, &o, &ms, why, sizeof why);
  NQTEQI(rc, NQEIO);
  NQTCHK(ms >= 900 && ms < 3000);
  /* a peer that never reads a 64 MiB body: the send stops at secs */
  {
    size_t n = (size_t)64 << 20;
    uint8_t *b = (uint8_t *)calloc(1, n);
    NQTCHK(b != NULL);
    if (b != NULL) {
      memset(&o, 0, sizeof o);
      o.meth = "POST";
      o.body = b;
      o.bodyn = n;
      o.secs = 2;
      rc = req(url, &o, &ms, why, sizeof why);
      NQTEQI(rc, NQEIO);
      NQTCHK(ms >= 1900 && ms < 4000);
      free(b);
    }
  }
  /* a lookup that does not answer in time (held 3 s; allowed 1 s) */
  nqhdnsms = 3000;
  memset(&o, 0, sizeof o);
  o.secs = 1;
  snprintf(url, sizeof url, "http://localhost:%s/", port);
  rc = req(url, &o, &ms, why, sizeof why);
  NQTEQI(rc, NQEIO);
  NQTCHK(ms >= 900 && ms < 2500);
  NQTCHK(strstr(why, "name lookup") != NULL);
  /* the same lookup in time (held 0.2 s): then the read times out */
  nqhdnsms = 200;
  memset(&o, 0, sizeof o);
  o.rsecs = 1;
  rc = req(url, &o, &ms, why, sizeof why);
  NQTEQI(rc, NQEIO);
  NQTCHK(strstr(why, "name lookup") == NULL);
  nqhdnsms = 0;
  /* out-of-range times are refused */
  memset(&o, 0, sizeof o);
  o.csecs = NQHSMAX + 1;
  NQTEQI(req(url, &o, &ms, why, sizeof why), NQEARG);
  close(s);
  /* let a lookup thread given up on finish before the exit (valgrind) */
  {
    struct timespec d = {3, 500000000L};
    (void)nanosleep(&d, NULL);
  }
  return nqtdone("tnet");
}
#endif
