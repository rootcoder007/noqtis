/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* A driver for the library's HTTPS client (nqhreq), for tests/tls/srv.sh
 * and tests/tls/net.sh, on the public API alone:
 *
 *   hget [-3] [-e] [-p] [-0] URL
 *
 * -3 TLS 1.3 only, -e TLS 1.2 only with the extended master secret, -p
 * http:// allowed, -0 no redirects. Prints "ok <status> <bytes>
 * <version> <suite> <group> <ems>" (hex code points) and the final URL,
 * or "fail: <why>" and exits 1. */
#include <stdio.h>
#include <string.h>

#include "noqtis.h"

int main(int argc, char **argv) {
  nqhopt o;
  nqhres r;
  int a = 1, rc;
  memset(&o, 0, sizeof o);
  while (a < argc && argv[a][0] == '-') {
    if (strcmp(argv[a], "-3") == 0) o.fl |= NQHV13;
    if (strcmp(argv[a], "-e") == 0) o.fl |= NQHEMS;
    if (strcmp(argv[a], "-p") == 0) o.fl |= NQHPLAIN;
    if (strcmp(argv[a], "-0") == 0) o.hops = -1;
    a++;
  }
  if (a + 1 != argc) {
    fprintf(stderr, "usage: hget [-3] [-e] [-p] [-0] URL\n");
    return 2;
  }
  o.secs = 60;
  rc = nqhreq(argv[a], &o, &r);
  if (rc != NQOK) {
    printf("fail: %s (%s)\n", r.why, nqerr(rc));
    nqhfree(&r);
    return 1;
  }
  printf("ok %d %lu %04x %04x %04x %d\n%s\n", r.code, (unsigned long)r.n,
         r.tlsv, r.suite, r.grp, r.ems, r.url);
  nqhfree(&r);
  return 0;
}
