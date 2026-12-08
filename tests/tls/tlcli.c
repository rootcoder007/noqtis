/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* A test client for tests/tls/srv.sh and net.sh: connects to 127.0.0.1
 * (::1 with -6, the host itself with -n) on a port, runs the TLS 1.3
 * client for a host name with the given anchors, sends an HTTP/1.0 GET
 * and prints what it learned:
 *
 *   tlcli [-1] [-6] [-n] host port anchors.pem [path]
 *
 * -1 sends the X25519MLKEM768 share only (a server without it must
 * answer with a HelloRetryRequest); -3 refuses TLS 1.2 (NQTLV13), -e
 * requires the extended master secret (NQTLEMS); -w file records the
 * session for tests/ttls12.c: the ClientHello, the time, a fixed X25519
 * key (the hook) and every byte the server sent. Prints "ok <suite>
 * <group> <hrr> <bytes> <version> <ems>" and the reply's first line, or
 * "fail: <why>" and exits 1. POSIX only; uses the internal API (nqtlmk,
 * hooks). */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "core/json.h"
#include "cls/cls.h"
#include "core/int.h"
#include "tls/tls.h"

static int swr(void *u, const uint8_t *b, size_t n) {
  int s = *(int *)u;
  while (n > 0) {
    ssize_t k = send(s, b, n, 0);
    if (k <= 0) return NQEIO;
    b += k;
    n -= (size_t)k;
  }
  return NQOK;
}

static uint8_t *rec;
static size_t recn;

static int srd(void *u, uint8_t *b, size_t cap, size_t *got) {
  ssize_t k = recv(*(int *)u, b, cap, 0);
  if (k < 0) return NQEIO;
  *got = (size_t)k;
  if (rec != NULL && recn + (size_t)k <= (1u << 20)) {
    memcpy(rec + recn, b, (size_t)k);
    recn += (size_t)k;
  }
  return NQOK;
}

static void hexw(FILE *f, const char *tag, const uint8_t *b, size_t n) {
  size_t i;
  fprintf(f, "%s", tag);
  for (i = 0; i < n; i++) {
    if (i % 32 == 0) fprintf(f, "\n");
    fprintf(f, "%02x", b[i]);
  }
  fprintf(f, "\n.\n");
}

/* the fixed X25519 key of a recording */
static const uint8_t fixk[32] = {
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
    0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
    0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};

int main(int argc, char **argv) {
  static uint8_t buf[1 << 20];
  int a = 1, one = 0, v6 = 0, byname = 0, s = -1, rc = -1, v13 = 0,
      ems = 0;
  const char *wf = NULL;
  long now = 0;
  unsigned ver = 0;
  int used = 0;
  const char *path = "/";
  char req[512];
  char *ca = NULL;
  size_t can = 0, tot = 0, got = 0;
  nqtls *t = NULL;
  nqtlio io;
  nqtlhk hk;
  while (a < argc && argv[a][0] == '-') {
    if (strcmp(argv[a], "-1") == 0) one = 1;
    if (strcmp(argv[a], "-6") == 0) v6 = 1;
    if (strcmp(argv[a], "-n") == 0) byname = 1;
    if (strcmp(argv[a], "-3") == 0) v13 = 1;
    if (strcmp(argv[a], "-e") == 0) ems = 1;
    if (strcmp(argv[a], "-w") == 0 && a + 1 < argc) wf = argv[++a];
    a++;
  }
  if (wf != NULL && (rec = (uint8_t *)malloc(1u << 20)) == NULL) return 2;
  if (argc - a < 3) {
    fprintf(stderr,
            "usage: tlcli [-1] [-3] [-6] [-e] [-n] [-w file] host port "
            "anchors [path]\n");
    return 2;
  }
  if (argc - a > 3) path = argv[a + 3];
  if (nqreadf(argv[a + 2], 1u << 24, &ca, &can) != NQOK) {
    fprintf(stderr, "cannot read %s\n", argv[a + 2]);
    return 2;
  }
  if (byname) {
    struct addrinfo hint, *res = NULL, *ai;
    memset(&hint, 0, sizeof hint);
    hint.ai_family = AF_UNSPEC;
    hint.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(argv[a], argv[a + 1], &hint, &res) == 0) {
      for (ai = res; ai != NULL && rc != 0; ai = ai->ai_next) {
        if (s >= 0) close(s);
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        rc = s < 0 ? -1 : connect(s, ai->ai_addr, ai->ai_addrlen);
      }
      freeaddrinfo(res);
    }
  } else if (v6) {
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons((uint16_t)atoi(argv[a + 1]));
    inet_pton(AF_INET6, "::1", &sa.sin6_addr);
    s = socket(AF_INET6, SOCK_STREAM, 0);
    rc = connect(s, (struct sockaddr *)&sa, sizeof sa);
  } else {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)atoi(argv[a + 1]));
    sa.sin_addr.s_addr = htonl(0x7f000001);
    s = socket(AF_INET, SOCK_STREAM, 0);
    rc = connect(s, (struct sockaddr *)&sa, sizeof sa);
  }
  if (s < 0 || rc != 0) {
    /* everything freed on every path: a leak report under ASan would
     * come ahead of this line, which srv.sh reads to retry */
    if (s >= 0) close(s);
    nqfree(ca, can + 1);
    printf("fail: cannot connect\n");
    return 1;
  }
  io.wr = swr;
  io.rd = srd;
  io.user = &s;
  rc = nqtlmk(&t, argv[a], (const uint8_t *)ca, can, &io);
  nqfree(ca, can + 1);
  if (rc != NQOK) {
    close(s);
    printf("fail: nqtlmk %s\n", nqerr(rc));
    return 1;
  }
  memset(&hk, 0, sizeof hk);
  hk.one = one;
  if (wf != NULL) {
    now = (long)time(NULL);
    hk.xsk = fixk;
    hk.now = now;
  }
  nqtlhook(t, &hk);
  if ((v13 || ems) &&
      nqtlo(t, (v13 ? NQTLV13 : 0u) | (ems ? NQTLEMS : 0u)) != NQOK) {
    printf("fail: nqtlopt\n");
    return 1;
  }
  if ((rc = nqtlhand(t)) != NQOK) {
    printf("fail: %s (%s)\n", t->why, nqerr(rc));
    nqtlfree(t);
    close(s);
    return 1;
  }
  snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", path,
           argv[a]);
  if ((rc = nqtlw(t, (const uint8_t *)req, strlen(req))) != NQOK) {
    printf("fail: %s\n", t->why);
    nqtlfree(t);
    close(s);
    return 1;
  }
  for (;;) {
    rc = nqtlr(t, buf + tot, sizeof buf - tot - 1, &got);
    if (rc != NQOK || got == 0) break;
    tot += got;
  }
  buf[tot] = 0;
  (void)nqtli(t, &ver, NULL, NULL, &used);
  printf("ok %04x %04x %d %lu %04x %d%s\n", t->suite, t->grp, t->hrr,
         (unsigned long)tot, ver, used,
         rc == NQOK ? "" : " (no close_notify)");
  if (wf != NULL) {
    FILE *f = fopen(wf, "w");
    if (f != NULL) {
      fprintf(f, "# tests/tls/tlcli.c -w: host %s, X25519 key fixed\n",
              argv[a]);
      fprintf(f, "host %s\nnow %ld\npath %s\n", argv[a], now, path);
      hexw(f, "ch", t->ch, t->chn);
      hexw(f, "srv", rec, recn);
      fclose(f);
    }
  }
  {
    nqck k;
    if (nqckey(&k, t->crt[0].key.spki.p, t->crt[0].key.spki.n) == NQOK) {
      if (k.kind == NQKRSA) {
        printf("key rsa%lu\n", (unsigned long)k.bits);
      } else {
        printf("key ec-p%d\n", k.crv == NQP256 ? 256 : 384);
      }
    } else {
      printf("key other\n");
    }
  }
  if (rc != NQOK) printf("note: %s\n", t->why);
  {
    char *e = strstr((char *)buf, "\r\n");
    if (e != NULL) *e = 0;
    printf("%s\n", (char *)buf);
  }
  (void)nqtle(t);
  nqtlfree(t);
  close(s);
  return 0;
}
