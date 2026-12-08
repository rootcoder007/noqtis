/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* A small HTTP proxy on the loopback for tests/tls/srv.sh, never for
 * use elsewhere:
 *
 *   pxy MODE PORTFILE LOG
 *
 * listens on 127.0.0.1 (a free port, written to PORTFILE), and for each
 * connection appends the request head to LOG, then by MODE: "ok" opens
 * a CONNECT tunnel to 127.0.0.1 at the port asked for (any host name)
 * or answers a request in absolute form with 200 "proxied"; "auth" does
 * the same when Proxy-Authorization is "Basic dTpzZWNyZXQ=" (u:secret),
 * else 407; "403" refuses; "stall" reads the head and never answers.
 * One connection at a time, until killed. */
#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* writes all n bytes of b to f; 0 on success */
static int wall(int f, const char *b, size_t n) {
  while (n > 0) {
    ssize_t w = write(f, b, n);
    if (w <= 0) return -1;
    b += w;
    n -= (size_t)w;
  }
  return 0;
}

/* the request head from c into h (cap bytes, NUL-terminated); its
 * length, or 0 */
static size_t rhead(int c, char *h, size_t cap) {
  size_t k = 0;
  while (k + 1 < cap) {
    ssize_t r = read(c, h + k, 1);
    if (r <= 0) return 0;
    k++;
    h[k] = '\0';
    if (k >= 4 && memcmp(h + k - 4, "\r\n\r\n", 4) == 0) return k;
  }
  return 0;
}

/* copies bytes both ways between a and b until one side ends */
static void relay(int a, int b) {
  char buf[16384];
  for (;;) {
    struct pollfd p[2];
    int i;
    p[0].fd = a;
    p[1].fd = b;
    p[0].events = p[1].events = POLLIN;
    if (poll(p, 2, 30000) <= 0) return;
    for (i = 0; i < 2; i++) {
      if (p[i].revents != 0) {
        ssize_t r = read(p[i].fd, buf, sizeof buf);
        if (r <= 0 || wall(p[1 - i].fd, buf, (size_t)r) != 0) return;
      }
    }
  }
}

/* a CONNECT's tunnel to 127.0.0.1 at the port of "CONNECT host:port " */
static void tun(int c, const char *h) {
  const char *sp = strchr(h + 8, ' '), *col;
  struct sockaddr_in a;
  int o;
  if (sp == NULL) return;
  for (col = sp; col > h + 8 && col[-1] != ':'; col--) {
  }
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons((unsigned short)atoi(col));
  /* 127.0.0.1 (no INADDR_LOOPBACK in POSIX) */
  a.sin_addr.s_addr = htonl(0x7f000001u);
  o = socket(AF_INET, SOCK_STREAM, 0);
  if (o < 0) return;
  if (connect(o, (struct sockaddr *)&a, sizeof a) != 0) {
    static const char e[] = "HTTP/1.1 502 Bad Gateway\r\n\r\n";
    (void)wall(c, e, sizeof e - 1);
  } else {
    static const char ok[] = "HTTP/1.1 200 Connection established\r\n\r\n";
    if (wall(c, ok, sizeof ok - 1) == 0) relay(c, o);
  }
  close(o);
}

int main(int argc, char **argv) {
  struct sockaddr_in a;
  socklen_t al = sizeof a;
  int s, one = 1;
  FILE *f;
  char h[16384];
  if (argc != 4) {
    fprintf(stderr, "usage: pxy ok|auth|403|stall PORTFILE LOG\n");
    return 2;
  }
  s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) return 1;
  (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(0x7f000001u);
  if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 4) != 0 ||
      getsockname(s, (struct sockaddr *)&a, &al) != 0) {
    perror("pxy");
    return 1;
  }
  if ((f = fopen(argv[2], "w")) == NULL) return 1;
  fprintf(f, "%u\n", (unsigned)ntohs(a.sin_port));
  fclose(f);
  for (;;) {
    int c = accept(s, NULL, NULL);
    size_t n;
    if (c < 0) continue;
    n = rhead(c, h, sizeof h);
    if (n > 0 && (f = fopen(argv[3], "a")) != NULL) {
      fwrite(h, 1, n, f);
      fclose(f);
    }
    if (n == 0) {
      close(c);
      continue;
    }
    if (strcmp(argv[1], "stall") == 0) {
      sleep(60);
    } else if (strcmp(argv[1], "403") == 0) {
      static const char e[] = "HTTP/1.1 403 Forbidden\r\n"
                              "Content-Length: 0\r\n\r\n";
      (void)wall(c, e, sizeof e - 1);
    } else if (strcmp(argv[1], "auth") == 0 &&
               strstr(h, "\r\nProxy-Authorization: Basic dTpzZWNyZXQ=\r\n")
                   == NULL) {
      static const char e[] = "HTTP/1.1 407 Proxy Authentication Required\r\n"
                              "Proxy-Authenticate: Basic realm=\"t\"\r\n"
                              "Content-Length: 0\r\n\r\n";
      (void)wall(c, e, sizeof e - 1);
    } else if (strncmp(h, "CONNECT ", 8) == 0) {
      tun(c, h);
    } else {
      static const char e[] = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n"
                              "Connection: close\r\n\r\nproxied\n";
      (void)wall(c, e, sizeof e - 1);
    }
    close(c);
  }
}
