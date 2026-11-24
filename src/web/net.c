/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* The HTTPS client's transport: TCP sockets (POSIX, or Winsock 2 on
 * Windows). The name is looked up with getaddrinfo (IPv4 and IPv6, in
 * the order the resolver gives), each address is tried in turn with a
 * connect of at most csecs seconds, and every read and write waits at
 * most rsecs seconds and never past the request's deadline.
 *
 * getaddrinfo cannot be given a deadline: a lookup takes as long as the
 * system's resolver allows (on glibc, 5 s per server and try, by
 * resolv.conf), and only then is the deadline checked. Not here: Happy
 * Eyeballs (RFC 8305; addresses are tried one after the other), proxies
 * (HTTPS_PROXY and the like are not read). No sockets on WASI or
 * emscripten, nor without NQTLS: open is NQENOSUP there. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__NetBSD__) && !defined(_NETBSD_SOURCE)
#define _NETBSD_SOURCE 1
#endif
#if defined(_WIN32) && (!defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0600)
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600 /* WSAPoll: Vista and later */
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE /* SO_NOSIGPIPE */
#endif

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "core/int.h"
#include "web/web.h"

/* sockets only in a build with the TLS client (NQTLS): the other builds
 * (and the bindings that do not ask for it) link no socket library */
#if defined(__wasi__) || defined(__EMSCRIPTEN__) || !defined(NQTLSON)
#define NOSOCK 1
#endif

#ifndef NOSOCK
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sockt;
typedef int iolen;
#define BADSOCK INVALID_SOCKET
#define sclose closesocket
#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int sockt;
typedef size_t iolen;
#define BADSOCK (-1)
#define sclose close
#endif

#ifdef MSG_NOSIGNAL
#define SFLAGS MSG_NOSIGNAL
#else
#define SFLAGS 0
#endif

typedef struct {
  sockt s;
  nqhtime tm;
} conn;

/* seconds to wait now: at most w, never past the deadline; 0 when the
 * deadline has passed */
static long wait1(const nqhtime *tm, int w) {
  time_t now = time(NULL);
  long l;
  if (now >= tm->dl) return 0;
  l = (long)(tm->dl - now);
  return l < w ? l : w;
}

static int setblock(sockt s, int on) {
#ifdef _WIN32
  u_long nb = on ? 0 : 1;
  return ioctlsocket(s, (long)FIONBIO, &nb) == 0 ? 0 : -1;
#else
  int f = fcntl(s, F_GETFL, 0);
  if (f < 0) return -1;
  return fcntl(s, F_SETFL, on ? (f & ~O_NONBLOCK) : (f | O_NONBLOCK)) < 0
             ? -1
             : 0;
#endif
}

/* 0 when s is readable (rd) or writable within l seconds */
static int await(sockt s, int rd, long l) {
#ifdef _WIN32
  WSAPOLLFD p;
  if (l <= 0) return -1;
  p.fd = s;
  p.events = rd ? POLLRDNORM : POLLWRNORM;
  p.revents = 0;
  return WSAPoll(&p, 1, (INT)(l * 1000)) > 0 ? 0 : -1;
#else
  struct pollfd p;
  if (l <= 0) return -1;
  p.fd = s;
  p.events = rd ? POLLIN : POLLOUT;
  p.revents = 0;
  return poll(&p, 1, (int)(l * 1000)) > 0 ? 0 : -1;
#endif
}

static sockt dial(const struct addrinfo *a, const nqhtime *tm) {
  sockt s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
  int e = 0;
  socklen_t el = (socklen_t)sizeof e;
  if (s == BADSOCK) return BADSOCK;
#ifdef SO_NOSIGPIPE
  e = 1;
  (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &e, sizeof e);
  e = 0;
#endif
  if (setblock(s, 0) != 0) goto bad;
  if (connect(s, a->ai_addr, (socklen_t)a->ai_addrlen) != 0) {
#ifdef _WIN32
    if (WSAGetLastError() != WSAEWOULDBLOCK) goto bad;
#else
    if (errno != EINPROGRESS) goto bad;
#endif
    if (await(s, 0, wait1(tm, tm->csecs)) != 0 ||
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&e, &el) != 0 || e != 0) {
      goto bad;
    }
  }
  if (setblock(s, 1) != 0) goto bad;
  return s;
bad:
  sclose(s);
  return BADSOCK;
}

static int sopen(void *ctx, const char *host, const char *port,
                 const nqhtime *tm, void **out, char *why, size_t wn) {
  struct addrinfo hint, *res = NULL, *a;
  sockt s = BADSOCK;
  conn *c;
  int k;
  (void)ctx;
  *out = NULL;
#ifdef _WIN32
  {
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
      snprintf(why, wn, "cannot start Winsock");
      return NQEIO;
    }
  }
#endif
  memset(&hint, 0, sizeof hint);
  hint.ai_family = AF_UNSPEC;
  hint.ai_socktype = SOCK_STREAM;
  k = getaddrinfo(host, port, &hint, &res);
  if (k != 0 || res == NULL) {
    snprintf(why, wn, "cannot resolve %.200s (%s)", host, gai_strerror(k));
    goto fail;
  }
  if (wait1(tm, 1) == 0) {
    freeaddrinfo(res);
    snprintf(why, wn, "no answer in time (the name lookup of %.200s took "
             "the whole time allowed)", host);
    goto fail;
  }
  for (a = res; a != NULL && s == BADSOCK; a = a->ai_next) s = dial(a, tm);
  freeaddrinfo(res);
  if (s == BADSOCK) {
    snprintf(why, wn, "cannot connect to %.200s port %s (refused, "
             "unreachable or no answer in %d s)", host, port, tm->csecs);
    goto fail;
  }
  if ((c = (conn *)nqmal(sizeof *c)) == NULL) {
    sclose(s);
    snprintf(why, wn, "out of memory");
#ifdef _WIN32
    WSACleanup();
#endif
    return NQEMEM;
  }
  c->s = s;
  c->tm = *tm;
  *out = c;
  return NQOK;
fail:
#ifdef _WIN32
  WSACleanup();
#endif
  return NQEIO;
}

static int swr(void *u, const uint8_t *b, size_t n) {
  conn *c = (conn *)u;
  while (n > 0) {
    size_t m = n > 65536 ? 65536 : n;
    long k;
    if (await(c->s, 0, wait1(&c->tm, c->tm.rsecs)) != 0) return NQEIO;
    k = (long)send(c->s, (const char *)b, (iolen)m, SFLAGS);
    if (k <= 0) return NQEIO;
    b += k;
    n -= (size_t)k;
  }
  return NQOK;
}

static int srd(void *u, uint8_t *b, size_t cap, size_t *got) {
  conn *c = (conn *)u;
  long k;
  *got = 0;
  if (await(c->s, 1, wait1(&c->tm, c->tm.rsecs)) != 0) return NQEIO;
  k = (long)recv(c->s, (char *)b, (iolen)(cap > 65536 ? 65536 : cap), 0);
  if (k < 0) return NQEIO;
  *got = (size_t)k;
  return NQOK;
}

static void sclose1(void *u) {
  conn *c = (conn *)u;
  if (c == NULL) return;
  sclose(c->s);
  nqfree(c, sizeof *c);
#ifdef _WIN32
  WSACleanup();
#endif
}

const nqhnet nqhsock = {sopen, swr, srd, sclose1, NULL};

#else /* NOSOCK */

static int sopen(void *ctx, const char *host, const char *port,
                 const nqhtime *tm, void **out, char *why, size_t wn) {
  (void)ctx;
  (void)host;
  (void)port;
  (void)tm;
  *out = NULL;
  snprintf(why, wn, "this platform has no sockets");
  return NQENOSUP;
}

static int swr(void *u, const uint8_t *b, size_t n) {
  (void)u;
  (void)b;
  (void)n;
  return NQEIO;
}

static int srd(void *u, uint8_t *b, size_t cap, size_t *got) {
  (void)u;
  (void)b;
  (void)cap;
  *got = 0;
  return NQEIO;
}

static void sclose1(void *u) {
  (void)u;
}

const nqhnet nqhsock = {sopen, swr, srd, sclose1, NULL};

#endif
