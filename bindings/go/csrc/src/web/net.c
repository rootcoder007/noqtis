/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The HTTPS client's transport: TCP sockets (POSIX, or Winsock 2 on
 * Windows), with one deadline over the whole request that every phase
 * honours: the name lookup, each connect, each read and each write.
 *
 * The name is looked up with getaddrinfo (IPv4 and IPv6, in the order
 * the resolver gives) on a helper thread of its own (POSIX threads, or
 * a Windows thread), which the caller's thread waits for at most until
 * the deadline: a resolver that does not answer cannot hold the request
 * past it. A lookup given up on runs on in its thread until the system's
 * resolver ends it, then frees what it holds. Address literals are
 * converted without a thread. Where no thread can be started the lookup
 * is made in the caller's thread and is then bounded by the resolver
 * alone (on glibc, resolv.conf's timeout and attempts per server).
 *
 * Sockets stay non-blocking from creation to close: each address is
 * tried in turn with a connect of at most csecs seconds, and every send
 * and recv that would block waits in poll at most rsecs seconds and
 * never past the deadline, so a peer that stops reading or writing ends
 * the request in time. A signal (EINTR) does not end a wait early.
 *
 * Not here: Happy Eyeballs (RFC 8305; addresses are tried one after the
 * other), proxies (HTTPS_PROXY, HTTP_PROXY and the like are not read,
 * so no environment variable can send a request elsewhere). No sockets
 * on WASI or emscripten, nor without NQTLS: open is NQENOSUP there. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__NetBSD__) && !defined(_NETBSD_SOURCE)
#define _NETBSD_SOURCE 1
#endif
#if defined(_WIN32) && (!defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0600)
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600 /* WSAPoll, condition variables: Vista on */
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
#include <windows.h>
typedef SOCKET sockt;
typedef int iolen;
#define BADSOCK INVALID_SOCKET
#define sclose closesocket
#define AGAIN() (WSAGetLastError() == WSAEWOULDBLOCK)
#define INTR() 0
#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int sockt;
typedef size_t iolen;
#define BADSOCK (-1)
#define sclose close
#define AGAIN() (errno == EAGAIN || errno == EWOULDBLOCK)
#define INTR() (errno == EINTR)
#endif
#endif /* NOSOCK */

int64_t nqhms(void) {
#if defined(_WIN32) && !defined(NOSOCK)
  return (int64_t)GetTickCount64();
#elif defined(CLOCK_MONOTONIC) && !defined(_WIN32)
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
  }
  return (int64_t)time(NULL) * 1000;
#else
  return (int64_t)time(NULL) * 1000;
#endif
}

#ifndef NOSOCK

#ifdef MSG_NOSIGNAL
#define SFLAGS MSG_NOSIGNAL
#else
#define SFLAGS 0
#endif

typedef struct {
  sockt s;
  nqhtime tm;
} conn;

/* milliseconds to wait now: at most w seconds, never past the deadline;
 * 0 when the deadline has passed */
static int left(const nqhtime *tm, int w) {
  int64_t l = tm->dl - nqhms(), m = (int64_t)w * 1000;
  if (l <= 0) return 0;
  if (m < l) l = m;
  return l > 0x7fffffff ? 0x7fffffff : (int)l;
}

static int nonblock(sockt s) {
#ifdef _WIN32
  u_long nb = 1;
  return ioctlsocket(s, (long)FIONBIO, &nb) == 0 ? 0 : -1;
#else
  int f = fcntl(s, F_GETFL, 0);
  if (f < 0) return -1;
  return fcntl(s, F_SETFL, f | O_NONBLOCK) < 0 ? -1 : 0;
#endif
}

/* 0 when s is readable (rd) or writable within w seconds and before the
 * deadline; -1 on a timeout or an error */
static int await(sockt s, int rd, const nqhtime *tm, int w) {
  int64_t end = nqhms() + (int64_t)w * 1000;
  for (;;) {
    int l = left(tm, w), k;
    int64_t now = nqhms();
    if (now >= end || l <= 0) return -1;
    if (end - now < l) l = (int)(end - now);
#ifdef _WIN32
    {
      WSAPOLLFD p;
      p.fd = s;
      p.events = rd ? POLLRDNORM : POLLWRNORM;
      p.revents = 0;
      k = WSAPoll(&p, 1, (INT)l);
    }
#else
    {
      struct pollfd p;
      p.fd = s;
      p.events = rd ? POLLIN : POLLOUT;
      p.revents = 0;
      k = poll(&p, 1, l);
    }
#endif
    if (k > 0) return 0;
    if (k < 0 && !INTR()) return -1;
  }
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
#if !defined(_WIN32) && defined(FD_CLOEXEC)
  (void)fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
  if (nonblock(s) != 0) goto bad;
  if (connect(s, a->ai_addr, (socklen_t)a->ai_addrlen) != 0) {
#ifdef _WIN32
    if (WSAGetLastError() != WSAEWOULDBLOCK) goto bad;
#else
    if (errno != EINPROGRESS && errno != EINTR) goto bad;
#endif
    if (await(s, 0, tm, tm->csecs) != 0 ||
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&e, &el) != 0 || e != 0) {
      goto bad;
    }
  }
  return s; /* non-blocking from here to the close */
bad:
  sclose(s);
  return BADSOCK;
}

/* ---- the name lookup, bounded by the deadline ---- */

#define RSTACK ((size_t)256 << 10) /* the resolver thread's stack */

typedef struct {
  char host[256], port[8];
  struct addrinfo *res;
  int rc;
  int done;
  int refs; /* the caller and the thread: the last one out frees */
#ifdef _WIN32
  SRWLOCK mu;
  CONDITION_VARIABLE cv;
#else
  pthread_mutex_t mu;
  pthread_cond_t cv;
#endif
} rjob;

#ifdef _WIN32
#define LOCK(j) AcquireSRWLockExclusive(&(j)->mu)
#define UNLOCK(j) ReleaseSRWLockExclusive(&(j)->mu)
#define SIGNAL(j) WakeConditionVariable(&(j)->cv)
#else
#define LOCK(j) pthread_mutex_lock(&(j)->mu)
#define UNLOCK(j) pthread_mutex_unlock(&(j)->mu)
#define SIGNAL(j) pthread_cond_signal(&(j)->cv)
#endif

static void rfree(rjob *j) {
  if (j->res != NULL) freeaddrinfo(j->res);
#ifndef _WIN32
  pthread_cond_destroy(&j->cv);
  pthread_mutex_destroy(&j->mu);
#endif
  nqfree(j, sizeof *j);
}

#ifdef NQTEST
volatile unsigned nqhdnsms;
#endif

static void rlook(rjob *j) {
  struct addrinfo hint;
  int last;
#ifdef NQTEST
  if (nqhdnsms > 0) {
#ifdef _WIN32
    Sleep(nqhdnsms);
#else
    struct timespec d;
    d.tv_sec = (time_t)(nqhdnsms / 1000);
    d.tv_nsec = (long)(nqhdnsms % 1000) * 1000000L;
    (void)nanosleep(&d, NULL);
#endif
  }
#endif
  memset(&hint, 0, sizeof hint);
  hint.ai_family = AF_UNSPEC;
  hint.ai_socktype = SOCK_STREAM;
  j->rc = getaddrinfo(j->host, j->port, &hint, &j->res);
  LOCK(j);
  j->done = 1;
  last = --j->refs == 0;
  SIGNAL(j);
  UNLOCK(j);
  if (last) rfree(j);
}

#ifdef _WIN32
static DWORD WINAPI rmain(LPVOID u) {
  rlook((rjob *)u);
  return 0;
}

/* starts the lookup; 0 when the thread runs */
static int rstart(rjob *j) {
  HANDLE th;
  j->refs = 2;
  InitializeSRWLock(&j->mu);
  InitializeConditionVariable(&j->cv);
  th = CreateThread(NULL, RSTACK, rmain, j,
                    STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
  if (th == NULL) return -1;
  CloseHandle(th);
  return 0;
}
#else
static void *rmain(void *u) {
  rlook((rjob *)u);
  return NULL;
}

static int rstart(rjob *j) {
  pthread_attr_t at;
  pthread_t th;
  int k;
  j->refs = 2;
  if (pthread_mutex_init(&j->mu, NULL) != 0) return -1;
  if (pthread_cond_init(&j->cv, NULL) != 0) {
    pthread_mutex_destroy(&j->mu);
    return -1;
  }
  k = pthread_attr_init(&at);
  if (k == 0) {
    (void)pthread_attr_setstacksize(&at, RSTACK);
    (void)pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    k = pthread_create(&th, &at, rmain, j);
    pthread_attr_destroy(&at);
  }
  if (k == 0) return 0;
  pthread_cond_destroy(&j->cv);
  pthread_mutex_destroy(&j->mu);
  return -1;
}
#endif

/* waits until the lookup ends or the deadline passes: 1 when it ended
 * (j is then the caller's), 0 when it was given up on (the thread frees
 * j when the resolver lets it go) */
static int rwait(rjob *j, const nqhtime *tm) {
  int done;
  LOCK(j);
  while (!j->done) {
    /* in slices of at most 100 ms, the deadline judged on the monotonic
     * clock (a POSIX condition variable waits on the realtime one) */
    int l = left(tm, 1);
    if (l <= 0) break;
    if (l > 100) l = 100;
#ifdef _WIN32
    (void)SleepConditionVariableSRW(&j->cv, &j->mu, (DWORD)l, 0);
#else
    {
      struct timespec ts;
      clock_gettime(CLOCK_REALTIME, &ts);
      ts.tv_nsec += (long)l * 1000000L;
      if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
      }
      (void)pthread_cond_timedwait(&j->cv, &j->mu, &ts);
    }
#endif
  }
  done = j->done;
  if (!done) j->refs--; /* the thread is the last one out */
  UNLOCK(j);
  return done;
}

/* the addresses of host:port within the deadline: 0 or a getaddrinfo
 * error; *late 1 when the deadline passed first */
static int resolve(const char *host, const char *port, const nqhtime *tm,
                   struct addrinfo **res, int *late) {
  struct addrinfo hint;
  rjob *j = NULL;
  int k;
  *res = NULL;
  *late = 0;
  memset(&hint, 0, sizeof hint);
  hint.ai_family = AF_UNSPEC;
  hint.ai_socktype = SOCK_STREAM;
  hint.ai_flags = AI_NUMERICHOST;
  /* an address literal: no lookup, no thread */
  if (getaddrinfo(host, port, &hint, res) == 0) return 0;
  *res = NULL;
  hint.ai_flags = 0;
  if (strlen(host) >= sizeof j->host || strlen(port) >= sizeof j->port ||
      (j = (rjob *)nqmal(sizeof *j)) == NULL) {
    return getaddrinfo(host, port, &hint, res);
  }
  memset(j, 0, sizeof *j);
  memcpy(j->host, host, strlen(host) + 1);
  memcpy(j->port, port, strlen(port) + 1);
  if (rstart(j) != 0) {
    /* no thread: the lookup in this one, bounded by the resolver */
    nqfree(j, sizeof *j);
    return getaddrinfo(host, port, &hint, res);
  }
  if (!rwait(j, tm)) {
    *late = 1;
    return EAI_AGAIN;
  }
  k = j->rc;
  *res = j->res;
  j->res = NULL;
  rfree(j);
  return k;
}

static int sopen(void *ctx, const char *host, const char *port,
                 const nqhtime *tm, void **out, char *why, size_t wn) {
  struct addrinfo *res = NULL, *a;
  sockt s = BADSOCK;
  conn *c;
  int k, late = 0;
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
  k = resolve(host, port, tm, &res, &late);
  if (late || (k == 0 && left(tm, 1) == 0)) {
    if (res != NULL) freeaddrinfo(res);
    snprintf(why, wn, "no answer in time (the name lookup of %.200s took "
             "the whole time allowed)", host);
    goto fail;
  }
  if (k != 0 || res == NULL) {
    snprintf(why, wn, "cannot resolve %.200s (%s)", host, gai_strerror(k));
    if (res != NULL) freeaddrinfo(res);
    goto fail;
  }
  for (a = res; a != NULL && s == BADSOCK && left(tm, 1) > 0;
       a = a->ai_next) {
    s = dial(a, tm);
  }
  freeaddrinfo(res);
  if (s == BADSOCK) {
    snprintf(why, wn, "cannot connect to %.200s port %s (refused, "
             "unreachable or no answer in time)", host, port);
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
    long k = (long)send(c->s, (const char *)b, (iolen)m, SFLAGS);
    if (k > 0) {
      b += k;
      n -= (size_t)k;
    } else if (k < 0 && AGAIN()) {
      if (await(c->s, 0, &c->tm, c->tm.rsecs) != 0) return NQEIO;
    } else if (!(k < 0 && INTR())) {
      return NQEIO;
    }
  }
  return NQOK;
}

static int srd(void *u, uint8_t *b, size_t cap, size_t *got) {
  conn *c = (conn *)u;
  *got = 0;
  for (;;) {
    long k = (long)recv(c->s, (char *)b, (iolen)(cap > 65536 ? 65536 : cap),
                        0);
    if (k >= 0) {
      *got = (size_t)k;
      return NQOK;
    }
    if (AGAIN()) {
      if (await(c->s, 1, &c->tm, c->tm.rsecs) != 0) return NQEIO;
    } else if (!INTR()) {
      return NQEIO;
    }
  }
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
