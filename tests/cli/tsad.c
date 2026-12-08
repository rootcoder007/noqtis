/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/*
 * A local time-stamping authority for tcli: an HTTP server on 127.0.0.1
 * that runs one client command and answers its requests, so that seal
 * --tsa is tested without the network.
 *
 *   tsad <cmd-file> <mode> [<arg>]
 *
 * The client command is read from <cmd-file>; "@PORT@" in it becomes the
 * server's port and "@DEAD@" a port nothing listens on. tsad serves until
 * the command exits and returns its exit status. Each request's body is
 * saved as q.tsq. Modes:
 *   ossl <file>   runs the shell command in <file> (which reads q.tsq and
 *                 writes q.tsr), then answers with q.tsr
 *   osslc <file>  the same, answered with chunked transfer coding
 *   file <path>   answers with the bytes of <path>
 *   chunk <path>  the same, chunked
 *   short <path>  the same, with a Content-Length one byte too large
 *   type <path>   the same, as text/html
 *   http <code>   answers with that status and no body (a Location for 3xx)
 *   junk          answers with bytes that are not HTTP
 *   www <dir>     answers a GET of /<path> with <dir>/<path> (404 when it
 *                 is missing, or the path has a ".." segment), with an
 *                 ETag and a Last-Modified, and a Range request with 206;
 *                 a path ending in ".loop" redirects to itself, one in
 *                 ".away" to another server, and the first GET of one in
 *                 ".cut" (one without Range) stops half way; a path for
 *                 which <dir>/<path>.302 exists redirects to the address
 *                 that file holds; a HEAD is answered as a GET
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
/* NetBSD hides POSIX 2008 calls (symlink, dirfd) under that alone */
#if defined(__NetBSD__)
#define _NETBSD_SOURCE 1
#endif
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET sockt;
typedef int iolen;
#define NOSOCK INVALID_SOCKET
#define sclose closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
typedef int sockt;
typedef size_t iolen;
#define NOSOCK (-1)
#define sclose close
#endif

static const char *mode, *arg;
static int nserved;
static char line1[2048]; /* the request line */
static char hdrs[8192];  /* the request's header lines */

/* the file p in a new buffer, NUL-terminated (it may be a command) */
static unsigned char *slurp(const char *p, size_t *n) {
  FILE *f = fopen(p, "rb");
  unsigned char *b = NULL;
  long l;
  *n = 0;
  if (f == NULL)
    return NULL;
  /* a folder opens on some systems, and its "size" from ftell may be
   * LONG_MAX (ext4): what is served here is small, so anything over
   * 64 MiB is refused before malloc is asked for it (under ASan a request
   * that size aborted tsad half way through upd.sh, a GET of a folder) */
  if (fseek(f, 0, SEEK_END) == 0 && (l = ftell(f)) >= 0 && l <= (1L << 26) &&
      fseek(f, 0, SEEK_SET) == 0 && (b = malloc((size_t)l + 1)) != NULL &&
      fread(b, 1, (size_t)l, f) == (size_t)l) {
    b[l] = 0;
    *n = (size_t)l;
  } else {
    free(b);
    b = NULL;
  }
  fclose(f);
  return b;
}

static void put(sockt s, const void *b, size_t n) {
  const char *p = (const char *)b;
  while (n > 0) {
    int k = (int)send(s, p, (iolen)n, 0);
    if (k <= 0)
      return;
    p += k;
    n -= (size_t)k;
  }
}

static void puts2(sockt s, const char *t) {
  put(s, t, strlen(t));
}

/* reads one request; saves its body as q.tsq */
static int request(sockt s) {
  static char b[70000];
  size_t got = 0, hl = 0, cl = 0;
  char *e, *c;
  for (;;) {
    int k;
    if (got == sizeof b - 1)
      return -1;
    k = (int)recv(s, b + got, (iolen)(sizeof b - 1 - got), 0);
    if (k <= 0)
      return -1;
    got += (size_t)k;
    b[got] = '\0';
    if (hl == 0 && (e = strstr(b, "\r\n\r\n")) != NULL) {
      char *le = strstr(b, "\r\n");
      size_t ln = (size_t)(le - b);
      if (ln >= sizeof line1)
        return -1;
      memcpy(line1, b, ln);
      line1[ln] = '\0';
      hl = (size_t)(e - b) + 4;
      ln = hl < sizeof hdrs ? hl : sizeof hdrs - 1;
      memcpy(hdrs, b, ln);
      hdrs[ln] = '\0';
      c = strstr(b, "Content-Length: ");
      /* a GET has no body */
      if (c == NULL || c > e) {
        if (strncmp(b, "GET ", 4) != 0 && strncmp(b, "HEAD ", 5) != 0)
          return -1;
        cl = 0;
      } else {
        cl = (size_t)strtoul(c + 16, NULL, 10);
      }
    }
    if (hl != 0 && got >= hl + cl)
      break;
  }
  {
    FILE *f = fopen("q.tsq", "wb");
    if (f == NULL)
      return -1;
    fwrite(b + hl, 1, cl, f);
    fclose(f);
  }
  return 0;
}

static void reply(sockt s, const unsigned char *b, size_t n, int chunked,
                  long extra, const char *type) {
  char h[256];
  if (chunked) {
    size_t half = n / 2;
    snprintf(h, sizeof h, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\n"
             "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
             type);
    puts2(s, h);
    snprintf(h, sizeof h, "%lx;x=y\r\n", (unsigned long)half);
    puts2(s, h);
    put(s, b, half);
    /* the second size in ten digits, leading zeros first: a client that
     * reads only eight takes it for the last chunk */
    snprintf(h, sizeof h, "\r\n%010lX\r\n", (unsigned long)(n - half));
    puts2(s, h);
    put(s, b + half, n - half);
    puts2(s, "\r\n0\r\n\r\n");
    return;
  }
  snprintf(h, sizeof h, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\n"
           "Content-Length: %lu\r\nConnection: close\r\n\r\n", type,
           (unsigned long)n + (unsigned long)extra);
  puts2(s, h);
  put(s, b, n);
}

static int hexv(int c) {
  return c >= '0' && c <= '9'   ? c - '0'
         : c >= 'A' && c <= 'F' ? c - 'A' + 10
         : c >= 'a' && c <= 'f' ? c - 'a' + 10
                                : -1;
}

/* the path a GET or a HEAD of line1 asks for */
static const char *target(void) {
  return line1 + (strncmp(line1, "HEAD ", 5) == 0 ? 5 : 4);
}

/* the file a GET of line1 names under dir, in p; 0 when refused */
static int wwwpath(char *p, size_t cap) {
  const char *u = target(), *e = strchr(u, ' ');
  size_t k = strlen(arg), i;
  if ((strncmp(line1, "GET ", 4) != 0 && strncmp(line1, "HEAD ", 5) != 0) ||
      u[0] != '/' || e == NULL || k + 2 >= cap)
    return 0;
  memcpy(p, arg, k);
  for (i = 0; u + i < e; i++) {
    int c = (unsigned char)u[i];
    if (c == '%') {
      int ok2 = (size_t)(e - u) > i + 2;
      int h = ok2 ? hexv(u[i + 1]) : -1, l = ok2 ? hexv(u[i + 2]) : -1;
      if (h < 0 || l < 0)
        return 0;
      c = h * 16 + l;
      i += 2;
    }
    if (c == 0 || k + 2 >= cap)
      return 0;
    p[k++] = (char)c;
  }
  p[k] = '\0';
  return strstr(p + strlen(arg), "/../") == NULL &&
         strcmp(p + k - (k >= 3 ? 3 : k), "/..") != 0;
}

/* 1 when the path p ends with suffix x */
static int ends(const char *p, const char *x) {
  size_t a = strlen(p), b = strlen(x);
  return a >= b && strcmp(p + a - b, x) == 0;
}

/* www mode: the file at p (n bytes at b) for the request in hdrs */
static void wwwreply(sockt s, const char *p, const unsigned char *b,
                     size_t n) {
  char h[512];
  const char *rg = strstr(hdrs, "\r\nRange: bytes=");
  const char *u = target(), *e = strchr(u, ' ');
  if (ends(p, ".loop") || ends(p, ".away")) {
    snprintf(h, sizeof h, "HTTP/1.1 302 Found\r\nLocation: %s%.*s\r\n"
             "Content-Length: 0\r\nConnection: close\r\n\r\n",
             ends(p, ".away") ? "http://elsewhere.example" : "",
             (int)(e - u), u);
    puts2(s, h);
    return;
  }
  if (ends(p, ".trunc")) {
    snprintf(h, sizeof h, "HTTP/1.1 200 OK\r\nContent-Length: %lu\r\n"
             "Connection: close\r\n\r\n", (unsigned long)n);
    puts2(s, h);
    put(s, b, n / 2);
    return;
  }
  if (rg != NULL) {
    unsigned long at = strtoul(rg + 15, NULL, 10);
    if (at > n)
      at = (unsigned long)n;
    snprintf(h, sizeof h, "HTTP/1.1 206 Partial Content\r\n"
             "Content-Range: bytes %lu-%lu/%lu\r\nContent-Length: %lu\r\n"
             "ETag: \"e%lu\"\r\nAccept-Ranges: bytes\r\n"
             "Connection: close\r\n\r\n", at, (unsigned long)n - 1,
             (unsigned long)n, (unsigned long)n - at, (unsigned long)n);
    puts2(s, h);
    put(s, b + at, n - at);
    return;
  }
  snprintf(h, sizeof h, "HTTP/1.1 200 OK\r\nContent-Type: "
           "application/octet-stream\r\nContent-Length: %lu\r\n"
           "ETag: \"e%lu\"\r\nLast-Modified: Tue, 02 Jan 2024 03:04:05 "
           "GMT\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
           (unsigned long)n, (unsigned long)n);
  puts2(s, h);
  put(s, b, ends(p, ".cut") ? n / 2 : n);
}

static void serve(sockt s) {
  unsigned char *b = NULL;
  size_t n = 0;
  nserved++;
  if (request(s) != 0)
    return;
  if (strcmp(mode, "www") == 0) {
    char p[2200], q[2210];
    int ok = wwwpath(p, sizeof p);
    if (ok)
      snprintf(q, sizeof q, "%s.302", p);
    if (ok && (b = slurp(q, &n)) != NULL) {
      char h[2400];
      while (n > 0 && (b[n - 1] == '\n' || b[n - 1] == '\r'))
        b[--n] = 0;
      snprintf(h, sizeof h, "HTTP/1.1 302 Found\r\nLocation: %s\r\n"
               "Content-Length: 0\r\nConnection: close\r\n\r\n",
               (const char *)b);
      puts2(s, h);
    } else if (ok && (b = slurp(p, &n)) != NULL)
      wwwreply(s, p, b, n);
    else
      puts2(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
               "Connection: close\r\n\r\n");
    free(b);
    return;
  }
  if (strcmp(mode, "ossl") == 0 || strcmp(mode, "osslc") == 0) {
    size_t cn = 0;
    unsigned char *cmd = slurp(arg, &cn);
    int st = -2;
    remove("q.tsr");
    if (cmd != NULL && (st = system((const char *)cmd)) == 0)
      b = slurp("q.tsr", &n);
    free(cmd);
    if (b == NULL) {
      char h[128];
      snprintf(h, sizeof h, "HTTP/1.1 500 the local TSA failed (%d)\r\n"
               "Connection: close\r\n\r\n", st);
      puts2(s, h);
      return;
    }
    reply(s, b, n, mode[4] == 'c', 0, "application/timestamp-reply");
  } else if (strcmp(mode, "http") == 0) {
    char h[256];
    snprintf(h, sizeof h, "HTTP/1.1 %s Test\r\n%sContent-Length: 0\r\n"
             "Connection: close\r\n\r\n", arg,
             arg[0] == '3' ? "Location: http://tsa.example/new\r\n" : "");
    puts2(s, h);
  } else if (strcmp(mode, "junk") == 0) {
    puts2(s, "this is not HTTP\r\n\r\n");
  } else if ((b = slurp(arg, &n)) != NULL) {
    if (strcmp(mode, "type") == 0)
      reply(s, b, n, 0, 0, "text/html");
    else
      reply(s, b, n, strcmp(mode, "chunk") == 0,
            strcmp(mode, "short") == 0 ? 1 : 0,
            "application/timestamp-reply");
  }
  free(b);
}

static sockt lsn;
#ifdef _WIN32
static volatile int stop; /* set when the client is done */
#endif

/* a socket bound to a port of 127.0.0.1 the system picks, listening
 * when lis; one bound and not listening refuses every connection and
 * keeps its port, so no other server (another test's, run beside this
 * one) is given it meanwhile */
static unsigned short listen1(sockt *out, int lis) {
  struct sockaddr_in a;
  socklen_t al = (socklen_t)sizeof a;
  sockt s = socket(AF_INET, SOCK_STREAM, 0);
  if (s == NOSOCK)
    return 0;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(0x7f000001u) /* 127.0.0.1 */;
  a.sin_port = 0;
  if (bind(s, (struct sockaddr *)&a, (socklen_t)sizeof a) != 0 ||
      (lis && listen(s, 8) != 0) ||
      getsockname(s, (struct sockaddr *)&a, &al) != 0) {
    sclose(s);
    return 0;
  }
  *out = s;
  return ntohs(a.sin_port);
}

/* FD_SET: on 32-bit musl the macro converts the descriptor to unsigned,
 * which -Wsign-conversion refuses; the conversion is of a valid socket */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-conversion"
#endif
static void fdadd(sockt s, fd_set *f) {
  FD_SET(s, f);
}
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

/* accepts and serves until stop; 0 when nothing is pending in 100 ms */
static int once(void) {
  fd_set f;
  struct timeval tv;
  sockt c;
  FD_ZERO(&f);
  fdadd(lsn, &f);
  tv.tv_sec = 0;
  tv.tv_usec = 100000;
  if (select((int)lsn + 1, &f, NULL, NULL, &tv) <= 0)
    return 0;
  c = accept(lsn, NULL, NULL);
  if (c == NOSOCK)
    return 0;
  serve(c);
  sclose(c);
  return 1;
}

#ifdef _WIN32
static DWORD WINAPI loop(LPVOID p) {
  (void)p;
  while (!stop)
    once();
  return 0;
}
#endif

/* the command with @PORT@ and @DEAD@ replaced */
static char *subst(const char *t, unsigned short port, unsigned short dead) {
  size_t n = strlen(t), i, o = 0;
  char *r = malloc(n * 2 + 64);
  if (r == NULL)
    return NULL;
  for (i = 0; i < n;) {
    if (strncmp(t + i, "@PORT@", 6) == 0) {
      o += (size_t)sprintf(r + o, "%u", (unsigned)port);
      i += 6;
    } else if (strncmp(t + i, "@DEAD@", 6) == 0) {
      o += (size_t)sprintf(r + o, "%u", (unsigned)dead);
      i += 6;
    } else if (t[i] == '\n' || t[i] == '\r') {
      i++;
    } else {
      r[o++] = t[i++];
    }
  }
  r[o] = '\0';
  return r;
}

int main(int argc, char **argv) {
  unsigned char *t;
  size_t tn = 0;
  unsigned short port, dead;
  sockt d = NOSOCK;
  char *cmd;
  int st;
#ifdef _WIN32
  WSADATA wd;
  HANDLE th;
  if (WSAStartup(MAKEWORD(2, 2), &wd) != 0)
    return 99;
#endif
  if (argc < 3) {
    fprintf(stderr, "usage: tsad <cmd-file> <mode> [<arg>]\n");
    return 99;
  }
#ifndef _WIN32
  signal(SIGPIPE, SIG_IGN); /* a client that hangs up is not fatal */
#endif
  mode = argv[2];
  arg = argc > 3 ? argv[3] : "";
  t = slurp(argv[1], &tn);
  port = listen1(&lsn, 1);
  /* bound and kept, not listening: a port that refuses. Bound and then
   * closed, as it was, the port went back to the system, which could
   * give it to a server another test started meanwhile, and a client of
   * this one that wanted a refusal reached that server instead */
  dead = listen1(&d, 0);
  if (t == NULL || port == 0 || dead == 0) {
    fprintf(stderr, "tsad: cannot read %s or listen on 127.0.0.1\n",
            argv[1]);
    return 99;
  }
  cmd = subst((const char *)t, port, dead);
  free(t);
  if (cmd == NULL)
    return 99;
  fflush(stdout);
#ifdef _WIN32
  th = CreateThread(NULL, 0, loop, NULL, 0, NULL);
  if (th == NULL)
    return 99;
  st = system(cmd);
  stop = 1;
  WaitForSingleObject(th, INFINITE);
  CloseHandle(th);
#else
  {
    pid_t p = fork();
    int ws = 0, i;
    if (p < 0)
      return 99;
    if (p == 0) {
      sclose(lsn);
      execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
      _exit(127);
    }
    /* at most 300 s of the clock: a client that hangs fails, not the
     * whole run. (Counted in turns of the loop, as it was, a turn that
     * served a request or found select interrupted took no 100 ms, so
     * the limit came early under load.) */
    {
      time_t end = time(NULL) + 300;
      i = 0;
      for (;;) {
        pid_t w = waitpid(p, &ws, WNOHANG);
        if (w == p)
          break;
        if (time(NULL) >= end) {
          i = 1;
          break;
        }
        (void)once();
      }
    }
    if (i == 1) {
      kill(p, SIGKILL);
      waitpid(p, &ws, 0);
      fprintf(stderr, "tsad: the client did not finish in 300 s\n");
      return 98;
    }
    st = WIFEXITED(ws) ? WEXITSTATUS(ws) : 97;
  }
#endif
  sclose(lsn);
  if (d != NOSOCK)
    sclose(d);
  free(cmd);
  printf("tsad: served %d requests\n", nserved);
  return st;
}
