/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* The HTTPS client (nqhreq, noqtis.h); internal. http.c speaks HTTP/1.1
 * over a transport, net.c is the transport of sockets; the tests give
 * one of their own (tests/thttp.c), so the HTTP layer runs on any
 * scripted reply without a network. */
#ifndef NQWEB_H
#define NQWEB_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "noqtis.h"

#define NQHHDR 32768                /* the most header bytes of a reply */
#define NQHBODY ((uint64_t)64 << 20) /* the default body limit */
#define NQHERR 65536                /* a non-2xx body kept with a sink */

/* how long a connection may wait: each connect at most csecs seconds,
 * each read or write rsecs, and none past the deadline dl (nqhms) */
typedef struct {
  int csecs, rsecs;
  int64_t dl;
} nqhtime;

/* milliseconds of a monotonic clock (net.c) */
int64_t nqhms(void);

/* the largest csecs, rsecs and secs nqhreq takes: about 11.5 days */
#define NQHSMAX 1000000

/* a transport. open connects to host:port (host a name or an address
 * literal, without brackets) and sets *c; NQOK, NQEIO (with why), or
 * NQENOSUP where there are no sockets. wr and rd are nqtlio's, on c. */
typedef struct {
  int (*open)(void *ctx, const char *host, const char *port,
              const nqhtime *tm, void **c, char *why, size_t wn);
  int (*wr)(void *c, const uint8_t *b, size_t n);
  int (*rd)(void *c, uint8_t *b, size_t cap, size_t *got);
  void (*close)(void *c);
  void *ctx;
} nqhnet;

#ifdef NQTEST
/* test hook: the resolver thread waits this many ms before its lookup */
extern volatile unsigned nqhdnsms;
#endif

/* the sockets (net.c) */
extern const nqhnet nqhsock;

/* nqhreq over the transport net */
int nqhrun(const char *url, const nqhopt *o, nqhres *r, const nqhnet *net);

/* the chunked decoder (RFC 9112 section 7.1), fed bytes as they come */
typedef struct {
  int st;
  uint64_t left;   /* bytes left of the chunk, or the size being read */
  size_t nd;       /* digits read of the size */
  size_t ln;       /* bytes of the current extension or trailer part */
  size_t tl;       /* trailer bytes so far */
} nqhchk;

/* reads up to n bytes at in; data bytes are passed to put (returns NQOK
 * to go on); *used is how much was read. *done 1 after the last chunk
 * and its trailers (the rest of in is not read). NQEDEC for a malformed
 * body, NQELIM for a chunk size over 2^60 or trailers over NQHHDR. */
int nqhunch(nqhchk *k, const uint8_t *in, size_t n, size_t *used,
            int *done, int (*put)(void *u, const uint8_t *b, size_t n),
            void *u);

/* reads a reply head (status line, header lines, the blank line) of n
 * bytes: its status code, and how the body is framed: *te 1 when
 * chunked, else *cl the Content-Length or UINT64_MAX when none. NQEDEC
 * (with why) for any line RFC 9112 does not allow or any ambiguous
 * framing, NQENOSUP for a coding other than chunked, or a content coding. */
int nqhhead(const char *h, size_t n, int *code, int *te, uint64_t *cl,
            char *why, size_t wn);

/* parses the http:// or https:// URL s (http.c): its host (without
 * [ ]), port and whether the host is an IPv6 address */
int nqhurl(const char *s, char *host, char *port, int *v6, char *why,
           size_t wn);

/* ---- proxies (pxy.c) ---- */

/* an http:// proxy: where to connect, and the Proxy-Authorization line
 * (CRLF ended) of its user name and password, or "" */
typedef struct {
  char host[256];
  char port[6];
  int v6;
  char auth[768];
} nqhpx;

/* parses the proxy URL s, "[http://][user[:password]@]host[:port][/]"
 * (port 1080 when none), into p. NQOK; NQENOSUP for https:// (TLS to
 * the proxy) and socks; NQEARG else. why never holds s nor any part of
 * the user name or password */
int nqhpxp(const char *s, nqhpx *p, char *why, size_t wn);

/* 1 when host (as the URL gave it, without [ ]) is in the no-proxy
 * list l: entries split by commas or white space, each "*" (every
 * host), an IP address, a CIDR block (a.b.c.d/n, x::y/n) or a name
 * (with or without a leading "." or "*."), which also covers its
 * subdomains; an address entry matches only a host given as that
 * address (no name is resolved) */
int nqhnop(const char *l, const char *host);

/* the reply head h (n bytes) to a CONNECT: NQOK for 2xx, NQEIO for a
 * refusal (407 says whether credentials were sent: auth), else
 * nqhhead's error; *code its status. why never holds header values */
int nqhpxr(const char *h, size_t n, int auth, int *code, char *why,
           size_t wn);

/* getenv, but NULL in a set-user-ID or set-group-ID process */
const char *nqhenv(const char *name);

#endif /* NQWEB_H */
