/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Proxies for nqhreq (internal; web.h): the proxy URL, the no-proxy
 * list and the reply to CONNECT. Only an http:// proxy: https goes
 * through a CONNECT tunnel (TLS with the origin inside it, the origin's
 * certificate checked as without a proxy), plain http (NQHPLAIN) in
 * absolute form. SOCKS and TLS to the proxy are not supported. The
 * user name and password are sent to the proxy only, and never written
 * into an error. */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* secure_getenv, where the C library has it */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__) || defined(__DragonFly__)
#include <unistd.h> /* issetugid */
#endif

#include "cap/cap.h"
#include "core/int.h"
#include "tls/tls.h"
#include "web/web.h"

const char *nqhenv(const char *name) {
#if defined(__GLIBC__) && !defined(__UCLIBC__)
  return secure_getenv(name);
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__) || defined(__DragonFly__)
  return issetugid() ? NULL : getenv(name);
#else
  return getenv(name);
#endif
}

static int lc(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

/* 1 when s (n bytes) is t in any case */
static int eqi(const char *s, size_t n, const char *t) {
  size_t i;
  if (strlen(t) != n) return 0;
  for (i = 0; i < n; i++) {
    if (lc((unsigned char)s[i]) != lc((unsigned char)t[i])) return 0;
  }
  return 1;
}

static int hexv(int c) {
  c = lc(c);
  return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10
                                                                : -1;
}

/* percent-decodes s (n bytes) onto out + *k (cap bytes); 0 for a bad
 * escape, a control byte, or a colon in a user name (col 0) */
static int pdec(const char *s, size_t n, int col, char *out, size_t cap,
                size_t *k) {
  size_t i;
  for (i = 0; i < n; i++) {
    int c = (unsigned char)s[i];
    if (c == '%') {
      int a, b;
      if (i + 2 >= n) return 0;
      a = hexv((unsigned char)s[i + 1]);
      b = hexv((unsigned char)s[i + 2]);
      if (a < 0 || b < 0) return 0;
      c = a * 16 + b;
      i += 2;
    }
    if (c < 0x20 || c == 0x7f || (c == ':' && !col)) return 0;
    if (*k >= cap) return 0;
    out[(*k)++] = (char)c;
  }
  return 1;
}

#define PXUSER 255 /* the longest user name, and password, decoded */

int nqhpxp(const char *s, nqhpx *p, char *why, size_t wn) {
  const char *r = s, *at = NULL, *sc;
  size_t an, i, k = 0;
  char *up = NULL, url[300];
  int rc = NQOK;
  memset(p, 0, sizeof *p);
  if (s == NULL) return NQEARG;
  sc = strstr(s, "://");
  if (sc != NULL) {
    size_t n = (size_t)(sc - s);
    if (eqi(s, n, "https")) {
      snprintf(why, wn, "a proxy reached over TLS (https://) is not "
               "supported: give an http:// proxy");
      return NQENOSUP;
    }
    if (n >= 5 && eqi(s, 5, "socks")) {
      snprintf(why, wn, "SOCKS proxies are not supported: give an http:// "
               "proxy");
      return NQENOSUP;
    }
    if (!eqi(s, n, "http")) {
      snprintf(why, wn, "the proxy URL is not http://");
      return NQEARG;
    }
    r = sc + 3;
  }
  an = strcspn(r, "/?#");
  if (!(r[an] == '\0' || (r[an] == '/' && r[an + 1] == '\0'))) {
    snprintf(why, wn, "the proxy URL has a path, query or fragment");
    return NQEARG;
  }
  for (i = 0; i < an; i++) {
    if (r[i] == '@') at = r + i;
  }
  if (at != NULL) {
    size_t un = (size_t)(at - r), cn = strcspn(r, ":");
    int ok;
    if (cn > un) cn = un;
    if ((up = (char *)nqmal(2 * PXUSER + 2)) == NULL) {
      snprintf(why, wn, "out of memory");
      return NQEMEM;
    }
    ok = cn > 0 && pdec(r, cn, 0, up, PXUSER, &k);
    if (ok) up[k++] = ':';
    if (ok && cn < un) {
      ok = pdec(r + cn + 1, un - cn - 1, 1, up, 2 * PXUSER + 1, &k);
    }
    if (!ok) {
      snprintf(why, wn, "the proxy URL's user name or password is empty, "
               "too long or holds a control character or a bad %% escape");
      rc = NQEARG;
      goto out;
    }
    memcpy(p->auth, "Proxy-Authorization: Basic ", 27);
    nqb64e((const uint8_t *)up, k, p->auth + 27);
    memcpy(p->auth + 27 + nqb64n(k), "\r\n", 3);
    an -= un + 1;
    r = at + 1;
  }
  if (an == 0 || an + 9 > sizeof url) {
    snprintf(why, wn, "the proxy URL has no host, or one too long");
    rc = NQEARG;
    goto out;
  }
  memcpy(url, "http://", 7);
  memcpy(url + 7, r, an);
  memcpy(url + 7 + an, "/", 2);
  if ((rc = nqhurl(url, p->host, p->port, &p->v6, why, wn)) != NQOK) {
    snprintf(why, wn, "the proxy URL's host or port is not valid");
    goto out;
  }
  /* no port given: 1080, as curl */
  if (memchr(r, ':', an) == NULL ||
      (p->v6 && r[an - 1] == ']')) {
    memcpy(p->port, "1080", 5);
  }
out:
  if (up != NULL) {
    nqwipe(up, 2 * PXUSER + 2);
    nqfree(up, 2 * PXUSER + 2);
  }
  if (rc != NQOK) nqwipe(p, sizeof *p);
  return rc;
}

/* 1 when the first b bits of x and y agree */
static int pfx(const uint8_t *x, const uint8_t *y, unsigned b) {
  unsigned i;
  for (i = 0; i < b / 8; i++) {
    if (x[i] != y[i]) return 0;
  }
  if (b % 8 != 0) {
    unsigned m = (0xffu << (8 - b % 8)) & 0xffu;
    if ((x[i] & m) != (y[i] & m)) return 0;
  }
  return 1;
}

/* one entry e (n bytes, no separators) against host */
static int nop1(const char *e, size_t n, const char *host) {
  char a[64];
  uint8_t ip[16], hp[16];
  size_t hn = strlen(host), an, s = 0, i;
  unsigned b, v = 0;
  int k = 0;
  if (n == 1 && e[0] == '*') return 1;
  /* an address or a block: what is before any "/", without [ ] */
  for (an = 0; an < n && e[an] != '/'; an++) {
  }
  i = an;
  if (an >= 2 && e[0] == '[' && e[an - 1] == ']') {
    s = 1;
    i = an - 2;
  }
  if (i < sizeof a) {
    memcpy(a, e + s, i);
    a[i] = '\0';
    k = nqtlip(a, ip);
  }
  if (k != 0) {
    if (nqtlip(host, hp) != k) return 0;
    b = (unsigned)k * 8;
    if (an < n) {
      if (n - an < 2 || n - an > 4) return 0;
      for (i = an + 1; i < n; i++) {
        if (e[i] < '0' || e[i] > '9') return 0;
        v = v * 10 + (unsigned)(e[i] - '0');
      }
      if (v > b) return 0;
      b = v;
    }
    return pfx(ip, hp, b);
  }
  if (an < n) return 0;
  /* a name: "a.example", ".a.example" or "*.a.example" covers a.example
   * and its subdomains; a trailing dot on either side is ignored */
  if (n >= 2 && e[0] == '*' && e[1] == '.') {
    e += 2;
    n -= 2;
  } else if (n >= 1 && e[0] == '.') {
    e++;
    n--;
  }
  if (n > 0 && e[n - 1] == '.') n--;
  if (hn > 0 && host[hn - 1] == '.') hn--;
  if (n == 0 || n > hn) return 0;
  for (i = 0; i < n; i++) {
    if (lc((unsigned char)host[hn - n + i]) != lc((unsigned char)e[i])) {
      return 0;
    }
  }
  return hn == n || host[hn - n - 1] == '.';
}

int nqhnop(const char *l, const char *host) {
  size_t i = 0, n;
  if (l == NULL || host == NULL || *host == '\0') return 0;
  for (;;) {
    while (l[i] == ',' || l[i] == ' ' || l[i] == '\t') i++;
    if (l[i] == '\0') return 0;
    n = strcspn(l + i, ", \t");
    if (nop1(l + i, n, host)) return 1;
    i += n;
  }
}

int nqhpxr(const char *h, size_t n, int auth, int *code, char *why,
           size_t wn) {
  int te = 0, rc;
  uint64_t cl = 0;
  *code = 0;
  rc = nqhhead(h, n, code, &te, &cl, why, wn);
  /* a refusal may carry a body framed any way: only its status counts */
  if (rc != NQOK && rc != NQENOSUP) return rc;
  if (*code >= 200 && *code <= 299) {
    if (rc != NQOK) {
      snprintf(why, wn, "the proxy's reply to CONNECT names a coding");
      return NQEDEC;
    }
    return NQOK;
  }
  if (*code == 407) {
    snprintf(why, wn, auth ? "the proxy refused the user name and "
             "password (HTTP 407)" : "the proxy asks for a user name and "
             "password (HTTP 407): give them in the proxy URL");
  } else {
    snprintf(why, wn, "the proxy refused the tunnel (HTTP %d)", *code);
  }
  return NQEIO;
}
