/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The HTTPS client (nqhreq): one HTTP/1.1 request per connection
 * (RFC 9110, RFC 9112) over the library's TLS client, redirects
 * followed within the rules of noqtis.h.
 *
 * What is refused, so that no two readers of a reply can see two
 * different bodies (request smuggling, RFC 9112 section 11.2) and no
 * reply is taken for more than it is: a header line with a bare CR or
 * LF, a space before its colon or a folded continuation (obs-fold); a
 * status line not HTTP/1.0 or 1.1 with three digits; Transfer-Encoding
 * together with Content-Length, more than once, in an HTTP/1.0 reply,
 * or other than "chunked"; two Content-Length values or one not all
 * digits; a chunk size not hex or over 2^60, a chunk not ended by CRLF;
 * a content coding (noqtis has no inflate and asks for identity); a body
 * cut short, and over TLS a body framed by the end of the connection
 * without close_notify.
 *
 * Redirects drop the caller's header lines when they leave the host
 * (NQHANY), so an Authorization header goes to no other server; 303 and
 * a POST answered with 301 or 302 become GET without a body. */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "core/int.h"
#include "tls/tls.h"
#include "web/web.h"

/* ---- characters ---- */

static int lc(int c) {
  return c >= 'A' && c <= 'Z' ? c + 32 : c;
}

/* 1 when s (n bytes) equals the lower-case t, in any case */
static int eqi(const char *s, size_t n, const char *t) {
  size_t i;
  for (i = 0; i < n; i++) {
    if (t[i] == '\0' || lc((unsigned char)s[i]) != t[i]) return 0;
  }
  return t[n] == '\0';
}

/* a token character (RFC 9110 5.6.2) */
static int tch(int c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') ||
         (c != '\0' && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

/* a field-value byte: VCHAR, SP, HTAB, obs-text */
static int vch(int c) {
  return c == ' ' || c == '\t' || (c > 0x20 && c != 0x7f);
}

/* x in decimal into out (21 bytes) */
static const char *u64s(uint64_t x, char *out) {
  char t[21];
  size_t k = 0, i;
  do {
    t[k++] = (char)('0' + (int)(x % 10));
    x /= 10;
  } while (x > 0);
  for (i = 0; i < k; i++) out[i] = t[k - 1 - i];
  out[k] = '\0';
  return out;
}

/* ---- URLs ---- */

typedef struct {
  int tls;
  int v6;
  char host[256];
  char port[6];
  size_t ps, pn; /* the request target: the URL from ps, pn bytes */
  int slash;     /* the target starts with "?": send "/" first */
} hurl;

static int hostch(int c, int v6) {
  if (v6) return (c >= '0' && c <= '9') || (lc(c) >= 'a' && lc(c) <= 'f') ||
                 c == ':' || c == '.';
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '.';
}

/* the host's form: inside [ ] an IPv6 address; outside, a name whose
 * last label is numeric (WHATWG's test for IPv4) only as a canonical
 * dotted quad, so that getaddrinfo's inet_aton forms ("0x7f.1",
 * "2130706433", "127.1") never reach the system resolver as a name */
static int hostform(const char *h, int v6) {
  uint8_t ip[16];
  size_t n = strlen(h), e = n, b, i;
  int num = 1;
  if (v6) return nqtlip(h, ip) == 16;
  if (e > 0 && h[e - 1] == '.') e--;
  for (b = e; b > 0 && h[b - 1] != '.'; b--) {
  }
  if (b == e) return 1;
  if (e - b >= 2 && h[b] == '0' && (h[b + 1] == 'x' || h[b + 1] == 'X')) {
    for (i = b + 2; i < e; i++) {
      int c = lc((unsigned char)h[i]);
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 1;
    }
    return 0;
  }
  for (i = b; i < e; i++) num = num && h[i] >= '0' && h[i] <= '9';
  if (!num) return 1;
  return e == n && nqtlip(h, ip) == 4;
}

static int parse(const char *s, hurl *u, char *why, size_t wn) {
  const char *h, *e, *p;
  size_t n, i;
  memset(u, 0, sizeof *u);
  if (eqi(s, 8, "https://")) {
    u->tls = 1;
    h = s + 8;
  } else if (eqi(s, 7, "http://")) {
    h = s + 7;
  } else {
    snprintf(why, wn, "not an https:// (or http://) URL");
    return NQEARG;
  }
  if (*h == '[') {
    e = strchr(h, ']');
    if (e == NULL) {
      snprintf(why, wn, "an IPv6 address without its closing ]");
      return NQEARG;
    }
    h++;
    p = e + 1;
    u->v6 = 1;
  } else {
    e = h + strcspn(h, ":/?#@");
    p = e;
  }
  n = (size_t)(e - h);
  if (n == 0 || n >= sizeof u->host) {
    snprintf(why, wn, "no host name in the URL, or one over 255 bytes");
    return NQEARG;
  }
  for (i = 0; i < n; i++) {
    if (!hostch((unsigned char)h[i], u->v6)) {
      snprintf(why, wn, "the URL's host holds a character noqtis does not "
               "send (a user name, or a name not in ASCII: give its "
               "xn-- form)");
      return NQEARG;
    }
  }
  memcpy(u->host, h, n);
  u->host[n] = '\0';
  if (!hostform(u->host, u->v6)) {
    snprintf(why, wn, u->v6 ? "the URL's [ ] hold no IPv6 address"
             : "the URL's host looks numeric but is not a dotted IPv4 "
               "address (a.b.c.d, no leading zeros)");
    return NQEARG;
  }
  snprintf(u->port, sizeof u->port, "%s", u->tls ? "443" : "80");
  if (*p == ':') {
    unsigned long v = 0;
    size_t k = 0;
    for (p++; *p >= '0' && *p <= '9' && k < 6; p++, k++) {
      v = v * 10 + (unsigned long)(*p - '0');
    }
    if (k == 0 || k > 5 || v == 0 || v > 65535) {
      snprintf(why, wn, "the URL's port is not a number from 1 to 65535");
      return NQEARG;
    }
    snprintf(u->port, sizeof u->port, "%lu", v);
  }
  if (*p != '\0' && *p != '/' && *p != '?' && *p != '#') {
    snprintf(why, wn, "the URL has something after its host that is not "
             "a port, path or query");
    return NQEARG;
  }
  u->ps = (size_t)(p - s);
  u->pn = strcspn(p, "#");
  u->slash = *p != '/';
  for (i = 0; i < u->pn; i++) {
    unsigned char c = (unsigned char)p[i];
    if (c <= 0x20 || c >= 0x7f) {
      snprintf(why, wn, "the URL's path holds a space, a control "
               "character or a byte not in ASCII (percent-encode it)");
      return NQEARG;
    }
  }
  return NQOK;
}

int nqhurl(const char *s, char *host, char *port, int *v6, char *why,
           size_t wn) {
  hurl u;
  int rc = parse(s, &u, why, wn);
  if (rc != NQOK) return rc;
  memcpy(host, u.host, sizeof u.host);
  memcpy(port, u.port, sizeof u.port);
  *v6 = u.v6;
  return NQOK;
}

/* the URL a Location (v, vl bytes) names, from the URL cur (parsed in
 * u): absolute, scheme-relative (//host/...), absolute-path (/...) or a
 * reference relative to cur's last path segment (RFC 3986 5.2, without
 * the removal of dot segments). NQEARG when it holds a byte a URL may
 * not, NQELIM when it does not fit */
static int redir(const char *cur, const hurl *u, const char *v, size_t vl,
                 char *nx, size_t cap) {
  size_t i, k = 0, sl = 0;
  const char *sch = u->tls ? "https:" : "http:";
  for (i = 0; i < vl; i++) {
    unsigned char c = (unsigned char)v[i];
    if (c <= 0x20 || c >= 0x7f) return NQEARG;
  }
  for (i = 0; i < vl; i++) {
    if (v[i] == ':') {
      sl = i;
      break;
    }
    if (v[i] == '/' || v[i] == '?' || v[i] == '#') break;
  }
  if (sl > 0) {
    /* absolute */
  } else if (vl >= 2 && v[0] == '/' && v[1] == '/') {
    k = strlen(sch);
    if (k >= cap) return NQELIM;
    memcpy(nx, sch, k);
  } else if (vl >= 1 && v[0] == '/') {
    k = u->ps;
    if (k >= cap) return NQELIM;
    memcpy(nx, cur, k);
  } else if (vl >= 1 && v[0] == '?') {
    k = u->ps + strcspn(cur + u->ps, "?#");
    if (k >= cap) return NQELIM;
    memcpy(nx, cur, k);
  } else {
    /* cur up to the last / of its path (before any query) */
    size_t e;
    k = u->ps;
    for (e = u->ps; cur[e] != '\0' && cur[e] != '?' && cur[e] != '#'; e++) {
      if (cur[e] == '/') k = e + 1;
    }
    if (k + 1 >= cap) return NQELIM;
    memcpy(nx, cur, k);
    if (k == u->ps) nx[k++] = '/';
  }
  if (k + vl >= cap) return NQELIM;
  memcpy(nx + k, v, vl);
  nx[k + vl] = '\0';
  return NQOK;
}

/* 1 when b is on a's server: the same host (any case) and port, or
 * http on 80 moving to https on 443 of the same host */
static int same(const hurl *a, const hurl *b) {
  size_t i;
  for (i = 0; a->host[i] != '\0' || b->host[i] != '\0'; i++) {
    if (lc((unsigned char)a->host[i]) != lc((unsigned char)b->host[i])) {
      return 0;
    }
  }
  if (a->tls == b->tls && strcmp(a->port, b->port) == 0) return 1;
  return !a->tls && b->tls && strcmp(a->port, "80") == 0 &&
         strcmp(b->port, "443") == 0;
}

/* ---- the caller's header lines ---- */

/* NQOK when h is a run of "Name: value\r\n" lines none of which noqtis
 * writes itself; *ua 1 when one is User-Agent */
static int hdrok(const char *h, int *ua, char *why, size_t wn) {
  static const char *const own[] = {
      "host", "content-length", "transfer-encoding", "connection",
      "accept-encoding", "te", "upgrade", "trailer", "keep-alive",
      "proxy-connection"};
  *ua = 0;
  if (h == NULL) return NQOK;
  while (*h != '\0') {
    const char *n = h, *v;
    size_t nl, k;
    while (tch((unsigned char)*h)) h++;
    nl = (size_t)(h - n);
    if (nl == 0 || *h != ':') {
      snprintf(why, wn, "a header line of the caller's is not "
               "\"Name: value\\r\\n\"");
      return NQEARG;
    }
    for (v = h + 1; vch((unsigned char)*v); v++) {
    }
    if (v[0] != '\r' || v[1] != '\n') {
      snprintf(why, wn, "a header line of the caller's holds a control "
               "character or does not end in CRLF");
      return NQEARG;
    }
    for (k = 0; k < sizeof own / sizeof own[0]; k++) {
      if (eqi(n, nl, own[k])) {
        snprintf(why, wn, "the header %.*s is noqtis's own to write",
                 (int)nl, n);
        return NQEARG;
      }
    }
    if (eqi(n, nl, "user-agent")) *ua = 1;
    h = v + 2;
  }
  return NQOK;
}

/* ---- the reply head ---- */

/* the next header line of h (n bytes) from *at: name and value spans,
 * the value without its OWS; 0 at the blank line, -1 malformed */
static int line(const char *h, size_t n, size_t *at, const char **nm,
                size_t *nl, const char **v, size_t *vl) {
  size_t i = *at, s;
  if (i + 1 < n && h[i] == '\r' && h[i + 1] == '\n') return 0;
  s = i;
  while (i < n && tch((unsigned char)h[i])) i++;
  if (i == s || i >= n || h[i] != ':') return -1;
  *nm = h + s;
  *nl = i - s;
  i++;
  while (i < n && (h[i] == ' ' || h[i] == '\t')) i++;
  s = i;
  while (i < n && vch((unsigned char)h[i])) i++;
  if (i + 1 >= n || h[i] != '\r' || h[i + 1] != '\n') return -1;
  *v = h + s;
  *vl = i - s;
  while (*vl > 0 && ((*v)[*vl - 1] == ' ' || (*v)[*vl - 1] == '\t')) (*vl)--;
  *at = i + 2;
  return 1;
}

int nqhhead(const char *h, size_t n, int *code, int *te, uint64_t *cl,
            char *why, size_t wn) {
  size_t at, i, nl = 0, vl = 0;
  const char *nm = NULL, *v = NULL;
  int k, v10, ncl = 0, nte = 0;
  *code = 0;
  *te = 0;
  *cl = UINT64_MAX;
  if (n < 14 || (memcmp(h, "HTTP/1.1 ", 9) != 0 &&
                 memcmp(h, "HTTP/1.0 ", 9) != 0) ||
      h[9] < '1' || h[9] > '5' || h[10] < '0' || h[10] > '9' ||
      h[11] < '0' || h[11] > '9') {
    snprintf(why, wn, "the reply is not HTTP/1.0 or HTTP/1.1");
    return NQEDEC;
  }
  v10 = h[7] == '0';
  *code = (h[9] - '0') * 100 + (h[10] - '0') * 10 + (h[11] - '0');
  at = 12;
  if (h[at] == ' ') {
    for (at++; at < n && vch((unsigned char)h[at]); at++) {
    }
  }
  if (at + 1 >= n || h[at] != '\r' || h[at + 1] != '\n') {
    snprintf(why, wn, "the reply's status line is malformed");
    return NQEDEC;
  }
  at += 2;
  while ((k = line(h, n, &at, &nm, &nl, &v, &vl)) == 1) {
    if (eqi(nm, nl, "content-length")) {
      uint64_t x = 0;
      if (vl == 0 || vl > 18) goto badcl;
      for (i = 0; i < vl; i++) {
        if (v[i] < '0' || v[i] > '9') goto badcl;
        x = x * 10 + (uint64_t)(v[i] - '0');
      }
      if (ncl++ > 0 && x != *cl) {
        snprintf(why, wn, "the reply has two different Content-Length "
                 "values");
        return NQEDEC;
      }
      *cl = x;
    } else if (eqi(nm, nl, "transfer-encoding")) {
      if (nte++ > 0) {
        snprintf(why, wn, "the reply has Transfer-Encoding twice");
        return NQEDEC;
      }
      if (!eqi(v, vl, "chunked")) {
        snprintf(why, wn, "the reply's Transfer-Encoding is %.*s; noqtis "
                 "reads chunked alone", (int)(vl > 60 ? 60 : vl), v);
        return NQENOSUP;
      }
      *te = 1;
    } else if (eqi(nm, nl, "content-encoding")) {
      if (!eqi(v, vl, "identity")) {
        snprintf(why, wn, "the reply is compressed (%.*s) although "
                 "noqtis asked for identity", (int)(vl > 60 ? 60 : vl), v);
        return NQENOSUP;
      }
    }
  }
  if (k < 0) {
    snprintf(why, wn, "the reply has a malformed header line (a bare CR "
             "or LF, a space before the colon, or a folded line)");
    return NQEDEC;
  }
  if (at + 2 != n) {
    snprintf(why, wn, "the reply's head does not end at its blank line");
    return NQEDEC;
  }
  if (*te && (ncl > 0 || v10)) {
    snprintf(why, wn, "the reply has Transfer-Encoding %s; refused as "
             "ambiguous", v10 ? "in HTTP/1.0" : "and Content-Length");
    return NQEDEC;
  }
  return NQOK;
badcl:
  snprintf(why, wn, "the reply's Content-Length is not a number");
  return NQEDEC;
}

/* ---- chunked ---- */

enum { CSZ, CBWS, CEXT, CLF, CDAT, CDCR, CDLF, CTR, CTRL, CTLF, CEND };

int nqhunch(nqhchk *k, const uint8_t *in, size_t n, size_t *used,
            int *done, int (*put)(void *u, const uint8_t *b, size_t n),
            void *u) {
  size_t i = 0;
  int rc;
  *done = 0;
  while (i < n) {
    uint8_t c = in[i];
    switch (k->st) {
    case CSZ: {
      int d = lc(c);
      if ((d >= '0' && d <= '9') || (d >= 'a' && d <= 'f')) {
        if (k->left >> 56 != 0) {
          *used = i;
          return NQELIM;
        }
        k->left = k->left * 16 +
                  (uint64_t)(d <= '9' ? d - '0' : d - 'a' + 10);
        k->nd++;
        i++;
        break;
      }
      if (k->nd == 0) goto bad;
      if (k->left > ((uint64_t)1 << 60)) {
        *used = i;
        return NQELIM;
      }
      if (c == '\r') {
        k->st = CLF;
      } else if (c == ';') {
        k->st = CEXT;
        k->ln = 0;
      } else if (c == ' ' || c == '\t') {
        k->st = CBWS; /* RFC 9112 7.1.1: BWS, then ';' */
        k->ln = 0;
      } else {
        goto bad;
      }
      i++;
      break;
    }
    case CBWS:
      if (c == ';') {
        k->st = CEXT;
      } else if ((c != ' ' && c != '\t') || ++k->ln > 4096) {
        goto bad;
      }
      i++;
      break;
    case CEXT:
      /* chunk extensions are read for form and dropped */
      if (c == '\r') {
        k->st = CLF;
      } else if (!vch(c) || ++k->ln > 4096) {
        goto bad;
      }
      i++;
      break;
    case CLF:
      if (c != '\n') goto bad;
      i++;
      k->nd = 0;
      k->st = k->left == 0 ? CTR : CDAT;
      k->ln = 0;
      break;
    case CDAT: {
      size_t m = n - i;
      if ((uint64_t)m > k->left) m = (size_t)k->left;
      if ((rc = put(u, in + i, m)) != NQOK) {
        *used = i;
        return rc;
      }
      i += m;
      k->left -= m;
      if (k->left == 0) k->st = CDCR;
      break;
    }
    case CDCR:
      if (c != '\r') goto bad;
      k->st = CDLF;
      i++;
      break;
    case CDLF:
      if (c != '\n') goto bad;
      k->st = CSZ;
      k->left = 0;
      i++;
      break;
    case CTR:
      /* a trailer line or the final CRLF */
      if (c == '\r') {
        k->st = k->ln == 0 ? CEND : CTLF;
      } else if (k->ln == 0 && !tch(c)) {
        goto bad;
      } else if (!vch(c) && c != ':') {
        goto bad;
      } else {
        k->ln++;
      }
      if (++k->tl > NQHHDR) {
        *used = i;
        return NQELIM;
      }
      i++;
      break;
    case CTLF:
      if (c != '\n') goto bad;
      k->st = CTR;
      k->ln = 0;
      i++;
      break;
    case CEND:
      if (c != '\n') goto bad;
      i++;
      *used = i;
      *done = 1;
      k->st = CEND + 1;
      return NQOK;
    default:
      goto bad;
    }
  }
  *used = i;
  return NQOK;
bad:
  *used = i;
  return NQEDEC;
}

/* ---- one connection ---- */

typedef struct {
  const nqhnet *net;
  void *c;
  nqtls *t;
  uint8_t b[16384];
  size_t bp, bn;
  int eof;        /* the stream ended cleanly (close_notify over TLS) */
} hio;

static int tlwr(void *u, const uint8_t *b, size_t n) {
  hio *h = (hio *)u;
  return h->net->wr(h->c, b, n);
}

static int tlrd(void *u, uint8_t *b, size_t cap, size_t *got) {
  hio *h = (hio *)u;
  return h->net->rd(h->c, b, cap, got);
}

static int hsend(hio *h, const uint8_t *b, size_t n) {
  if (n == 0) return NQOK;
  if (h->t != NULL) return nqtlwr(h->t, b, n);
  return h->net->wr(h->c, b, n);
}

/* more bytes into b (only when all are used) */
static int hfill(hio *h, nqhres *r) {
  size_t got = 0;
  int rc;
  h->bp = 0;
  h->bn = 0;
  if (h->eof) return NQOK;
  if (h->t != NULL) {
    rc = nqtlrd(h->t, h->b, sizeof h->b, &got);
    if (rc != NQOK) {
      snprintf(r->why, sizeof r->why, "TLS: %s", nqtlwhy(h->t));
      return rc;
    }
  } else if (h->net->rd(h->c, h->b, sizeof h->b, &got) != NQOK) {
    snprintf(r->why, sizeof r->why, "the connection failed or timed out "
             "while reading the reply");
    return NQEIO;
  }
  if (got == 0) h->eof = 1;
  h->bn = got;
  return NQOK;
}

/* where the body goes */
typedef struct {
  nqhres *r;
  const nqhopt *o;
  uint64_t lim;
  int sink;
} dst;

static int put(void *u, const uint8_t *b, size_t n) {
  dst *d = (dst *)u;
  nqhres *r = d->r;
  if (n == 0) return NQOK;
  if ((uint64_t)n > d->lim - r->got) {
    char a[21];
    snprintf(r->why, sizeof r->why, "the reply's body is over %s bytes",
             u64s(d->lim, a));
    return NQELIM;
  }
  r->got += n;
  if (d->sink) {
    if (d->o->sink(d->o->user, b, n) != 0) {
      snprintf(r->why, sizeof r->why, "the sink asked to stop");
      return NQESTOP;
    }
    return NQOK;
  }
  if (r->n + n > r->bc) {
    size_t nc = r->bc == 0 ? 65536 : r->bc;
    uint8_t *nb;
    while (nc < r->n + n) {
      if (nc > (size_t)-1 / 2) return NQEMEM;
      nc *= 2;
    }
    if ((nb = (uint8_t *)nqmal(nc)) == NULL) {
      snprintf(r->why, sizeof r->why, "out of memory");
      return NQEMEM;
    }
    if (r->n > 0) memcpy(nb, r->b, r->n);
    if (r->b != NULL) nqfree(r->b, r->bc);
    r->b = nb;
    r->bc = nc;
  }
  memcpy(r->b + r->n, b, n);
  r->n += n;
  return NQOK;
}

static void drop(nqhres *r) {
  if (r->b != NULL) nqfree(r->b, r->bc);
  if (r->h != NULL) nqfree(r->h, NQHHDR + 1);
  r->b = NULL;
  r->h = NULL;
  r->n = r->bc = r->hn = 0;
  r->got = 0;
  r->code = 0;
}

/* reads one reply head into r->h (r->hn bytes, NUL-terminated) */
static int rdh(hio *h, nqhres *r) {
  size_t k = 0;
  int rc;
  if (r->h == NULL && (r->h = (char *)nqmal(NQHHDR + 1)) == NULL) {
    snprintf(r->why, sizeof r->why, "out of memory");
    return NQEMEM;
  }
  for (;;) {
    if (h->bp == h->bn) {
      if ((rc = hfill(h, r)) != NQOK) return rc;
      if (h->bn == 0) {
        snprintf(r->why, sizeof r->why, "the server closed the connection "
                 "%s", k == 0 ? "without a reply" : "inside the reply's "
                 "head");
        return NQEIO;
      }
    }
    if (k == NQHHDR) {
      snprintf(r->why, sizeof r->why, "the reply's head is over %d bytes",
               NQHHDR);
      return NQELIM;
    }
    r->h[k++] = (char)h->b[h->bp++];
    if (k >= 4 && memcmp(r->h + k - 4, "\r\n\r\n", 4) == 0) break;
  }
  r->h[k] = '\0';
  r->hn = k;
  if (memchr(r->h, '\0', k) != NULL) {
    snprintf(r->why, sizeof r->why, "the reply's head holds a NUL byte");
    return NQEDEC;
  }
  return NQOK;
}

/* reads one reply head into r->h; NQOK with *code and the framing */
static int head(hio *h, nqhres *r, int *code, int *te, uint64_t *cl) {
  int rc = rdh(h, r);
  if (rc != NQOK) return rc;
  return nqhhead(r->h, r->hn, code, te, cl, r->why, sizeof r->why);
}

/* the body, framed by te / cl or by the end of the stream */
static int body(hio *h, nqhres *r, dst *d, int te, uint64_t cl) {
  int rc, done = 0;
  if (te) {
    nqhchk k;
    memset(&k, 0, sizeof k);
    for (;;) {
      size_t used = 0;
      if (h->bp == h->bn) {
        if ((rc = hfill(h, r)) != NQOK) return rc;
        if (h->bn == 0) {
          snprintf(r->why, sizeof r->why, "the chunked reply was cut "
                   "short");
          return NQEIO;
        }
      }
      rc = nqhunch(&k, h->b + h->bp, h->bn - h->bp, &used, &done, put, d);
      h->bp += used;
      if (rc == NQEDEC) {
        snprintf(r->why, sizeof r->why, "the chunked reply is malformed");
      } else if (rc == NQELIM && r->why[0] == '\0') {
        snprintf(r->why, sizeof r->why, "a chunk size or the trailers are "
                 "over the limit");
      }
      if (rc != NQOK) return rc;
      if (done) break;
    }
  } else if (cl != UINT64_MAX) {
    if (cl > d->lim) {
      char a[21], b[21];
      snprintf(r->why, sizeof r->why, "the reply's body is over %s "
               "bytes (Content-Length %s)", u64s(d->lim, a), u64s(cl, b));
      return NQELIM;
    }
    while (r->got < cl) {
      size_t m;
      if (h->bp == h->bn) {
        if ((rc = hfill(h, r)) != NQOK) return rc;
        if (h->bn == 0) {
          char a[21], b[21];
          snprintf(r->why, sizeof r->why, "the reply stopped after %s "
                   "of its %s bytes", u64s(r->got, a), u64s(cl, b));
          return NQEIO;
        }
      }
      m = h->bn - h->bp;
      if ((uint64_t)m > cl - r->got) m = (size_t)(cl - r->got);
      if ((rc = put(d, h->b + h->bp, m)) != NQOK) return rc;
      h->bp += m;
    }
  } else {
    /* to the end: over TLS, hfill fails on an end without close_notify */
    for (;;) {
      if (h->bp == h->bn) {
        if ((rc = hfill(h, r)) != NQOK) return rc;
        if (h->bn == 0) break;
      }
      if ((rc = put(d, h->b + h->bp, h->bn - h->bp)) != NQOK) return rc;
      h->bp = h->bn;
    }
  }
  return NQOK;
}

/* appends s (n bytes) to the request in q */
static void add(char *q, size_t cap, size_t *k, const char *s, size_t n) {
  if (*k + n < cap) memcpy(q + *k, s, n);
  *k += n;
}

static void adds(char *q, size_t cap, size_t *k, const char *s) {
  add(q, cap, k, s, strlen(s));
}

/* 1 for a status that is a redirect noqtis follows */
static int isredir(int c) {
  return c == 301 || c == 302 || c == 303 || c == 307 || c == 308;
}

/* u's authority, host:port, as CONNECT names it */
static void auth(char *q, size_t cap, size_t *k, const hurl *u) {
  if (u->v6) adds(q, cap, k, "[");
  adds(q, cap, k, u->host);
  if (u->v6) adds(q, cap, k, "]");
  adds(q, cap, k, ":");
  adds(q, cap, k, u->port);
}

/* the tunnel to u through the proxy px on h (RFC 9110 section 9.3.6):
 * NQOK when it is up, with nothing of the proxy's left unread; the
 * user name and password go in the CONNECT only */
static int tunnel(hio *h, const hurl *u, const nqhpx *px, nqhres *r) {
  size_t qc = 2 * 270 + sizeof px->auth + 96, k = 0;
  char *q = (char *)nqmal(qc), t[sizeof r->why];
  int rc, code = 0;
  if (q == NULL) {
    snprintf(r->why, sizeof r->why, "out of memory");
    return NQEMEM;
  }
  adds(q, qc, &k, "CONNECT ");
  auth(q, qc, &k, u);
  adds(q, qc, &k, " HTTP/1.1\r\nHost: ");
  auth(q, qc, &k, u);
  adds(q, qc, &k, "\r\nUser-Agent: noqtis/");
  adds(q, qc, &k, nqver());
  adds(q, qc, &k, "\r\n");
  adds(q, qc, &k, px->auth);
  adds(q, qc, &k, "\r\n");
  rc = k < qc ? h->net->wr(h->c, (const uint8_t *)q, k) : NQELIM;
  nqwipe(q, qc);
  nqfree(q, qc);
  if (rc != NQOK) {
    snprintf(r->why, sizeof r->why, "cannot send CONNECT to the proxy");
    return rc == NQELIM ? NQELIM : NQEIO;
  }
  if ((rc = rdh(h, r)) != NQOK) {
    memcpy(t, r->why, sizeof t);
    t[sizeof t - 1] = '\0';
    snprintf(r->why, sizeof r->why, "the proxy: %.200s", t);
    return rc;
  }
  rc = nqhpxr(r->h, r->hn, px->auth[0] != '\0', &code, r->why,
              sizeof r->why);
  r->h[0] = '\0';
  r->hn = 0;
  if (rc != NQOK) return rc;
  if (h->bp != h->bn) {
    snprintf(r->why, sizeof r->why, "the proxy sent bytes after its reply "
             "to CONNECT");
    return NQEDEC;
  }
  return NQOK;
}

/* one request to u (through the proxy px, or direct when NULL), the
 * reply's head read; its body read unless it is a redirect to follow */
static int once(const char *cur, const hurl *u, const char *meth,
                const char *hdr, int ua, const uint8_t *bd, size_t bn,
                const nqhopt *o, const nqhtime *tm, int follow, nqhres *r,
                const nqhnet *net, const nqhpx *px) {
  hio *h = NULL;
  char *q = NULL, num[24];
  size_t qn = 0, qc, k = 0;
  int rc, code = 0, te = 0, n1 = 0, nob;
  uint64_t cl = UINT64_MAX;
  dst d;
  int dflt = strcmp(u->port, u->tls ? "443" : "80") == 0;
  if ((h = (hio *)nqmal(sizeof *h)) == NULL) {
    snprintf(r->why, sizeof r->why, "out of memory");
    return NQEMEM;
  }
  memset(h, 0, sizeof *h);
  h->net = net;
  /* the request head */
  qc = strlen(meth) + u->pn + strlen(u->host) + (hdr ? strlen(hdr) : 0) + 256;
  if (px != NULL) qc += strlen(u->host) + sizeof px->auth + 16;
  if ((q = (char *)nqmal(qc)) == NULL) {
    rc = NQEMEM;
    snprintf(r->why, sizeof r->why, "out of memory");
    goto out;
  }
  adds(q, qc, &k, meth);
  adds(q, qc, &k, " ");
  if (px != NULL && !u->tls) {
    /* to the proxy, in absolute form (RFC 9112 section 3.2.2) */
    adds(q, qc, &k, "http://");
    if (u->v6) adds(q, qc, &k, "[");
    adds(q, qc, &k, u->host);
    if (u->v6) adds(q, qc, &k, "]");
    if (!dflt) {
      adds(q, qc, &k, ":");
      adds(q, qc, &k, u->port);
    }
  }
  if (u->slash) adds(q, qc, &k, "/");
  add(q, qc, &k, cur + u->ps, u->pn);
  adds(q, qc, &k, " HTTP/1.1\r\nHost: ");
  if (u->v6) adds(q, qc, &k, "[");
  adds(q, qc, &k, u->host);
  if (u->v6) adds(q, qc, &k, "]");
  if (!dflt) {
    adds(q, qc, &k, ":");
    adds(q, qc, &k, u->port);
  }
  adds(q, qc, &k, "\r\n");
  if (!ua) {
    adds(q, qc, &k, "User-Agent: noqtis/");
    adds(q, qc, &k, nqver());
    adds(q, qc, &k, "\r\n");
  }
  if (px != NULL && !u->tls) adds(q, qc, &k, px->auth);
  if (hdr != NULL) adds(q, qc, &k, hdr);
  if (bd != NULL || strcmp(meth, "POST") == 0 || strcmp(meth, "PUT") == 0 ||
      strcmp(meth, "PATCH") == 0) {
    adds(q, qc, &k, "Content-Length: ");
    adds(q, qc, &k, u64s((uint64_t)bn, num));
    adds(q, qc, &k, "\r\n");
  }
  adds(q, qc, &k, "Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
  if (k >= qc) {
    rc = NQELIM;
    snprintf(r->why, sizeof r->why, "the request does not fit");
    goto out;
  }
  qn = k;
  /* connect, then TLS */
  rc = net->open(net->ctx, px != NULL ? px->host : u->host,
                 px != NULL ? px->port : u->port, tm, &h->c, r->why,
                 sizeof r->why);
  if (rc != NQOK) goto out;
  if (px != NULL && u->tls && (rc = tunnel(h, u, px, r)) != NQOK) goto out;
  if (u->tls) {
    nqtlio io;
    io.wr = tlwr;
    io.rd = tlrd;
    io.user = h;
    rc = nqtlnew(&h->t, u->host, o->ca, o->can, &io);
    if (rc != NQOK) {
      snprintf(r->why, sizeof r->why, "TLS with %.200s: %s", u->host,
               rc == NQENOSUP && h->t == NULL && o->ca == NULL
                   ? "no trust anchors of the system found (set "
                     "SSL_CERT_FILE, or give a bundle)"
                   : rc == NQEDEC ? "the CA bundle holds no usable "
                                    "certificate"
                                  : nqerr(rc));
      goto out;
    }
    if ((rc = nqtlopt(h->t, NQTLH11 |
                                ((o->fl & NQHV13) != 0 ? NQTLV13 : 0u) |
                                ((o->fl & NQHEMS) != 0 ? NQTLEMS : 0u))) !=
        NQOK) {
      goto out;
    }
    if ((rc = nqtlhs(h->t)) != NQOK) {
      snprintf(r->why, sizeof r->why, "TLS with %.200s: %s", u->host,
               nqtlwhy(h->t));
      goto out;
    }
    (void)nqtlinf(h->t, &r->tlsv, &r->suite, &r->grp, &r->ems);
  }
  if ((rc = hsend(h, (const uint8_t *)q, qn)) != NQOK ||
      (rc = hsend(h, bd, bd != NULL ? bn : 0)) != NQOK) {
    snprintf(r->why, sizeof r->why, "cannot send the request%s%s",
             h->t != NULL ? ": " : "", h->t != NULL ? nqtlwhy(h->t) : "");
    goto out;
  }
  /* the head, after any interim 1xx replies */
  for (;;) {
    if ((rc = head(h, r, &code, &te, &cl)) != NQOK) goto out;
    if (code >= 200) break;
    if (code == 101 || ++n1 > 8) {
      rc = NQEDEC;
      snprintf(r->why, sizeof r->why, code == 101
               ? "the server switched protocols, which was not asked for"
               : "more than 8 interim (1xx) replies");
      goto out;
    }
  }
  r->code = code;
  if (follow && isredir(code)) goto out; /* the caller follows it */
  nob = strcmp(meth, "HEAD") == 0 || code == 204 || code == 304;
  d.r = r;
  d.o = o;
  d.sink = o->sink != NULL && code >= 200 && code < 300;
  d.lim = o->max != 0 ? o->max : o->sink != NULL ? UINT64_MAX : NQHBODY;
  if (o->sink != NULL && !d.sink && d.lim > NQHERR) d.lim = NQHERR;
  if (!nob && (rc = body(h, r, &d, te, cl)) != NQOK) goto out;
  if (h->t != NULL) (void)nqtlend(h->t);
  rc = NQOK;
out:
  if (h->t != NULL) nqtlfree(h->t);
  if (h->c != NULL) net->close(h->c);
  if (q != NULL) {
    nqwipe(q, qc); /* the proxy's password, in absolute form */
    nqfree(q, qc);
  }
  nqfree(h, sizeof *h);
  return rc;
}

/* 1 when the reply in r has the header (lower-case name) more than once */
static int nqhhdr2(const nqhres *r, const char *name) {
  size_t at, nl = 0, vl = 0;
  const char *nm, *v;
  int k = 0;
  at = strcspn(r->h, "\n") + 1;
  while (line(r->h, r->hn, &at, &nm, &nl, &v, &vl) == 1) {
    if (eqi(nm, nl, name) && ++k > 1) return 1;
  }
  return 0;
}

/* the proxy for u into px, *use 0 for none: o->proxy, or with NQHENV
 * and o->proxy NULL https_proxy, HTTPS_PROXY (for https) or http_proxy
 * (for http; never HTTP_PROXY, which a CGI request can set); hosts in
 * o->noproxy (or with NQHENV and it NULL no_proxy, NO_PROXY) direct */
static int pxfor(const nqhopt *o, const hurl *u, nqhpx *px, int *use,
                 char *why, size_t wn) {
  const char *s = o->proxy, *l = o->noproxy, *nm = "the proxy";
  int env = (o->fl & NQHENV) != 0, rc;
  char t[200], sb[1024], lb[1024];
  *use = 0;
  if (s == NULL && env) {
    nm = u->tls ? "https_proxy" : "http_proxy";
    s = nqenv(nm, sb, sizeof sb);
    if (u->tls && (s == NULL || *s == '\0')) {
      s = nqenv(nm = "HTTPS_PROXY", sb, sizeof sb);
    }
  }
  if (s == NULL || *s == '\0') return NQOK;
  if (l == NULL && env) {
    l = nqenv("no_proxy", lb, sizeof lb);
    if (l == NULL || *l == '\0') l = nqenv("NO_PROXY", lb, sizeof lb);
  }
  if (nqhnop(l, u->host)) return NQOK;
  if ((rc = nqhpxp(s, px, why, wn)) != NQOK) {
    snprintf(t, sizeof t, "%.199s", why);
    snprintf(why, wn, "%s: %.180s", nm, t);
    return rc;
  }
  *use = 1;
  return NQOK;
}

int nqhrun(const char *url, const nqhopt *o0, nqhres *r,
           const nqhnet *net) {
  static const char *const meths[] = {"GET", "HEAD", "POST", "PUT",
                                      "PATCH", "DELETE", "OPTIONS"};
  nqhopt d0;
  const nqhopt *o = o0;
  const char *meth, *hdr, *v;
  const uint8_t *bd;
  size_t bn, i, vl = 0;
  int ua = 0, rc, hop = 0, hops, use = 0;
  char *nx = NULL;
  nqhpx *px = NULL;
  hurl u, first, t;
  nqhtime tm;
  if (r == NULL) return NQEARG;
  memset(r, 0, sizeof *r);
  if (o == NULL) {
    memset(&d0, 0, sizeof d0);
    o = &d0;
  }
  if (url == NULL || (o->body == NULL && o->bodyn > 0) ||
      (o->ca == NULL && o->can > 0) || o->csecs < 0 || o->rsecs < 0 ||
      o->secs < 0 || o->csecs > NQHSMAX || o->rsecs > NQHSMAX ||
      o->secs > NQHSMAX || o->hops < -1 ||
      (o->fl & ~(NQHPLAIN | NQHANY | NQHV13 | NQHEMS | NQHENV)) != 0) {
    snprintf(r->why, sizeof r->why, "a NULL or out-of-range argument");
    return NQEARG;
  }
  if (strlen(url) >= sizeof r->url) {
    snprintf(r->why, sizeof r->why, "the URL is over %u bytes",
             (unsigned)sizeof r->url - 1);
    return NQEARG;
  }
  meth = o->meth != NULL ? o->meth : "GET";
  for (i = 0; i < sizeof meths / sizeof meths[0]; i++) {
    if (strcmp(meth, meths[i]) == 0) break;
  }
  if (i == sizeof meths / sizeof meths[0]) {
    snprintf(r->why, sizeof r->why, "a method noqtis does not send");
    return NQEARG;
  }
  if ((rc = hdrok(o->hdr, &ua, r->why, sizeof r->why)) != NQOK) return rc;
  hdr = o->hdr;
  bd = o->body;
  bn = o->bodyn;
  hops = o->hops == 0 ? 5 : o->hops;
  tm.csecs = o->csecs != 0 ? o->csecs : 30;
  tm.rsecs = o->rsecs != 0 ? o->rsecs : 30;
  tm.dl = nqhms() + (int64_t)(o->secs != 0 ? o->secs : 300) * 1000;
  memcpy(r->url, url, strlen(url) + 1);
  if ((rc = parse(r->url, &first, r->why, sizeof r->why)) != NQOK) return rc;
  if (!first.tls && (o->fl & NQHPLAIN) == 0) {
    snprintf(r->why, sizeof r->why, "an http:// URL, without TLS; give "
             "https://, or NQHPLAIN to allow it");
    return NQEARG;
  }
  if ((nx = (char *)nqmal(sizeof r->url)) == NULL ||
      (px = (nqhpx *)nqmal(sizeof *px)) == NULL) {
    if (nx != NULL) nqfree(nx, sizeof r->url);
    snprintf(r->why, sizeof r->why, "out of memory");
    return NQEMEM;
  }
  u = first;
  for (;;) {
    /* the proxy, chosen again for each hop */
    if ((rc = pxfor(o, &u, px, &use, r->why, sizeof r->why)) != NQOK) break;
    rc = once(r->url, &u, meth, hdr, ua, bd, bn, o, &tm, hops > 0, r, net,
              use ? px : NULL);
    if (rc != NQOK || !isredir(r->code) || hops <= 0) break;
    /* a redirect */
    v = nqhhdr(r, "location", &vl);
    if (v != NULL && nqhhdr2(r, "location")) {
      rc = NQEDEC;
      snprintf(r->why, sizeof r->why, "HTTP %d with Location twice", r->code);
      break;
    }
    if (v == NULL || vl == 0) {
      rc = NQEDEC;
      snprintf(r->why, sizeof r->why, "HTTP %d without a Location", r->code);
      break;
    }
    if (++hop > hops) {
      rc = NQELIM;
      snprintf(r->why, sizeof r->why, "more than %d redirects", hops);
      break;
    }
    if ((rc = redir(r->url, &u, v, vl, nx, sizeof r->url)) != NQOK) {
      snprintf(r->why, sizeof r->why, rc == NQELIM
               ? "the redirect's URL is too long"
               : "the redirect's Location is not a URL");
      if (rc == NQEARG) rc = NQEDEC;
      break;
    }
    if ((rc = parse(nx, &t, r->why, sizeof r->why)) != NQOK) {
      rc = NQESTATE;
      break;
    }
    if (u.tls && !t.tls) {
      rc = NQESTATE;
      snprintf(r->why, sizeof r->why, "a redirect from https:// to "
               "http:// refused: %.150s", nx);
      break;
    }
    if (!same(&first, &t)) {
      if ((o->fl & NQHANY) == 0) {
        rc = NQESTATE;
        snprintf(r->why, sizeof r->why, "a redirect to another server "
                 "refused: %.150s", nx);
        break;
      }
      hdr = NULL; /* the caller's lines stay with the first host */
      ua = 0;
    }
    if (!t.tls && (o->fl & NQHPLAIN) == 0) {
      rc = NQESTATE;
      snprintf(r->why, sizeof r->why, "a redirect to http:// refused");
      break;
    }
    if (r->code == 303 ||
        ((r->code == 301 || r->code == 302) && strcmp(meth, "POST") == 0)) {
      if (strcmp(meth, "HEAD") != 0) meth = "GET";
      bd = NULL;
      bn = 0;
    }
    memcpy(r->url, nx, strlen(nx) + 1);
    u = t;
    drop(r);
  }
  nqfree(nx, sizeof r->url);
  nqwipe(px, sizeof *px);
  nqfree(px, sizeof *px);
  if (rc != NQOK) {
    /* why stays; what was received of a failed reply is not kept */
    char why[sizeof r->why];
    int code = r->code;
    memcpy(why, r->why, sizeof why);
    drop(r);
    r->code = code;
    memcpy(r->why, why, sizeof why);
  }
  return rc;
}

int nqhreq(const char *url, const nqhopt *o, nqhres *r) {
#ifdef NQTLSON
  return nqhrun(url, o, r, &nqhsock);
#else
  (void)url;
  (void)o;
  if (r == NULL) return NQEARG;
  memset(r, 0, sizeof *r);
  snprintf(r->why, sizeof r->why, "noqtis was built without NQTLS");
  return NQENOSUP;
#endif
}

const char *nqhhdr(const nqhres *r, const char *name, size_t *len) {
  size_t at, nl = 0, vl = 0, l;
  const char *nm, *v;
  char low[64];
  if (len != NULL) *len = 0;
  if (r == NULL || r->h == NULL || name == NULL || len == NULL) return NULL;
  l = strlen(name);
  if (l == 0 || l >= sizeof low) return NULL;
  for (at = 0; at < l; at++) low[at] = (char)lc((unsigned char)name[at]);
  low[l] = '\0';
  at = strcspn(r->h, "\n") + 1;
  while (line(r->h, r->hn, &at, &nm, &nl, &v, &vl) == 1) {
    if (eqi(nm, nl, low)) {
      *len = vl;
      return v;
    }
  }
  return NULL;
}

void nqhfree(nqhres *r) {
  if (r == NULL) return;
  drop(r);
  memset(r, 0, sizeof *r);
}
