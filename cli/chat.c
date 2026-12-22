/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* `noqtis chat`: a reference client of the group messaging API
 * (nqgr(3)) and the store-and-forward relay it talks to
 * (docs/spec/msg.md section 5.10). The relay holds ciphertext and
 * routing ids only. Not on Windows. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__NetBSD__)
#define _NETBSD_SOURCE 1
#endif
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#include "cli.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32

int ncchat(int argc, char **argv) {
  (void)argc;
  (void)argv;
  ncmsg("chat", "not available on Windows in this version");
  return NCUSE;
}

#else

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define BODYMAX ((size_t)16 << 20)   /* one relay message */
#define RELAYMAX ((size_t)256 << 20) /* all the relay holds */
#define KPDAYS 28u
#define NKP 3

/* ---- bytes ---- */

typedef struct {
  uint8_t *p;
  size_t n, cap;
} buf;

static int bput(buf *b, const void *x, size_t n) {
  if (n > ((size_t)1 << 30) - b->n) return -1;
  if (b->n + n > b->cap) {
    size_t c = b->cap ? b->cap : 256;
    uint8_t *q;
    while (c < b->n + n) c *= 2;
    /* not realloc: the old block may hold secrets, wiped before free */
    if ((q = (uint8_t *)malloc(c)) == NULL) return -1;
    if (b->p != NULL) {
      if (b->n > 0) memcpy(q, b->p, b->n);
      nqwipe(b->p, b->cap);
      free(b->p);
    }
    b->p = q;
    b->cap = c;
  }
  if (n > 0) {
    /* the invariant bput keeps: a capacity above zero means a block, and an
     * empty buffer holds neither */
    if (b->p == NULL) return -1;
    memcpy(b->p + b->n, x, n);
  }
  b->n += n;
  return 0;
}

static void bfree(buf *b) {
  if (b->p != NULL) {
    nqwipe(b->p, b->cap);
    free(b->p);
  }
  memset(b, 0, sizeof *b);
}

static int bu8(buf *b, uint8_t v) { return bput(b, &v, 1); }

static int bu32(buf *b, uint32_t v) {
  uint8_t x[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8),
                  (uint8_t)v};
  return bput(b, x, 4);
}

static int bu64(buf *b, uint64_t v) {
  return bu32(b, (uint32_t)(v >> 32)) | bu32(b, (uint32_t)v);
}

static int bs16(buf *b, const char *s) {
  size_t n = strlen(s);
  uint8_t x[2] = {(uint8_t)(n >> 8), (uint8_t)n};
  if (n == 0 || n > 255) return -1;
  return bput(b, x, 2) | bput(b, s, n);
}

static uint32_t g32(const uint8_t *p) {
  return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 |
         p[3];
}

static uint64_t g64(const uint8_t *p) {
  return (uint64_t)g32(p) << 32 | g32(p + 4);
}

/* ---- sockets ---- */

/* the deadline for the exchange in progress (0: none): the relay's for
 * the request it reads, the client's for its whole request and answer */
static time_t dl;

static int wall(int fd, const uint8_t *p, size_t n) {
  while (n > 0) {
    ssize_t k;
    if (dl != 0 && time(NULL) > dl) return -1;
    k = write(fd, p, n);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) return -1;
    p += k;
    n -= (size_t)k;
  }
  return 0;
}

static int rall(int fd, uint8_t *p, size_t n) {
  while (n > 0) {
    ssize_t k;
    /* a peer trickling a byte at a time holds the relay at most until
     * the deadline (and one read timeout past it) */
    if (dl != 0 && time(NULL) > dl) return -1;
    k = read(fd, p, n);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) return -1;
    p += k;
    n -= (size_t)k;
  }
  return 0;
}

/* connect within the 30 s a read or write gets (SO_SNDTIMEO does not
 * bound connect everywhere) */
static int conn(int fd, const struct sockaddr *sa, socklen_t sn) {
  int fl = fcntl(fd, F_GETFL), e = 0;
  socklen_t el = (socklen_t)sizeof e;
  struct pollfd pf;
  if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) return -1;
  if (connect(fd, sa, sn) != 0) {
    if (errno != EINPROGRESS) return -1;
    pf.fd = fd;
    pf.events = POLLOUT;
    pf.revents = 0;
    if (poll(&pf, 1, 30000) != 1 ||
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el) != 0 || e != 0)
      return -1;
  }
  return fcntl(fd, F_SETFL, fl);
}

static void tmo(int fd) {
  struct timeval tv = {30, 0};
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

/* host:port into its parts (the last colon splits; [v6]:port too) */
static int hostport(const char *s, char *h, size_t hc, char *p, size_t pc) {
  const char *c = strrchr(s, ':');
  size_t hn;
  if (c == NULL || c == s || strlen(c + 1) == 0 || strlen(c + 1) >= pc)
    return -1;
  hn = (size_t)(c - s);
  if (s[0] == '[' && hn >= 2 && s[hn - 1] == ']') {
    s++;
    hn -= 2;
  }
  if (hn >= hc) return -1;
  memcpy(h, s, hn);
  h[hn] = 0;
  ncscpy(p, pc, c + 1);
  return 0;
}

/* one request to the relay; the answer's status and body */
static int ask(const char *relay, uint8_t op, const buf *body, uint8_t *st,
               buf *ans) {
  char h[256], p[16];
  struct addrinfo hi, *ai = NULL, *a;
  uint8_t hd[9];
  int fd = -1, rc = -1;
  memset(&hi, 0, sizeof hi);
  hi.ai_socktype = SOCK_STREAM;
  if (hostport(relay, h, sizeof h, p, sizeof p) != 0) {
    ncmsg("chat", "--relay wants host:port, not %s", ncesc(relay));
    return -1;
  }
  if (getaddrinfo(h, p, &hi, &ai) != 0) {
    ncmsg("chat", "cannot resolve %s", ncesc(relay));
    return -1;
  }
  for (a = ai; a != NULL && fd < 0; a = a->ai_next) {
    fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if (fd >= 0) {
      tmo(fd);
      if (conn(fd, a->ai_addr, a->ai_addrlen) != 0) {
        close(fd);
        fd = -1;
      }
    }
  }
  freeaddrinfo(ai);
  if (fd < 0) {
    ncmsg("chat", "cannot connect to the relay at %s", ncesc(relay));
    return -1;
  }
  /* the whole request and answer within two minutes: a relay that
   * trickles a byte at a time cannot hold the client longer */
  dl = time(NULL) + 120;
  memcpy(hd, "NQR1", 4);
  hd[4] = op;
  hd[5] = (uint8_t)(body->n >> 24), hd[6] = (uint8_t)(body->n >> 16);
  hd[7] = (uint8_t)(body->n >> 8), hd[8] = (uint8_t)body->n;
  if (wall(fd, hd, 9) == 0 && wall(fd, body->p, body->n) == 0 &&
      rall(fd, hd, 5) == 0) {
    size_t n = g32(hd + 1);
    *st = hd[0];
    ans->n = 0;
    if (n <= BODYMAX + 4096 && bput(ans, NULL, 0) == 0) {
      uint8_t *q = (uint8_t *)malloc(n ? n : 1);
      if (q != NULL && rall(fd, q, n) == 0 && bput(ans, q, n) == 0) rc = 0;
      free(q);
    }
  }
  dl = 0;
  if (rc != 0) ncmsg("chat", "the relay at %s did not answer", ncesc(relay));
  close(fd);
  return rc;
}

/* ---- the relay ---- */

typedef struct {
  uint8_t *b;
  size_t n;
} ent;

typedef struct {
  char kind;           /* 'k' KeyPackages, 'm' mailbox, 'g' group */
  char key[256];
  size_t head;         /* KeyPackages taken */
  ent *e;
  size_t n, cap;
  uint64_t epoch;
  int known;
} queue;

static queue *qs;
static size_t nq, qcap, held;

/* what an entry and a queue cost the relay besides their bytes: counted
 * in held, so that empty posts and new names also run into RELAYMAX */
#define ENTCOST (sizeof(ent) + 64)
#define QCOST (sizeof(queue) + 64)

static queue *qget(char kind, const char *key, int make) {
  for (size_t i = 0; i < nq; i++)
    if (qs[i].kind == kind && strcmp(qs[i].key, key) == 0) return &qs[i];
  if (!make || held + QCOST > RELAYMAX) return NULL;
  if (nq == qcap) {
    size_t c = qcap ? 2 * qcap : 16;
    queue *n = (queue *)realloc(qs, c * sizeof *n);
    if (n == NULL) return NULL;
    qs = n;
    qcap = c;
  }
  memset(&qs[nq], 0, sizeof qs[nq]);
  qs[nq].kind = kind;
  ncscpy(qs[nq].key, sizeof qs[nq].key, key);
  held += QCOST;
  return &qs[nq++];
}

static int qadd(queue *q, const uint8_t *b, size_t n, uint32_t *idx) {
  if (n > RELAYMAX - ENTCOST || held + n + ENTCOST > RELAYMAX) return -1;
  if (q->n == q->cap) {
    size_t c = q->cap ? 2 * q->cap : 16;
    ent *e = (ent *)realloc(q->e, c * sizeof *e);
    if (e == NULL) return -1;
    q->e = e;
    q->cap = c;
  }
  if ((q->e[q->n].b = (uint8_t *)malloc(n ? n : 1)) == NULL) return -1;
  memcpy(q->e[q->n].b, b, n);
  q->e[q->n].n = n;
  held += n + ENTCOST;
  *idx = (uint32_t)q->n++;
  return 0;
}

/* a name or group id from a request: s16 */
static const uint8_t *rs16(const uint8_t *p, size_t *left, char *out) {
  size_t n;
  if (*left < 2) return NULL;
  n = (size_t)p[0] << 8 | p[1];
  if (n == 0 || n > 255 || *left < 2 + n || memchr(p + 2, 0, n) != NULL)
    return NULL;
  memcpy(out, p + 2, n);
  out[n] = 0;
  *left -= 2 + n;
  return p + 2 + n;
}

/* entries of q from index from: count, then index, length, bytes */
static int qlist(const queue *q, uint32_t from, buf *a) {
  uint32_t k = 0;
  size_t at, i;
  if (bu32(a, 0) != 0) return -1;
  at = a->n - 4;
  for (i = from; i < q->n; i++) {
    /* the answer stays within what a client reads (BODYMAX and a
     * little); one entry always fits, being at most BODYMAX itself */
    if (k > 0 && a->n + 8 + q->e[i].n > BODYMAX) break;
    if (bu32(a, (uint32_t)i) | bu32(a, (uint32_t)q->e[i].n) |
        bput(a, q->e[i].b, q->e[i].n))
      return -1;
    k++;
  }
  a->p[at] = (uint8_t)(k >> 24), a->p[at + 1] = (uint8_t)(k >> 16);
  a->p[at + 2] = (uint8_t)(k >> 8), a->p[at + 3] = (uint8_t)k;
  return 0;
}

/* one request; the answer's status and body to a */
static uint8_t serve(uint8_t op, const uint8_t *b, size_t n, buf *a) {
  char key[256];
  const uint8_t *p = rs16(b, &n, key);
  queue *q;
  uint32_t idx;
  if (p == NULL) return '-';
  switch (op) {
  case 'P':
  case 'M':
    if ((q = qget(op == 'P' ? 'k' : 'm', key, 1)) == NULL ||
        qadd(q, p, n, &idx) != 0)
      return '-';
    return bu32(a, idx) == 0 ? '+' : '-';
  case 'K':
    q = qget('k', key, 0);
    if (q == NULL || q->head == q->n) return '-';
    if (bput(a, q->e[q->head].b, q->e[q->head].n) != 0) return '-';
    held -= q->e[q->head].n; /* its slot (ENTCOST) stays */
    free(q->e[q->head].b);
    q->e[q->head].b = NULL;
    q->head++;
    return '+';
  case 'm':
  case 'g':
    if (n != 4) return '-';
    q = qget((char)op, key, 0);
    if (q == NULL) return bu32(a, 0) == 0 ? '+' : '-';
    return qlist(q, g32(p), a) == 0 ? '+' : '-';
  case 'G': {
    uint64_t ep;
    if (n < 9) return '-';
    ep = g64(p);
    if ((q = qget('g', key, 1)) == NULL) return '-';
    if (q->known && ep != q->epoch) return 'S';
    if (qadd(q, p + 9, n - 9, &idx) != 0) return '-';
    q->known = 1;
    q->epoch = ep + (p[8] == 1);
    return bu32(a, idx) == 0 ? '+' : '-';
  }
  default:
    return '-';
  }
}

/* one request through the relay's handling, its status and the size of
 * its answer; and everything the relay holds freed (fuzz/fchat.c) */
int ncrone(uint8_t op, const uint8_t *b, size_t n, size_t *alen) {
  buf a = {NULL, 0, 0};
  uint8_t st = serve(op, b, n, &a);
  *alen = st == '+' ? a.n : 0;
  bfree(&a);
  return st;
}

void ncrfree(void) {
  for (size_t i = 0; i < nq; i++) {
    for (size_t k = 0; k < qs[i].n; k++) free(qs[i].e[k].b);
    free(qs[i].e);
  }
  free(qs);
  qs = NULL;
  nq = qcap = held = 0;
}

static int wrf(const char *p, const uint8_t *b, size_t n);

static int relay(const char *listen_, const char *pf) {
  char h[256], p[16];
  struct addrinfo hi, *ai = NULL;
  struct sockaddr_storage ss;
  socklen_t sl = sizeof ss;
  int fd, on = 1;
  if (hostport(listen_, h, sizeof h, p, sizeof p) != 0) {
    ncmsg("chat", "--listen wants host:port, not %s", ncesc(listen_));
    return NCUSE;
  }
  memset(&hi, 0, sizeof hi);
  hi.ai_socktype = SOCK_STREAM;
  hi.ai_flags = AI_PASSIVE;
  if (getaddrinfo(h, p, &hi, &ai) != 0) {
    ncmsg("chat", "cannot resolve %s", ncesc(listen_));
    return NCUSE;
  }
  fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
  if (fd < 0 ||
      setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) != 0 ||
      bind(fd, ai->ai_addr, ai->ai_addrlen) != 0 || listen(fd, 16) != 0 ||
      getsockname(fd, (struct sockaddr *)&ss, &sl) != 0) {
    ncmsg("chat", "cannot listen on %s: %s", ncesc(listen_),
          strerror(errno));
    freeaddrinfo(ai);
    if (fd >= 0) close(fd);
    return NCUSE;
  }
  freeaddrinfo(ai);
  {
    unsigned port = ss.ss_family == AF_INET
                        ? ntohs(((struct sockaddr_in *)&ss)->sin_port)
                        : ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
    if (pf != NULL) {
      /* owner-only and whole, like every file the client writes */
      char t[16];
      snprintf(t, sizeof t, "%u\n", port);
      if (wrf(pf, (const uint8_t *)t, strlen(t)) != 0) {
        close(fd);
        return NCUSE;
      }
    }
    printf("relay: listening on %s port %u (ciphertext only; no "
           "accounts, keep it local)\n", ncesc(h), port);
    fflush(stdout);
  }
  signal(SIGPIPE, SIG_IGN);
  for (;;) {
    int c = accept(fd, NULL, NULL);
    uint8_t hd[9], *b = NULL, st;
    size_t n;
    buf a = {NULL, 0, 0};
    if (c < 0) {
      if (errno == EINTR) continue;
      ncmsg("chat", "accept: %s", strerror(errno));
      return NCUSE;
    }
    tmo(c);
    dl = time(NULL) + 30;
    if (rall(c, hd, 9) == 0 && memcmp(hd, "NQR1", 4) == 0 &&
        (n = g32(hd + 5)) <= BODYMAX &&
        (b = (uint8_t *)malloc(n ? n : 1)) != NULL && rall(c, b, n) == 0) {
      uint8_t r[5];
      st = serve(hd[4], b, n, &a);
      if (st != '+') a.n = 0;
      r[0] = st;
      r[1] = (uint8_t)(a.n >> 24), r[2] = (uint8_t)(a.n >> 16);
      r[3] = (uint8_t)(a.n >> 8), r[4] = (uint8_t)a.n;
      if (wall(c, r, 5) == 0) (void)wall(c, a.p, a.n);
    }
    dl = 0;
    free(b);
    bfree(&a);
    close(c);
  }
}

/* ---- the client's folder ---- */

typedef struct {
  const char *dir, *relay;
  uint8_t key[32];      /* from the passphrase (Argon2id) */
  uint8_t *id;
  size_t idn;
  char name[256];
  int own;              /* id is malloc'd (open_) */
} cl;

static void hexs(const uint8_t *b, size_t n, char *o) {
  static const char hx[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    o[2 * i] = hx[b[i] >> 4];
    o[2 * i + 1] = hx[b[i] & 15];
  }
  o[2 * n] = 0;
}

/* a file name for a name or group id: the hex SHA-256 of it */
static void fname(const char *s, char *o) {
  uint8_t h[32];
  nqhash(NQS256, (const uint8_t *)s, strlen(s), h, 32);
  hexs(h, 32, o);
}

/* The folder, held open from open_ on: every file in it is reached
 * from this descriptor (openat, O_NOFOLLOW), never by a path a rename of
 * a folder above it could send elsewhere; and it must be the user's own
 * and closed to everyone else. */
static int cdfd = -1;
static const char *cdir = "";

/* a name in the folder, relative to it (cdfd) */
static void path(const cl *c, char *o, size_t cap, const char *a,
                 const char *b) {
  (void)c;
  snprintf(o, cap, "%s%s%s", a, b ? "/" : "", b ? b : "");
}

/* a folder in the folder, opened to read */
static DIR *dopen(const char *p) {
  int fd = openat(cdfd, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
  if (fd >= 0 && d == NULL) close(fd);
  return d;
}

/* a whole file; 0, or -1 when absent or unreadable */
static int rdf(const char *p, buf *b) {
  /* a plain file only, never a link or a FIFO */
  int fd = openat(cdfd, p, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  struct stat st;
  FILE *f = NULL;
  uint8_t x[4096];
  size_t k;
  if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
      fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK) == 0)
    f = fdopen(fd, "rb");
  if (f == NULL) {
    if (fd >= 0) close(fd);
    return -1;
  }
  b->n = 0;
  while ((k = fread(x, 1, sizeof x, f)) > 0)
    if (bput(b, x, k) != 0) break;
  nqwipe(x, sizeof x);
  k = (size_t)ferror(f);
  fclose(f);
  return k ? -1 : 0;
}

/* writes owner-only through a new temporary name beside it (random,
 * made with O_EXCL | O_NOFOLLOW, so never a file or link put there),
 * then renames */
static int wrf(const char *p, const uint8_t *b, size_t n) {
  char t[4200], hx[17];
  const char *sl = strrchr(p, '/');
  int pl = sl != NULL ? (int)(sl - p) + 1 : 0, fd = -1, ok, k;
  uint8_t r[8];
  for (k = 0; k < 4 && fd < 0; k++) {
    if (nqrand(r, sizeof r) != NQOK) break;
    hexs(r, sizeof r, hx);
    snprintf(t, sizeof t, "%.*s.%s.tmp", pl, p, hx);
    fd = openat(cdfd, t, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                0600);
    if (fd < 0 && errno != EEXIST) break;
  }
  if (fd < 0) {
    ncmsg("chat", "cannot write %s/%s", ncesc(cdir), ncesc(p));
    return -1;
  }
  ok = wall(fd, b, n) == 0 && fsync(fd) == 0;
  ok = close(fd) == 0 && ok;
  if (!ok || renameat(cdfd, t, cdfd, p) != 0) {
    unlinkat(cdfd, t, 0);
    ncmsg("chat", "cannot write %s/%s", ncesc(cdir), ncesc(p));
    return -1;
  }
  return 0;
}

/* a small secret under the folder key: nonce || AES-256-GCM-SIV */
static int seal(const cl *c, const char *p, const uint8_t *m, size_t n) {
  uint8_t *o = (uint8_t *)malloc(n + 28);
  int rc = -1;
  if (o != NULL && nqrand(o, 12) == NQOK &&
      nqgsivenc(c->key, 32, o, 12, (const uint8_t *)"noqtis-chat-1", 13, m,
                n, o + 12, n + 16) == NQOK)
    rc = wrf(p, o, n + 28);
  free(o);
  return rc;
}

static int unseal(const cl *c, const char *p, buf *m) {
  buf f = {NULL, 0, 0};
  int rc = -1;
  if (rdf(p, &f) == 0 && f.n >= 28 && bput(m, NULL, 0) == 0) {
    m->n = 0;
    if (bput(m, f.p, f.n - 28) == 0 &&
        nqgsivdec(c->key, 32, f.p, 12, (const uint8_t *)"noqtis-chat-1", 13,
                  f.p + 12, f.n - 12, m->p, f.n - 28) == NQOK)
      rc = 0;
  }
  bfree(&f);
  return rc;
}

/* the folder key from the passphrase and the folder's salt */
/* u: on init, the passphrase check's options (the floor passwd and
 * keygen hold a passphrase to); NULL otherwise */
static int open_(cl *c, const ncpw *pw, int make, const ncuo *u) {
  char p[4096];
  uint8_t *pass = NULL, salt[16];
  size_t pn = 0;
  buf s = {NULL, 0, 0};
  int rc = NCUSE;
  if (ncpwget("chat", pw, &pass, &pn) != NCOK) return NCUSE;
  if (pass == NULL) {
    ncmsg("chat", "give the folder's passphrase: --pass-fd or --pass-env");
    return NCUSE;
  }
  path(c, p, sizeof p, "salt", NULL);
  if (make && u != NULL &&
      ncpwchk("chat", pass, pn, "Argon2id 64 MiB x 3 passes",
              ncgpua2(NQPWM, NQPWT), 0, u) != NCOK)
    goto out;
  if (make) {
    if (mkdir(c->dir, 0700) != 0 && errno != EEXIST) {
      ncmsg("chat", "cannot make %s", ncesc(c->dir));
      goto out;
    }
  }
  /* a folder that was there may be anyone's: it is used only when it is
   * the user's own, and no one else can read or write it */
  {
    struct stat st;
    if (cdfd >= 0) close(cdfd);
    cdfd = open(c->dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    cdir = c->dir;
    if (cdfd < 0) {
      ncmsg("chat", "%s is not a folder that can be opened (or is a link)",
            ncesc(c->dir));
      goto out;
    }
    if (fstat(cdfd, &st) != 0 || st.st_uid != geteuid() ||
        (st.st_mode & 077) != 0) {
      ncmsg("chat", "%s is not yours alone (owned by another user, or "
            "open to a group or others): refused", ncesc(c->dir));
      goto out;
    }
  }
  if (make) {
    if (rdf(p, &s) == 0) {
      ncmsg("chat", "%s already holds an identity", ncesc(c->dir));
      goto out;
    }
    if (nqrand(salt, 16) != NQOK || wrf(p, salt, 16) != 0) goto out;
  } else if (rdf(p, &s) != 0 || s.n != 16) {
    ncmsg("chat", "%s is not a chat folder (noqtis chat init)",
          ncesc(c->dir));
    goto out;
  } else {
    memcpy(salt, s.p, 16);
  }
  rc = nqa2id(pass, pn, salt, 16, NULL, 0, NULL, 0, NQPWT, NQPWM, NQPWP,
              c->key, 32);
  rc = rc == NQOK ? NCOK : nclib("chat", "Argon2id", rc);
out:
  /* the passphrase, wiped on every way out */
  nqwipe(pass, NQPWLEN);
  free(pass);
  bfree(&s);
  if (rc != NCOK || make) return rc;
  {
    buf id = {NULL, 0, 0};
    path(c, p, sizeof p, "id", NULL);
    if (unseal(c, p, &id) != 0) {
      ncmsg("chat", "cannot open %s: wrong passphrase, or changed",
            ncesc(p));
      bfree(&id);
      return NCBAD;
    }
    c->id = id.p;
    c->idn = id.n;
    c->own = 1;
  }
  return NCOK;
}

/* the fingerprint pinned for name, or pins fp when none: 0 same or new,
 * -1 different, -2 a pin that is there but cannot be read (never replaced:
 * a read error must not turn into trust in whatever key is offered) */
static int pin(const cl *c, const char *name, const char *fp) {
  char p[4096], h[520];
  buf b = {NULL, 0, 0};
  int rc = 0;
  fname(name, h);
  path(c, p, sizeof p, "pins", NULL);
  (void)mkdirat(cdfd, p, 0700);
  path(c, p, sizeof p, "pins", h);
  if (rdf(p, &b) == 0) {
    rc = b.n == 30 && memcmp(b.p, fp, 30) == 0 ? 0 : -1;
  } else {
    struct stat st;
    if (fstatat(cdfd, p, &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
      ncmsg("chat", "the fingerprint pinned for %s cannot be read: not "
            "trusted until %s/pins is fixed", ncesc(name), ncesc(c->dir));
      rc = -2;
    } else {
      (void)wrf(p, (const uint8_t *)fp, 30);
    }
  }
  bfree(&b);
  return rc;
}

static int publish(cl *c, int n) {
  char p[4096], f[64];
  for (int i = 0; i < n; i++) {
    size_t kn = 0, sn = 0;
    uint8_t *kp = NULL, *sec = NULL;
    buf body = {NULL, 0, 0}, a = {NULL, 0, 0};
    uint8_t st = 0, r[8];
    int rc = nqidkp(c->id, c->idn, (uint64_t)time(NULL), KPDAYS, NULL, 0,
                    &kn, NULL, 0, &sn);
    if (rc != NQEARG && rc != NQEBUF) return nclib("chat", "KeyPackage", rc);
    kp = (uint8_t *)malloc(kn);
    sec = (uint8_t *)malloc(sn);
    if (kp == NULL || sec == NULL) {
      rc = nclib("chat", "memory", NQEMEM);
    } else if ((rc = nqidkp(c->id, c->idn, (uint64_t)time(NULL), KPDAYS, kp,
                            kn, &kn, sec, sn, &sn)) != NQOK) {
      rc = nclib("chat", "KeyPackage", rc);
    } else if (nqrand(r, sizeof r) != NQOK) {
      rc = NCUSE;
    } else {
      hexs(r, sizeof r, f);
      path(c, p, sizeof p, "kp", NULL);
      (void)mkdirat(cdfd, p, 0700);
      path(c, p, sizeof p, "kp", f);
      rc = seal(c, p, sec, sn) != 0 ? NCUSE : NCOK;
      if (rc == NCOK &&
          (bs16(&body, c->name) != 0 || bput(&body, kp, kn) != 0 ||
           ask(c->relay, 'P', &body, &st, &a) != 0 || st != '+')) {
        ncmsg("chat", "the relay did not take the KeyPackage");
        unlinkat(cdfd, p, 0);
        rc = NCUSE;
      }
    }
    if (sec != NULL) nqwipe(sec, sn);
    free(sec);
    free(kp);
    bfree(&body);
    bfree(&a);
    if (rc != NCOK) return rc;
  }
  return NCOK;
}

/* ---- groups ---- */

static int gloadp(const cl *c, const char *p, nqgr **g) {
  buf b = {NULL, 0, 0};
  int rc;
  if (rdf(p, &b) != 0) return NCUSE;
  rc = nqgrload(g, c->key, b.p, b.n);
  bfree(&b);
  return rc == NQOK ? NCOK : nclib("chat", "group state", rc);
}

static int gload(const cl *c, const char *gid, nqgr **g) {
  char p[4096], h[520];
  buf b = {NULL, 0, 0};
  int rc;
  fname(gid, h);
  path(c, p, sizeof p, "g", h);
  if (rdf(p, &b) != 0) {
    ncmsg("chat", "no group %s here", ncesc(gid));
    return NCUSE;
  }
  rc = nqgrload(g, c->key, b.p, b.n);
  bfree(&b);
  return rc == NQOK ? NCOK : nclib("chat", "group state", rc);
}

static int gsave(const cl *c, const nqgr *g) {
  nqgrinf i;
  char p[4096], h[520], id[256];
  size_t n = 0;
  uint8_t *b;
  int rc;
  nqgrinfo(g, &i);
  memcpy(id, i.gid, i.gidn);
  id[i.gidn] = 0;
  fname(id, h);
  path(c, p, sizeof p, "g", NULL);
  (void)mkdirat(cdfd, p, 0700);
  path(c, p, sizeof p, "g", h);
  if (i.gone) return unlinkat(cdfd, p, 0) == 0 ? NCOK : NCUSE;
  rc = nqgrsave(g, c->key, NULL, 0, &n);
  if (rc != NQEARG && rc != NQEBUF) return nclib("chat", "save", rc);
  if ((b = (uint8_t *)malloc(n)) == NULL) return nclib("chat", "memory", NQEMEM);
  rc = nqgrsave(g, c->key, b, n, &n);
  if (rc == NQOK) rc = wrf(p, b, n) == 0 ? NQOK : NQEIO;
  free(b);
  return rc == NQOK ? NCOK : nclib("chat", "save", rc);
}

/* the cursor of a relay queue (plain text: an index, not a secret) */
static uint32_t cur(const cl *c, const char *what, uint32_t set, int put) {
  char p[4096], h[520], t[32];
  buf b = {NULL, 0, 0};
  uint32_t v = 0;
  fname(what, h);
  path(c, p, sizeof p, "cur", NULL);
  (void)mkdirat(cdfd, p, 0700);
  path(c, p, sizeof p, "cur", h);
  if (put) {
    snprintf(t, sizeof t, "%u\n", (unsigned)set);
    (void)wrf(p, (const uint8_t *)t, strlen(t));
    return set;
  }
  if (rdf(p, &b) == 0 && bput(&b, "", 1) == 0)
    v = (uint32_t)strtoul((const char *)b.p, NULL, 10);
  bfree(&b);
  return v;
}

static void mname(const nqgr *g, uint32_t leaf, char *o, char *fp) {
  size_t n = 0;
  if (nqgrmem(g, leaf, (uint8_t *)o, 255, &n, fp) != NQOK) {
    snprintf(o, 256, "leaf %u", (unsigned)leaf);
    if (fp != NULL) fp[0] = 0;
    return;
  }
  /* a name is bytes: a zero byte in it would cut it short and make it
   * show, and pin, as another name */
  for (size_t i = 0; i < n; i++)
    if (o[i] == 0) o[i] = '?';
  o[n] = 0;
}

/* checks every member against the pins; warns */
static void pins(const cl *c, const nqgr *g, const char *gid) {
  nqgrinf i;
  nqgrinfo(g, &i);
  for (uint32_t l = 0; l < i.leaves; l++) {
    char n[256], fp[NQFPLEN];
    if (nqgrmem(g, l, NULL, 0, &(size_t){0}, NULL) == NQEARG) continue;
    mname(g, l, n, fp);
    if (fp[0] != 0 && pin(c, n, fp) == -1)
      printf("[%s] WARNING: %s's fingerprint is not the one first seen; "
             "compare it (noqtis chat fp)\n", ncesc(gid), ncesc(n));
  }
}

/* reads a group's log from its cursor; prints what it says */
static int gsync(const cl *c, const char *gid, int quiet) {
  nqgr *g = NULL;
  buf body = {NULL, 0, 0}, a = {NULL, 0, 0};
  uint8_t st = 0;
  uint32_t from = cur(c, gid, 0, 0), cnt;
  size_t at = 4;
  int rc = gload(c, gid, &g);
  if (rc != NCOK) return rc;
  if (bs16(&body, gid) != 0 || bu32(&body, from) != 0 ||
      ask(c->relay, 'g', &body, &st, &a) != 0 || st != '+' || a.n < 4) {
    nqgrfree(g);
    bfree(&body);
    bfree(&a);
    return NCUSE;
  }
  cnt = g32(a.p);
  for (uint32_t k = 0; k < cnt && at + 8 <= a.n; k++) {
    uint32_t idx = g32(a.p + at), n = g32(a.p + at + 4), s = 0;
    uint8_t *o;
    size_t on = 0;
    int kind = 0, r;
    char nm[256];
    at += 8;
    if (n > a.n - at) break;
    o = (uint8_t *)malloc((size_t)n + 1); /* room for a closing zero */
    r = o == NULL ? NQEMEM : nqgrdec(g, a.p + at, n, &kind, &s, o, n, &on);
    at += n;
    from = idx + 1;
    if (r == NQOK && kind != NQGROWN) mname(g, s, nm, NULL);
    if (r == NQOK && kind == NQGRAPP) {
      o[on] = 0;
      printf("[%s] %s: %s\n", ncesc(gid), ncesc(nm), ncesc((char *)o));
    } else if (r == NQOK && kind == NQGREPOCH) {
      nqgrinf i;
      nqgrinfo(g, &i);
      if (!quiet)
        printf("[%s] * %s moved the group to epoch %llu (%u members)\n",
               ncesc(gid), ncesc(nm), (unsigned long long)i.epoch,
               (unsigned)i.members);
      pins(c, g, gid);
    } else if (r == NQOK && kind == NQGRGONE) {
      printf("[%s] * %s removed you from the group\n", ncesc(gid), ncesc(nm));
    } else if (r != NQOK && r != NQESTATE) {
      /* NQESTATE: a message of an epoch before this member joined */
      printf("[%s] ! a message was refused: %s\n", ncesc(gid), nqerr(r));
    }
    if (o != NULL) nqwipe(o, (size_t)n + 1); /* a plaintext */
    free(o);
    if (r == NQOK && kind == NQGRGONE) break;
  }
  (void)cur(c, gid, from, 1);
  rc = gsave(c, g);
  nqgrfree(g);
  bfree(&body);
  bfree(&a);
  return rc;
}

/* posts a message of group g at its epoch; 0, 'S' stale, -1 */
static int post(const cl *c, const nqgr *g, int commit, const uint8_t *m,
                size_t n) {
  nqgrinf i;
  buf body = {NULL, 0, 0}, a = {NULL, 0, 0};
  char id[256];
  uint8_t st = 0;
  int rc = -1;
  nqgrinfo(g, &i);
  memcpy(id, i.gid, i.gidn);
  id[i.gidn] = 0;
  if (bs16(&body, id) == 0 && bu64(&body, i.epoch) == 0 &&
      bu8(&body, (uint8_t)commit) == 0 && bput(&body, m, n) == 0 &&
      ask(c->relay, 'G', &body, &st, &a) == 0)
    rc = st == '+' ? 0 : st == 'S' ? 'S' : -1;
  bfree(&body);
  bfree(&a);
  return rc;
}

/* a Commit (adds kp, removes rm), posted; Welcomes to the names */
static int commit(const cl *c, const char *gid, const uint8_t *const *kp,
                  const size_t *kpn, size_t nadd, const uint32_t *rm,
                  size_t nrm, char *const *names) {
  for (int tries = 0; tries < 3; tries++) {
    nqgr *g = NULL;
    uint8_t *cm = NULL, *wel = NULL;
    size_t cn = 0, wn = 0;
    int rc;
    if ((rc = gsync(c, gid, 0)) != NCOK) return rc;
    if ((rc = gload(c, gid, &g)) != NCOK) return rc;
    rc = nqgrcmt(g, kp, kpn, nadd, rm, nrm, (uint64_t)time(NULL));
    if (rc != NQOK) {
      nqgrfree(g);
      return nclib("chat", "commit", rc);
    }
    nqgrout(g, NQGRCOMMIT, NULL, 0, &cn);
    nqgrout(g, NQGRWELCOME, NULL, 0, &wn);
    cm = (uint8_t *)malloc(cn + 1);
    wel = (uint8_t *)malloc(wn + 1);
    if (cm == NULL || wel == NULL ||
        nqgrout(g, NQGRCOMMIT, cm, cn, &cn) != NQOK ||
        (wn > 0 && nqgrout(g, NQGRWELCOME, wel, wn, &wn) != NQOK)) {
      nqgrfree(g);
      free(cm), free(wel);
      return nclib("chat", "commit", NQEMEM);
    }
    rc = post(c, g, 1, cm, cn);
    if (rc == 'S') {
      nqgrdrop(g);
      nqgrfree(g);
      free(cm), free(wel);
      continue;
    }
    if (rc != 0) {
      nqgrfree(g);
      free(cm), free(wel);
      ncmsg("chat", "the relay refused the commit");
      return NCUSE;
    }
    nqgrmerge(g);
    rc = gsave(c, g);
    /* past our own commit in the log */
    for (size_t i = 0; i < nadd && rc == NCOK; i++) {
      buf body = {NULL, 0, 0}, a = {NULL, 0, 0};
      uint8_t st = 0;
      if (bs16(&body, names[i]) != 0 || bput(&body, wel, wn) != 0 ||
          ask(c->relay, 'M', &body, &st, &a) != 0 || st != '+') {
        ncmsg("chat", "the Welcome for %s was not delivered", ncesc(names[i]));
        rc = NCUSE;
      }
      bfree(&body);
      bfree(&a);
    }
    nqgrfree(g);
    free(cm), free(wel);
    if (rc == NCOK) rc = gsync(c, gid, 1);
    return rc;
  }
  ncmsg("chat", "the group kept moving; try again");
  return NCUSE;
}

/* Welcomes from the mailbox, each tried with every KeyPackage secret */
static int mail(cl *c) {
  buf body = {NULL, 0, 0}, a = {NULL, 0, 0};
  uint8_t st = 0;
  uint32_t from = cur(c, "\001mailbox", 0, 0), cnt;
  size_t at = 4;
  char kd[4096];
  if (bs16(&body, c->name) != 0 || bu32(&body, from) != 0 ||
      ask(c->relay, 'm', &body, &st, &a) != 0 || st != '+' || a.n < 4) {
    bfree(&body);
    bfree(&a);
    return NCUSE;
  }
  cnt = g32(a.p);
  path(c, kd, sizeof kd, "kp", NULL);
  for (uint32_t k = 0; k < cnt && at + 8 <= a.n; k++) {
    uint32_t idx = g32(a.p + at), n = g32(a.p + at + 4);
    DIR *d;
    struct dirent *e;
    int done = 0;
    at += 8;
    if (n > a.n - at) break;
    from = idx + 1;
    if ((d = dopen(kd)) == NULL) break;
    while (!done && (e = readdir(d)) != NULL) {
      char p[4400];
      buf sec = {NULL, 0, 0};
      nqgr *g = NULL;
      int r;
      if (e->d_name[0] == '.' || strstr(e->d_name, ".tmp") != NULL) continue;
      if ((size_t)snprintf(p, sizeof p, "%s/%s", kd, e->d_name) >= sizeof p)
        continue; /* a name too long for the path: not one of ours */
      if (unseal(c, p, &sec) != 0) continue;
      r = nqgrjoin(&g, c->id, c->idn, sec.p, sec.n, a.p + at, n);
      bfree(&sec);
      if (r == NQEARG) continue;
      done = 1;
      if (r != NQOK) {
        printf("* a Welcome was refused: %s\n", nqerr(r));
        continue;
      }
      unlinkat(cdfd, p, 0); /* a KeyPackage is used once */
      {
        nqgrinf i;
        char id[256];
        nqgrinfo(g, &i);
        memcpy(id, i.gid, i.gidn);
        id[i.gidn] = 0;
        printf("[%s] * you joined (%u members)\n", ncesc(id),
               (unsigned)i.members);
        pins(c, g, id);
        if (gsave(c, g) != NCOK) done = -1;
      }
      nqgrfree(g);
    }
    closedir(d);
    if (!done) printf("* a Welcome matched none of your KeyPackages\n");
    at += n;
  }
  (void)cur(c, "\001mailbox", from, 1);
  bfree(&body);
  bfree(&a);
  return NCOK;
}

static int recvall(cl *c) {
  char p[4096];
  DIR *d;
  struct dirent *e;
  int rc = mail(c);
  path(c, p, sizeof p, "g", NULL);
  if ((d = dopen(p)) == NULL) return rc;
  while (rc == NCOK && (e = readdir(d)) != NULL) {
    char f[4400], id[256];
    nqgr *g = NULL;
    nqgrinf i;
    if (e->d_name[0] == '.' || strchr(e->d_name, '.') != NULL) continue;
    if ((size_t)snprintf(f, sizeof f, "%s/%s", p, e->d_name) >= sizeof f)
      continue; /* a name too long for the path: not one of ours */
    if (gloadp(c, f, &g) != NCOK) continue;
    nqgrinfo(g, &i);
    memcpy(id, i.gid, i.gidn);
    id[i.gidn] = 0;
    nqgrfree(g);
    rc = gsync(c, id, 0);
  }
  closedir(d);
  return rc;
}

/* ---- the commands ---- */

static uint16_t suite(const char *s) {
  if (s == NULL || strcmp(s, "pq") == 0) return NQGRPQ;
  if (strcmp(s, "pq-slh") == 0) return NQGRPQS;
  if (strcmp(s, "mlkem") == 0) return NQGRMLKEM;
  if (strcmp(s, "x25519") == 0) return NQGRX25519;
  return 0;
}

static void fpgrp(const char *a, char *o) {
  /* 30 digits in six groups of five */
  size_t k = 0;
  for (int i = 0; i < 30; i++) {
    if (i && i % 5 == 0) o[k++] = ' ';
    o[k++] = a[i];
  }
  o[k] = 0;
}

static int chat_(int argc, char **argv, cl *cp) {
  const char *dir = NULL, *rel = NULL, *lis = "127.0.0.1:7473", *pf = NULL,
             *su = NULL, *pfd = NULL, *penv = NULL, *nkp = NULL;
  int help = 0, np, rc, n = NKP;
  ncuo u = {NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
            NULL, 0, 0};
  ncopt o[] = {
    {'d', "dir", 1, &dir, NULL},
    {'r', "relay", 1, &rel, NULL},
    {'\0', "listen", 1, &lis, NULL},
    {'\0', "port-file", 1, &pf, NULL},
    {'\0', "suite", 1, &su, NULL},
    {'n', "keypackages", 1, &nkp, NULL},
    {'\0', "pass-fd", 1, &pfd, NULL},
    {'\0', "pass-env", 1, &penv, NULL},
    {'\0', "weak", 0, NULL, &u.weak},
    {'\0', "gpus", 1, &u.gpus, NULL}
  };
  ncpw pw;
  const char *sub;
  if (ncargs("chat", argc, argv, o, sizeof o / sizeof o[0], &np, &help) !=
      NCOK)
    return NCUSE;
  if (help || np < 1) {
    ncuse(help ? stdout : stderr, "chat");
    return help ? NCOK : NCUSE;
  }
  sub = argv[0];
  if (strcmp(sub, "relay") == 0) return relay(lis, pf);
  if (nkp != NULL) {
    char *e = NULL;
    long v = strtol(nkp, &e, 10);
    if (*nkp == '\0' || e == NULL || *e != '\0' || v < 0 || v > 100) {
      ncmsg("chat", "-n takes a count of KeyPackages, 0 to 100");
      return NCUSE;
    }
    n = (int)v;
  }
  if ((u.weak || u.gpus != NULL) && strcmp(sub, "init") != 0) {
    ncmsg("chat", "--weak and --gpus go with init");
    return NCUSE;
  }
    pw.fd = pfd;
  pw.env = penv;
  cp->dir = dir;
  cp->relay = rel;
  if (dir == NULL) {
    ncmsg("chat", "give the client's folder with --dir");
    return NCUSE;
  }
  if (strcmp(sub, "init") == 0) {
    uint16_t cs = suite(su);
    uint8_t id[40000];
    size_t idn = 0;
    char p[4096], fp[NQFPLEN], g[40];
    if (np != 2 || rel == NULL || cs == 0) {
      ncuse(stderr, "chat");
      return NCUSE;
    }
    if (strlen(argv[1]) == 0 || strlen(argv[1]) > 255) {
      ncmsg("chat", "a name is 1 to 255 bytes");
      return NCUSE;
    }
    if ((rc = open_(cp, &pw, 1, &u)) != NCOK) return rc;
    rc = nqidkg(cs, (const uint8_t *)argv[1], strlen(argv[1]), id, sizeof id,
                &idn);
    if (rc != NQOK) {
      nqwipe(id, sizeof id);
      return nclib("chat", "identity", rc);
    }
    path(cp, p, sizeof p, "id", NULL);
    if (seal(cp, p, id, idn) != 0) {
      nqwipe(id, sizeof id);
      return NCUSE;
    }
    cp->id = id;
    cp->idn = idn;
    ncscpy(cp->name, sizeof cp->name, argv[1]);
    nqidfp(id, idn, fp);
    fpgrp(fp, g);
    rc = publish(cp, n);
    nqwipe(id, sizeof id);
    cp->id = NULL;
    if (rc == NCOK)
      printf("%s: identity made, %d KeyPackages published\n"
             "fingerprint: %s\n", ncesc(argv[1]), n, g);
    return rc;
  }
  if ((rc = open_(cp, &pw, 0, NULL)) != NCOK) return rc;
  {
    /* the identity's name: "NQID", 1, the suite, then name<V> */
    size_t nl = 0, at = 8;
    if (cp->idn > 9 && cp->id[7] < 64) {
      nl = cp->id[7];
    } else if (cp->idn > 9 && cp->id[7] >> 6 == 1) {
      nl = (size_t)(cp->id[7] & 0x3f) << 8 | cp->id[8];
      at = 9;
    }
    if (nl == 0 || nl > 255 || at + nl > cp->idn) {
      ncmsg("chat", "the identity file is damaged");
      return NCUSE;
    }
    memcpy(cp->name, cp->id + at, nl);
    cp->name[nl] = 0;
  }
  if (strcmp(sub, "fp") == 0) {
    char fp[NQFPLEN], g[40];
    nqidfp(cp->id, cp->idn, fp);
    fpgrp(fp, g);
    printf("you, %s: %s\n", ncesc(cp->name), g);
    if (np == 2) {
      nqgr *gr = NULL;
      nqgrinf i;
      if ((rc = gload(cp, argv[1], &gr)) != NCOK) return rc;
      nqgrinfo(gr, &i);
      for (uint32_t l = 0; l < i.leaves; l++) {
        char nm[256], f2[NQFPLEN], g2[40];
        if (l == i.me || nqgrmem(gr, l, NULL, 0, &(size_t){0}, NULL) == NQEARG)
          continue;
        char lo[40], hi[40];
        mname(gr, l, nm, f2);
        fpgrp(f2, g2);
        fpgrp(strcmp(fp, f2) < 0 ? fp : f2, lo);
        fpgrp(strcmp(fp, f2) < 0 ? f2 : fp, hi);
        printf("%s: %s\n  safety number with you: %s %s\n", ncesc(nm), g2,
               lo, hi);
      }
      nqgrfree(gr);
    }
    return NCOK;
  }
  if (rel == NULL) {
    ncmsg("chat", "give the relay with --relay host:port");
    return NCUSE;
  }
  if (strcmp(sub, "publish") == 0) return publish(cp, n);
  if (strcmp(sub, "recv") == 0) return recvall(cp);
  if (strcmp(sub, "create") == 0 && np == 2) {
    nqgr *g = NULL;
    uint8_t r[4];
    char gid[300], h[9];
    if (strlen(argv[1]) == 0 || strlen(argv[1]) > 200 ||
        nqrand(r, 4) != NQOK)
      return NCUSE;
    hexs(r, 4, h);
    snprintf(gid, sizeof gid, "%s-%s", argv[1], h);
    rc = nqgrnew(&g, cp->id, cp->idn, (const uint8_t *)gid, strlen(gid));
    if (rc != NQOK) return nclib("chat", "group", rc);
    rc = gsave(cp, g);
    nqgrfree(g);
    if (rc == NCOK) printf("%s\n", gid);
    return rc;
  }
  if (strcmp(sub, "send") == 0 && np >= 2) {
    buf m = {NULL, 0, 0};
    for (int i = 2; i < np; i++)
      if ((i > 2 && bu8(&m, ' ') != 0) || bput(&m, argv[i], strlen(argv[i])))
        return NCUSE;
    if (np == 2) {
      /* no words: the text from standard input, which, unlike the
       * command line, other users of the machine cannot list */
      uint8_t x[4096];
      size_t k;
      while ((k = fread(x, 1, sizeof x, stdin)) > 0)
        if (m.n + k > BODYMAX / 2 || bput(&m, x, k) != 0) {
          nqwipe(x, sizeof x);
          bfree(&m);
          ncmsg("chat", "the message is too long");
          return NCUSE;
        }
      nqwipe(x, sizeof x);
      while (m.n > 0 && m.p[m.n - 1] == '\n') m.n--;
    }
    for (int tries = 0; tries < 3; tries++) {
      nqgr *g = NULL;
      uint8_t *ct;
      size_t on = 0;
      if ((rc = gsync(cp, argv[1], 0)) != NCOK ||
          (rc = gload(cp, argv[1], &g)) != NCOK) {
        bfree(&m);
        return rc;
      }
      nqgrenc(g, m.p, m.n, NULL, 0, &on);
      ct = (uint8_t *)malloc(on);
      rc = ct == NULL ? NQEMEM : nqgrenc(g, m.p, m.n, ct, on, &on);
      if (rc != NQOK) {
        nqgrfree(g);
        free(ct);
        bfree(&m);
        return nclib("chat", "encrypt", rc);
      }
      /* saved first: a key is never used twice */
      rc = gsave(cp, g);
      if (rc == NCOK) rc = post(cp, g, 0, ct, on);
      nqgrfree(g);
      free(ct);
      if (rc == 'S') continue;
      bfree(&m);
      if (rc != 0) {
        ncmsg("chat", "the relay refused the message");
        return NCUSE;
      }
      return gsync(cp, argv[1], 1);
    }
    bfree(&m);
    ncmsg("chat", "the group kept moving; try again");
    return NCUSE;
  }
  if (strcmp(sub, "update") == 0 && np == 2)
    return commit(cp, argv[1], NULL, NULL, 0, NULL, 0, NULL);
  if (strcmp(sub, "add") == 0 && np >= 3 && np - 2 <= 64) {
    const uint8_t *kp[64];
    size_t kpn[64];
    buf a[64];
    int na = np - 2;
    memset(a, 0, sizeof a);
    rc = NCOK;
    for (int i = 0; i < na && rc == NCOK; i++) {
      buf body = {NULL, 0, 0};
      uint8_t st = 0, nm[256];
      size_t nl = 0;
      uint16_t cs = 0;
      int pr;
      char fp[NQFPLEN];
      if (bs16(&body, argv[2 + i]) != 0 ||
          ask(cp->relay, 'K', &body, &st, &a[i]) != 0 || st != '+') {
        ncmsg("chat", "the relay has no KeyPackage for %s (they run "
              "noqtis chat publish)", ncesc(argv[2 + i]));
        rc = NCUSE;
      } else if ((rc = nqidkpi(a[i].p, a[i].n, &cs, nm, sizeof nm, &nl, fp)) !=
                 NQOK) {
        rc = nclib("chat", "KeyPackage", rc);
      } else if (nl != strlen(argv[2 + i]) || memcmp(nm, argv[2 + i], nl)) {
        ncmsg("chat", "the KeyPackage filed under %s names someone else",
              ncesc(argv[2 + i]));
        rc = NCBAD;
      } else if ((pr = pin(cp, argv[2 + i], fp)) != 0) {
        if (pr == -1)
          ncmsg("chat", "%s's fingerprint is not the one first seen: not "
                "added (compare fingerprints, or remove %s/pins)",
                ncesc(argv[2 + i]), ncesc(cp->dir));
        rc = NCBAD;
      }
      kp[i] = a[i].p;
      kpn[i] = a[i].n;
      bfree(&body);
    }
    if (rc == NCOK) rc = commit(cp, argv[1], kp, kpn, (size_t)na, NULL, 0,
                                argv + 2);
    for (int i = 0; i < na; i++) bfree(&a[i]);
    return rc;
  }
  if (strcmp(sub, "remove") == 0 && np == 3) {
    nqgr *g = NULL;
    nqgrinf i;
    uint32_t l, who = UINT32_MAX;
    if ((rc = gload(cp, argv[1], &g)) != NCOK) return rc;
    nqgrinfo(g, &i);
    for (l = 0; l < i.leaves; l++) {
      char nm[256];
      if (nqgrmem(g, l, NULL, 0, &(size_t){0}, NULL) == NQEARG) continue;
      mname(g, l, nm, NULL);
      if (strcmp(nm, argv[2]) == 0) who = l;
    }
    nqgrfree(g);
    if (who == UINT32_MAX || who == i.me) {
      ncmsg("chat", "%s is not another member of %s", ncesc(argv[2]),
            ncesc(argv[1]));
      return NCUSE;
    }
    return commit(cp, argv[1], NULL, NULL, 0, &who, 1, NULL);
  }
  ncuse(stderr, "chat");
  return NCUSE;
}

/* the folder key and the identity, wiped on every way out */
int ncchat(int argc, char **argv) {
  cl c;
  int rc;
  memset(&c, 0, sizeof c);
  rc = chat_(argc, argv, &c);
  if (c.id != NULL && c.own) {
    nqwipe(c.id, c.idn);
    free(c.id);
  }
  nqwipe(&c, sizeof c);
  return rc;
}

#endif
