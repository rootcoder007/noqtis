/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The TLS 1.2 client (src/tls/t12.c).
 *
 * The PRF (RFC 5246 section 5) on the two published test vectors for
 * P_SHA256 and P_SHA384 (posted to the IETF TLS list with the RFC; the
 * same bytes come out of OpenSSL's TLS1-PRF KDF).
 *
 * Then sessions recorded against OpenSSL's s_server with tests/tls/
 * tlcli.c -w (vectors/tls/t12/<name>.txt: the ClientHello, the time, a fixed
 * X25519 key and every byte the server sent), replayed: the client given
 * the same ClientHello and key must finish the handshake and read the
 * same reply; the options NQTLV13 and NQTLEMS must refuse as they say;
 * a changed bit in any of the first bytes the server sent, and the
 * stream cut anywhere in the handshake, must fail; the downgrade
 * sentinel, a ServerHello that resumes the client's session id and a
 * renegotiation_info that is not empty are each refused; and after the
 * handshake a HelloRequest (a renegotiation) ends the connection with
 * an alert. The one byte not flipped is the minor version of the first
 * record's header: RFC 8446 5.1 has a client ignore it. */
#include "cls/cls.h"
#include "tls/tls.h"
#include "nqt.h"
#include "tvec.h"

static int hexv(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

/* the hex after the line "tag" up to the line ".", into a fresh buffer */
static uint8_t *field(const char *f, size_t fn, const char *tag, size_t *n) {
  size_t tl = strlen(tag), i, k = 0;
  uint8_t *b;
  *n = 0;
  for (i = 0; i + tl + 1 <= fn; i++) {
    if ((i == 0 || f[i - 1] == '\n') && memcmp(f + i, tag, tl) == 0 &&
        f[i + tl] == '\n') {
      break;
    }
  }
  if (i + tl + 1 > fn) return NULL;
  i += tl + 1;
  b = (uint8_t *)malloc(fn);
  if (b == NULL) return NULL;
  while (i + 1 < fn && f[i] != '.') {
    if (f[i] == '\n') {
      i++;
      continue;
    }
    if (hexv(f[i]) < 0 || hexv(f[i + 1]) < 0) break;
    b[k++] = (uint8_t)(hexv(f[i]) * 16 + hexv(f[i + 1]));
    i += 2;
  }
  *n = k;
  return b;
}

static const char *line(const char *f, const char *tag) {
  const char *p = strstr(f, tag);
  return p == NULL ? "" : p + strlen(tag);
}

static const uint8_t fixk[32] = {
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
    0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
    0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};

/* the server's side: its recorded bytes, from at; step bytes a read */
typedef struct {
  const uint8_t *b;
  size_t n, at, step;
} feed;

static int frd(void *u, uint8_t *b, size_t cap, size_t *got) {
  feed *f = (feed *)u;
  size_t m = f->n - f->at;
  if (m > cap) m = cap;
  if (f->step != 0 && m > f->step) m = f->step;
  if (m > 0) memcpy(b, f->b + f->at, m);
  f->at += m;
  *got = m;
  return NQOK;
}

static int fwr(void *u, const uint8_t *b, size_t n) {
  (void)u;
  (void)b;
  (void)n;
  return NQOK;
}

typedef struct {
  char host[64];
  int64_t now;
  uint8_t *ch, *srv;
  size_t chn, srvn;
  uint8_t *ca;
  size_t can;
} sess;

/* runs a session over srv (n bytes) with options fl: the handshake's
 * result; the reply read into out (*on bytes) when out is not NULL;
 * *t left for the caller when keep is not NULL */
static int play(const sess *s, const uint8_t *srv, size_t n, unsigned fl,
                size_t step, uint8_t *out, size_t *on, char *why,
                nqtls **keep, feed *fd) {
  nqtls *t = NULL;
  nqtlio io;
  nqtlhk hk;
  feed f0, *f = fd != NULL ? fd : &f0;
  int rc;
  f->b = srv;
  f->n = n;
  f->at = 0;
  f->step = step;
  io.wr = fwr;
  io.rd = frd;
  io.user = f;
  if (on != NULL) *on = 0;
  if (nqtlmk(&t, s->host, s->ca, s->can, &io) != NQOK) return -100;
  memset(&hk, 0, sizeof hk);
  hk.ch1 = s->ch;
  hk.ch1n = s->chn;
  hk.xsk = fixk;
  hk.now = s->now;
  nqtlhook(t, &hk);
  if (fl != 0) (void)nqtlo(t, fl);
  rc = nqtlhand(t);
  if (rc == NQOK) {
    static const uint8_t req[] = "GET / HTTP/1.0\r\n\r\n";
    rc = nqtlw(t, req, sizeof req - 1);
  }
  while (rc == NQOK && out != NULL) {
    size_t got = 0;
    rc = nqtlr(t, out + *on, 65536 - *on, &got);
    if (rc != NQOK || got == 0) break;
    *on += got;
  }
  if (why != NULL) snprintf(why, 200, "%s", t->why);
  if (keep != NULL && rc == NQOK) {
    *keep = t;
  } else {
    nqtlfree(t);
  }
  return rc;
}

/* the offset of the ServerHello's body in the server's bytes */
static size_t shat(const sess *s) {
  (void)s;
  return 5 + 4; /* its record header, then its handshake header */
}

static void one(const char *path, int ems) {
  char *f = NULL;
  size_t fn = 0, on = 0, on2 = 0, i, hs;
  uint8_t *out, *out2, *m;
  char why[200];
  sess s;
  int rc;
  unsigned ver = 0;
  int used = -1;
  nqtls *t = NULL;
  feed fd;
  memset(&s, 0, sizeof s);
  if (nqreadf(path, 1u << 22, &f, &fn) != NQOK) {
    fprintf(stderr, "%s: cannot read\n", path);
    NQTCHK(0);
    return;
  }
  sscanf(line(f, "\nhost "), "%63s", s.host);
  s.now = (int64_t)strtoll(line(f, "\nnow "), NULL, 10);
  s.ch = field(f, fn, "ch", &s.chn);
  s.srv = field(f, fn, "srv", &s.srvn);
  {
    char *ca = NULL;
    size_t can = 0;
    NQTEQI(nqreadf("vectors/tls/pki/root.pem", 1u << 20, &ca, &can), NQOK);
    s.ca = (uint8_t *)ca;
    s.can = can;
  }
  out = (uint8_t *)malloc(65536);
  out2 = (uint8_t *)malloc(65536);
  m = (uint8_t *)malloc(s.srvn + 64);
  NQTCHK(s.ch != NULL && s.srv != NULL && out != NULL && out2 != NULL &&
         m != NULL && s.now > 0);
  if (s.ch == NULL || s.srv == NULL || out == NULL || out2 == NULL ||
      m == NULL) {
    goto done;
  }
  /* the session itself, whole and a byte at a time */
  rc = play(&s, s.srv, s.srvn, 0, 0, out, &on, why, &t, &fd);
  NQTEQI(rc, NQOK);
  if (rc != NQOK) fprintf(stderr, "%s: %s\n", path, why);
  NQTCHK(on > 15 && memcmp(out, "HTTP/1.0 200 ok", 15) == 0);
  if (t != NULL) {
    NQTEQI(nqtli(t, &ver, NULL, NULL, &used), NQOK);
    NQTEQI(ver, 0x0303);
    NQTEQI(used, ems);
    nqtlfree(t);
    t = NULL;
  }
  NQTEQI(play(&s, s.srv, s.srvn, 0, 1, out2, &on2, NULL, NULL, NULL), NQOK);
  NQTEQI(on2, on);
  NQTCHK(on2 == on && memcmp(out, out2, on) == 0);
  /* the options */
  NQTEQI(play(&s, s.srv, s.srvn, NQTLV13, 0, NULL, NULL, why, NULL, NULL),
         NQENOSUP);
  NQTCHK(strstr(why, "TLS 1.2 was refused") != NULL);
  rc = play(&s, s.srv, s.srvn, NQTLEMS, 0, NULL, NULL, why, NULL, NULL);
  NQTEQI(rc, ems ? NQOK : NQENOSUP);
  if (!ems) NQTCHK(strstr(why, "extended master secret") != NULL);
  /* how far the handshake reads: the first fd.at bytes of a session
   * that stops reading at once after it */
  {
    nqtls *k = NULL;
    NQTEQI(play(&s, s.srv, s.srvn, 0, 0, NULL, NULL, NULL, &k, &fd), NQOK);
    hs = fd.at;
    nqtlfree(k);
  }
  /* every bit of every 5th byte of the handshake, and then 1 in 13 of the
   * rest: each change fails, or reads another reply (application data
   * whose MAC breaks fails too, so in practice: fails) */
  {
    size_t bad = 0, tried = 0;
    for (i = 0; i < s.srvn; i += i < hs ? 5 : 13) {
      int b;
      /* the first record's minor version, which TLS 1.3 ignores and
       * this client reads before it knows the version */
      if (i == 2) i = 3;
      for (b = 0; b < 8; b += i < hs ? 1 : 3) {
        memcpy(m, s.srv, s.srvn);
        m[i] ^= (uint8_t)(1u << b);
        tried++;
        rc = play(&s, m, s.srvn, 0, 0, out2, &on2, NULL, NULL, NULL);
        if (rc == NQOK && on2 == on && memcmp(out, out2, on) == 0) {
          bad++;
          fprintf(stderr, "%s: byte %u bit %d changed, still taken\n", path,
                  (unsigned)i, b);
        }
      }
    }
    NQTEQI(bad, 0);
    NQTCHK(tried > 100);
  }
  /* cut anywhere in the handshake: never a handshake */
  for (i = 0; i < hs; i += 11) {
    NQTCHK(play(&s, s.srv, i, 0, 0, NULL, NULL, NULL, NULL, NULL) != NQOK);
  }
  /* the downgrade sentinel in the ServerHello's random */
  {
    static const uint8_t dg[8] = {'D', 'O', 'W', 'N', 'G', 'R', 'D', 1};
    size_t r = shat(&s) + 2 + 24;
    memcpy(m, s.srv, s.srvn);
    memcpy(m + r, dg, 8);
    NQTEQI(play(&s, m, s.srvn, 0, 0, NULL, NULL, why, NULL, NULL), NQEDEC);
    NQTCHK(strstr(why, "downgrade") != NULL);
    m[r + 7] = 0;
    NQTEQI(play(&s, m, s.srvn, 0, 0, NULL, NULL, why, NULL, NULL), NQEDEC);
    NQTCHK(strstr(why, "downgrade") != NULL);
  }
  /* the server echoes the client's session id: a resumption */
  {
    size_t at = shat(&s) + 2 + 32;
    memcpy(m, s.srv, s.srvn);
    NQTCHK(m[at] == 32 && s.ch[4 + 2 + 32] == 32);
    if (m[at] == 32) {
      memcpy(m + at + 1, s.ch + 4 + 2 + 32 + 1, 32);
      NQTEQI(play(&s, m, s.srvn, 0, 0, NULL, NULL, why, NULL, NULL), NQEDEC);
      NQTCHK(strstr(why, "resumes") != NULL);
    }
  }
  /* renegotiation_info not empty */
  {
    size_t at = shat(&s) + 2 + 32, e, end;
    int found = 0;
    memcpy(m, s.srv, s.srvn);
    at += 1 + (size_t)m[at] + 2 + 1; /* session id, suite, compression */
    end = at + 2 + ((size_t)m[at] << 8 | m[at + 1]);
    for (e = at + 2; e + 4 <= end;) {
      size_t ty = (size_t)m[e] << 8 | m[e + 1], l = (size_t)m[e + 2] << 8 |
                                                    m[e + 3];
      if (ty == 0xff01 && l == 1) {
        m[e + 4] = 1;
        found = 1;
      }
      e += 4 + l;
    }
    NQTCHK(found);
    NQTEQI(play(&s, m, s.srvn, 0, 0, NULL, NULL, why, NULL, NULL), NQEVRFY);
    NQTCHK(strstr(why, "renegotiation_info") != NULL);
  }
  /* a HelloRequest after the handshake, under the server's key */
  {
    nqtls *k = NULL;
    uint8_t rec[5 + 8 + 4 + 16], a[13], nc[12];
    size_t got = 0;
    int j;
    rc = play(&s, s.srv, s.srvn, 0, 0, NULL, NULL, NULL, &k, &fd);
    NQTEQI(rc, NQOK);
    if (rc == NQOK && (k->suite == NQTL2RA128 || k->suite == NQTL2EA128 ||
                       k->suite == NQTL2RA256 || k->suite == NQTL2EA256)) {
      static const uint8_t hr[4] = {0, 0, 0, 0};
      for (j = 0; j < 8; j++) a[j] = (uint8_t)(k->rk.seq >> (56 - 8 * j));
      a[8] = 22;
      a[9] = 3;
      a[10] = 3;
      a[11] = 0;
      a[12] = 4;
      memcpy(nc, k->rk.iv, 4);
      memcpy(nc + 4, a, 8);
      rec[0] = 22;
      rec[1] = 3;
      rec[2] = 3;
      rec[3] = 0;
      rec[4] = 8 + 4 + 16;
      memcpy(rec + 5, a, 8);
      NQTEQI(nqgcme(&k->rk.g, nc, 12, a, 13, hr, 4, rec + 13, rec + 17),
             NQOK);
      fd.b = rec;
      fd.n = sizeof rec;
      fd.at = 0;
      rc = nqtlr(k, out2, 100, &got);
      NQTEQI(rc, NQEDEC);
      NQTCHK(strstr(k->why, "renegotiation") != NULL);
      NQTEQI(k->sent, 1); /* the alert went out */
    } else {
      NQTCHK(rc != NQOK || k->suite == NQTL2RC20 || k->suite == NQTL2EC20);
    }
    nqtlfree(k);
  }
done:
  free(s.ch);
  free(s.srv);
  free(out);
  free(out2);
  free(m);
  if (s.ca != NULL) nqfree(s.ca, s.can + 1);
  nqfree(f, fn + 1);
}

static void tprf(void) {
  /* P_SHA256: secret, seed and label of the published vector */
  static const uint8_t s1[16] = {0x9b, 0xbe, 0x43, 0x6b, 0xa9, 0x40, 0xf0,
                                 0x17, 0xb1, 0x76, 0x52, 0x84, 0x9a, 0x71,
                                 0xdb, 0x35};
  static const uint8_t d1[16] = {0xa0, 0xba, 0x9f, 0x93, 0x6c, 0xda, 0x31,
                                 0x18, 0x27, 0xa6, 0xf7, 0x96, 0xff, 0xd5,
                                 0x19, 0x8c};
  static const char o1[] =
      "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a"
      "6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab"
      "4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701"
      "87347b66";
  static const uint8_t s2[16] = {0xb8, 0x0b, 0x73, 0x3d, 0x6c, 0xee, 0xfc,
                                 0xdc, 0x71, 0x56, 0x6e, 0xa4, 0x8e, 0x55,
                                 0x67, 0xdf};
  static const uint8_t d2[16] = {0xcd, 0x66, 0x5c, 0xf6, 0xa8, 0x44, 0x7d,
                                 0xd6, 0xff, 0x8b, 0x27, 0x55, 0x5e, 0xdb,
                                 0x74, 0x65};
  static const char o2[] =
      "7b0c18e9ced410ed1804f2cfa34a336a1c14dffb4900bb5fd7942107e81c83cd"
      "e9ca0faa60be9fe34f82b1233c9146a0e534cb400fed2700884f9dc236f80edd"
      "8bfa961144c9e8d792eca722a7b32fc3d416d473ebc2c5fd4abfdad05d918425"
      "9b5bf8cd4d90fa0d31e2dec479e4f1a26066f2eea9a69236a3e52655c9e9aee6"
      "91c8f3a26854308d5eaa3be85e0990703d73e56f";
  uint8_t out[148], want[148];
  size_t i;
  for (i = 0; i < 100; i++) {
    want[i] = (uint8_t)(hexv(o1[2 * i]) * 16 + hexv(o1[2 * i + 1]));
  }
  NQTEQI(nqtlprf(NQS256, s1, 16, "test label", d1, 16, out, 100), NQOK);
  NQTEQM(out, want, 100);
  /* a shorter output is the start of a longer one */
  NQTEQI(nqtlprf(NQS256, s1, 16, "test label", d1, 16, out, 33), NQOK);
  NQTEQM(out, want, 33);
  for (i = 0; i < 148; i++) {
    want[i] = (uint8_t)(hexv(o2[2 * i]) * 16 + hexv(o2[2 * i + 1]));
  }
  NQTEQI(nqtlprf(NQS384, s2, 16, "test label", d2, 16, out, 148), NQOK);
  NQTEQM(out, want, 148);
  NQTEQI(nqtl2h(NQTL2RA128), NQS256);
  NQTEQI(nqtl2h(NQTL2EA256), NQS384);
  NQTEQI(nqtl2h(NQTL2RC20), NQS256);
  NQTEQI(nqtl2h(0x009c), 0); /* TLS_RSA_WITH_AES_128_GCM_SHA256 */
  NQTEQI(nqtl2h(0xc027), 0); /* an ECDHE suite with CBC */
}

/* what the client offers: TLS 1.2 unless NQTLV13 */
static void toffer(void) {
  nqtls *t = NULL;
  nqtlio io;
  feed f;
  size_t i;
  int v12 = 0, ems = 0, reneg = 0, epf = 0, cbc = 0;
  memset(&f, 0, sizeof f);
  io.wr = fwr;
  io.rd = frd;
  io.user = &f;
  NQTEQI(nqtlmk(&t, "localhost", NULL, 0, &io), NQOK);
  (void)nqtlhand(t); /* no server: ends after the ClientHello */
  for (i = 0; i < t->off.nsuite; i++) {
    if (t->off.suites[i] == NQTL2RA128) v12 = 1;
    if (t->off.suites[i] == 0xc027 || t->off.suites[i] == 0x009c) cbc = 1;
  }
  for (i = 0; i < t->off.next; i++) {
    if (t->off.ext[i] == 23) ems = 1;
    if (t->off.ext[i] == 0xff01) reneg = 1;
    if (t->off.ext[i] == 11) epf = 1;
    NQTCHK(t->off.ext[i] != 35); /* never session_ticket */
  }
  NQTCHK(v12 && ems && reneg && epf && !cbc);
  nqtlfree(t);
  NQTEQI(nqtlmk(&t, "localhost", NULL, 0, &io), NQOK);
  NQTEQI(nqtlo(t, NQTLV13), NQOK);
  NQTEQI(nqtlo(t, 64), NQEARG);
  (void)nqtlhand(t);
  for (i = 0; i < t->off.nsuite; i++) NQTCHK(nqtl2h(t->off.suites[i]) == 0);
  NQTEQI(nqtlo(t, 0), NQESTATE);
  nqtlfree(t);
}

int main(void) {
  tprf();
  toffer();
  one("vectors/tls/t12/rsa-ems.txt", 1);
  one("vectors/tls/t12/rsa-noems.txt", 0);
  one("vectors/tls/t12/ec-cc20.txt", 1);
  return nqtdone("ttls12");
}
