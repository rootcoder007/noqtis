/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* libFuzzer target over the TLS 1.2 client's handshake parsers
 * (src/tls/t12.c) and its record layer: the input is everything the
 * server says, answering a ClientHello recorded against OpenSSL
 * (tests/vectors/tls/t12/rsa-ems.txt, copied to fix/t12.txt by
 * fuzz/build.sh) with its fixed X25519 key, at that recording's time,
 * the path checked against the test PKI's root (fix/t12root.pem). The
 * seeds (fuzz/corpus/ftls12) are the recorded server flights, so the
 * fuzzer starts from handshakes that complete. The first input byte
 * picks the options: bit 0 NQTLV13, bit 1 NQTLEMS, bit 2 skips the
 * path, bit 3 the ServerKeyExchange signature. */
#include "fz.h"
#include "tls/tls.h"

static uint8_t *ch = NULL, *anc = NULL;
static size_t chn = 0, ancn = 0;
static int64_t now0 = 0;

static int hexv(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

/* the recording's ClientHello (the hex between "\nch\n" and "\n.") and
 * its time */
static void load(const uint8_t *f, size_t n) {
  const char *s = (const char *)f, *p, *q;
  size_t k = 0;
  if (f == NULL || memchr(f, 0, n) == NULL) return;
  if ((q = strstr(s, "\nnow ")) != NULL) now0 = (int64_t)strtoll(q + 5, NULL, 10);
  if ((p = strstr(s, "\nch\n")) == NULL) return;
  ch = (uint8_t *)malloc(n);
  if (ch == NULL) return;
  for (p += 4; *p != '\0' && *p != '.'; p++) {
    if (*p == '\n') continue;
    if (hexv(p[0]) < 0 || hexv(p[1]) < 0) break;
    ch[k++] = (uint8_t)(hexv(p[0]) * 16 + hexv(p[1]));
    p++;
  }
  chn = k;
}

static const uint8_t fixk[32] = {
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
    0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
    0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  fzinit(argv);
  {
    size_t n = 0;
    uint8_t *f = fzread("t12.txt", &n);
    if (f != NULL) {
      load(f, n + 1); /* nqreadf ends it with a NUL */
      nqfree(f, n + 1);
    }
  }
  anc = fzread("t12root.pem", &ancn);
  return 0;
}

typedef struct {
  const uint8_t *b;
  size_t n, p;
} feed;

static int fwr(void *u, const uint8_t *b, size_t n) {
  (void)u;
  (void)b;
  (void)n;
  return NQOK;
}

static int frd(void *u, uint8_t *b, size_t cap, size_t *got) {
  feed *f = (feed *)u;
  size_t c = f->n - f->p;
  if (c > cap) c = cap;
  memcpy(b, f->b + f->p, c);
  f->p += c;
  *got = c;
  return NQOK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  nqtls *t = NULL;
  nqtlio io;
  nqtlhk hk;
  feed f;
  uint8_t buf[512];
  size_t got = 0;
  unsigned fl;
  if (ch == NULL || anc == NULL || size < 1) return 0;
  f.b = data + 1;
  f.n = size - 1;
  f.p = 0;
  io.wr = fwr;
  io.rd = frd;
  io.user = &f;
  if (nqtlmk(&t, "localhost", anc, ancn, &io) != NQOK) return 0;
  memset(&hk, 0, sizeof hk);
  hk.ch1 = ch;
  hk.ch1n = chn;
  hk.xsk = fixk;
  hk.now = now0;
  hk.nopath = (data[0] & 4) != 0;
  hk.nocv = (data[0] & 8) != 0;
  nqtlhook(t, &hk);
  fl = (data[0] & 1 ? NQTLV13 : 0u) | (data[0] & 2 ? NQTLEMS : 0u);
  (void)nqtlo(t, fl);
  if (nqtlhand(t) == NQOK) {
    while (nqtlr(t, buf, sizeof buf, &got) == NQOK && got > 0) {
    }
  }
  nqtlfree(t);
  return 0;
}
