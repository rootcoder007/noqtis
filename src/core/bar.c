/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The progress line: nqprogline formats it (no stdio, so the freestanding
 * build has it too), and nqprogbar draws it on standard error, the
 * default of nqsetprog when that is a terminal. Every binding draws the
 * same line: the C library itself where its standard error is the
 * terminal (C, Go, Rust, Java, Node through WASI, Python and R in a
 * terminal), the binding where it is not (a notebook, RStudio). */
#if !defined(NQFREE) && !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "core/int.h"
#include "core/lock.h"
#include "noqtis.h"

#if !defined(NQFREE) && !defined(NQNOTTY)
#include <stdio.h>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <time.h>
#include <unistd.h>
#endif
#endif

/* ---- the line ---- */

typedef struct {
  char *b;
  size_t cap, n;
  int full; /* it did not fit */
} out;

static void lput(out *o, const char *s) {
  /* byte by byte against the room left, not strlen and memcpy: compilers
   * turn a length loop into a call of strlen, and the freestanding build
   * takes only memcpy, memmove, memset and strcmp from outside */
  size_t n = o->n;
  for (; *s != 0; s++) {
    if (n + 1 >= o->cap) {
      o->b[o->n] = '\0'; /* the line as it was: none of s */
      o->full = 1;
      return;
    }
    o->b[n++] = *s;
  }
  o->n = n;
  o->b[n] = '\0';
}

static void lputu(out *o, uint64_t v) {
  char d[24];
  int i = 23;
  d[i] = '\0';
  do {
    d[--i] = (char)('0' + v % 10);
    v /= 10;
  } while (v != 0);
  lput(o, d + i);
}

/* v right-aligned in w columns */
static void lputw(out *o, uint64_t v, int w) {
  uint64_t x = v;
  int n = 1;
  while (x >= 10) {
    x /= 10;
    n++;
  }
  for (; n < w; n++) lput(o, " ");
  lputu(o, v);
}

/* milliseconds as m:ss */
static void lputt(out *o, uint64_t ms) {
  uint64_t s = ms / 1000;
  lputu(o, s / 60);
  lput(o, s % 60 < 10 ? ":0" : ":");
  lputu(o, s % 60);
}

/* bytes as "512 B", "3.4 MiB" */
static void lputb(out *o, uint64_t v) {
  static const char *const u[] = {" B", " KiB", " MiB", " GiB", " TiB",
                                  " PiB"};
  uint64_t w = v, r = 0;
  int i = 0;
  while (w >= 1024 && i < 5) {
    r = w % 1024;
    w /= 1024;
    i++;
  }
  lputu(o, w);
  if (i > 0) {
    lput(o, ".");
    lputu(o, r * 10 / 1024);
  }
  lput(o, u[i]);
}

static const char *sname(int stage) {
  switch (stage) {
  case NQPHASH: return "Hashing";
  case NQPSIGN: return "Signing with SLH-DSA";
  case NQPKDF: return "Deriving the key (Argon2id)";
  case NQPDATA: return "Encrypting";
  default: return "Working";
  }
}

size_t nqprogline(char *buf, size_t cap, int stage, uint64_t done,
                  uint64_t total, uint64_t ms, int flags,
                  const char *label) {
  /* a braille spinner and the eighths of a block, in UTF-8 */
  static const char *const br[] = {
      "\xe2\xa0\x8b", "\xe2\xa0\x99", "\xe2\xa0\xb9", "\xe2\xa0\xb8",
      "\xe2\xa0\xbc", "\xe2\xa0\xb4", "\xe2\xa0\xa6", "\xe2\xa0\xa7",
      "\xe2\xa0\x87", "\xe2\xa0\x8f"};
  static const char *const ei[] = {" ", "\xe2\x96\x8f", "\xe2\x96\x8e",
                                   "\xe2\x96\x8d", "\xe2\x96\x8c",
                                   "\xe2\x96\x8b", "\xe2\x96\x8a",
                                   "\xe2\x96\x89"};
  static const char wheel[] = "|/-\\";
  int uni = (flags & NQPUTF8) != 0, k, full, part;
  uint64_t pct;
  char w[2] = {0, 0};
  out o;
  if (buf == NULL || cap == 0) return 0;
  o.b = buf;
  o.cap = cap;
  o.n = 0;
  o.full = 0;
  buf[0] = '\0';
  if (label == NULL) label = sname(stage);
  if (total != 0 && done >= total) { /* the stage ended */
    lput(&o, uni ? "\xe2\x9c\x93 " : "noqtis: ");
    lput(&o, label);
    lput(&o, ": done in ");
    lputt(&o, ms);
    return o.full ? 0 : o.n;
  }
  if (uni) {
    lput(&o, br[(ms / 100) % 10]);
    lput(&o, " ");
  } else {
    w[0] = wheel[(ms / 100) % 4];
    lput(&o, "noqtis: ");
    lput(&o, w);
    lput(&o, " ");
  }
  lput(&o, label);
  if (total != 0) {
    pct = done * 100 / total;
    full = (int)(done * 160 / total);
    part = full % 8;
    full /= 8;
    lput(&o, uni ? "  \xe2\x96\x95" : "  [");
    for (k = 0; k < 20; k++) {
      if (uni)
        lput(&o, k < full ? "\xe2\x96\x88" : k == full ? ei[part] : " ");
      else
        lput(&o, k < (int)(pct / 5) ? "#" : ".");
    }
    lput(&o, uni ? "\xe2\x96\x8f " : "] ");
    lputw(&o, pct, 3);
    lput(&o, "%");
  }
  /* what was done, in the stage's units */
  if (stage == NQPHASH || stage == NQPDATA) {
    lput(&o, "  ");
    lputb(&o, done);
    if (total != 0) {
      lput(&o, " of ");
      lputb(&o, total);
    }
  } else if (stage == NQPSIGN && total != 0) {
    lput(&o, uni ? "  tree " : "  ");
    lputu(&o, done + 1 > total ? total : done + 1);
    lput(&o, " of ");
    lputu(&o, total);
    if (!uni) lput(&o, " trees");
  }
  lput(&o, uni ? " \xc2\xb7 " : "  ");
  lputt(&o, ms);
  if (total != 0 && done > 0) {
    lput(&o, uni ? " \xc2\xb7 about " : ", about ");
    lputt(&o, ms * (total - done) / done);
    lput(&o, " left");
  }
  return o.full ? 0 : o.n;
}

/* ---- the bar on standard error ---- */

#if !defined(NQFREE) && !defined(NQNOTTY)

NQLKDEF(blk);
static uint64_t t0, last;
static int drawn, prevst;
static size_t width; /* columns of the line drawn, to clear it */

static uint64_t nowms(void) {
#ifdef _WIN32
  return (uint64_t)GetTickCount64();
#else
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return 0;
  return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
#endif
}

/* 1 when the terminal takes UTF-8 */
static int utf8(void) {
#ifdef _WIN32
  return GetConsoleOutputCP() == 65001;
#else
  char b[2];
  const char *v = nqenv("LC_ALL", b, sizeof b);
  if (v == NULL || *v == '\0') v = nqenv("LC_CTYPE", b, sizeof b);
  if (v == NULL || *v == '\0') v = nqenv("LANG", b, sizeof b);
  return v != NULL && (strstr(v, "UTF-8") != NULL ||
                       strstr(v, "utf-8") != NULL ||
                       strstr(v, "UTF8") != NULL || strstr(v, "utf8") != NULL);
#endif
}

/* the columns of s: every byte but UTF-8 continuation bytes */
static size_t cols(const char *s) {
  size_t c = 0;
  for (; *s; s++) c += ((unsigned char)*s & 0xC0) != 0x80;
  return c;
}

static void clr(void) {
  if (drawn) {
    fprintf(stderr, "\r%*s\r", (int)width, "");
    fflush(stderr);
  }
  drawn = 0;
}

void nqprogbar(int stage, uint64_t done, uint64_t total, void *user) {
  char line[400];
  uint64_t now = nowms();
  size_t n, c;
  nqlk(blk);
  if (stage != prevst || done == 0) { /* a stage begins */
    clr();
    prevst = stage;
    t0 = now;
    last = 0;
    width = 0;
  }
  if (total != 0 && done >= total) { /* it ends: said, when it was drawn */
    int was = drawn;
    clr();
    prevst = 0;
    if (was && nqprogline(line, sizeof line, stage, done, total, now - t0,
                          utf8() ? NQPUTF8 : 0, (const char *)user) != 0) {
      fprintf(stderr, "%s\n", line);
      fflush(stderr);
    }
    nqul(blk);
    return;
  }
  if (now - t0 < 300 || (last != 0 && now - last < 100)) {
    nqul(blk);
    return;
  }
  last = now;
  n = nqprogline(line, sizeof line, stage, done, total, now - t0,
                 utf8() ? NQPUTF8 : 0, (const char *)user);
  if (n != 0) {
    c = cols(line);
    if (c < width) /* a shorter line covers the longer one */
      fprintf(stderr, "\r%s%*s", line, (int)(width - c), "");
    else
      fprintf(stderr, "\r%s", line);
    if (c > width) width = c;
    fflush(stderr);
    drawn = 1;
  }
  nqul(blk);
}

int nqprogtty(void) {
  char b[4];
  const char *e = nqenv("NOQTIS_PROGRESS", b, sizeof b);
  if (e != NULL && strcmp(e, "0") == 0) return 0;
  if (e != NULL && strcmp(e, "1") == 0) return 1;
#ifdef _WIN32
  return _isatty(_fileno(stderr)) != 0;
#else
  return isatty(STDERR_FILENO) == 1;
#endif
}

#else

void nqprogbar(int stage, uint64_t done, uint64_t total, void *user) {
  (void)stage;
  (void)done;
  (void)total;
  (void)user;
}

int nqprogtty(void) {
  return 0;
}

#endif
