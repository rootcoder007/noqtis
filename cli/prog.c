/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis: the progress bar of the long calls, nqprogbar of the library
 * (src/core/bar.c), on standard error when it is a terminal and
 * NOQTIS_PROGRESS is not 0 (nqprogtty). The tool sets its own hook so
 * that every report also lets a signal held back for a temporary folder
 * end the command (ncbail), and so that a step can be named. */
#include "cli.h"

#include <stdint.h>

static int on;
static const char *what; /* the long step's name, from ncprogwhat */
static uint64_t pdone;   /* ncpdata's bytes, for its last report */

/* a const name as nqprogbar's user pointer, which it reads only */
static void *lab(const char *s) {
  union {
    const char *c;
    void *v;
  } u;
  u.c = s;
  return u.v;
}

void ncprogwhat(const char *w) {
  what = w;
}

/* every progress call, bar or not: the long steps of the library are
 * where a signal held back for a temporary folder (cli/io.c) can end the
 * command without waiting for the step to finish */
static void tick(int stage, uint64_t done, uint64_t total, void *user) {
  (void)user;
  ncbail();
  if (on)
    nqprogbar(stage, done, total, lab(what));
}

void ncprog(void) {
  nqsetprog(tick, NULL);
  on = nqprogtty();
}

void ncpread(uint64_t done, uint64_t total) {
  if (on)
    nqprogbar(NQPHASH, done, total, NULL);
}

void ncpdone(void) {
  if (on)
    nqprogbar(NQPHASH, 1, 1, NULL);
}

void ncpdata(const char *label, uint64_t done, uint64_t total) {
  pdone = done;
  if (on)
    nqprogbar(NQPDATA, done, total, lab(label));
}

void ncpdend(const char *label) {
  if (on)
    nqprogbar(NQPDATA, pdone ? pdone : 1, pdone ? pdone : 1, lab(label));
  pdone = 0;
}
