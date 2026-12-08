/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* The CI harness: nqtest.sys's DriverEntry as a user-mode program, over
 * the same glue (nqwin.c built with NQWUSER: the process heap for pool)
 * and the same known answers (nqkat.c), linked with the NQKERN library
 * built for user mode. A hosted runner cannot load a driver. */
#include <stdio.h>

#include "noqtis.h"
#include "nqwin.h"

static void say(const char *name, int rc) {
  printf("%s: %s\n", name, rc == NQOK ? "ok" : nqerr(rc));
}

int main(void) {
  int rc = nqwinit();
  say("self-test", rc);
  if (rc == NQOK) rc = nqwkat(say);
  printf("noqtis %s: %s\n", nqver(),
         rc == NQOK ? "all known answers match" : nqerr(rc));
  return rc != NQOK;
}
