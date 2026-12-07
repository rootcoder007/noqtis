/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */
/* noqtis luks: unlocking a LUKS2 volume through a token of type noqtis
 * (noqtis-luks(1)). Built only where libcryptsetup's header was found
 * (NQLUKS); elsewhere the command says so. */
#include "cli.h"

int ncluks(int argc, char **argv) {
  (void)argc;
  (void)argv;
  ncmsg("luks", "this build of noqtis has no LUKS2 support (it was built "
        "without libcryptsetup)");
  return NCUSE;
}
