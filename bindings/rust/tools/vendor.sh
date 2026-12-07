#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Copies the noqtis C library (../../src/*/ and ../../include/noqtis.h),
# its data layer (../../nqd/ and ../../include/nqd.h)
# and the licence files into this crate, so that `cargo package` ships a
# crate that builds on its own. build.rs prefers ../../src when it is
# there; vendor/ is ignored by git. Rerun after any change to the library.
set -eu
# globs sort by the locale; C gives the same order everywhere (CI runs C)
LC_ALL=C
export LC_ALL

here=$(cd "$(dirname "$0")/.." && pwd)
top=$(cd "$here/../.." && pwd)
test -f "$top/include/noqtis.h" || {
  echo "vendor.sh: $top/include/noqtis.h not found" >&2
  exit 2
}
rm -rf "$here/vendor"
mkdir -p "$here/vendor/src" "$here/vendor/include"
n=0
for d in "$top"/src/*/; do
  m=$(basename "$d")
  mkdir "$here/vendor/src/$m"
  for f in "$d"*.c "$d"*.h; do
    test -f "$f" || continue
    cp "$f" "$here/vendor/src/$m/"
    n=$((n + 1))
  done
done
# the data layer, a library of its own beside the core
mkdir "$here/vendor/nqd"
for f in "$top"/nqd/*.c "$top"/nqd/*.h; do
  cp "$f" "$here/vendor/nqd/"
  n=$((n + 1))
done
cp "$top/include/noqtis.h" "$top/include/nqd.h" "$here/vendor/include/"
cp "$top/LICENSE" "$here/"
echo "vendor.sh: copied $n files, include/noqtis.h and nqd.h"
