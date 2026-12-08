#!/bin/bash -eu
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# OSS-Fuzz build script for noqtis: builds every target with the
# repository's own fuzz/build.sh (which honours CC, CFLAGS and
# LIB_FUZZING_ENGINE), then puts in $OUT each target, its seed corpus
# (<target>_seed_corpus.zip), its dictionary (<target>.dict) and the
# fixture folder fix/ the targets read beside themselves.
cd "$SRC/noqtis"
NQJ=$(nproc) fuzz/build.sh "$WORK/nq"
mkdir -p "$OUT/fix"
cp -R "$WORK/nq/fix/." "$OUT/fix/"
for f in fuzz/f*.c; do
  t=$(basename "$f" .c)
  cp "$WORK/nq/$t" "$OUT/"
  # A target may be added before its seed corpus is: a missing corpus is not
  # a build failure, it only means the fuzzer starts from nothing. Without
  # this guard one new target without a corpus fails the whole build, which
  # is what happened when ffr was added (2026-12-02).
  if [ -d "fuzz/corpus/$t" ]; then
    (cd "fuzz/corpus/$t" && zip -q -r "$OUT/${t}_seed_corpus.zip" .)
  else
    echo "no seed corpus for $t (fuzz/corpus/$t)" >&2
  fi
  case $t in
    fder | fx509 | focsp | ftsp | fcls | fers) cp fuzz/der.dict "$OUT/$t.dict" ;;
    fjson | fcap | fproof | fcard) cp fuzz/json.dict "$OUT/$t.dict" ;;
    fkey) cp fuzz/key.dict "$OUT/$t.dict" ;;
  esac
done
