#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Writes the post-quantum release keys of packaging/release-keys.asc into
# install.sh and install.ps1, between their BEGIN and END RELEASE KEYS
# lines; with --check, only says whether they already match (CI). noqtis
# update reads the file itself, at build time (cli/CMakeLists.txt).
#   dev/relkeys.sh [--check]
set -eu
cd "$(dirname "$0")/.."
k=packaging/release-keys.asc
t=$(mktemp)
trap 'rm -f "$t" "$t.sh" "$t.ps1"' EXIT
if [ -s "$k" ]; then
  # armor has no quote, so it can sit in single quotes as it is
  if grep -q "'" "$k"; then echo "relkeys: $k holds a quote" >&2; exit 2; fi
  { printf "nqrelkeys='"; cat "$k"; printf "'\n"; } > "$t.sh"
  { printf "  \$relkeys = '"; cat "$k"; printf "'\n"; } > "$t.ps1"
else
  printf "nqrelkeys=''\n" > "$t.sh"
  printf "  \$relkeys = ''\n" > "$t.ps1"
fi
bad=0
for f in install.sh install.ps1; do
  case $f in *.sh) b=$t.sh ;; *) b=$t.ps1 ;; esac
  awk -v b="$b" '
    /# END RELEASE KEYS/ { skip = 0 }
    !skip { print }
    /# BEGIN RELEASE KEYS/ { while ((getline l < b) > 0) print l; skip = 1 }
  ' "$f" > "$t"
  if ! cmp -s "$t" "$f"; then
    if [ "${1:-}" = --check ]; then
      echo "relkeys: $f does not carry the keys of $k (run dev/relkeys.sh)" >&2
      bad=1
    else
      cat "$t" > "$f"
      echo "relkeys: $f written"
    fi
  fi
done
exit $bad
