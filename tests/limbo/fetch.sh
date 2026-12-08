#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# Fetch limbo.json at the commit tests/limbo/limbo.pin pins, and check
# its SHA-256. Nothing the library builds or runs needs this script or a
# network: it is for the limbo job and for a developer who wants the
# corpus. The suite is not committed; the pin is.
#
#   tests/limbo/fetch.sh            fetch into $NQVECTORS/limbo/limbo.json
#   tests/limbo/fetch.sh --check    only the digest of the copy there
#
# The store is $NQVECTORS, else /run/media/rootcoder/WD_BLACK/noqtis-vectors
# where that disk is mounted, else ./noqtis-vectors in the tree.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
pin=$root/tests/limbo/limbo.pin
if [ -n "${NQVECTORS:-}" ]; then
  store=$NQVECTORS
elif [ -d /run/media/rootcoder/WD_BLACK ]; then
  store=/run/media/rootcoder/WD_BLACK/noqtis-vectors
else
  store=$root/noqtis-vectors
fi
dst=$store/limbo/limbo.json

die() {
  echo "limbo/fetch.sh: $*" >&2
  exit 1
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

line=$(grep -v '^[[:space:]]*#' "$pin" | grep -v '^[[:space:]]*$' | head -n 1)
[ -n "$line" ] || die "the pin names no file"
sha=${line%% *}
url=${line#* }
[ -n "$sha" ] && [ -n "$url" ] || die "the pin is not \"<sha256> <url>\""

if [ -f "$dst" ] && [ "$(sha256 "$dst")" = "$sha" ]; then
  [ "${1:-}" = "--check" ] || echo "limbo/fetch.sh: $dst"
  exit 0
fi
[ "${1:-}" = "--check" ] && die "$dst is missing or not the pinned file"

mkdir -p "$(dirname "$dst")"
tmp=$dst.part.$$
rm -f "$tmp"
i=0
while :; do
  i=$((i + 1))
  if curl -fsSL --retry 2 --retry-delay 2 -m 600 -o "$tmp" "$url"; then
    break
  fi
  if [ "$i" -ge 3 ]; then
    rm -f "$tmp"
    die "$url: cannot be fetched"
  fi
  sleep 5
done
got=$(sha256 "$tmp")
if [ "$got" != "$sha" ]; then
  rm -f "$tmp"
  die "$url: $got, not the $sha the pin names"
fi
mv "$tmp" "$dst"
echo "limbo/fetch.sh: $dst"
