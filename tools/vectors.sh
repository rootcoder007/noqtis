#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# Fetch, check and convert the external test vectors, on demand. Nothing
# the library builds or runs needs this script or a network: it is for
# the conformance job and for a developer who wants the corpus.
#
#   tools/vectors.sh fetch          download what the manifest names
#   tools/vectors.sh check          the digests of what is downloaded
#   tools/vectors.sh verify         fetch the pinned upstream files and
#                                   compare them with tests/vectors
#   tools/vectors.sh export <file>  convert the fetched ACVP sets to the
#                                   text format tests/conformance reads
#
# The store is $NQVECTORS, else /run/media/rootcoder/WD_BLACK/noqtis-vectors
# where that disk is mounted (the corpus is hundreds of megabytes; /tmp
# is not the place for it), else ./noqtis-vectors in the tree. The corpus
# itself is not committed; tools/vectors.manifest is.
#
# export takes the sets to convert and passes what follows them to
# tools/acvp2txt.py, so
#
#   tools/vectors.sh export /tmp/all.txt
#   tools/vectors.sh export /tmp/one.txt --limit 1 ML-KEM-keyGen-FIPS203
#
# are the whole corpus and a slice of one set.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
man=$root/tools/vectors.manifest
sums=$root/tests/vectors/SHA256SUMS
if [ -n "${NQVECTORS:-}" ]; then
  store=$NQVECTORS
elif [ -d /run/media/rootcoder/WD_BLACK ]; then
  store=/run/media/rootcoder/WD_BLACK/noqtis-vectors
else
  store=$root/noqtis-vectors
fi

die() {
  echo "vectors.sh: $*" >&2
  exit 1
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Every file the manifest names, as "<destination> <sha256> <url>": the
# tree's files under <store>/tree, upstream's present revision under
# <store>/current. A tree line names a commit and the path prefixes it
# published; a file is taken from the last line whose prefix matches.
plan() {
  awk -v sums="$sums" -v store="$store" '
    FNR == NR {
      if ($0 ~ /^[ \t]*#/ || NF == 0) next
      kind = $1
      if (kind == "tree") {
        t++
        repo[t] = $2; com[t] = $3; dir[t] = $4
        np[t] = 0
        for (i = 5; i <= NF; i++) pre[t, ++np[t]] = $i
      } else if (kind == "current") {
        c++
        csha[c] = $2; cpath[c] = $3; curl[c] = $4
      }
      next
    }
    {
      path = $2; sha = $1
      for (i = 1; i <= t; i++) {
        hit = 0
        for (j = 1; j <= np[i]; j++) {
          if (index(path, pre[i, j]) == 1) hit = 1
        }
        if (!hit) continue
        rest = substr(path, index(path, "/") + 1)
        base = "https://raw.githubusercontent.com"
        printf "%s/tree/%s\t%s\t%s/%s/%s/%s/%s\n", \
               store, path, sha, base, repo[i], com[i], dir[i], rest
      }
    }
    END {
      for (i = 1; i <= c; i++)
        printf "%s/current/%s\t%s\t%s\n", store, cpath[i], csha[i], curl[i]
    }
  ' "$man" "$sums"
}

# One line of the plan: get it unless the copy there already has its
# digest, and fail when what arrived does not.
get() {
  d=$1; sha=$2; url=$3
  if [ -f "$d" ] && [ "$(sha256 "$d")" = "$sha" ]; then
    return 0
  fi
  mkdir -p "$(dirname "$d")"
  tmp=$d.part.$$
  rm -f "$tmp"
  i=0
  while :; do
    i=$((i + 1))
    if curl -fsSL --retry 2 --retry-delay 2 -m 300 -o "$tmp" "$url"; then
      break
    fi
    if [ "$i" -ge 3 ]; then
      rm -f "$tmp"
      echo "vectors.sh: $url: cannot be fetched" >&2
      return 1
    fi
    sleep 5
  done
  got=$(sha256 "$tmp")
  if [ "$got" != "$sha" ]; then
    rm -f "$tmp"
    echo "vectors.sh: $url: $got, not the $sha the manifest pins" >&2
    return 1
  fi
  mv "$tmp" "$d"
}

# The plan lines whose destination is under $1 into $2.
wanted() {
  plan | grep "/$1/" >"$2" || true
  [ -s "$2" ] || die "the manifest names no $1 file"
}

# Eight at a time: the raw file host answers a hundred small files in
# seconds, and one after another would take minutes.
fetchall() {
  n=$(wc -l <"$1" | tr -d ' ')
  xargs -P 8 -n 3 sh -c '"$0" get "$1" "$2" "$3"' "$0" <"$1" || return 1
  echo "vectors.sh: $n files"
}

check() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/nqvec.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  plan >"$tmp/plan"
  bad=0
  n=0
  while read -r d sha url; do
    n=$((n + 1))
    if [ ! -f "$d" ]; then
      echo "missing $d" >&2
      bad=$((bad + 1))
    elif [ "$(sha256 "$d")" != "$sha" ]; then
      echo "differs $d" >&2
      bad=$((bad + 1))
    fi
  done <"$tmp/plan"
  echo "vectors.sh: $n files, $bad not as pinned"
  [ "$bad" = 0 ]
}

fetch() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/nqvec.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  plan >"$tmp/plan"
  mkdir -p "$store"
  fetchall "$tmp/plan" || die "a file could not be fetched"
  echo "vectors.sh: in $store"
}

# The files of the tree this run would use, against the copies in
# tests/vectors: the same bytes, or one of them was edited.
verify() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/nqvec.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  wanted tree "$tmp/plan"
  fetchall "$tmp/plan" || die "a pinned file could not be fetched"
  bad=0
  n=0
  while read -r d sha url; do
    n=$((n + 1))
    t=$root/tests/vectors/${d#"$store/tree/"}
    if [ ! -f "$t" ]; then
      echo "only upstream: $t" >&2
      bad=$((bad + 1))
    elif ! cmp -s "$d" "$t"; then
      echo "edited in this tree: $t" >&2
      bad=$((bad + 1))
    fi
  done <"$tmp/plan"
  echo "vectors.sh: $n pinned files, $bad differ from upstream"
  [ "$bad" = 0 ]
}

export_text() {
  [ $# -ge 1 ] || die "usage: vectors.sh export <file> [--limit n] [<set> ...]"
  out=$1
  shift
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/nqvec.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  wanted current "$tmp/plan"
  while read -r d sha url; do
    [ -f "$d" ] && [ "$(sha256 "$d")" = "$sha" ] ||
      die "$d is not there as pinned: run $0 fetch"
  done <"$tmp/plan"
  command -v python3 >/dev/null 2>&1 ||
    die "python3 is needed to convert ACVP JSON"
  python3 "$root/tools/acvp2txt.py" "$store/current/acvp" -o "$out" "$@"
  echo "vectors.sh: $out"
}

cmd=${1:-}
[ -n "$cmd" ] || die "usage: vectors.sh fetch|check|verify|export ..."
shift
case $cmd in
check) check ;;
fetch) fetch ;;
verify) verify ;;
export) export_text "$@" ;;
get) get "$1" "$2" "$3" ;;
*) die "no command \"$cmd\"" ;;
esac
