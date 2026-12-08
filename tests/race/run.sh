#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Filesystem races and hostile paths against every command that reads
# or writes files: the output names (tests/race/out.sh), the folders
# walked, filled and cleaned up (tree.sh), and hostile names in what is
# unpacked (arch.sh). A canary folder beside the work folder must come
# through every run untouched, no output may hold its secret, and each
# run must end by an exit status, not a signal or a sanitizer report
# (tests/race/lib.sh). Each race runs NQRACE_SECS seconds (10 by
# default; longer locally to look harder); NQRACEV=1 says how many runs
# each got. noqtis luks needs root and a device mapper, and noqtis
# update downloads into a folder of mktemp -d and leaves the writing to
# the installer, so neither is here. POSIX sh only.
#   tests/race/run.sh <noqtis> [self | out | tree | arch ...]
# shellcheck disable=SC2034,SC2015 # c, secs, pfp: for the files sourced
set -u
unset SOURCE_DATE_EPOCH
nq=$1
shift
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
d=$(cd "$(dirname "$0")" && pwd)
secs=${NQRACE_SECS:-10}
w=$(mktemp -d "${TMPDIR:-/tmp}/nqrace.XXXXXX") || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
c=$w/canary
wk=$w/work
k=$w/keys
ASAN_OPTIONS=${ASAN_OPTIONS:-exitcode=86}
UBSAN_OPTIONS=${UBSAN_OPTIONS:-exitcode=86:print_stacktrace=1}
HOME=$w/home
NOQTIS_PGP_HOME=$k/pgp
XDG_CACHE_HOME=$w/home/.cache
export ASAN_OPTIONS UBSAN_OPTIONS HOME NOQTIS_PGP_HOME XDG_CACHE_HOME
unset NOQTIS_PGP_PASS NOQTIS_GPG_SIGNATURES || true
mkdir -p "$w/home" "$k/pgp" || exit 2
chmod 700 "$k/pgp"
# shellcheck source=tests/race/lib.sh
. "$d/lib.sh"
n=0
bad=0
canary

# the keys, once
"$nq" keygen -a ML-DSA-44 -o "$k/s" >/dev/null 2>&1 &&
  "$nq" pgp keygen -a mldsa65-ed25519 --sign-only \
    -n "Race <race@example.org>" -o "$k/pgp/p" >/dev/null 2>&1 &&
  "$nq" recovery keygen -o "$k/rk" --no-pass --weak >/dev/null 2>&1 ||
  { echo "race: the keys could not be made" >&2; exit 2; }
pfp=$("$nq" pgp show "$k/pgp/p.pub" | sed -n 's/^fingerprint *//p')

[ $# -gt 0 ] || set -- self out tree arch
for f; do
  rm -rf "$wk"
  mkdir -p "$wk" || exit 2
  cd "$wk" || exit 2
  m=$bad
  # shellcheck disable=SC1090 # the case files named on the command line
  . "$d/$f.sh"
  cd "$w" || exit 2
  echo "race $f: $((bad - m)) failed"
done
echo "race: $n checks, $bad failed"
[ $bad = 0 ]
