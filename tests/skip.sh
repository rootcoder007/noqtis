#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# tests/skip.sh NAME COMMAND [ARG ...]: runs the test NAME, one that may
# skip (exit 77, CTest's SKIP_RETURN_CODE). A skip stands only where
# tests/skips.txt lets NAME skip in this job: $GITHUB_WORKFLOW/$GITHUB_JOB
# in GitHub Actions ("ci/linux"), "local" elsewhere. Anywhere else it is
# a failure (exit 1), so a test no entry names cannot skip unseen, and a
# job meant to run a test cannot pass without running it. Every other
# exit status is the test's own. POSIX sh.
n=${1:?usage: tests/skip.sh NAME COMMAND [ARG ...]}
shift
"$@"
r=$?
[ "$r" = 77 ] || exit "$r"
j=local
[ -n "${GITHUB_WORKFLOW:-}" ] && j=$GITHUB_WORKFLOW/${GITHUB_JOB:-}
while read -r t w why; do
  [ "$t" = "$n" ] || continue
  ok=0
  # w: globs between commas; one with ! before it excludes, and wins.
  # The globs match job names, not files: no pathname expansion
  set -f
  for g in $(echo "$w" | tr ',' ' '); do
    # shellcheck disable=SC2254 # $g is a glob on purpose
    case $g in
    !*) case $j in ${g#!}) ok=0; break ;; esac ;;
    *) case $j in $g) ok=1 ;; esac ;;
    esac
  done
  set +f
  if [ "$ok" = 1 ]; then
    echo "skip.sh: $n skipped in $j: $why"
    exit 77
  fi
  echo "skip.sh: $n must run in $j, not skip ($why)" >&2
  exit 1
done < "$(dirname "$0")/skips.txt"
echo "skip.sh: $n skipped in $j, and tests/skips.txt has no entry for it" >&2
exit 1
