#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The local gate: the checks a release branch gets wrong, in one command,
# from the repository root.
#   sh dev/gate.sh                 the fast checks (meta)
#   GATE="meta build" sh dev/gate.sh    add a release build of the library
# Steps: meta build. Each prints one GATE line and exits non-zero on failure.
# meta: one version everywhere the version is written down, the vendored
#       binding copies fresh, REUSE clean, and NEWS.md opened for this
#       version. CI runs the same checks, this is the copy that runs before a
#       push rather than after it.
set -u
steps=${GATE:-meta}
rc=0
say() { printf 'GATE %s: %s\n' "$1" "$2"; }
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || exit 1

for s in $steps; do
case $s in
meta)
  v=$(sed -n 's/^project(noqtis VERSION \([0-9][0-9.]*\).*/\1/p' CMakeLists.txt | head -1)
  if [ -z "$v" ]; then say meta "FAILED: no project(noqtis VERSION ...) in CMakeLists.txt"; exit 1; fi
  bad=""
  rv=$(sed -n 's/^Version: *\([0-9][0-9.]*\).*/\1/p' bindings/r/DESCRIPTION 2>/dev/null | head -1)
  [ -z "$rv" ] || [ "$rv" = "$v" ] || bad="$bad bindings/r=$rv"
  cv=$(sed -n 's/^version *= *"\([0-9][0-9.]*\)".*/\1/p' bindings/rust/Cargo.toml 2>/dev/null | head -1)
  [ -z "$cv" ] || [ "$cv" = "$v" ] || bad="$bad rust=$cv"
  nv=$(sed -n 's/^ *"version": *"\([0-9][0-9.]*\)".*/\1/p' bindings/npm/package.json 2>/dev/null | head -1)
  [ -z "$nv" ] || [ "$nv" = "$v" ] || bad="$bad npm=$nv"
  tv=$(sed -n 's/^version: *"\{0,1\}\([0-9][0-9.]*\)"\{0,1\}$/\1/p' CITATION.cff 2>/dev/null | head -1)
  [ -z "$tv" ] || [ "$tv" = "$v" ] || bad="$bad CITATION.cff=$tv"
  if [ -n "$bad" ]; then say meta "FAILED: version drift:$bad (CMakeLists=$v)"; rc=1
  else say meta "version $v in CMakeLists, R, Rust, npm and CITATION.cff"; fi

  # the vendored binding copies are committed, so rerun every vendor.sh in a
  # throwaway worktree: a change means this branch ships a stale copy
  wt=$(mktemp -d)
  if git worktree add -q --detach "$wt/co" HEAD 2>/dev/null; then
    for s in bindings/*/tools/vendor.sh; do
      [ -f "$s" ] || continue
      ( cd "$wt/co" && sh "$s" >/dev/null 2>&1 ) || { say vendor "FAILED: $s"; rc=1; }
    done
    d=$(cd "$wt/co" && git status --porcelain | wc -l)
    if [ "$d" = 0 ]; then say vendor "copies fresh"
    else say vendor "FAILED: $d files stale, rerun the vendor.sh scripts"
      ( cd "$wt/co" && git status --porcelain | head -5 ); rc=1; fi
    git worktree remove --force "$wt/co" >/dev/null 2>&1
  else say vendor "FAILED: could not create a worktree"; rc=1; fi
  rm -rf "$wt"

  if command -v reuse >/dev/null 2>&1; then
    if reuse lint >/dev/null 2>&1; then say reuse ok
    else say reuse "FAILED"; reuse lint 2>&1 | grep -E '\* (Missing|Bad|Invalid|Files with)' | head -5; rc=1; fi
  else say reuse "skipped: reuse not installed (pip install reuse)"; fi

  if head -1 NEWS.md | grep -q "$v"; then say news "opens with $v"
  else say news "FAILED: NEWS.md does not open with $v"; rc=1; fi

  # the 23 translated READMEs carry the hash of the English one they were made
  # from, and CI fails when one lags; check it before the push, not after
  if out=$(sh docs/readme/stale.sh 2>&1); then say translate "no README translation lags"
  else say translate "FAILED: translations lag README.md"; printf '%s\n' "$out" | head -5; rc=1; fi ;;
build)
  t=$(mktemp -d)
  if cmake -S "$root" -B "$t/b" -DCMAKE_BUILD_TYPE=Release -DNQSHARED=ON -DNQTESTS=OFF \
       >"$t/log" 2>&1 && cmake --build "$t/b" --parallel >>"$t/log" 2>&1; then
    say build "release build ok ($(grep -cE '^\[[ 0-9]+%\]' "$t/log") steps)"
  else say build "FAILED"; tail -15 "$t/log"; rc=1; fi
  rm -rf "$t" ;;
*) say "$s" "unknown step"; rc=1 ;;
esac
done
exit $rc
