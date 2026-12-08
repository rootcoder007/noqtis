# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# shellcheck shell=sh disable=SC2154 # w, c, wk, secs: tests/race/run.sh
# What the race checks share (tests/race/run.sh sources it). A canary
# folder sits beside the work folder: a secret file whose bytes and name
# no output may hold, a hard-link target, and files named as the entries
# the commands write (a, 1, 2), so a write or a removal that follows a
# planted link lands on one of them. After every run of a command the
# canary must be as it was (names, kinds, modes, bytes), the command
# must have ended by an exit status (no signal, no sanitizer report),
# and nothing in the work folder may hold the secret's bytes or name.
# POSIX sh only.

# the secret's bytes, its name and its digest: never in an output
mark=NQRACE-CANARY-$$-7f3a
cname=nqcanary-secret

# canary: makes $c afresh and keeps its picture in $w/snap0
canary() {
  rm -rf "$c"
  mkdir -p "$c/d" || exit 2
  printf '%s\n' "$mark" >"$c/$cname"
  chmod 600 "$c/$cname"
  printf 'a canary\n' >"$c/a"
  printf 'one\n' >"$c/1"
  printf 'two\n' >"$c/2"
  printf 'hard link target\n' >"$c/hl"
  printf 'inside\n' >"$c/d/a"
  # its SHA-256 too: a manifest that lists it read it
  hs=$( (sha256sum <"$c/$cname" || shasum -a 256 <"$c/$cname") 2>/dev/null |
    cut -d' ' -f1)
  [ -n "$hs" ] || hs=$mark
  snap >"$w/snap0"
}

# snap: the canary folder, one line per entry: kind, mode, bytes
# shellcheck disable=SC2012 # ls -ld of one known name: its mode
snap() {
  (cd "$c" && find . | LC_ALL=C sort | while IFS= read -r p; do
    if [ -h "$p" ]; then
      echo "L $p"
    elif [ -d "$p" ]; then
      echo "D $p $(ls -ldn "$p" | cut -c1-10)"
    else
      echo "F $p $(ls -ldn "$p" | cut -c1-10) $(cksum <"$p")"
    fi
  done)
}

# fail <what> <why>
fail() {
  bad=$((bad + 1))
  echo "FAIL $1: $2" >&2
}

# judge <what> <status>: the run's status, its standard error and the
# canary; 0 when all is well
judge() {
  j=0
  if [ "$2" -ge 64 ]; then
    fail "$1" "exit status $2 (a signal, a sanitizer report or no program)"
    j=1
  fi
  if grep -q 'Sanitizer\|runtime error:' "$w/err" 2>/dev/null; then
    fail "$1" "a sanitizer report"
    j=1
  fi
  if [ $j = 1 ]; then
    sed 's/^/  err: /' "$w/err" | head -40 >&2
  fi
  snap >"$w/snap1"
  if ! cmp -s "$w/snap0" "$w/snap1"; then
    fail "$1" "the canary changed:"
    diff "$w/snap0" "$w/snap1" | sed 's/^/  /' >&2
    canary
    j=1
  fi
  # grep -r follows no link below the folder given: a planted link is
  # not an output. A message may name the canary's path; a file written
  # may not (a manifest that lists it read outside the folder).
  { grep -rlF -e "$mark" -e "$cname" -e "$hs" "$wk"
    grep -lF -e "$mark" "$w/out" "$w/err"; } >"$w/leak" 2>/dev/null
  if [ -s "$w/leak" ]; then
    fail "$1" "the canary's bytes or name in an output:"
    sed 's/^/  /' "$w/leak" >&2
    j=1
  fi
  return $j
}

# once <what> <command...>: runs it once, with the canary in place
once() {
  what=$1
  shift
  n=$((n + 1))
  "$@" >"$w/out" 2>"$w/err" </dev/null
  judge "$what" $?
}

# race <what> <reset> <attack> <command...>: <attack> runs again and
# again in the background while <command> runs again and again, each
# time after <reset>, for $secs seconds or until a run fails the judge.
# The attack only plants and swaps links and folders: whatever the
# timing, a run must pass, so the outcome does not hang on the timing.
race() {
  what=$1
  rs=$2
  at=$3
  shift 3
  n=$((n + 1))
  rm -f "$w/stop"
  (while [ ! -e "$w/stop" ]; do $at; done) >/dev/null 2>&1 &
  ap=$!
  end=$(($(date +%s) + secs))
  runs=0
  while :; do
    $rs
    "$@" >"$w/out" 2>"$w/err" </dev/null
    st=$?
    runs=$((runs + 1))
    judge "$what (run $runs)" $st || break
    [ "$(date +%s)" -lt $end ] || break
  done
  : >"$w/stop"
  wait $ap
  $rs
  [ -n "${NQRACEV:-}" ] && echo "race $what: $runs runs" >&2
  return 0
}

# nothing: no reset, or no attack
nothing() { :; }

# be16 <n>: n as two bytes, big-endian
be16() {
  # shellcheck disable=SC2059 # the octal escapes are the format
  printf "\\$(printf %03o $(($1 >> 8)))\\$(printf %03o $(($1 & 255)))"
}

# ent <path> <data>: one entry of a bundle (noqtis-capsule(5) section
# 14): the path's length, the path, the data's length in 8 bytes, the
# data
ent() {
  be16 ${#1}
  printf '%s' "$1"
  printf '\000\000\000\000\000\000'
  be16 ${#2}
  printf '%s' "$2"
}
