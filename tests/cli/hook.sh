#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# noqtis apt hook install run by root (cli/repo.c): apt runs the program
# the link names as root, so the link's folder, the conf's, and every
# folder above them must be root's alone; one another user could write
# (or a link to such a folder) is refused and nothing is made. Through
# the tool with its test hooks: NQTESTROOT names the uid taken for
# root's, so this runs without being root. POSIX sh only.
#   tests/cli/hook.sh <noqtis with NQTEST>
set -u
nqt=$1
case $nqt in /*) ;; *) nqt=$(pwd)/$nqt ;; esac
[ -x /usr/bin/gpgv ] || [ -x /usr/bin/gpgv-sq ] || {
  echo "hook: no /usr/bin/gpgv, which apt hook install needs: skipped" >&2
  exit 77
}
w=${TMPDIR:-/tmp}/nqhook.$$
rm -rf "$w"
mkdir -p "$w/ww" "$w/ok" || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
chmod 777 "$w/ww"
chmod 755 "$w/ok"
ln -s ../ww "$w/ok/via"
NQTESTROOT=$(id -u)
export NQTESTROOT
n=0
bad=0

# ok <want-exit> <what> <command...>
ok() {
  want=$1
  what=$2
  shift 2
  n=$((n + 1))
  "$@" >"$w/out" 2>"$w/err"
  got=$?
  if [ "$got" != "$want" ]; then
    bad=$((bad + 1))
    echo "FAIL $what: exit $got, expected $want" >&2
    sed 's/^/  err: /' "$w/err" >&2
  fi
}
# no <path> <what>: nothing there, not even a link
no() {
  n=$((n + 1))
  if [ -e "$1" ] || [ -L "$1" ]; then
    bad=$((bad + 1))
    echo "FAIL $2: $1 was made" >&2
  fi
}

ok 2 "a link in a folder others write" "$nqt" apt hook install \
  --link "$w/ww/apt-gpgv" --conf "$w/ok/hook.conf"
n=$((n + 1))
grep -q "is not root's alone" "$w/err" || {
  bad=$((bad + 1))
  echo "FAIL the refusal is said" >&2
}
no "$w/ww/apt-gpgv" "a link in a folder others write"
no "$w/ok/hook.conf" "its conf"
ok 2 "a link through a link to such a folder" "$nqt" apt hook install \
  --link "$w/ok/via/apt-gpgv" --conf "$w/ok/hook.conf"
no "$w/ww/apt-gpgv" "a link through a link"
ok 2 "a link in a folder still to be made in it" "$nqt" apt hook install \
  --link "$w/ww/new/apt-gpgv" --conf "$w/ok/hook.conf"
no "$w/ww/new" "the folder for it"
ok 2 "a conf in a folder others write" "$nqt" apt hook install \
  --link "$w/ok/apt-gpgv" --conf "$w/ww/hook.conf"
no "$w/ok/apt-gpgv" "no link for it"
no "$w/ww/hook.conf" "nor the conf"
ok 2 "remove from a folder others write" "$nqt" apt hook remove \
  --link "$w/ww/apt-gpgv" --conf "$w/ok/hook.conf"

# where this is run from is root's (or the user's) alone all the way up,
# the hook goes in: the refusals above are not of everything
p=$(pwd)
okp=1
while :; do
  set -- $(ls -ldn "$p")
  case $1 in ?????w* | ????????w*) okp= ;; esac
  [ "$3" = 0 ] || [ "$3" = "$NQTESTROOT" ] || okp=
  [ "$p" = / ] && break
  p=$(dirname "$p")
done
if [ -n "$okp" ]; then
  g=$(pwd)/nqhook.$$
  trap 'rm -rf "$w" "$g"' EXIT INT TERM
  mkdir -p "$g" && chmod 755 "$g"
  ok 0 "a link and a conf in folders root's alone" "$nqt" apt hook \
    install --link "$g/lib/apt-gpgv" --conf "$g/hook.conf"
  n=$((n + 1))
  [ -L "$g/lib/apt-gpgv" ] && [ -f "$g/hook.conf" ] || {
    bad=$((bad + 1))
    echo "FAIL the link and the conf are made" >&2
  }
  ok 0 "and removed" "$nqt" apt hook remove --link "$g/lib/apt-gpgv" \
    --conf "$g/hook.conf"
else
  echo "hook: $(pwd) is not root's alone all the way up: the install" \
    "itself skipped" >&2
fi

echo "hook: $((n - bad))/$n passed"
[ "$bad" = 0 ]
