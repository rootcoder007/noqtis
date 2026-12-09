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
  # shellcheck disable=SC2046 # the fields of ls, split on purpose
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
  # a link that leads to another program that is there (a noqtis in
  # /usr/local/bin) is that program's hook: it and its conf stay; one
  # that leads nowhere goes, with its conf
  ok 0 "installed again" "$nqt" apt hook install --link \
    "$g/lib/apt-gpgv" --conf "$g/hook.conf"
  : > "$g/other"
  chmod 755 "$g/other"
  ln -sf "$g/other" "$g/lib/apt-gpgv"
  ok 2 "remove, the link leads to another program" "$nqt" apt hook remove \
    --link "$g/lib/apt-gpgv" --conf "$g/hook.conf"
  n=$((n + 1))
  [ -L "$g/lib/apt-gpgv" ] && [ -f "$g/hook.conf" ] || {
    bad=$((bad + 1))
    echo "FAIL another program's link and its conf are left" >&2
  }
  ln -sf "$g/gone" "$g/lib/apt-gpgv"
  ok 0 "remove, the link leads nowhere" "$nqt" apt hook remove \
    --link "$g/lib/apt-gpgv" --conf "$g/hook.conf"
  no "$g/lib/apt-gpgv" "a link that led nowhere"
  no "$g/hook.conf" "its conf"
  ok 0 "remove, no link left" "$nqt" apt hook remove \
    --link "$g/lib/apt-gpgv" --conf "$g/hook.conf"
  # a path given through a link in a folder others write: the link
  # could be pointed elsewhere later, so apt.conf gets the path looked
  # at, its links resolved, and the conf is written there (apt.conf
  # named the path as given)
  gr=$(cd "$g" && pwd -P)
  mkdir -p "$g/real" "$g/gw" && chmod 755 "$g/real" && chmod 777 "$g/gw"
  ln -s ../real "$g/gw/l"
  ok 0 "a link and a conf given through a link others can change" "$nqt" \
    apt hook install --link "$g/gw/l/apt-gpgv" --conf "$g/gw/l/hook.conf"
  n=$((n + 1))
  grep -q "^APT::Key::GPGVCommand \"$gr/real/apt-gpgv\";\$" \
    "$g/real/hook.conf" 2>/dev/null || {
    bad=$((bad + 1))
    echo "FAIL apt.conf names the path resolved" >&2
    sed 's/^/  conf: /' "$g/real/hook.conf" >&2
  }
  no "$g/gw/apt-gpgv" "nothing in the folder others write"
else
  echo "hook: $(pwd) is not root's alone all the way up: the install" \
    "itself skipped" >&2
fi

echo "hook: $((n - bad))/$n passed"
[ "$bad" = 0 ]
