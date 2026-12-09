#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The packages' removal scripts (packaging/debian/noqtis.postrm, the rpm
# spec's %postun, packaging/alpine/noqtis.post-deinstall) and the files
# `noqtis apt hook install` made: the link goes when it is the package's,
# the apt.conf file only when no link is left (one that stays leads to
# another noqtis, whose hook it serves) and it holds noqtis's lines
# alone. Each script runs as it is, its paths moved under a folder of
# this test. POSIX sh only (dash, busybox).
#   tests/cli/rmscr.sh <source tree>
set -u
S=$1
w=${TMPDIR:-/tmp}/nqrmscr.$$
rm -rf "$w"
mkdir -p "$w" || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
R=$w/root
moved() { sed -e "s|/etc/apt/|$R/etc/apt/|g" \
  -e "s|/usr/lib/noqtis|$R/usr/lib/noqtis|g" \
  -e "s|/usr/bin/noqtis|$R/usr/bin/noqtis|g"; }
moved < "$S/packaging/debian/noqtis.postrm" > "$w/deb.sh"
sed -n '/^%postun$/,/^exit 0$/p' "$S/packaging/rpm/noqtis.spec" |
  sed -e '1d' -e 's|%{_bindir}|/usr/bin|g' | moved > "$w/rpm.sh"
moved < "$S/packaging/alpine/noqtis.post-deinstall" > "$w/apk.sh"
c=$R/etc/apt/apt.conf.d/50noqtis-gpgv
l=$R/usr/lib/noqtis/apt-gpgv
n=0
bad=0
# state <link: own|other|gone|none> <conf: hook|edited>
state() {
  rm -rf "$R"
  mkdir -p "$R/etc/apt/apt.conf.d" "$R/usr/lib/noqtis" "$R/usr/bin" \
    "$R/usr/local/bin"
  : > "$R/usr/bin/noqtis"
  : > "$R/usr/local/bin/noqtis"
  case $1 in
  own) ln -s "$R/usr/bin/noqtis" "$l" ;;
  other) ln -s "$R/usr/local/bin/noqtis" "$l" ;;
  gone) ln -s "$R/usr/local/bin/gone" "$l" ;;
  esac
  {
    echo '// noqtis apt hook install: apt checks signatures with noqtis gpgv,'
    echo '// which hands sources signed by other keys to /usr/bin/gpgv.'
    echo "APT::Key::GPGVCommand \"$l\";"
    [ "$2" = edited ] && echo 'Acquire::Retries "3";'
  } > "$c"
}
# the scripts, as dpkg, rpm and apk run them on removal
for s in deb rpm apk; do
  case $s in deb) a=remove ;; rpm) a=0 ;; apk) a=0.3.0-r0 ;; esac
  # link, conf; then whether each is left: yes or no
  for t in "own hook no no" "other hook yes yes" "gone hook yes yes" \
    "none hook no no" "own edited no yes" "other edited yes yes"; do
    # shellcheck disable=SC2086 # four fields, split on purpose
    set -- $t
    state "$1" "$2"
    n=$((n + 1))
    sh "$w/$s.sh" "$a" > "$w/out" 2>&1 || {
      bad=$((bad + 1))
      echo "FAIL $s ($1 link, $2 conf): exit status $?" >&2
      continue
    }
    lk=no
    if [ -L "$l" ]; then lk=yes; fi
    cf=no
    if [ -e "$c" ]; then cf=yes; fi
    if [ "$lk" != "$3" ] || [ "$cf" != "$4" ]; then
      bad=$((bad + 1))
      echo "FAIL $s ($1 link, $2 conf): link left $lk, conf left $cf;" \
        "want $3, $4" >&2
    fi
  done
done
# an upgrade (deb: upgrade; rpm: 1) leaves both
state own hook
sh "$w/deb.sh" upgrade > /dev/null 2>&1
sh "$w/rpm.sh" 1 > /dev/null 2>&1
n=$((n + 1))
if [ ! -L "$l" ] || [ ! -e "$c" ]; then
  bad=$((bad + 1))
  echo "FAIL an upgrade took the hook away" >&2
fi
echo "rmscr: $((n - bad))/$n passed"
[ "$bad" = 0 ]
