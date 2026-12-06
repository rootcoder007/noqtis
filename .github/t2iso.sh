#!/bin/sh
# The newest T2 SDE ISO of one flavour, checked against T2's own SHA-256.
#
#   t2iso.sh sha FLAVOUR       print "<sha256>  <iso name>" for the newest
#                              upstream image (dl.t2sde.org, TLS verified)
#   t2iso.sh get FLAVOUR OUT   write the image to OUT and its digest line to
#                              OUT.sha: the daily copy at data.crimlab.dev/t2/
#                              (kept by the data Worker's cron) first, then
#                              upstream; T2_MIRROR=0 skips the copy
#
# FLAVOUR is the part of the name after the version, e.g.
# x86-64-base-wayland-bootstrap-gcc-nocona. Nothing is pinned here: T2 moves
# fast, so the job builds on whatever T2 last published, and the digest T2
# publishes beside each image decides whether a download is whole.
set -eu
mode=$1 flav=$2
c="curl -sSfL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 20"
mir="https://data.crimlab.dev/t2"

# newest "<dir url> <iso name>" across this year's and last year's released
# and incoming/ directories
newest() {
  y=$(date -u +%Y)
  for d in "$y/" "$y/incoming/" "$((y - 1))/" "$((y - 1))/incoming/"; do
    $c "https://dl.t2sde.org/binary/$d" 2>/dev/null |
      grep -o "href=\"t2-[0-9][0-9.]*-$flav\.iso\"" |
      sed "s|href=\"\(.*\)\"|https://dl.t2sde.org/binary/$d \1|" || :
  done | sort -t' ' -k2,2V | tail -n 1
}

upsha() {
  set -- $(newest)
  [ $# -eq 2 ] || { echo "t2iso: no T2 image named t2-<version>-$flav.iso on dl.t2sde.org" >&2; exit 1; }
  s=$($c "$1${2%.iso}.sha" | awk -v n="$2" '$2 == n { print $1 }')
  [ ${#s} -eq 64 ] || { echo "t2iso: no SHA-256 for $2 in $1${2%.iso}.sha" >&2; exit 1; }
  echo "$s  $2"
}

check() { # OUT: OUT matches the digest in OUT.sha
  echo "$(cut -d' ' -f1 "$1.sha")  $1" | sha256sum -c --status -
}

case $mode in
sha) upsha ;;
get)
  out=$3
  if [ "${T2_MIRROR:-1}" != 0 ] &&
    $c -o "$out.sha" "$mir/$flav.sha" && $c -o "$out" "$mir/$flav.iso" && check "$out"; then
    echo "t2iso: $(cut -d' ' -f3 "$out.sha") from data.crimlab.dev"
    exit 0
  fi
  [ "${T2_MIRROR:-1}" = 0 ] || echo "::warning::no usable copy of $flav; going to dl.t2sde.org"
  line=$(upsha)
  set -- $(newest)
  $c --max-time 1800 -o "$out" "$1$2"
  echo "$line" > "$out.sha"
  check "$out" || { echo "t2iso: $2 does not match T2's SHA-256" >&2; rm -f "$out"; exit 1; }
  echo "t2iso: $2 from $1"
  ;;
*) echo "usage: t2iso.sh sha FLAVOUR | get FLAVOUR OUT" >&2; exit 2 ;;
esac
