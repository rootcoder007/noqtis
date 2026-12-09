#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# vmtest.sh [KEXT]: nqmac.kext in a real macOS kernel. Run it inside a
# macOS virtual machine (or a spare Mac) whose security was lowered in
# recovery as README.md, "Loading it in a virtual machine", says; never
# on a Mac you depend on. It installs KEXT (default b/nqmac.kext) in
# /Library/Extensions, loads it once with kmutil (its start routine runs
# nqselftest, every known answer of the kernel build), reads the result
# from the kernel's log, and unloads it. From macOS 11 an unloaded kext
# stays active until the next restart (Apple, "Installing a custom
# kernel extension"), so one load per boot is what can be tested: run it
# again after a restart to run the start routine again.
#   exit 0  PASS: the load logged "self-test ok", and it unloaded at once
#   exit 1  FAIL: a known answer failed, or a load or unload went wrong
#   exit 2  not loaded yet: approve the kext, restart, run again
#   exit 3  PASS, unload pending: this run loaded the kext, it logged
#           "self-test ok", and the unload takes effect at the next restart
#   exit 4  NOT TESTED: an nqmac was still loaded from before (its unload
#           pending), so nothing was loaded or tested; restart, run again
set -eu

id=dev.noqtis.nqmac
dst=/Library/Extensions/nqmac.kext
src=${1:-$(dirname "$0")/b/nqmac.kext}

die() {
  echo "vmtest: FAIL: $*" >&2
  exit 1
}

[ "$(uname -s)" = Darwin ] || die "macOS only"
[ "$(id -u)" = 0 ] || exec sudo /bin/sh "$0" "$@"
csrutil status | grep -q disabled ||
  die "System Integrity Protection is on; see README.md for the VM's setup"
[ -d "$src" ] || die "no $src (make, or the nqmac artifact of kmac.yml)"
plutil -lint -s "$src/Contents/Info.plist" || die "bad Info.plist"
codesign --verify --strict "$src" || die "bad signature on $src"

loaded() {
  kmutil showloaded --list-only 2>/dev/null | grep -q " $id ("
}

# the kext's lines in the kernel's log since $1
klog() {
  log show --style compact --start "$1" \
    --predicate 'eventMessage CONTAINS "nqmac:"' 2>/dev/null |
    grep 'nqmac:' || :
}

if loaded; then
  kmutil unload -b "$id" || die "an nqmac already loaded does not unload"
  if loaded; then
    echo "vmtest: NOT TESTED: an nqmac is still loaded from before, and its unload takes effect at the next restart; restart and run again" >&2
    exit 4
  fi
fi
# a changed kext needs approving and a restart again, so copy only then
if ! diff -rq "$src" "$dst" >/dev/null 2>&1; then
  rm -rf "$dst"
  ditto "$src" "$dst"
  chown -R root:wheel "$dst"
  chmod -R go-w "$dst"
  echo "vmtest: installed $dst"
fi

t=$(date '+%Y-%m-%d %H:%M:%S')
ok=1
kmutil load -p "$dst" || ok=0
sleep 2
out=$(klog "$t")
[ -n "$out" ] && echo "$out"
case "$out" in *"self-test failed"*) die "a known answer failed" ;; esac
if [ "$ok" = 0 ] || ! loaded; then
  [ -n "$out" ] && die "kmutil load failed after the start routine ran"
  cat >&2 <<EOF
vmtest: nqmac did not start. On the first run of a new build this is
expected: macOS stages it and asks for approval. Open System Settings,
Privacy & Security, allow the software from "nqmac" (or the developer
named there), restart the machine, and run this again. If it was already
approved, the output of kmutil above says why it did not load.
EOF
  exit 2
fi
echo "$out" | grep -q 'self-test ok' || die "no self-test line in the log"
kmutil unload -b "$id" || die "kmutil unload failed"
if loaded; then
  echo "vmtest: self-test ok; the unload takes effect at the next restart"
  echo "vmtest: PASS (unload pending: restart before the next run)"
  exit 3
fi
echo "vmtest: self-test ok, unloaded"
echo "vmtest: PASS"
