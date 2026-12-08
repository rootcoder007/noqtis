#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# vm.sh: nqtest.sys loaded in a real Windows kernel, in QEMU with KVM.
#   vm.sh img DIR ISO   installs the Windows Server 2022 evaluation from
#                       ISO, unattended (autounattend.xml, prep.ps1,
#                       boot.ps1), into DIR/win.qcow2: test signing on,
#                       Driver Verifier on nqtest.sys, a start-up task
#   vm.sh run DIR SYS   boots a copy of DIR/win.qcow2 with SYS and
#                       nqrun.ps1 on a CD; nqrun.ps1 loads the driver
#                       twice, reads its results and shuts down. After a
#                       bug check or a hang, boots once more to report
#                       it. Exit 0 only on "nqrun: end PASS".
# The guest has no network: files go in on CDs, and its COM1 is a file
# here (DIR/*.log). Needs qemu-system-x86_64, qemu-img, xorriso, /dev/kvm.
# NQCPU, NQMEM (MiB) size the machine; NQQEMU adds QEMU options.
set -eu

here=$(cd "$(dirname "$0")" && pwd)

die() {
  echo "vm.sh: $*" >&2
  exit 1
}

# q LIMIT LOG QEMU-OPTIONS...: runs the machine for at most LIMIT, its
# COM1 into LOG, shown here as it grows
q() {
  lim=$1 log=$2
  shift 2
  : >"$log"
  tail -f "$log" &
  t=$!
  rc=0
  # shellcheck disable=SC2086 # NQQEMU is a list of options
  timeout "$lim" qemu-system-x86_64 -machine q35,accel=kvm \
    -cpu host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time \
    -smp "${NQCPU:-4}" -m "${NQMEM:-6144}" -nic none -display none \
    -serial "file:$log" ${NQQEMU:-} "$@" || rc=$?
  sleep 1
  kill "$t" 2>/dev/null || :
  wait "$t" 2>/dev/null || :
  [ "$rc" = 124 ] && echo "vm.sh: stopped after $lim" >&2
  return 0
}

# cd DIR ISO: DIR as an ISO 9660 + Joliet image
mkcd() {
  xorriso -as mkisofs -quiet -J -r -V NQ -o "$2" "$1"
}

disk() {
  echo "-drive file=$1,if=none,id=d0,format=qcow2,cache=unsafe,discard=unmap,detect-zeroes=unmap -device ide-hd,drive=d0,bus=ide.0,bootindex=1"
}

img() {
  d=$1 iso=$2
  [ -r "$iso" ] || die "no $iso"
  mkdir -p "$d"
  rm -rf "$d/cfg"
  mkdir "$d/cfg"
  # a random administrator password, used once by the automatic first
  # logon and never stored here; upper, lower, digit and symbol for the
  # default policy
  pw="$(head -c 18 /dev/urandom | base64 | tr '/+' 'xy')Aa1!"
  sed "s|@PW@|$pw|g" "$here/autounattend.xml" >"$d/cfg/autounattend.xml"
  cp "$here/prep.ps1" "$here/boot.ps1" "$d/cfg/"
  mkcd "$d/cfg" "$d/cfg.iso"
  rm -rf "$d/cfg"
  rm -f "$d/raw.qcow2" "$d/win.qcow2"
  qemu-img create -q -f qcow2 "$d/raw.qcow2" 40G
  # the empty disk does not boot, so the first boot is from the
  # Windows CD; after that, from the disk
  # shellcheck disable=SC2046
  q 80m "$d/prep.log" $(disk "$d/raw.qcow2") \
    -drive "file=$iso,if=none,id=c0,media=cdrom,readonly=on" \
    -device ide-cd,drive=c0,bus=ide.1,bootindex=2 \
    -drive "file=$d/cfg.iso,if=none,id=c1,media=cdrom,readonly=on" \
    -device ide-cd,drive=c1,bus=ide.2
  rm -f "$d/cfg.iso"
  grep -q 'prep: done' "$d/prep.log" || die "the install did not finish"
  qemu-img convert -c -O qcow2 -o compression_type=zstd "$d/raw.qcow2" "$d/win.qcow2" ||
    qemu-img convert -c -O qcow2 "$d/raw.qcow2" "$d/win.qcow2"
  rm -f "$d/raw.qcow2"
  ls -l "$d/win.qcow2"
}

# boot CDDIR LIMIT LOG: the test machine with CDDIR as its CD
boot() {
  mkcd "$1" "$d/data.iso"
  # shellcheck disable=SC2046
  q "$2" "$3" -no-reboot $(disk "$d/run.qcow2") \
    -drive "file=$d/data.iso,if=none,id=c0,media=cdrom,readonly=on" \
    -device ide-cd,drive=c0,bus=ide.1
}

run() {
  d=$1 sys=$2
  [ -r "$d/win.qcow2" ] || die "no $d/win.qcow2 (vm.sh img first)"
  [ -r "$sys" ] || die "no $sys"
  rm -rf "$d/data" "$d/run.qcow2"
  mkdir "$d/data"
  cp "$sys" "$d/data/nqtest.sys"
  cp "$here/nqrun.ps1" "$d/data/"
  qemu-img create -q -f qcow2 -b "$(cd "$d" && pwd)/win.qcow2" -F qcow2 "$d/run.qcow2"
  boot "$d/data" 20m "$d/run.log"
  if ! grep -q '^nqrun: end' "$d/run.log"; then
    echo "vm.sh: the test boot ended without a result: bug check or hang" >&2
    : >"$d/data/post"
    boot "$d/data" 10m "$d/post.log"
    die "no result (bug check report above, in $d/post.log)"
  fi
  grep -q '^nqrun: end PASS' "$d/run.log"
}

case "${1:-}" in
img) [ $# = 3 ] || die "usage: vm.sh img DIR ISO"; img "$2" "$3" ;;
run) [ $# = 3 ] || die "usage: vm.sh run DIR SYS"; run "$2" "$3" ;;
*) die "usage: vm.sh img DIR ISO | vm.sh run DIR SYS" ;;
esac
