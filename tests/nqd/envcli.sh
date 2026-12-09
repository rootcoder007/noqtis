#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The environment snapshot in the tool: `noqtis env` without a folder, its
# config file and options, `seal --env` and `check --env-diff`, read from a
# mocked machine (--root) where the output must be exact. POSIX sh only.
#   tests/nqd/envcli.sh <noqtis>
set -u
nq=$1
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
w=${TMPDIR:-/tmp}/nqenvcli.$$
rm -rf "$w"
mkdir -p "$w" || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
n=0
bad=0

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
    sed 's/^/  out: /' "$w/out" >&2
    sed 's/^/  err: /' "$w/err" >&2
  fi
}

has() {
  n=$((n + 1))
  if ! grep -qF -- "$2" "$1"; then
    bad=$((bad + 1))
    echo "FAIL $3: no '$2' in $(basename "$1")" >&2
    sed 's/^/  /' "$1" >&2
  fi
}

hasnt() {
  n=$((n + 1))
  if grep -qF -- "$2" "$1"; then
    bad=$((bad + 1))
    echo "FAIL $3: '$2' in $(basename "$1")" >&2
  fi
}

# a small Linux machine
m=$w/m
mkdir -p "$m/proc/sys/kernel" "$m/proc/sys/vm" "$m/etc" "$m/var/lib/dpkg" \
  "$m/proc/net"
echo Linux > "$m/proc/sys/kernel/ostype"
echo 6.1.0 > "$m/proc/sys/kernel/osrelease"
echo aarch64 > "$m/proc/sys/kernel/arch"
echo box > "$m/proc/sys/kernel/hostname"
echo 60 > "$m/proc/sys/vm/swappiness"
printf 'ID=alpine\nVERSION_ID=3.22.0\nPRETTY_NAME="Alpine Linux v3.22"\n' \
  > "$m/etc/os-release"
printf 'Package: zlib\nStatus: install ok installed\nVersion: 1.3\n' \
  > "$m/var/lib/dpkg/status"
echo "none / tmpfs rw 0 0" > "$m/proc/mounts"
printf '  sl local\n   0: 00000000:0016 00000000:0000 0A 0\n' \
  > "$m/proc/net/tcp"
echo hello > "$m/etc/app.conf"

ok 0 "env --root" "$nq" env --root "$m"
want='{"configs":[{"path":"/etc/os-release","sha256":"'
has "$w/out" "$want" "the snapshot starts with the configs"
has "$w/out" '"host":{"arch":"aarch64","kernel":"Linux","kernel_release":"6.1.0","os":"linux","os_id":"alpine","os_pretty":"Alpine Linux v3.22","os_version":"3.22.0"}' "the host"
has "$w/out" '"packages":[{"from":"dpkg","name":"zlib","version":"1.3"}]' "the packages"
has "$w/out" '"sysctls":{"kernel.arch":"aarch64","kernel.osrelease":"6.1.0","kernel.ostype":"Linux","vm.swappiness":"60"}' "the sysctls"
hasnt "$w/out" "box" "no host name by default"
hasnt "$w/out" "listeners" "no listeners by default"
ok 0 "env --with" "$nq" env --root "$m" --with hostname,listeners
has "$w/out" '"hostname":"box"' "--with hostname"
has "$w/out" '"listeners":[{"address":"0.0.0.0","port":22,"proto":"tcp","state":"listen"}]' "--with listeners"
ok 0 "env --skip" "$nq" env --root "$m" --skip packages --skip sysctls,mounts
hasnt "$w/out" '"packages"' "--skip packages"
has "$w/out" "skipped: mounts" "the notes say what was skipped"
ok 2 "env --skip host" "$nq" env --skip host
has "$w/err" "give packages" "a part that is not one is named"
ok 2 "env --with sysctls" "$nq" env --with sysctls
ok 2 "env --root missing" "$nq" env --root "$w/none"

# the root's files stay in it: an absolute link to os-release leads to
# the root's own, never the host's, and a FIFO is never waited on
m2=$w/m2
mkdir -p "$m2/etc" "$m2/usr/lib" "$m2/proc/sys/kernel"
echo Linux > "$m2/proc/sys/kernel/ostype"
printf 'ID=inroot\n' > "$m2/usr/lib/os-release"
ln -s /usr/lib/os-release "$m2/etc/os-release"
to=
command -v timeout >/dev/null 2>&1 && to="timeout 60"
if mkfifo "$m2/proc/sys/kernel/arch" 2>/dev/null; then
  # shellcheck disable=SC2086 # $to: a command and its argument, or none
  ok 0 "env --root, a link out and a FIFO" $to "$nq" env --root "$m2"
  has "$w/out" '"os_id":"inroot"' "the root's os-release, not the host's"
fi

# config files
printf '{"config_paths":["/etc/app.conf"],"env_keys":["NQENVT"],"x":1}' \
  > "$w/c.json"
ok 0 "env -c" env NQENVT=yes "$nq" env --root "$m" -c "$w/c.json"
has "$w/out" '{"path":"/etc/app.conf","sha256":"5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03","size":6}' "a config path is hashed"
has "$w/out" '"env":{}' "under a root, no variable of this machine"
has "$w/out" 'env: not read under a root folder' "and the notes say it"
ok 0 "env -c, this machine" env NQENVT=yes "$nq" env -c "$w/c.json"
has "$w/out" '"env":{"NQENVT":"yes"}' "a config variable is recorded"
has "$w/err" 'unknown key "x" left out' "an unknown key is a warning"
printf '{"env_keys":["API_TOKEN"]}' > "$w/c2.json"
ok 2 "a secret's variable" "$nq" env -c "$w/c2.json"
has "$w/err" "secret" "and says why"
printf '{"skip":[],"skip":[]}' > "$w/c3.json"
ok 2 "a key twice" "$nq" env -c "$w/c3.json"
ok 2 "a folder as config" "$nq" env -c "$w"
ok 2 "no config" "$nq" env -c "$w/none.json"

# -o
ok 0 "env -o" "$nq" env --root "$m" -o "$w/s.json"
has "$w/s.json" '"format":"noqtis-env-1"' "-o writes the snapshot"
ok 2 "env -o again" "$nq" env --root "$m" -o "$w/s.json"
ok 0 "env -o -f" "$nq" env --root "$m" -o "$w/s.json" -f

# the data record's env still takes a folder
mkdir -p "$w/d"
ok 2 "--rng without a folder" "$nq" env --rng x
has "$w/err" "capsule folder" "asks for the folder"
ok 0 "env <dir>" "$nq" env "$w/d"
has "$w/d/noqtis.data.json" '"env":{' "the record's env"

# seal --env and check --env-diff
mkdir -p "$w/cap"
echo 1 > "$w/cap/a.txt"
"$nq" keygen -a ML-DSA-44 -o "$w/k" >/dev/null 2>&1
printf '{"env_keys":["NQENVT"],"skip":["packages"]}' > "$w/ce.json"
ok 2 "--env-with without --env" "$nq" seal -k "$w/k" --env-with units "$w/cap"
ok 0 "seal --env" env NQENVT=one "$nq" seal -k "$w/k" --env \
  --env-config "$w/ce.json" "$w/cap"
has "$w/cap/noqtis.env.json" '"env":{"NQENVT":"one"}' "the snapshot is in the capsule"
ok 0 "check" "$nq" check -p "$w/k.pub" "$w/cap"
has "$w/out" "noqtis.env.json" "the seal covers it"
has "$w/out" "env: " "check shows the environment"
ok 0 "check --env-diff" env NQENVT=two "$nq" check -p "$w/k.pub" \
  --env-diff "$w/cap"
has "$w/out" "env NQENVT: one -> two" "the difference"
has "$w/out" "env.diff: 1 difference" "and its count"
echo x > "$w/cap/noqtis.env.json"
ok 1 "a changed snapshot fails the check" "$nq" check -p "$w/k.pub" "$w/cap"
has "$w/out" "(not verified)" "and is shown as not verified"
mkdir -p "$w/cap2"
echo 1 > "$w/cap2/a.txt"
"$nq" seal -k "$w/k" "$w/cap2" >/dev/null 2>&1
ok 0 "check --env-diff, no snapshot" "$nq" check -p "$w/k.pub" --env-diff \
  "$w/cap2"
has "$w/err" "no noqtis.env.json" "says there is none"

echo "tdenvcli: $n checks, $bad failed"
[ "$bad" = 0 ]
