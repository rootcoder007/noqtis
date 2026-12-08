#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The FIDO2 factor against a CTAP2 authenticator that libfido2 finds as a
# HID device: a vault made with it (two touches), opened with its PIN, a
# wrong PIN refused (and counted by the authenticator), the PIN left out
# refused, a rekey to another credential; then, as root with cryptsetup,
# a LUKS2 volume enrolled with it, opened by noqtis luks open and by
# cryptsetup through the token plugin (the PIN after the passphrase in
# the one prompt), a wrong PIN refused, and luks rekey with the factor.
# The CI job runs it against soft-fido2's virtual authenticator on
# Linux uhid (.github/workflows/ci.yml, fido2); a hardware key works the
# same way. Without a device it exits 77 (skipped). POSIX sh.
#   NQFIDODEV=/dev/hidrawN NQFIDOPIN=<pin> tests/cli/fido.sh <noqtis> \
#     [<libcryptsetup-token-noqtis.so>]
set -u
nq=$1
plug=${2:-}
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
case $plug in "" | /*) ;; *) plug=$(pwd)/$plug ;; esac
dev=${NQFIDODEV:-}
pin=${NQFIDOPIN:-}
[ -n "$dev" ] && [ -n "$pin" ] || { echo "fido: no NQFIDODEV and NQFIDOPIN, skipped"; exit 77; }
w=${TMPDIR:-/tmp}/nqfido.$$
rm -rf "$w"
mkdir -p "$w/tok" || exit 2
names=""
cleanup() {
  for m in $names; do cryptsetup close "$m" 2>/dev/null; done
  rm -rf "$w"
}
trap cleanup EXIT INT TERM
cd "$w" || exit 2
HOME=$w
export HOME
n=0
bad=0
W="--kdf-mib 8 --weak"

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
  grep -q -- "$2" "$1" || { bad=$((bad + 1)); echo "FAIL $3: no \"$2\" in $1" >&2; sed 's/^/  /' "$1" >&2; }
}
same() {
  n=$((n + 1))
  cmp -s "$1" "$2" || { bad=$((bad + 1)); echo "FAIL $3: files differ" >&2; }
}
# nq <a> <b> <c> <args...>: the tool with a on descriptor 3, b on 4, c on 5
nqf() {
  a=$1 b=$2 c=$3
  shift 3
  "$nq" "$@" 3<<EOF 4<<EOG 5<<EOH
$a
EOF
$b
EOG
$c
EOH
}
retries() { fido2-token -I "$dev" 2>/dev/null | sed -n 's/^pin retries: //p'; }

P='correct horse battery staple fido'
Q='another five words for the rekey'
mkdir -p d
echo hello > d/a.txt
head -c 200000 /dev/urandom > d/b.bin

# a vault with the authenticator
ok 0 "create with --fido2" nqf "$P" "$pin" "" vault create v.nqv --pass-fd 3 $W --fido2 --fido2-dev "$dev" --fido2-pin-fd 4
has err "FIDO2" "the factor is named"
ok 0 "add, the PIN" nqf "$P" "$pin" "" vault add v.nqv --pass-fd 3 --weak --fido2-dev "$dev" --fido2-pin-fd 4 d
mkdir o1
ok 0 "extract" nqf "$P" "$pin" "" vault extract v.nqv --pass-fd 3 --weak --fido2-dev "$dev" --fido2-pin-fd 4 -C o1
same d/b.bin o1/d/b.bin "the file back"
r0=$(retries)
ok 2 "a wrong PIN" nqf "$P" 0000 "" vault list v.nqv --pass-fd 3 --weak --fido2-dev "$dev" --fido2-pin-fd 4
has err "wrong FIDO2 PIN ($((r0 - 1)) tries left)" "says so, with the tries left"
n=$((n + 1))
[ -n "$r0" ] && [ "$(retries)" = $((r0 - 1)) ] || { bad=$((bad + 1)); echo "FAIL the authenticator did not count the wrong PIN ($r0, then $(retries))" >&2; }
ok 0 "the right PIN again" nqf "$P" "$pin" "" vault list v.nqv --pass-fd 3 --weak --fido2-dev "$dev" --fido2-pin-fd 4
has out "d/b.bin" "lists"
n=$((n + 1))
[ "$(retries)" = "$r0" ] || { bad=$((bad + 1)); echo "FAIL the retries not reset by the right PIN" >&2; }
# without the PIN the authenticator answers with its secret without user
# verification, another one: the record does not open
ok 1 "the PIN left out" nqf "$P" "" "" vault list v.nqv --pass-fd 3 --weak --fido2-dev "$dev"
ok 1 "a wrong passphrase, the right PIN" nqf "$Q" "$pin" "" vault list v.nqv --pass-fd 3 --weak --fido2-dev "$dev" --fido2-pin-fd 4
# rekey: a new key, a new credential on the same authenticator
ok 0 "rekey to a new FIDO2 credential" nqf "$P" "$pin" "$Q" vault rekey v.nqv --pass-fd 3 --weak --fido2-dev "$dev" --fido2-pin-fd 4 --new-pass-fd 5 --new-kdf-mib 8 --new-fido2 --new-fido2-dev "$dev" --new-fido2-pin-fd 4
has out "a new vault key" "a new vault key"
ok 1 "the old passphrase" nqf "$P" "$pin" "" vault list v.nqv --pass-fd 3 --weak --fido2-dev "$dev" --fido2-pin-fd 4
mkdir o2
ok 0 "the new one, the PIN" nqf "$Q" "$pin" "" vault extract v.nqv --pass-fd 3 --weak --fido2-dev "$dev" --fido2-pin-fd 4 -C o2
same d/b.bin o2/d/b.bin "the file after the rekey"

# LUKS2: as root, with cryptsetup and the plugin
if [ -n "$plug" ] && [ "$(id -u)" = 0 ] && command -v cryptsetup >/dev/null 2>&1 &&
  [ -e /dev/mapper/control ]; then
  cp "$plug" tok/libcryptsetup-token-noqtis.so
  export NOQTIS_CRYPTSETUP_TOKENS="$w/tok"
  X="--external-tokens-path $w/tok"
  names="nqfa nqfb"
  printf %s "old volume passphrase" > old
  truncate -s 40M v.img
  cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
    --key-file old v.img >/dev/null 2>&1
  # at 1 GiB, so that cryptsetup itself takes the record
  ok 0 "luks enroll with --fido2" sh -c "'$nq' luks enroll v.img --pass-fd 3 --luks-pass-fd 4 --fido2 --fido2-dev '$dev' --fido2-pin-fd 5 3<<EOF 4<old 5<<EOG
$P
EOF
$pin
EOG"
  cryptsetup token export --token-id 0 v.img > t.json
  has t.json '"noqtis-pins":\["fido2"\]' "the token says a PIN follows"
  ok 0 "noqtis luks open, the PIN" nqf "$P" "" "$pin" luks open v.img nqfa --pass-fd 3 --fido2-dev "$dev" --fido2-pin-fd 5
  n=$((n + 1))
  [ -b /dev/mapper/nqfa ] || { bad=$((bad + 1)); echo "FAIL not opened" >&2; }
  cryptsetup close nqfa 2>/dev/null
  ok 0 "cryptsetup through the plugin, the PIN in the prompt" sh -c "printf '%s %s' '$P' '$pin' | cryptsetup open $X --token-only --token-type noqtis v.img nqfb"
  n=$((n + 1))
  [ -b /dev/mapper/nqfb ] || { bad=$((bad + 1)); echo "FAIL cryptsetup did not open it" >&2; }
  cryptsetup close nqfb 2>/dev/null
  n=$((n + 1))
  if sh -c "printf '%s %s' '$P' 0000 | cryptsetup open $X --token-only --token-type noqtis --tries 1 v.img nqfb" >/dev/null 2>&1; then
    bad=$((bad + 1)); echo "FAIL cryptsetup took a wrong PIN" >&2
    cryptsetup close nqfb 2>/dev/null
  fi
  ok 1 "noqtis luks open, a wrong PIN" nqf "$P" "" 0000 luks open v.img nqfa --pass-fd 3 --fido2-dev "$dev" --fido2-pin-fd 5
  has err "wrong FIDO2 PIN (" "the plugin says so, with the tries left"
  ok 0 "the PIN reset" nqf "$P" "" "$pin" luks open v.img nqfa --pass-fd 3 --fido2-dev "$dev" --fido2-pin-fd 5
  cryptsetup close nqfa 2>/dev/null
  ok 0 "luks rekey with --fido2" sh -c "'$nq' luks rekey v.img --luks-pass-fd 4 --pass-fd 3 --fido2 --fido2-dev '$dev' --fido2-pin-fd 5 3<<EOF 4<old 5<<EOG
$Q
EOF
$pin
EOG"
  has out "with a new noqtis token" "a new token"
  ok 0 "cryptsetup after the rekey" sh -c "printf '%s %s' '$Q' '$pin' | cryptsetup open $X --token-only --token-type noqtis v.img nqfb"
  cryptsetup close nqfb 2>/dev/null
  n=$((n + 1))
  if sh -c "printf '%s %s' '$P' '$pin' | cryptsetup open $X --token-only --token-type noqtis --tries 1 v.img nqfb" >/dev/null 2>&1; then
    bad=$((bad + 1)); echo "FAIL the old token's passphrase after the rekey" >&2
    cryptsetup close nqfb 2>/dev/null
  fi
else
  echo "fido: not root, no cryptsetup or no plugin: the LUKS2 checks skipped" >&2
fi

# three wrong PINs in a row: the authenticator takes none until it is
# plugged in again (CTAP 2.1, PIN_AUTH_BLOCKED), and says so; last, as
# a hardware authenticator is of no use afterwards (soft-fido2 takes the
# right PIN again at once, so that is not checked)
ok 2 "a wrong PIN, once" nqf "$Q" 0000 "" vault list v.nqv --pass-fd 3 --weak --fido2-dev "$dev" --fido2-pin-fd 4
ok 2 "twice" nqf "$Q" 0000 "" vault list v.nqv --pass-fd 3 --weak --fido2-dev "$dev" --fido2-pin-fd 4
has err "wrong FIDO2 PIN (" "the second, with the tries left"
ok 2 "three times" nqf "$Q" 0000 "" vault list v.nqv --pass-fd 3 --weak --fido2-dev "$dev" --fido2-pin-fd 4
has err "plug it in again" "says the authenticator wants plugging in again"

echo "fido: $n checks, $bad failed"
[ "$bad" = 0 ]
