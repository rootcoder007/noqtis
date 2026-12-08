#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# noqtis luks and the token plugin end to end, on LUKS2 volumes in
# files: enroll; open through cryptsetup itself (the plugin, a 1 GiB
# record) and through noqtis luks open; a wrong passphrase refused; a
# key file and a SoftHSM2 token key as factors, each left out, wrong or
# absent; recovery with the recovery key, from the token and from a
# file kept apart; the token's JSON changed (refused, by validate and
# by open); list, remove, and the last keyslot kept. Needs root,
# cryptsetup, the dm-crypt module, softhsm2-util and pkcs11-tool: run
# it in a privileged container (tests/cli/luks.ctr), else it exits 77
# (skipped). rekey: a new volume key, offline, online and resumed after
# SIGTERM and SIGKILL, the old header's key reading the data no more.
# FIDO2 is tests/cli/fido.sh. POSIX sh.
#   tests/cli/luks.sh <noqtis> <libcryptsetup-token-noqtis.so>
set -u
nq=$1
plug=$2
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
case $plug in /*) ;; *) plug=$(pwd)/$plug ;; esac
[ "$(id -u)" = 0 ] || { echo "luks: not root, skipped"; exit 77; }
for c in cryptsetup softhsm2-util pkcs11-tool losetup; do
  command -v $c >/dev/null 2>&1 || { echo "luks: no $c, skipped"; exit 77; }
done
[ -e /dev/mapper/control ] || { echo "luks: no device mapper, skipped"; exit 77; }
w=${TMPDIR:-/tmp}/nqluks.$$
rm -rf "$w"
mkdir -p "$w/tok" || exit 2
names=""
cleanup() {
  for m in $names; do cryptsetup close "$m" 2>/dev/null; done
  rm -rf "$w"
}
trap cleanup EXIT INT TERM
cd "$w" || exit 2
cp "$plug" tok/libcryptsetup-token-noqtis.so
export NOQTIS_CRYPTSETUP_TOKENS="$w/tok"
X="--external-tokens-path $w/tok"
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
  grep -q -- "$2" "$1" || { bad=$((bad + 1)); echo "FAIL $3: no \"$2\" in $1" >&2; sed 's/^/  /' "$1" >&2; }
}
isopen() {
  n=$((n + 1))
  if [ "$2" = yes ]; then
    [ -b "/dev/mapper/$1" ] || { bad=$((bad + 1)); echo "FAIL $3: $1 not open" >&2; }
  else
    [ ! -e "/dev/mapper/$1" ] || { bad=$((bad + 1)); echo "FAIL $3: $1 is open" >&2; }
  fi
}
shut() { cryptsetup close "$1" 2>/dev/null; }
# nok <what> <command...>: any exit but 0 (cryptsetup's own codes)
nok() {
  what=$1
  shift
  n=$((n + 1))
  if "$@" >"$w/out" 2>"$w/err"; then
    bad=$((bad + 1))
    echo "FAIL $what: exit 0, expected a refusal" >&2
  fi
}

P='correct horse battery staple luks'
Q='not the passphrase of this volume'
printf %s "old volume passphrase" > old
# a volume: LUKS2 in a file, a passphrase keyslot (PBKDF2 at its floor,
# so the test runs fast); $2: the metadata size
mkvol() {
  rm -f "$1"
  truncate -s 40M "$1"
  cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 \
    --pbkdf-force-iterations 1000 --luks2-metadata-size "$2" \
    --key-file old "$1" >/dev/null 2>&1
}
# nq luks with the passphrase $1 on descriptor 3 and the old one on 4
lk() {
  pp=$1
  shift
  "$nq" luks "$@" 3<<EOF 4<old
$pp
EOF
}
names="nqa nqb nqc nqd nqe nqf"

mkvol v1.img 16k || { echo "luks: luksFormat failed (no loop devices?), skipped"; exit 77; }
mkvol v2.img 256k

# a passphrase alone, at 1 GiB: cryptsetup opens it through the plugin
ok 2 "a weak passphrase refused" sh -c "echo 123456 | '$nq' luks enroll v1.img --pass-fd 0 --luks-pass-fd 4 4<old"
has err "refused" "the check refuses"
ok 0 "enroll" lk "$P" enroll v1.img --pass-fd 3 --luks-pass-fd 4
has out "token 0, keyslot 1" "enroll names the token and keyslot"
ok 0 "list" "$nq" luks list v1.img
has out "token 0: noqtis, keyslot 1" "list"
ok 0 "luksDump runs the plugin's dump" cryptsetup luksDump $X v1.img
has out "Argon2id:   1024 MiB" "the dump names the cost"
ok 0 "cryptsetup open through the token" sh -c "printf '%s' '$P' | cryptsetup open $X --token-only --token-type noqtis v1.img nqa"
isopen nqa yes "cryptsetup opened it"
shut nqa
nok "cryptsetup, a wrong passphrase" sh -c "printf '%s' '$Q' | cryptsetup open $X --token-only --token-type noqtis --tries 1 v1.img nqa"
isopen nqa no "not opened"
ok 0 "noqtis luks open" lk "$P" open v1.img nqb --pass-fd 3
isopen nqb yes "noqtis luks open opened it"
shut nqb
ok 1 "noqtis luks open, a wrong passphrase" lk "$Q" open v1.img nqb --pass-fd 3
has err "wrong passphrase" "says so"
isopen nqb no "not opened"

# the token's JSON changed: a byte of the record, an unknown field, a
# version; refused by validate (import) and by open
cryptsetup token export --token-id 0 v1.img > t.json
# a base64 letter of the record near its end (the tag) changed
sed -E 's/("noqtis-unlock":"[^"]*)A(.....")/\1B\2/; t; s/("noqtis-unlock":"[^"]*)[^A](.....")/\1A\2/' t.json > t2.json
sed 's/"noqtis-version":1/"noqtis-version":2/' t.json > t3.json
sed 's/"type":"noqtis",/"type":"noqtis","extra":1,/' t.json > t4.json
ok 0 "remove the token to put another" cryptsetup token remove --token-id 0 v1.img
nok "a changed version refused on import (validate)" cryptsetup token import $X --token-id 0 --json-file t3.json v1.img
nok "an unknown field refused on import" cryptsetup token import $X --token-id 0 --json-file t4.json v1.img
# without the plugin cryptsetup takes it; the plugin then refuses it
ok 0 "a changed tag in" cryptsetup token import --token-id 0 --json-file t2.json v1.img
ok 1 "open refuses the changed record" lk "$P" open v1.img nqb --pass-fd 3
isopen nqb no "not opened"
ok 0 "remove it" cryptsetup token remove --token-id 0 v1.img
ok 0 "a changed version in (no plugin)" cryptsetup token import --token-id 0 --json-file t3.json v1.img
ok 2 "open refuses a token of another version" lk "$P" open v1.img nqb --pass-fd 3
has err "accepts" "says why"
ok 0 "remove it" cryptsetup token remove --token-id 0 v1.img
ok 0 "the original back" cryptsetup token import --token-id 0 --json-file t.json v1.img
ok 0 "opens again" lk "$P" open v1.img nqb --pass-fd 3
shut nqb

# remove; the last keyslot is kept
ok 0 "remove the token and its keyslot" "$nq" luks remove v1.img --token 0
ok 0 "list" "$nq" luks list v1.img
has out "no noqtis token" "gone"
nok "the keyslot is gone too" sh -c "printf '%s' '$P' | cryptsetup open $X --token-only v1.img nqa"
ok 0 "enroll again (weak, 8 MiB)" lk "$P" enroll v1.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak
ok 0 "kill the old keyslot" cryptsetup luksKillSlot -q v1.img 0
ok 2 "the last keyslot is not removed" "$nq" luks remove v1.img --token 0
has err "last" "says why"
nok "cryptsetup refuses a record under 1 GiB" sh -c "printf '%s' '$P' | cryptsetup open $X --token-only --token-type noqtis --tries 1 v1.img nqa"
ok 1 "noqtis without --weak too" lk "$P" open v1.img nqb --pass-fd 3
ok 0 "noqtis with --weak opens it" lk "$P" open v1.img nqb --pass-fd 3 --weak
shut nqb

# a key file as the second factor
mkvol v1.img 16k
head -c 64 /dev/urandom > kf
head -c 64 /dev/urandom > kf2
ok 0 "enroll with a key file" lk "$P" enroll v1.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak --key-file kf
ok 2 "the key file left out" lk "$P" open v1.img nqc --pass-fd 3 --weak
has err "key file" "asks for it"
ok 1 "another key file" lk "$P" open v1.img nqc --pass-fd 3 --weak --key-file kf2
isopen nqc no "not opened"
nok "cryptsetup alone cannot give a key file" sh -c "printf '%s' '$P' | cryptsetup open $X --token-only --token-type noqtis --tries 1 v1.img nqc"
ok 0 "both" lk "$P" open v1.img nqc --pass-fd 3 --weak --key-file kf
isopen nqc yes "opened"
shut nqc
# the key file's path in the token: cryptsetup alone reads it, and only
# a file root owns that no one else may write
ok 0 "remove it" "$nq" luks remove v1.img --token 0
ok 2 "--key-file-in-token wants --key-file" lk "$P" enroll v1.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak --key-file-in-token
chmod 600 kf
ok 0 "enroll with the key file's path in the token" lk "$P" enroll v1.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak --key-file kf --key-file-in-token
cryptsetup token export --token-id 0 v1.img > tk.json
has tk.json "\"noqtis-key-file\":\"$w/kf\"" "the path is in the token"
# a record under 1 GiB: cryptsetup refuses it whatever the factors, so
# the plugin is asked through noqtis luks open without --key-file
ok 0 "noqtis luks open, the key file from the token" lk "$P" open v1.img nqc --pass-fd 3 --weak
isopen nqc yes "opened from the path"
shut nqc
chmod 666 kf
ok 1 "a key file others may write is refused" lk "$P" open v1.img nqc --pass-fd 3 --weak
has err "refused" "says why"
chmod 600 kf
ok 0 "remove it" "$nq" luks remove v1.img --token 0

# a SoftHSM2 token's Ed25519 key as the second factor
export SOFTHSM2_CONF="$w/softhsm2.conf"
mkdir -p "$w/hsm"
echo "directories.tokendir = $w/hsm" > "$SOFTHSM2_CONF"
mod=
for m in /usr/lib64/pkcs11/libsofthsm2.so /usr/lib/softhsm/libsofthsm2.so \
  /usr/lib/*/softhsm/libsofthsm2.so; do
  [ -f "$m" ] && { mod=$m; break; }
done
if [ -n "$mod" ]; then
  hs=$(softhsm2-util --init-token --free --label nq --pin 1234 --so-pin 5678 |
    sed -n 's/.*to slot \([0-9]*\).*/\1/p')
  pkcs11-tool --module "$mod" --login --pin 1234 --keypairgen \
    --key-type EC:edwards25519 --label lk --id 01 >/dev/null 2>&1
  ok 0 "enroll with the token" sh -c "'$nq' luks enroll v2.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak --token-module '$mod' --token-slot $hs --token-label lk --pin-fd 5 3<<EOF 4<old 5<<EOG
$P
EOF
1234
EOG"
  has err "PKCS #11" "the factor named"
  ok 0 "open with the PIN" sh -c "'$nq' luks open v2.img nqd --pass-fd 3 --weak --pin-fd 5 3<<EOF 5<<EOG
$P
EOF
1234
EOG"
  isopen nqd yes "opened with the token"
  shut nqd
  ok 1 "a wrong PIN" sh -c "'$nq' luks open v2.img nqd --pass-fd 3 --weak --pin-fd 5 3<<EOF 5<<EOG
$P
EOF
0000
EOG"
  isopen nqd no "not opened"
  ok 1 "the token, a wrong passphrase" sh -c "'$nq' luks open v2.img nqd --pass-fd 3 --weak --pin-fd 5 3<<EOF 5<<EOG
$Q
EOF
1234
EOG"
  # the token absent: another token folder, empty
  mkdir -p "$w/hsm2"
  echo "directories.tokendir = $w/hsm2" > "$w/softhsm2b.conf"
  ok 2 "the token absent" sh -c "SOFTHSM2_CONF='$w/softhsm2b.conf' '$nq' luks open v2.img nqd --pass-fd 3 --weak --pin-fd 5 3<<EOF 5<<EOG
$P
EOF
1234
EOG"
  has err "not here" "says the token is not here"
  isopen nqd no "not opened without the token"
  ok 0 "remove it" "$nq" luks remove v2.img --token 0
  # cryptsetup's own prompt: the passphrase, a space, the token's PIN
  ok 0 "enroll with the token at 1 GiB" sh -c "'$nq' luks enroll v2.img --pass-fd 3 --luks-pass-fd 4 --token-module '$mod' --token-slot $hs --token-label lk --pin-fd 5 3<<EOF 4<old 5<<EOG
$P
EOF
1234
EOG"
  cryptsetup token export --token-id 0 v2.img > tp.json
  has tp.json '"noqtis-pins":\["pkcs11"\]' "the token says a PIN follows"
  ok 0 "cryptsetup open with the PIN in the prompt" sh -c "printf '%s 1234' '$P' | cryptsetup open $X --token-only --token-type noqtis v2.img nqd"
  isopen nqd yes "cryptsetup opened a PIN-protected token's volume"
  shut nqd
  nok "cryptsetup, a wrong PIN" sh -c "printf '%s 0000' '$P' | cryptsetup open $X --token-only --token-type noqtis --tries 1 v2.img nqd"
  isopen nqd no "not opened"
  nok "cryptsetup, no PIN" sh -c "printf '%s' '$P' | cryptsetup open $X --token-only --token-type noqtis --tries 1 v2.img nqd"
  isopen nqd no "not opened"
  ok 0 "remove it" "$nq" luks remove v2.img --token 0
else
  echo "luks: no libsofthsm2.so, the token checks skipped" >&2
fi

# recovery: in the token (a header of 256 KiB holds it), and in a file
# (the default 16 KiB header does not)
ok 0 "a recovery key" "$nq" recovery keygen -o rk --no-pass
ok 0 "another" "$nq" recovery keygen -o rk2 --no-pass
ok 0 "enroll with recovery in the token" lk "$P" enroll v2.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak --key-file kf --recovery-pub rk.pub
has out "with a recovery key" "says so"
ok 0 "recovery open" "$nq" luks open v2.img nqe --recovery-key rk
isopen nqe yes "opened by the recovery key alone"
shut nqe
ok 1 "another recovery key" "$nq" luks open v2.img nqe --recovery-key rk2
isopen nqe no "not opened"
mkvol v3.img 16k
ok 2 "recovery does not fit a 16 KiB header" lk "$P" enroll v3.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak --recovery-pub rk.pub
has err "recovery-out" "names --recovery-out"
ok 0 "list" "$nq" luks list v3.img
has out "no noqtis token" "no token stays"
ok 0 "dump" cryptsetup luksDump v3.img
n=$((n + 1))
if grep -q "^  1: luks2" out; then bad=$((bad + 1)); echo "FAIL the keyslot stayed" >&2; fi
ok 0 "enroll with the wrapping in a file" lk "$P" enroll v3.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak --recovery-pub rk.pub --recovery-out v3.rec
ok 2 "recovery without the file" "$nq" luks open v3.img nqf --recovery-key rk
has err "recovery-in" "names --recovery-in"
ok 0 "recovery with the file" "$nq" luks open v3.img nqf --recovery-key rk --recovery-in v3.rec
isopen nqf yes "opened"
shut nqf
cp v3.rec v3x.rec
printf 'x' | dd of=v3x.rec bs=1 seek=200 conv=notrunc 2>/dev/null
ok 1 "a changed wrapping file" "$nq" luks open v3.img nqf --recovery-key rk --recovery-in v3x.rec
# the wrapping of another volume: bound to its UUID
ok 1 "another volume's wrapping" "$nq" luks open v2.img nqf --recovery-key rk --recovery-in v3.rec
isopen nqf no "not opened"
# another wrapping of this volume (a second token's) is not the file the
# first token was enrolled with: its hash is in the token
ok 0 "a second token, its wrapping in another file" lk "$P" enroll v3.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak --recovery-pub rk.pub --recovery-out v3b.rec
ok 1 "the second's file for the first token" "$nq" luks open v3.img nqf --recovery-key rk --recovery-in v3b.rec --token 0
has err "not the one enrolled" "says the file is another"
isopen nqf no "not opened"

# the default 16 KiB header grown to hold the wrapping: the data and
# the old passphrase as they were, recovery from the token alone
mkvol v4.img 16k
cryptsetup open --key-file old v4.img nqf >/dev/null 2>&1
head -c 1048576 /dev/urandom > data
dd if=data of=/dev/mapper/nqf bs=65536 2>/dev/null
shut nqf
cryptsetup luksDump v4.img | sed -n 's/^UUID:[[:space:]]*//p' > uuid1
ok 2 "--grow-header goes with --recovery-pub" lk "$P" enroll v4.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak --grow-header v4.bak
ok 0 "enroll, the header grown" lk "$P" enroll v4.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak --recovery-pub rk.pub --grow-header v4.bak
has out "with a recovery key" "the wrapping is in the token"
n=$((n + 1))
[ -s v4.bak ] || { bad=$((bad + 1)); echo "FAIL no header backup" >&2; }
ok 0 "dump" cryptsetup luksDump v4.img
has out "Metadata area:[[:space:]]*131072" "the metadata is 128 KiB"
cryptsetup luksDump v4.img | sed -n 's/^UUID:[[:space:]]*//p' > uuid2
n=$((n + 1))
cmp -s uuid1 uuid2 || { bad=$((bad + 1)); echo "FAIL the UUID changed" >&2; }
ok 0 "the old passphrase opens it" cryptsetup open --key-file old v4.img nqf
n=$((n + 1))
cmp -s data /dev/mapper/nqf -n 1048576 2>/dev/null ||
  { head -c 1048576 /dev/mapper/nqf | cmp -s - data; } ||
  { bad=$((bad + 1)); echo "FAIL the data changed" >&2; }
shut nqf
ok 0 "recovery from the grown header" "$nq" luks open v4.img nqf --recovery-key rk
isopen nqf yes "opened by the recovery key"
shut nqf
ok 0 "the noqtis passphrase too" lk "$P" open v4.img nqf --pass-fd 3 --weak
shut nqf
# a volume of two keyslots: growing would lose one, refused
mkvol v5.img 16k
printf %s other > old2
cryptsetup luksAddKey -q --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file old v5.img old2 >/dev/null 2>&1
ok 2 "--grow-header refuses a second keyslot" lk "$P" enroll v5.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak --recovery-pub rk.pub --grow-header v5.bak
has err "one keyslot" "says why"

# rekey: a new volume key, the data reencrypted (LUKS2 reencryption). An
# old header (a backup taken before) with the old passphrase opens the
# volume, but its key decrypts the data no more; the data reads the same
# through the new key; the noqtis token is enrolled again and the old
# key's keyslots and token are gone
# sumv <volume> <name>: SHA-256 of the volume's data, opened with "old"
sumv() {
  cryptsetup open --key-file old "$1" "$2" >/dev/null 2>&1 || { echo none; return; }
  sha256sum < "/dev/mapper/$2" | cut -d' ' -f1
  shut "$2"
}
# fill <volume> <name>: random data at the start and near the end
fill() {
  cryptsetup open --key-file old "$1" "$2" >/dev/null 2>&1
  head -c 4194304 /dev/urandom | dd of="/dev/mapper/$2" bs=65536 2>/dev/null
  sz=$(blockdev --getsize64 "/dev/mapper/$2")
  head -c 1048576 /dev/urandom |
    dd of="/dev/mapper/$2" bs=65536 seek=$((sz / 65536 - 32)) 2>/dev/null
  shut "$2"
}
names="$names nqg nqh nqi"
mkvol v6.img 16k
fill v6.img nqg
s0=$(sumv v6.img nqg)
cryptsetup luksHeaderBackup v6.img --header-backup-file v6.hdr
ok 0 "enroll before the rekey" lk "$P" enroll v6.img --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak
ok 0 "the old header opens it now" cryptsetup open --header v6.hdr --key-file old v6.img nqg
n=$((n + 1))
[ "$(sha256sum < /dev/mapper/nqg | cut -d' ' -f1)" = "$s0" ] || { bad=$((bad + 1)); echo "FAIL the old header reads the data before the rekey" >&2; }
shut nqg
ok 2 "rekey wants --luks-pass-fd" lk "$P" rekey v6.img --pass-fd 3 --kdf-mib 8 --weak
ok 0 "rekey" lk "$P" rekey v6.img --luks-pass-fd 4 --pass-fd 3 --kdf-mib 8 --weak
has out "new volume key" "says so"
has out "with a new noqtis token" "and the token"
n=$((n + 1))
[ "$(sumv v6.img nqg)" = "$s0" ] || { bad=$((bad + 1)); echo "FAIL the data after the rekey" >&2; }
ok 0 "the old header and passphrase still open a mapping" cryptsetup open --header v6.hdr --key-file old v6.img nqg
n=$((n + 1))
[ "$(sha256sum < /dev/mapper/nqg | cut -d' ' -f1)" != "$s0" ] || { bad=$((bad + 1)); echo "FAIL the old header's key still reads the data" >&2; }
shut nqg
ok 0 "the new noqtis token opens it" lk "$P" open v6.img nqg --pass-fd 3 --weak
isopen nqg yes "opened through the new token"
shut nqg
ok 0 "list" "$nq" luks list v6.img
n=$((n + 1))
[ "$(grep -c ': noqtis' out)" = 1 ] || { bad=$((bad + 1)); echo "FAIL not one noqtis token after the rekey" >&2; cat out >&2; }
cryptsetup luksDump v6.img > dump6
n=$((n + 1))
[ "$(grep -c '^  [0-9]*: luks2' dump6)" = 2 ] || { bad=$((bad + 1)); echo "FAIL not two keyslots after the rekey" >&2; cat dump6 >&2; }
n=$((n + 1))
if grep -qi reencrypt dump6; then bad=$((bad + 1)); echo "FAIL a reencryption left in the header" >&2; fi
ok 1 "rekey with a wrong passphrase" sh -c "printf %s wrong > wrongp; '$nq' luks rekey v6.img --luks-pass-fd 4 4<wrongp"
# online: the volume open, its mapping named (a loop device, so that
# cryptsetup sees the device the mapping is on)
mkvol v8.img 16k
fill v8.img nqh
s8=$(sumv v8.img nqh)
l8=$(losetup -f --show v8.img)
cryptsetup open --key-file old "$l8" nqh
ok 0 "a token on it" lk "$P" enroll "$l8" --pass-fd 3 --luks-pass-fd 4 --kdf-mib 8 --weak
ok 0 "rekey online" lk "$P" rekey "$l8" nqh --luks-pass-fd 4
has err "noqtis luks enroll adds one" "says the old token went"
ok 0 "list" "$nq" luks list "$l8"
has out "no noqtis token" "no token of the old key left"
n=$((n + 1))
[ "$(sha256sum < /dev/mapper/nqh | cut -d' ' -f1)" = "$s8" ] || { bad=$((bad + 1)); echo "FAIL the data through the open mapping" >&2; }
shut nqh
losetup -d "$l8"
n=$((n + 1))
[ "$(sumv v8.img nqh)" = "$s8" ] || { bad=$((bad + 1)); echo "FAIL the data after an online rekey" >&2; }
# interrupted (SIGTERM: stopped cleanly; SIGKILL: a crash) and resumed
for sg in TERM KILL; do
  rm -f v7.img
  truncate -s 1G v7.img
  cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
    --key-file old v7.img >/dev/null 2>&1
  fill v7.img nqi
  s7=$(sumv v7.img nqi)
  t0=$(date +%s%N)
  "$nq" luks rekey v7.img --luks-pass-fd 4 4<old >/dev/null 2>"$w/rk.err" &
  pid=$!
  # (luksDump waits for the rekey's lock: no way to watch it from here)
  sleep 0.5
  kill -$sg $pid 2>/dev/null
  wait $pid
  e=$?
  n=$((n + 1))
  if [ "$e" = 0 ]; then
    bad=$((bad + 1)); echo "FAIL rekey not interrupted by SIG$sg (finished first)" >&2
  fi
  if [ $sg = TERM ]; then
    has "$w/rk.err" "again to resume" "SIGTERM: says how to resume"
  fi
  ok 0 "interrupted by SIG$sg: luksDump" cryptsetup luksDump v7.img
  has out "reencrypt" "a reencryption under way after SIG$sg"
  n=$((n + 1))
  [ "$(sumv v7.img nqi)" = "$s7" ] || { bad=$((bad + 1)); echo "FAIL the data mid-way (SIG$sg)" >&2; }
  ok 0 "resumed after SIG$sg" lk "$P" rekey v7.img --luks-pass-fd 4
  echo "luks: rekey stopped by SIG$sg and resumed, $(( ($(date +%s%N) - t0) / 1000000 )) ms in all" >&2
  has err "resuming" "says it resumes"
  has out "new volume key" "and ends"
  n=$((n + 1))
  [ "$(sumv v7.img nqi)" = "$s7" ] || { bad=$((bad + 1)); echo "FAIL the data after the resumed rekey (SIG$sg)" >&2; }
  ok 0 "dump" cryptsetup luksDump v7.img
  n=$((n + 1))
  if grep -qi reencrypt out; then bad=$((bad + 1)); echo "FAIL a reencryption left after SIG$sg" >&2; fi
done
rm -f v7.img

echo "luks: $n checks, $bad failed"
[ "$bad" = 0 ]
