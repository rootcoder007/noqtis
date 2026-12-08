#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The profiles (noqtis-profiles(7)) through the tool: keys of each
# profile, box/unbox and enc/dec round trips with the profile KEMs, sign
# and verify with the profile signatures, and what must be refused: a
# wrong key, any one KEM part of a boxed stream changed, any one part of
# a signature changed, a stream cut, reordered, tampered or extended,
# keys of another profile, and a profile name that is not one. POSIX sh
# only (runs under busybox).
#   tests/cli/prof.sh <noqtis>
set -u
nq=$1
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
w=${TMPDIR:-/tmp}/nqprof.$$
rm -rf "$w"
mkdir -p "$w" || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
cd "$w" || exit 2
unset NOQTIS_PROFILE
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
    sed 's/^/  out: /' "$w/out" >&2
    sed 's/^/  err: /' "$w/err" >&2
  fi
}

# eq <a> <b>: both readable and the same bytes, by the tool's own digest
# (a small container image has no cmp)
eq() {
  [ -r "$1" ] && [ -r "$2" ] &&
    [ "$("$nq" hash <"$1")" = "$("$nq" hash <"$2")" ]
}
# same <a> <b> <what> / differ <a> <b> <what>
same() {
  n=$((n + 1))
  eq "$1" "$2" || { bad=$((bad + 1)); echo "FAIL $3: files differ" >&2; }
}
differ() {
  n=$((n + 1))
  if eq "$1" "$2"; then bad=$((bad + 1)); echo "FAIL $3: files are the same" >&2; fi
}

# no <path> <what>: nothing is at path
no() {
  n=$((n + 1))
  if [ -e "$1" ]; then bad=$((bad + 1)); echo "FAIL $2: $1 exists" >&2; fi
}

# flip <file> <offset>: the byte at offset, changed
flip() {
  # awk reads the number: OpenBSD's od pads it with zeros (082, octal to
  # ksh), and NetBSD's sh refused the number od wrote there; macOS's od
  # writes a second, empty line, so only the first number counts
  v=$(od -An -tu1 -j "$2" -N1 "$1" | awk 'NF { print ($1 + 1) % 256; exit }')
  printf "\\$(printf %o "$v")" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}

# cut <in> <skip> <count> appended to <out>
cut1() {
  dd if="$1" bs=1 skip="$2" count="$3" 2>/dev/null >>"$4"
}

size() {
  wc -c <"$1" | tr -d ' '
}

# a message of 4000 bytes: three chunks of 1024 and a last of 928
dd if=/dev/urandom of=m bs=1000 count=4 2>/dev/null

# ---- names ----
ok 2 "a profile that is not one" "$nq" keygen --profile huge -a sig -o x
NOQTIS_PROFILE=huge
export NOQTIS_PROFILE
ok 2 "NOQTIS_PROFILE that is not one" "$nq" keygen -a kem -o x
unset NOQTIS_PROFILE
ok 2 "--with-hqc without max" "$nq" keygen --profile standard --with-hqc -a kem -o x
ok 2 "--with-hqc for a signature key" "$nq" keygen --profile max --with-hqc -a sig -o x
ok 2 "an algorithm outside the profile" "$nq" keygen --profile max -a ML-KEM-1024 -o x
no x "nothing written for a refused keygen"

# ---- keys ----
ok 0 "standard KEM key" "$nq" keygen --profile standard -a kem -o sk
ok 0 "max KEM key" "$nq" keygen --profile max -a kem -o mk
ok 0 "max KEM key with HQC" "$nq" keygen --profile max --with-hqc -a kem -o hk
ok 0 "standard signature key" "$nq" keygen --profile standard -a sig -o ss
ok 0 "max signature key" "$nq" keygen --profile max -a sig -o ms
NOQTIS_PROFILE=max
export NOQTIS_PROFILE
ok 0 "NOQTIS_PROFILE=max picks the KEM" "$nq" keygen -a kem --force -o mk2
unset NOQTIS_PROFILE
n=$((n + 1))
head -1 mk2.pub | grep -q "X448+ML-KEM-1024+FrodoKEM-1344-SHAKE pub" ||
  { bad=$((bad + 1)); echo "FAIL NOQTIS_PROFILE key: $(head -1 mk2.pub)" >&2; }

# ---- box per profile: round trip, wrong key, each KEM part, the stream ----
# kem key, profile, KEM part ciphertext lengths in order (the group last)
for t in "sk standard 1088 15792 32" "mk max 1568 21696 56" \
  "hk max 1568 21696 14421 56"; do
  set -- $t
  k=$1
  p=$2
  shift 2
  ok 0 "$k: box" "$nq" box --profile "$p" --chunk 1024 -p "$k.pub" -o "$k.box" m
  ok 0 "$k: unbox" "$nq" unbox -k "$k" -o "$k.out" "$k.box"
  same m "$k.out" "$k: round trip"
  rm -f "$k.out"
  other=mk
  [ "$k" = mk ] && other=hk
  ok 2 "$k: another key" "$nq" unbox -k "$other" -o "$k.out" "$k.box"
  no "$k.out" "$k: nothing from another key"
  # the header is 17 bytes, then each part's ciphertext
  off=17
  i=0
  for l in "$@"; do
    i=$((i + 1))
    cp "$k.box" c.box
    flip c.box $((off + l / 2))
    ok 2 "$k: KEM part $i changed" "$nq" unbox -k "$k" -o c.out c.box
    no c.out "$k: nothing from KEM part $i changed"
    off=$((off + l))
  done
  # the chunks: 3 of 1024 + 16, the last of 928 + 16
  h=$off
  c=1040
  # cut at a chunk's end, and in a chunk
  rm -f c.box
  cut1 "$k.box" 0 $((h + 2 * c)) c.box
  ok 2 "$k: cut at a chunk end" "$nq" unbox -k "$k" -o c.out c.box
  no c.out "$k: nothing from a cut stream"
  rm -f c.box
  cut1 "$k.box" 0 $((h + 3 * c + 100)) c.box
  ok 2 "$k: cut in the last chunk" "$nq" unbox -k "$k" -o c.out c.box
  # the last chunk dropped
  rm -f c.box
  cut1 "$k.box" 0 $((h + 3 * c)) c.box
  ok 2 "$k: last chunk dropped" "$nq" unbox -k "$k" -o c.out c.box
  # chunks 1 and 2 swapped
  rm -f c.box
  cut1 "$k.box" 0 $((h + c)) c.box
  cut1 "$k.box" $((h + 2 * c)) $c c.box
  cut1 "$k.box" $((h + c)) $c c.box
  cut1 "$k.box" $((h + 3 * c)) 944 c.box
  n=$((n + 1))
  [ "$(size c.box)" = "$(size "$k.box")" ] || { bad=$((bad + 1)); echo "FAIL $k: swap" >&2; }
  ok 2 "$k: chunks reordered" "$nq" unbox -k "$k" -o c.out c.box
  no c.out "$k: nothing from a reordered stream"
  # a chunk repeated in place of the next
  rm -f c.box
  cut1 "$k.box" 0 $((h + 2 * c)) c.box
  cut1 "$k.box" $((h + c)) $c c.box
  cut1 "$k.box" $((h + 3 * c)) 944 c.box
  ok 2 "$k: a chunk repeated" "$nq" unbox -k "$k" -o c.out c.box
  # a byte of a chunk, of a tag, of the header's nonce prefix
  for at in $((h + c + 5)) $((h + 3 * c + 940)) 12; do
    cp "$k.box" c.box
    flip c.box "$at"
    ok 2 "$k: byte $at changed" "$nq" unbox -k "$k" -o c.out c.box
    no c.out "$k: nothing from byte $at changed"
  done
  # bytes after the end
  cp "$k.box" c.box
  printf x >>c.box
  ok 2 "$k: a byte after the end" "$nq" unbox -k "$k" -o c.out c.box
  # through a pipe, the same bytes in and out
  "$nq" box -p "$k.pub" -o - - <m 2>/dev/null | "$nq" unbox -k "$k" -o - - >p.out 2>/dev/null
  same m p.out "$k: through pipes"
done
ok 2 "a standard key under --profile max" "$nq" box --profile max -p sk.pub -o x m
ok 2 "a max key under --profile standard" "$nq" box --profile standard -p mk.pub -o x m
NOQTIS_PROFILE=standard
export NOQTIS_PROFILE
ok 2 "a max key under NOQTIS_PROFILE=standard" "$nq" box -p mk.pub -o x m
ok 0 "two standard recipients under NOQTIS_PROFILE" "$nq" box -p sk.pub -p sk.pub -o two.box m
unset NOQTIS_PROFILE
no x "nothing written for a refused box"
ok 0 "two recipients: unbox" "$nq" unbox -k sk -o two.out two.box
same m two.out "two recipients: round trip"

# ---- enc / dec ----
ok 0 "max: enc" "$nq" enc --profile max -p hk.pub -o ct ss1
ok 0 "max: dec" "$nq" dec -k hk -o ss2 ct
same ss1 ss2 "max: the same secret"
cp ct ct2
flip ct2 100
ok 0 "max: dec of a changed ciphertext" "$nq" dec -k hk -o ss3 ct2
differ ss1 ss3 "max: implicit rejection gives another secret"
ok 2 "enc: another profile's key" "$nq" enc --profile standard -p hk.pub -o ct4 ss4

# ---- sign / verify (SLH-DSA-SHAKE-256s takes a while to sign) ----
# key, profile, part lengths (SLH-DSA, ML-DSA, EdDSA)
for t in "ss standard 7856 3309 64" "ms max 29792 4627 114"; do
  set -- $t
  k=$1
  p=$2
  shift 2
  ok 0 "$k: sign" "$nq" sign --profile "$p" -k "$k" -o "$k.sig" m
  ok 0 "$k: verify" "$nq" verify -p "$k.pub" -s "$k.sig" m
  ok 1 "$k: another message" "$nq" verify -p "$k.pub" -s "$k.sig" "$k.pub"
  other=ss
  [ "$k" = ss ] && other=ms
  ok 1 "$k: another key" "$nq" verify -p "$other.pub" -s "$k.sig" m
  off=0
  i=0
  for l in "$@"; do
    i=$((i + 1))
    cp "$k.sig" c.sig
    flip c.sig $((off + l / 2))
    ok 1 "$k: signature part $i changed" "$nq" verify -p "$k.pub" -s c.sig m
    off=$((off + l))
  done
done
ok 2 "sign: another profile's key" "$nq" sign --profile max -k ss -o x.sig m
no x.sig "nothing written for a refused sign"
ok 2 "box --sign: another profile's signer" "$nq" box --profile standard -p sk.pub -s ms -o x m

# ---- seal, pgp ----
mkdir cap
cp m cap/m
ok 0 "seal with the standard profile" "$nq" seal --profile standard -k ss -p ss.pub cap
ok 0 "check the sealed folder" "$nq" check -p ss.pub cap
ok 2 "seal: another profile's key" "$nq" seal --profile max -k ss -p ss.pub cap
ok 0 "pgp keygen --profile standard" "$nq" pgp keygen -n "P <p@example.org>" --profile standard -o pg
ok 2 "pgp keygen --profile max with a subkey (not available)" "$nq" pgp keygen -n "P <p@example.org>" --profile max -o pg2
no pg2 "nothing written for pgp max with a subkey"
ok 2 "pgp keygen --profile max -a mldsa65-ed25519" "$nq" pgp keygen -n "P <p@example.org>" --profile max --sign-only -a mldsa65-ed25519 -o pg2
no pg2 "nothing written for pgp max with another -a"
ok 0 "pgp keygen --profile max --sign-only" "$nq" pgp keygen -n "P <p@example.org>" --profile max --sign-only -o pg3
ok 0 "pgp show: the max key" "$nq" pgp show pg3.pub
if ! grep -q mldsa87-ed448 "$w/out"; then bad=$((bad + 1)); echo "FAIL pgp show pg3.pub: not mldsa87-ed448" >&2; fi
n=$((n + 1))

echo "prof: $n checks, $bad failed"
[ "$bad" = 0 ]
