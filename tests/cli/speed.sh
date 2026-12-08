#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# noqtis speed: each kind of algorithm (signature, KEM, hybrid KEM,
# hash) in text and JSON, --seconds and what it refuses, unknown and
# repeated names, the default set, and, through the tool with its test
# hooks, an operation that fails (NQTESTFAIL=speed:<n>). POSIX sh only;
# python3, where there is one, also parses the JSON.
#   tests/cli/speed.sh <noqtis> [<noqtis with test hooks> | -]
set -u
nq=$1
nqt=${2:--}
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
w=${TMPDIR:-/tmp}/nqspeed.$$
rm -rf "$w"
mkdir -p "$w" || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
cd "$w" || exit 2
n=0
bad=0
py=
command -v python3 >/dev/null 2>&1 && py=python3
s=0.01

# eq <what> <got> <want>
eq() {
  n=$((n + 1))
  if [ "$2" != "$3" ]; then
    bad=$((bad + 1))
    printf 'FAIL %s:\n  got:  %s\n  want: %s\n' "$1" "$2" "$3" >&2
  fi
}

# has <what> <file> <text>: the file holds the text
has() {
  n=$((n + 1))
  if ! grep -qF -- "$3" "$2"; then
    bad=$((bad + 1))
    echo "FAIL $1: no $3 in" >&2
    sed 's/^/  /' "$2" >&2
  fi
}

# rows <file> <alg>: the text lines of alg
rows() {
  grep -c "^$2 " "$1"
}

# text: a signature, a KEM, a hybrid KEM and two hashes
"$nq" speed --seconds $s ML-DSA-44 ML-KEM-512 X-Wing sha3-256 shake128 >t.txt
eq "text exit" $? 0
has "text header" t.txt "cycles/op"
eq "text sig rows" "$(rows t.txt ML-DSA-44)" 3
eq "text kem rows" "$(rows t.txt ML-KEM-512)" 3
eq "text hybrid rows" "$(rows t.txt X-Wing)" 3
eq "text hash rows" "$(rows t.txt sha3-256)" 1
eq "text ops" "$(awk 'NR > 1 {print $2}' t.txt | sort -u | tr "\n" " ")" \
  "decaps encaps hash keygen sign verify "
# a hash has MB/s, the others a dash
eq "text hash MB/s" \
  "$(awk '$1 == "shake128" {print ($NF ~ /^[0-9.]+$/)}' t.txt)" 1
eq "text sig MB/s" \
  "$(awk '$1 == "ML-DSA-44" && $2 == "sign" {print $NF}' t.txt)" -

# JSON: the same, one line; cycles on x86-64 only
"$nq" speed --seconds=$s --json Ed25519 HQC-128 sha512 >j.json
eq "json exit" $? 0
eq "json lines" "$(wc -l <j.json | tr -d " ")" 1
has "json version" j.json '{"version":"'
has "json seconds" j.json '"seconds":0.01,"message":32,"hashed":16384'
has "json sig" j.json '"alg":"Ed25519","op":"verify"'
has "json kem" j.json '"alg":"HQC-128","op":"decaps"'
has "json hash" j.json '"alg":"sha512","op":"hash"'
has "json MB/s" j.json '"mb_per_s":'
case $(uname -m) in
x86_64 | amd64) has "json cycles" j.json '"cycles_per_op":' ;;
*) eq "json no cycles" "$(grep -c cycles_per_op j.json)" 0 ;;
esac
if [ -n "$py" ]; then
  n=$((n + 1))
  "$py" -c 'import json,sys
d = json.load(open(sys.argv[1]))
assert len(d["results"]) == 7, d
assert all(r["ops_per_s"] > 0 for r in d["results"]), d' j.json ||
    { bad=$((bad + 1)); echo "FAIL json parse" >&2; }
fi

# a name given twice is timed twice
"$nq" speed --seconds $s ML-KEM-512 ML-KEM-512 >d.txt
eq "twice exit" $? 0
eq "twice rows" "$(rows d.txt ML-KEM-512)" 6

# --seconds: what it refuses, and nothing runs then
for v in 0 -1 abc 0.01x "" 3601 1e9 nan; do
  "$nq" speed --seconds "$v" sha256 >o.txt 2>e.txt
  eq "--seconds $v exit" $? 2
  eq "--seconds $v message" "$(cat e.txt)" \
    "noqtis speed: --seconds takes a number above 0, up to 3600"
  eq "--seconds $v nothing run" "$(cat o.txt)" ""
done
"$nq" speed --seconds >o.txt 2>e.txt
eq "--seconds without a value" $? 2
"$nq" speed --bogus sha256 >o.txt 2>e.txt
eq "unknown option" $? 2

# unknown names, alone and after a known one: nothing runs
for a in nope "sha256 ML-KEM-9" "ML-DSA-44 Ed448"; do
  # shellcheck disable=SC2086 # the names are words
  "$nq" speed --seconds $s $a >o.txt 2>e.txt
  eq "unknown $a exit" $? 2
  has "unknown $a message" e.txt "unknown algorithm"
  eq "unknown $a nothing run" "$(cat o.txt)" ""
done

# --help
"$nq" speed --help >h.txt
eq "help exit" $? 0
has "help" h.txt "usage: noqtis speed"

# no name: every signature and KEM of `noqtis algs`, then five hashes,
# in that order (the tool with its test hooks names them, NQTESTNAMES,
# instead of timing them: the SLH-DSA "s" sets would take minutes)
if [ "$nqt" != - ]; then
  "$nq" algs >algs.txt
  { awk 'NR > 1 {print $1}' algs.txt
    printf '%s\n' sha256 sha512 sha3-256 shake128 shake256; } >want.txt
  NQTESTNAMES=1 "$nqt" speed --seconds $s >got.txt
  eq "default exit" $? 0
  eq "default names" "$(tail -n +2 got.txt)" "$(cat want.txt)"
fi

# an operation that fails: the message names it, exit 2 (the tool with
# its test hooks; not on Windows, where it is not built)
if [ "$nqt" != - ]; then
  for c in "1 ML-DSA-44" "2 ML-KEM-512" "3 X-Wing" "1 sha256" "1 -"; do
    k=${c%% *}
    a=${c#* }
    [ "$a" = - ] && a=
    # shellcheck disable=SC2086 # the names are words
    NQTESTFAIL=speed:$k "$nqt" speed --seconds $s $a >o.txt 2>e.txt
    eq "fail $c exit" $? 2
    has "fail $c message" e.txt "the random source failed"
  done
  NQTESTFAIL=speed:1 "$nqt" speed --seconds $s --json sha256 >o.txt 2>e.txt
  eq "fail json exit" $? 2
  eq "fail json closed" "$(tail -c 3 o.txt)" "]}"
fi

if [ $bad -gt 0 ]; then
  echo "speed.sh: $bad of $n checks failed" >&2
  exit 1
fi
echo "speed.sh: $n checks passed"
