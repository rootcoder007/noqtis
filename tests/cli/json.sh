#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The tool as a program drives it: help --json, the --json of hash,
# verify, keygen, algs, speed and version, and NOQTIS_ERRORS=json. POSIX sh
# only (runs under busybox); python3, where there is one, also parses
# every line of JSON.
#   tests/cli/json.sh <noqtis>
# shellcheck disable=SC2016 # the backticks are part of the messages
set -u
nq=$1
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
w=${TMPDIR:-/tmp}/nqjson.$$
rm -rf "$w"
mkdir -p "$w" || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
cd "$w" || exit 2
n=0
bad=0
py=
command -v python3 >/dev/null 2>&1 && py=python3

# eq <what> <got> <want>
eq() {
  n=$((n + 1))
  if [ "$2" != "$3" ]; then
    bad=$((bad + 1))
    printf 'FAIL %s:\n  got:  %s\n  want: %s\n' "$1" "$2" "$3" >&2
  fi
}

# has <what> <text> <part>
has() {
  n=$((n + 1))
  case $2 in
  *"$3"*) ;;
  *)
    bad=$((bad + 1))
    printf 'FAIL %s: no %s in\n  %s\n' "$1" "$3" "$2" >&2
    ;;
  esac
}

# parses <what> <file>: every line of file is one JSON value
parses() {
  [ -n "$py" ] || return 0
  n=$((n + 1))
  "$py" -c 'import json,sys
for l in open(sys.argv[1], encoding="utf-8"):
    json.loads(l)' "$2" 2>/dev/null || {
    bad=$((bad + 1))
    echo "FAIL $1: not JSON lines:" >&2
    sed 's/^/  /' "$2" >&2
  }
}

# help --json: one line; every command of `noqtis help` is there
"$nq" help --json >h.json
eq "help --json exit" $? 0
parses "help --json" h.json
eq "help --json lines" "$(wc -l <h.json | tr -d ' ')" 1
h=$(cat h.json)
has "help --json" "$h" '{"program":"noqtis","version":"'
has "help --json" "$h" '"exit":{"0":'
for c in $("$nq" help | sed -n 's/^  \([a-z][a-z0-9]*\) .*/\1/p'); do
  has "help --json command" "$h" "{\"name\":\"$c\",\"summary\":"
done
# one command: its options as the usage gives them
s=$("$nq" help --json sign)
has "help --json sign" "$s" '"options":[{"names":["-k"],"value":"<key>","required":true,"repeat":false}'
has "help --json sign" "$s" '"args":[{"name":"<file>","required":true,"repeat":false}]'
s=$("$nq" help --json box)
has "help --json box -p repeats" "$s" '{"names":["-p"],"value":"<key.pub>","required":true,"repeat":true}'
s=$("$nq" help --json hash)
has "help --json hash" "$s" '"json":true'
has "help --json hash" "$s" '{"names":["-c","--check"],"required":false,"repeat":false}'
s=$("$nq" help --json export)
has "help --json choices" "$s" '{"names":["--as"],"choices":["intoto","dsse","rocrate","bagit","bundle"],"required":true'
s=$("$nq" help --json keys)
has "help --json subcommands" "$s" '{"subcommand":"list","options":[{"names":["--store"]'
has "help --json subcommands" "$s" '{"subcommand":"rm","options":[],"args":[{"name":"<name>"'
s=$("$nq" help --json diff)
has "help --json two args" "$s" '"args":[{"name":"<dir>","required":true,"repeat":false},{"name":"<dir>"'
"$nq" help --json nope >/dev/null 2>&1
eq "help --json unknown" $? 2

# hash --json
printf 'abc' >abc.txt
eq "hash --json" "$("$nq" hash --json abc.txt)" \
  '{"file":"abc.txt","alg":"sha256","digest":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}'
"$nq" hash abc.txt >SUMS
eq "hash -c --json" "$("$nq" hash -c --json SUMS)" '{"file":"abc.txt","ok":true}'
printf 'abd' >abc.txt
"$nq" hash -c --json SUMS >c.json 2>/dev/null
eq "hash -c --json differs exit" $? 1
eq "hash -c --json differs" "$(cat c.json)" '{"file":"abc.txt","ok":false,"why":"differs"}'
printf 'a"b' >'q"t'
"$nq" hash --json 'q"t' >q.json
parses "hash --json quote" q.json
has "hash --json quote" "$(cat q.json)" '{"file":"q\"t",'

# keygen, verify
eq "keygen --json" "$("$nq" keygen -a ML-DSA-44 -o k --json)" \
  '{"alg":"ML-DSA-44","kem":false,"secret":"k","public":"k.pub","passphrase":false}'
printf 'hello\n' >m
"$nq" sign -k k m
eq "verify --json" "$("$nq" verify --json -p k.pub -s m.sig m)" \
  '{"file":"m","alg":"ML-DSA-44","valid":true}'
printf 'hellO\n' >m
"$nq" verify --json -p k.pub -s m.sig m >v.json 2>/dev/null
eq "verify --json bad exit" $? 1
eq "verify --json bad" "$(cat v.json)" \
  '{"file":"m","alg":"ML-DSA-44","valid":false,"why":"the signature does not verify"}'
"$nq" verify --json --dsse -p k.pub m >/dev/null 2>&1
eq "verify --json --dsse" $? 2

# algs, version
"$nq" algs --json >a.json
parses "algs --json" a.json
has "algs --json" "$(cat a.json)" '{"name":"ML-DSA-65","type":"sig","pk":1952,"sk":4032,"sig":3309}'
has "algs --json" "$(cat a.json)" '{"name":"ML-KEM-768","type":"kem","pk":1184,"sk":2400,"ct":1088,"ss":32}'
eq "version --json" "$("$nq" version --json)" \
  "{\"version\":\"$("$nq" --version | sed 's/^noqtis //')\"}"

# NOQTIS_ERRORS=json: each message a line, and the end of a failure
NOQTIS_ERRORS=json "$nq" verify -p k.pub -s m.sig nofile 2>e.json
eq "errors exit" $? 2
parses "errors" e.json
eq "errors" "$(cat e.json)" \
  '{"command":"verify","level":"error","message":"cannot read nofile: No such file or directory"}
{"command":"verify","exit":2,"status":"error"}'
NOQTIS_ERRORS=json "$nq" verify -p k.pub -s m.sig m 2>e.json
eq "errors failed" "$(tail -n 1 e.json)" '{"command":"verify","exit":1,"status":"failed"}'
NOQTIS_ERRORS=json "$nq" nope 2>e.json
parses "errors unknown command" e.json
eq "errors unknown command" "$(head -n 1 e.json)" \
  '{"command":null,"level":"error","message":"unknown command nope (see `noqtis help`)"}'
NOQTIS_ERRORS=json "$nq" sign 2>e.json
parses "errors usage" e.json
has "errors usage" "$(head -n 1 e.json)" '{"command":"sign","level":"error","message":"usage: noqtis sign -k <key>'
NOQTIS_ERRORS=json "$nq" 2>e.json
parses "errors no command" e.json
NOQTIS_ERRORS=json "$nq" hash nofile >/dev/null 2>e.json
has "errors hash" "$(cat e.json)" '{"command":"hash","exit":2,"status":"error"}'
# success writes nothing to stderr
NOQTIS_ERRORS=json "$nq" hash abc.txt >/dev/null 2>e.json
eq "errors on success" "$(cat e.json)" ""
# a warning
NOQTIS_ERRORS=json "$nq" keygen -a ML-DSA-44 -o k2 --seed 00 2>e.json >/dev/null
has "errors warning" "$(cat e.json)" '{"command":"keygen","level":"warning","message":"a seed given as hex'
# unset: text as before
"$nq" verify -p k.pub -s m.sig nofile 2>e.txt
eq "errors text" "$(cat e.txt)" 'noqtis verify: cannot read nofile: No such file or directory'

# speed: a short run of a signature, a KEM and a hash, every operation
# timed; an unknown name is refused before anything runs
"$nq" speed --seconds 0.01 --json ML-DSA-44 ML-KEM-512 sha256 >s.json
eq "speed --json exit" $? 0
parses "speed --json" s.json
for o in '"ML-DSA-44","op":"keygen"' '"ML-DSA-44","op":"sign"' \
  '"ML-DSA-44","op":"verify"' '"ML-KEM-512","op":"decaps"' \
  '"sha256","op":"hash"' '"mb_per_s":'; do
  has "speed --json $o" "$(cat s.json)" "$o"
done
"$nq" speed --seconds 0.01 Ed25519 >s.txt
eq "speed exit" $? 0
eq "speed lines" "$(grep -c "^Ed25519 " s.txt)" 3
"$nq" speed --seconds 0.01 nope >s.txt 2>e.txt
eq "speed unknown exit" $? 2
eq "speed unknown" "$(cat e.txt)" \
  'noqtis speed: unknown algorithm nope (see `noqtis algs`)'
eq "speed unknown runs nothing" "$(cat s.txt)" ""
"$nq" speed --seconds -1 sha256 >/dev/null 2>&1
eq "speed --seconds -1" $? 2
if [ $bad -gt 0 ]; then
  echo "json.sh: $bad of $n checks failed" >&2
  exit 1
fi
echo "json.sh: $n checks passed"
