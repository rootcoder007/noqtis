#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# noqtis chat end to end: a local relay and three users (alice, bob,
# carol) in one group. Messages each way, an update, a removal after
# which the removed user reads nothing more, fingerprints. POSIX sh only.
#   tests/cli/chat.sh <noqtis> [<suite>]
set -u
nq=$1
suite=${2:-pq}
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
# a tool without chat (Windows builds): skipped
if "$nq" chat relay --listen 256.0.0.1:x 2>&1 | grep -q "not available"; then
  echo "chat: not in this build of the tool; skipped"
  exit 77
fi
w=${TMPDIR:-/tmp}/nqchat.$$
rm -rf "$w"
mkdir -p "$w" || exit 2
rp=
trap '[ -n "$rp" ] && kill "$rp" 2>/dev/null; rm -rf "$w"' EXIT INT TERM
n=0
bad=0
NQCHATPW=correct-horse-battery
export NQCHATPW

fail() {
  bad=$((bad + 1))
  echo "FAIL $1" >&2
  sed 's/^/  | /' "$w/out" "$w/err" >&2
}

# ok <want-exit> <what> <user> <chat command and arguments...>
ok() {
  want=$1
  what=$2
  who=$3
  shift 3
  n=$((n + 1))
  # the step on stderr first, so that a step that never returns is named
  # in the log (ctest shows a timed-out test's output)
  echo "chat: $what" >&2
  "$nq" chat "$@" -d "$w/$who" -r "$relay" --pass-env NQCHATPW \
    >"$w/out" 2>"$w/err"
  got=$?
  [ "$got" = "$want" ] || fail "$what: exit $got, expected $want"
}

# has <what> <text>: the last output holds the line
has() {
  n=$((n + 1))
  grep -F -q -- "$2" "$w/out" || fail "$1: no line with '$2'"
}

hasnt() {
  n=$((n + 1))
  if grep -F -q -- "$2" "$w/out"; then fail "$1: a line with '$2'"; fi
}

"$nq" chat relay --listen 127.0.0.1:0 --port-file "$w/port" \
  >"$w/relay.log" 2>&1 &
rp=$!
i=0
while [ ! -s "$w/port" ] && [ $i -lt 100 ]; do
  sleep 1 2>/dev/null || :
  i=$((i + 1))
done
[ -s "$w/port" ] || { echo "the relay did not start" >&2; exit 1; }
relay=127.0.0.1:$(cat "$w/port")
n=$((n + 1))
case $(ls -l "$w/port") in
  -rw-------*) ;;
  *) fail "the port file is not owner-only: $(ls -l "$w/port")" ;;
esac

for u in alice bob carol; do
  ok 0 "init $u" $u init $u --weak --suite "$suite" -n 2
  has "init $u" "fingerprint:"
done
ok 2 "init twice" alice init alice --weak --suite "$suite"

# dave's folder holds a link where the identity's temporary file went
# (<file>.tmp before), and a world-readable leftover where the salt's
# went: neither is written through, and both files end up owner-only
mkdir -m 700 "$w/dave"
: >"$w/target"
ln -s "$w/target" "$w/dave/id.tmp"
: >"$w/dave/salt.tmp"
chmod 644 "$w/dave/salt.tmp"
ok 0 "init dave" dave init dave --weak --suite "$suite" -n 0
# the test passphrase is weak: init refuses it unless --weak keeps it,
# and writes nothing; -n is a count 0 to 100; --weak is for init only
ok 2 "init refuses a weak passphrase" gina init gina --suite "$suite" -n 0
grep -q "refused: under" "$w/err" || fail "a weak passphrase is named as refused"
[ ! -e "$w/gina/salt" ] || fail "a refused init writes no folder"
ok 2 "-n is a number" hank init hank --weak --suite "$suite" -n 2x
ok 2 "-n at most 100" hank init hank --weak --suite "$suite" -n 101
ok 2 "publish -n is checked" dave publish -n -1
ok 2 "--weak goes with init" dave publish --weak -n 1
n=$((n + 1))
[ -s "$w/target" ] && fail "init wrote through a link"
for f in id salt; do
  n=$((n + 1))
  case $(ls -l "$w/dave/$f") in
    -rw-------*) ;;
    *) fail "$f is not owner-only: $(ls -l "$w/dave/$f")" ;;
  esac
done

# a folder that is there must be the user's alone: one others can read
# or write, or a link to one, is refused and nothing is written in it
mkdir -m 755 "$w/eve"
ok 2 "init in a folder others can read" eve init eve --weak --suite "$suite" -n 0
n=$((n + 1))
grep -q "not yours alone" "$w/err" || fail "the refusal is said"
n=$((n + 1))
[ -z "$(ls -A "$w/eve")" ] || fail "something was written in it"
mkdir -m 700 "$w/real"
ln -s "$w/real" "$w/fred"
ok 2 "init through a link" fred init fred --weak --suite "$suite" -n 0
n=$((n + 1))
[ -z "$(ls -A "$w/real")" ] || fail "something was written through the link"

ok 0 "create" alice create team
g=$(cat "$w/out")
case $g in team-????????) ;; *) fail "group id $g" ;; esac
ok 0 "add bob and carol" alice add "$g" bob carol
ok 0 "bob joins" bob recv
has "bob joins" "[$g] * you joined (3 members)"
ok 0 "carol joins" carol recv
has "carol joins" "you joined"

# a pin that is there but cannot be read is never replaced by the key on
# offer: add refuses (not as root, whom file modes do not stop)
if [ "$(id -u)" != 0 ]; then
  chmod 000 "$w/alice/pins"/*
  ok 1 "an unreadable pin is not trusted" alice add "$g" bob
  n=$((n + 1))
  grep -q "cannot be read" "$w/err" || fail "an unreadable pin: no message"
  chmod 600 "$w/alice/pins"/*
fi

ok 0 "alice sends" alice send "$g" hello from alice
ok 0 "bob reads" bob recv
has "bob reads" "[$g] alice: hello from alice"
ok 0 "bob replies" bob send "$g" hi alice
ok 0 "alice reads" alice recv
has "alice reads" "[$g] bob: hi alice"
ok 0 "carol reads both" carol recv
has "carol reads alice" "alice: hello from alice"
has "carol reads bob" "bob: hi alice"
# words from standard input, not the command line (which others can list)
n=$((n + 1))
printf 'from stdin, not argv\n' | "$nq" chat send "$g" -d "$w/carol" \
  -r "$relay" --pass-env NQCHATPW >"$w/out" 2>"$w/err" ||
  fail "send from standard input"
ok 0 "bob reads stdin" bob recv
has "bob reads stdin" "carol: from stdin, not argv"

# a wrong passphrase opens nothing
n=$((n + 1))
NQCHATPW=wrong "$nq" chat recv -d "$w/carol" -r "$relay" \
  --pass-env NQCHATPW >"$w/out" 2>"$w/err"
[ $? = 1 ] || fail "wrong passphrase: exit not 1"

# carol updates her keys (post-compromise security); all follow
ok 0 "carol updates" carol update "$g"
ok 0 "alice follows" alice recv
has "alice follows" "carol moved the group to epoch"
ok 0 "bob follows" bob recv
ok 0 "alice after the update" alice send "$g" after the update
ok 0 "carol reads it" carol recv
has "carol reads it" "alice: after the update"

# fingerprints and safety numbers
ok 0 "fp" alice fp "$g"
has "fp" "safety number with you:"
has "fp" "bob:"

# alice removes bob; bob is told, and reads nothing after
ok 0 "remove bob" alice remove "$g" bob
ok 0 "bob is out" bob recv
has "bob is out" "alice removed you from the group"
ok 0 "alice after removing bob" alice send "$g" bob cannot read this
ok 0 "carol reads" carol recv
has "carol reads" "alice: bob cannot read this"
ok 0 "bob reads nothing" bob recv
hasnt "bob reads nothing" "cannot read this"
ok 2 "bob cannot send" bob send "$g" let me in

echo "chat ($suite): $n checks, $bad failed"
[ $bad = 0 ]
