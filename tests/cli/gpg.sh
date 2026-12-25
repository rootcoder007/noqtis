#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# noqtis gpg, gpgv and apt sign as their callers use them, without
# containers or a network: two keys of different families (ML-DSA-87
# with Ed448, SLH-DSA-SHAKE-128f) sign detached, cleartext and checksum
# files into one output; a file both signed is taken, and one signed by
# one of them, with one signature broken, changed after signing, or
# signed by other keys is refused, with the exit status and the
# [GNUPG:] lines gpgv gives. git (when installed) signs and verifies a
# commit and a tag through gpg.program. An option gpg has and noqtis
# does not is refused. POSIX sh only.
#   tests/cli/gpg.sh <noqtis>
set -u
# the clock is the test's own: a builder's SOURCE_DATE_EPOCH (Nix,
# melange) would put "now" before the keys were made
unset SOURCE_DATE_EPOCH
nq=$1
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
# the OpenPGP samples: RFC 9980 appendix A.4, and a key past its expiry
v=$(cd "$(dirname "$0")/../vectors/pgp" && pwd) || exit 2
w=${TMPDIR:-/tmp}/nqgpg.$$
rm -rf "$w"
mkdir -p "$w/home" "$w/other" "$w/bin" || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
cd "$w" || exit 2
n=0
bad=0

# ok <want-exit> <what> <command...>: stdout and stderr in out, err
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

# has <file> <pattern> <what>: a line of file matches
has() {
  n=$((n + 1))
  grep -q -- "$2" "$1" || {
    bad=$((bad + 1))
    echo "FAIL $3: no line matching $2 in" >&2
    sed 's/^/  /' "$1" >&2
  }
}

# peak <file> <command...>: runs the command, its exit status kept; its
# peak memory in KiB goes to <file>, empty where no time(1) here reports
# it. GNU time -f %M; busybox and GNU time -v; the time -l of macOS
# (bytes) and of FreeBSD, NetBSD and OpenBSD (KiB). The command's own
# standard error stays its own (sh -c exec: time measures the command).
peak() {
  pf=$1
  shift
  : >"$pf"
  if /usr/bin/time -f %M -o /dev/null true 2>/dev/null; then
    /usr/bin/time -f %M -o "$pf.t" "$@"
    s=$?
    tail -n 1 "$pf.t" >"$pf"
    return $s
  fi
  if /usr/bin/time -l true >/dev/null 2>&1; then
    o=-l
  elif /usr/bin/time -v true >/dev/null 2>&1; then
    o=-v
  else
    "$@"
    return $?
  fi
  /usr/bin/time $o sh -c 'exec "$@" 2>&3' sh "$@" 3>&2 2>"$pf.t"
  s=$?
  k=$(sed -n -e 's/^ *\([0-9][0-9]*\)  *maximum resident set size.*/\1/p' \
    -e 's/^.*Maximum resident set size (kbytes): *\([0-9][0-9]*\).*/\1/p' \
    "$pf.t" | head -n 1)
  if [ -n "$k" ] && [ "$o" = -l ] && [ "$(uname -s)" = Darwin ]; then
    k=$((k / 1024))
  fi
  echo "$k" >"$pf"
  return $s
}

# lowmem <what> <file...>: each peak under 200 MiB, sanitizers and all;
# said and not counted where no time(1) here reports memory
lowmem() {
  what=$1
  shift
  for f in "$@"; do
    if [ ! -s "$f" ] || [ -z "$(cat "$f")" ]; then
      echo "skip $what: no time(1) here reports memory"
      return 0
    fi
  done
  for f in "$@"; do
    ok 0 "$what" test "$(cat "$f")" -lt 204800
  done
}

# hasnt <file> <pattern> <what>
hasnt() {
  n=$((n + 1))
  if grep -q -- "$2" "$1"; then
    bad=$((bad + 1))
    echo "FAIL $3: a line matches $2" >&2
  fi
}

export NOQTIS_PGP_HOME="$w/home"
unset NOQTIS_GPG_SIGNATURES NOQTIS_PGP_PASS || true
"$nq" pgp keygen -a mldsa87-ed448 --sign-only -n "Repo A <a@example.org>" \
  -o home/a >/dev/null || exit 2
"$nq" pgp keygen -a slh-shake-128f --sign-only -n "Repo B <b@example.org>" \
  -o home/b >/dev/null || exit 2
"$nq" pgp keygen -a mldsa65-ed25519 --sign-only -n "Other <o@example.org>" \
  -o other/c >/dev/null || exit 2
cat home/a.pub home/b.pub > ring.asc
# in capitals, as gpg writes them in its status lines
fa=$("$nq" pgp show home/a.pub | sed -n 's/^fingerprint  //p' | tr a-f A-F)
fb=$("$nq" pgp show home/b.pub | sed -n 's/^fingerprint  //p' | tr a-f A-F)
printf 'Origin: test\nSuite: stable\nDate: Sun, 06 Dec 2026 00:00:00 UTC\n' \
  > Release
printf -- '- a line with a dash\ntrailing space   \nend\n' > text

# signing: two keys, one output each way; git's status lines
# the log destination, as gpgv's callers use it: the file is made owner-only,
# a descriptor of the caller's is copied onto standard error, and one that
# cannot be copied is refused rather than left open
ok 0 "--log-file writes where it is told" "$nq" gpg --log-file ./log --version
ok 2 "--log-file to a path that cannot be made" "$nq" gpg --log-file ./no/such/log --version
ok 0 "--logger-fd takes the caller's descriptor" "$nq" gpg --logger-fd 1 --version
ok 2 "--logger-fd with a descriptor that is not open" "$nq" gpg \
  --logger-fd 999999 --version

ok 0 "detach-sign, two keys" "$nq" gpg -u "$fa" -u "$fb" --status-fd 2 \
  -bsa -o Release.gpg Release
has err "^\[GNUPG:\] SIG_CREATED D 31 10 00 [0-9]* $fa\$" "SIG_CREATED a"
has err "^\[GNUPG:\] SIG_CREATED D 33 10 00 [0-9]* $fb\$" "SIG_CREATED b"
has Release.gpg "^-----BEGIN PGP SIGNATURE-----" "armored"
ok 0 "clearsign, two keys" "$nq" gpg -u "Repo A" -u "repo b" --clearsign \
  -o InRelease Release
ok 2 "an existing output without --yes" "$nq" gpg -u "$fa" --clearsign \
  -o InRelease Release
ok 0 "clearsign of dashes and trailing space" "$nq" gpg -u "$fa" -u "$fb" \
  --clearsign text
has text.asc "^- - a line with a dash" "dash escaped"

# verifying as apt runs gpgv
ok 0 "gpgv detached, both" "$nq" gpgv --status-fd 1 --keyring ./ring.asc \
  Release.gpg Release
has out "^\[GNUPG:\] GOODSIG [0-9A-F]\{16\} Repo A <a@example.org>\$" "GOODSIG"
has out "^\[GNUPG:\] VALIDSIG $fa [0-9-]* [0-9]* 0 6 0 31 10 00 $fa\$" \
  "VALIDSIG a"
has out "^\[GNUPG:\] VALIDSIG $fb [0-9-]* [0-9]* 0 6 0 33 10 00 $fb\$" \
  "VALIDSIG b"
# the key ID apt matches: digits 25 to 40 of the fingerprint
kid=$(printf '%s' "$fa" | cut -c25-40)
has out "^\[GNUPG:\] GOODSIG $kid " "apt's key ID in gpgv mode"
ok 0 "gpgv cleartext, both" "$nq" gpgv --status-fd 1 --keyring ./ring.asc \
  InRelease
has out "VALIDSIG $fa .* 01 $fa\$" "text signature"
ok 0 "gpgv cleartext with dashes" "$nq" gpgv --keyring ./ring.asc text.asc
ok 0 "gpg --verify, data on stdin" sh -c \
  "'$nq' gpg --keyring ./ring.asc --verify Release.gpg - < Release"
ok 0 "gpg --verify, the data by the signature's name" "$nq" gpg \
  --keyring ./ring.asc --verify Release.gpg
ok 0 "gpg --verify -o writes the text" "$nq" gpg --keyring ./ring.asc \
  --verify -o text.out text.asc
printf -- '- a line with a dash\ntrailing space\nend' > text.want
# by the tool's own digest: a small container image has no cmp
ok 0 "the text as signed" sh -c \
  "test -r text.out && [ \"\$('$nq' hash < text.out)\" = \"\$('$nq' hash < text.want)\" ]"

# a detached signature is made and checked as the data is read: of
# standard input; with NOQTIS_TEST_BIG=1, of a sparse file of 1025 MiB,
# over the 1 GiB a whole file may be (it was "cannot read", with no
# reason), in little memory (it took twice the file)
ok 0 "detach-sign standard input" sh -c \
  "'$nq' gpg -u '$fa' -u '$fb' -b -o stdin.sig < Release"
ok 0 "verify it, the data on standard input" sh -c \
  "'$nq' gpgv --keyring ./ring.asc stdin.sig - < Release"
ok 1 "verify it over other data" sh -c \
  "'$nq' gpgv --keyring ./ring.asc stdin.sig - < text"
if [ "${NOQTIS_TEST_BIG:-}" = 1 ] && truncate -s 1025M big 2>/dev/null; then
  ok 0 "detach-sign 1025 MiB" "$nq" gpg -u "$fa" -u "$fb" -ab -o big.asc big
  ok 0 "verify 1025 MiB" "$nq" gpgv --keyring ./ring.asc big.asc big
  ok 2 "clearsign 1025 MiB" "$nq" gpg -u "$fa" --clearsign -o big.in big
  has err "larger than 1 GiB, the limit for cleartext signatures; sign it" \
    "the reason a cleartext signature is refused"
  # the most memory either took
  ok 0 "detach-sign, its memory" peak rss.s "$nq" gpg \
    -u "$fa" -u "$fb" -ab -o big.asc --yes big
  ok 0 "verify, its memory" peak rss.v "$nq" gpgv \
    --keyring ./ring.asc big.asc big
  lowmem "little memory" rss.s rss.v
  rm -f big
fi

# a signed message (--sign), binary and armored: verified in place,
# -o writes its content (the binary one was taken for a detached
# signature of the file of its name without .gpg)
ok 0 "gpg --sign, binary" "$nq" gpg -u "$fa" --sign -o signed.gpg Release
ok 0 "gpg --sign, armored" "$nq" gpg -u "$fa" --sign -a -o signed.asc \
  Release
ok 0 "gpg --verify a binary signed message" "$nq" gpg --status-fd 1 \
  --keyring ./home/a.pub --verify -o signed.out signed.gpg
has out "^\[GNUPG:\] GOODSIG " "GOODSIG of a binary signed message"
# its date, hash and class, as for any signature (it once gave "-" and
# a hash of 10 whatever the signature said)
has out "^\[GNUPG:\] VALIDSIG $fa [0-9]\{4\}-[0-9][0-9]-[0-9][0-9] [0-9]* 0 6 0 31 10 00 $fa\$" \
  "VALIDSIG of a signed message"
ok 0 "its content" sh -c \
  "[ \"\$('$nq' hash < signed.out)\" = \"\$('$nq' hash < Release)\" ]"
cp signed.gpg signed.bin
ok 0 "a binary signed message of another name" "$nq" gpgv \
  --keyring ./home/a.pub signed.bin
ok 0 "gpg --verify an armored signed message" "$nq" gpg \
  --keyring ./home/a.pub --verify signed.asc
ok 1 "a binary signed message under another key" "$nq" gpgv \
  --keyring ./home/b.pub signed.bin

# a cleartext signature given with a file is not a detached one, as
# gpgv has it (its signature block was taken for one, over the file)
printf 'Origin: no line end' > nonl
ok 0 "clearsign a text with no line end" "$nq" gpg -u "$fa" -u "$fb" \
  --clearsign -o nonl.asc nonl
ok 0 "which verifies alone" "$nq" gpgv --keyring ./ring.asc nonl.asc
ok 2 "a cleartext signature and a file" "$nq" gpgv --keyring ./ring.asc \
  nonl.asc nonl
has err "is not a detached signature" "named"

# one of the two keys
ok 0 "sign with a alone" "$nq" gpg -u "$fa" -ab -o one.asc Release
ok 1 "one signature of two" "$nq" gpgv --status-fd 1 --keyring ./ring.asc \
  one.asc Release
hasnt out "GOODSIG" "no GOODSIG when too few keys signed"
has out "^\[GNUPG:\] ERROR noqtis-gpg-signatures 1/2\$" "the count"
ok 0 "--signatures 1 takes one" "$nq" gpgv --signatures 1 \
  --keyring ./ring.asc one.asc Release
ok 0 "NOQTIS_GPG_SIGNATURES=1 takes one" env NOQTIS_GPG_SIGNATURES=1 \
  "$nq" gpgv --keyring ./ring.asc one.asc Release
ok 2 "NOQTIS_GPG_SIGNATURES not a number" env NOQTIS_GPG_SIGNATURES=1x \
  "$nq" gpgv --keyring ./ring.asc one.asc Release
ok 2 "NOQTIS_GPG_SIGNATURES=0" env NOQTIS_GPG_SIGNATURES=0 \
  "$nq" gpgv --keyring ./ring.asc one.asc Release
ok 0 "clearsign with a alone" "$nq" gpg -u "$fa" --clearsign -o one.in \
  Release
ok 1 "one cleartext signature of two" "$nq" gpgv --keyring ./ring.asc one.in

# one signature broken: a's good one, and b's over other text
printf 'Origin: other\n' > Release2
ok 0 "b signs another file" "$nq" gpg -u "$fb" -ab -o other.asc Release2
cat one.asc other.asc > badone.asc
ok 1 "one signature bad" "$nq" gpgv --status-fd 1 --keyring ./ring.asc \
  badone.asc Release
has out "^\[GNUPG:\] BADSIG [0-9A-F]\{16\} Repo B" "BADSIG"
hasnt out "GOODSIG" "no GOODSIG beside a bad one"
ok 0 "b clearsigns the other" "$nq" gpg -u "$fb" --clearsign -o other.in \
  Release2
{
  cat one.in
  sed -n '/^-----BEGIN PGP SIGNATURE-----/,/^-----END PGP SIGNATURE-----/p' \
    other.in
} > badone.in
ok 1 "one cleartext signature bad" "$nq" gpgv --keyring ./ring.asc badone.in

# changed after signing
sed 's/stable/unstable/' Release > Changed
ok 1 "detached over a changed file" "$nq" gpgv --keyring ./ring.asc \
  Release.gpg Changed
sed 's/^Suite: stable/Suite: unstable/' InRelease > changed.in
ok 1 "changed cleartext" "$nq" gpgv --status-fd 1 --keyring ./ring.asc \
  changed.in
has out "BADSIG" "BADSIG for the change"
{
  echo "Origin: injected"
  cat InRelease
} > before.in
ok 2 "text before the cleartext signature" "$nq" gpgv --keyring ./ring.asc \
  before.in
{
  cat InRelease
  echo "Suite: injected"
} > after.in
ok 2 "text after the cleartext signature" "$nq" gpgv --keyring ./ring.asc \
  after.in
{
  cat InRelease
  echo "-----BEGIN PGP SIGNED MESSAGE-----"
  echo
  echo "Suite: injected"
  sed -n '/^-----BEGIN PGP SIGNATURE/,$p' InRelease
} > second.in
ok 2 "a second, unsigned message between signature blocks" "$nq" gpgv \
  --keyring ./ring.asc second.in
{
  cat InRelease
  sed -n '/^-----BEGIN PGP SIGNATURE/,$p' InRelease
} > twice.in
ok 0 "the signature block twice" "$nq" gpgv --keyring ./ring.asc twice.in

# a keyring key that cannot be read still has to sign: a's signature
# over a keyring of a and a damaged certificate is refused
ok 2 "a damaged key in the keyring" "$nq" gpgv --status-fd 1 \
  --keyring ./home/a.pub --keyring "$v/dmg.pgp" one.asc Release
has out "ERROR noqtis-gpg-keyring 1" "the keyring error line"
ok 0 "a damaged key, --signatures 1" "$nq" gpgv --signatures 1 \
  --keyring ./home/a.pub --keyring "$v/dmg.pgp" one.asc Release
# a key of version 5 (LibrePGP's, which GnuPG 2.4 makes for Ed448) is a
# classical key, no part of what must sign: it was counted as a key of
# noqtis that could not be read, and refused every file
printf '\306\052\005\000\000\000\001\033\000\000\000\040%s' \
  AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA > v5.pgp
ok 0 "a version 5 key in a second keyring" "$nq" gpgv --status-fd 1 \
  --keyring ./home/a.pub --keyring ./v5.pgp one.asc Release
hasnt out "ERROR noqtis-gpg-keyring" "the version 5 key not counted"
"$nq" dearmor < home/a.pub > a5.bin
cat v5.pgp >> a5.bin
ok 0 "a version 5 key in the same keyring file" "$nq" gpgv \
  --keyring ./a5.bin one.asc Release
# a key of a version OpenPGP does not have is a damaged one, which may
# have been the post-quantum key: still refused
printf '\306\052\011\000\000\000\001\033\000\000\000\040%s' \
  AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA > v9.pgp
ok 2 "a key of version 9 in a second keyring" "$nq" gpgv \
  --keyring ./home/a.pub --keyring ./v9.pgp one.asc Release
# a signature dated after the clock, past the 30 minutes of skew Sequoia
# allows, is BAD, as gpgv-sq says it (and so for classical signatures,
# whichever gpgv checks them)
ok 0 "sign, dated 2031" env SOURCE_DATE_EPOCH=1924992000 "$nq" gpg \
  -u "$fa" -b -o fut6.sig Release
ok 1 "a signature dated 2031" "$nq" gpgv --status-fd 1 \
  --keyring ./home/a.pub fut6.sig Release
has out "^\[GNUPG:\] BADSIG " "BADSIG"
hasnt out "GOODSIG" "no GOODSIG"
ok 1 "gpg --verify, a signature dated 2031" "$nq" gpg \
  --keyring ./home/a.pub --verify fut6.sig Release
ok 0 "sign a message, dated 2031" env SOURCE_DATE_EPOCH=1924992000 \
  "$nq" gpg -u "$fa" -s -o fut6.gpg Release
ok 1 "a signed message dated 2031" "$nq" gpgv --keyring ./home/a.pub \
  fut6.gpg
# an armored signature's checksum line is held as GnuPG holds it
sed 's/^=....$/=AAAA/' Release.gpg > Rcrc.gpg
if grep -q '^=....$' Release.gpg && ! cmp -s Release.gpg Rcrc.gpg; then
  ok 2 "a wrong checksum line" "$nq" gpgv --keyring ./ring.asc Rcrc.gpg \
    Release
fi
# its user ID's self-signature alone broken: not read either (it was,
# with no user ID, and counted among the keys)
ok 2 "a key with its user ID signature damaged" "$nq" gpgv --status-fd 1 \
  --keyring ./home/a.pub --keyring "$v/uid.pgp" one.asc Release
has out "ERROR noqtis-gpg-keyring 1" "the keyring error line, user ID"
ok 1 "pgp show, a key with its user ID signature damaged" "$nq" pgp show \
  "$v/uid.pgp"
# a secret key not under a passphrase with a byte of its secret
# material changed (version 6 has no checksum there): not read, so not
# used to sign (it was, and pgp show showed it)
"$nq" pgp keygen -a ed25519 --sign-only -n "Changed <x@example.org>" \
  -o x >/dev/null || exit 2
mkdir -p xh
chmod 700 xh
awk 'NR == 4 { c = substr($0, 7, 1); $0 = substr($0, 1, 6) \
  (c == "A" ? "B" : "A") substr($0, 8) } { print }' x > xh/x
chmod 600 xh/x
ok 1 "pgp show, a secret key changed" "$nq" pgp show xh/x
ok 2 "gpg signs with a secret key changed" "$nq" gpg --homedir "$w/xh" \
  -u Changed -ab -o x.asc Release
has err "no secret key \"Changed\"" "the changed key not read"

# signed by keys not in the keyring
ok 0 "other key signs" "$nq" gpg --homedir other -u Other -ab -o wrong.asc \
  Release
ok 2 "a key not in the keyring" "$nq" gpgv --status-fd 1 \
  --keyring ./ring.asc wrong.asc Release
has out "^\[GNUPG:\] NO_PUBKEY " "NO_PUBKEY"
has out "^\[GNUPG:\] ERRSIG [0-9A-F]\{16\} 30 10 00 [0-9]* 9 " "ERRSIG"
# good signatures of both keys and one that cannot be checked: exit 2,
# as gpgv gives (it was 0), and apt refuses the file
cat Release.gpg wrong.asc > plus.asc
ok 2 "both signed, and a key not in the keyring" "$nq" gpgv --status-fd 1 \
  --keyring ./ring.asc plus.asc Release
has out "^\[GNUPG:\] NO_PUBKEY " "NO_PUBKEY beside the good ones"

# a keyring that holds none of the keys, or no key at all, is never a
# pass (gpg --verify once exited 0 with an empty keyring)
: > empty.asc
mkdir -p emptyhome
ok 2 "gpg --verify, an empty keyring" "$nq" gpg --status-fd 1 \
  --keyring ./empty.asc --verify Release.gpg Release
hasnt out "GOODSIG" "no GOODSIG from an empty keyring"
ok 2 "gpg --verify, an empty keyring folder" "$nq" gpg --homedir emptyhome \
  --verify Release.gpg Release
ok 2 "gpg --verify --signatures 1, an empty keyring" "$nq" gpg \
  --signatures 1 --keyring ./empty.asc --verify Release.gpg Release

# RFC 9980 appendix A.4: the ML-DSA-87+Ed448 sample's detached signature
# of "Testing\n" (SHA3-512) verifies, a changed message does not, and its
# secret key signs what its certificate verifies
fa4=0D7A8BE1410CD68EED4845AB487B4B4CFAECD8EBAD1A1166A84230499200EE20
printf 'Testing\n' > testing
printf 'Testing!\n' > testing2
ok 0 "RFC 9980 A.4 detached signature" "$nq" gpgv --status-fd 1 \
  --keyring "$v/rfc9980-a4.pub.asc" "$v/rfc9980-a4.sig.asc" testing
has out "^\[GNUPG:\] VALIDSIG $fa4 2025-04-30 1746003636 0 6 0 31 14 01 $fa4\$" \
  "A.4: algorithm 31, SHA3-512"
ok 1 "RFC 9980 A.4 over a changed message" "$nq" gpgv \
  --keyring "$v/rfc9980-a4.pub.asc" "$v/rfc9980-a4.sig.asc" testing2
ok 0 "RFC 9980 A.4 secret key signs" "$nq" gpg \
  --keyring "$v/rfc9980-a4.sec.asc" -u "$fa4" -ab -o a4.asc testing
ok 0 "and its certificate verifies that" "$nq" gpgv \
  --keyring "$v/rfc9980-a4.pub.asc" a4.asc testing

# a key past its expiry (made here, its expiry of 2025-01-02T00:30:00Z
# set by sq 1.5): its signature of 2025-01-01T01:00:00Z does not count
# (it once gave GOODSIG). Expiry is by the system clock, as gpgv has
# it: SOURCE_DATE_EPOCH, a time to write, does not move it, nor does
# one that is not a number (which once let every key live)
ok 1 "a key past its expiry, SOURCE_DATE_EPOCH before it" env \
  SOURCE_DATE_EPOCH=1735700000 "$nq" gpgv --keyring "$v/exp87.pub.asc" \
  "$v/exp87.sig.asc" testing
ok 1 "a key past its expiry, SOURCE_DATE_EPOCH not a number" env \
  SOURCE_DATE_EPOCH=x "$nq" gpgv --keyring "$v/exp87.pub.asc" \
  "$v/exp87.sig.asc" testing
ok 1 "a key past its expiry" "$nq" gpgv --status-fd 1 \
  --keyring "$v/exp87.pub.asc" "$v/exp87.sig.asc" testing
has out "^\[GNUPG:\] EXPKEYSIG [0-9A-F]\{16\} Expired <e@example.org>\$" \
  "EXPKEYSIG"
hasnt out "GOODSIG" "no GOODSIG from an expired key"
ok 1 "gpg --verify --signatures 1, a key past its expiry" "$nq" gpg \
  --signatures 1 --keyring "$v/exp87.pub.asc" --verify "$v/exp87.sig.asc" \
  testing

# a signature past its own expiration (made 2025-01-01T00:00:01Z, to
# expire a day later; noqtis writes no expiration, so it was made by
# hand, tests/vectors/SOURCES.md): EXPSIG and exit 1, as gpgv gives (it
# was a good signature)
ok 1 "a signature past its expiration" "$nq" gpgv --status-fd 1 \
  --keyring "$v/sexp.pub" "$v/sexp.sig" testing
has out "^\[GNUPG:\] EXPSIG " "EXPSIG"
hasnt out "GOODSIG" "no GOODSIG for an expired signature"
ok 0 "the same, with no expiration" "$nq" gpgv --keyring "$v/sexp.pub" \
  "$v/sexp0.sig" testing

# a keyring folder a group or others can write to, and a secret key
# file they can read, are named on standard error (gpg warns of both;
# noqtis gpg said nothing), unless --no-permission-warning
mkdir -p loose
cp home/a home/a.pub loose/
chmod 777 loose
chmod 644 loose/a
ok 0 "sign from a loose keyring folder" "$nq" gpg --homedir "$w/loose" \
  -u "$fa" -ab -o loose.asc Release
has err "warning: the keyring folder .*loose can be written by a group" \
  "the folder named"
has err "warning: .*loose/a holds a secret key and can be read by" \
  "the secret key named"
hasnt err "a.pub holds a secret key" "a certificate not named"
ok 0 "--no-permission-warning" "$nq" gpg --no-permission-warning \
  --homedir "$w/loose" -u "$fa" -ab -o loose.asc --yes Release
hasnt err "warning" "no warning with --no-permission-warning"
chmod 700 loose
chmod 600 loose/a
ok 0 "sign from a keyring folder of its owner's alone" "$nq" gpg \
  --homedir "$w/loose" -u "$fa" -ab -o loose.asc --yes Release
hasnt err "warning" "no warning"

# a file of the keyring folder is opened where it is: a link is not
# followed (it was), and counts as a key that could not be read
mkdir -p lnk
chmod 700 lnk
cp home/a.pub lnk/
ln -s "$w/home/b.pub" lnk/b.pub
ok 2 "a link in the keyring folder" "$nq" gpg --homedir "$w/lnk" \
  --verify Release.gpg Release
has err "lnk/b.pub is a link: not read" "the link named"

# what is refused by name
ok 2 "an option of gpg noqtis does not have" "$nq" gpg --encrypt Release
has err 'invalid option "--encrypt"' "named"
ok 2 "gpgv --assert-signer, which gpgv does not have" "$nq" gpgv \
  --assert-signer x
has err 'invalid option.*assert-signer' "the words apt-key looks for"
# rpm passes --digest-algo SHA256 by default: taken (it was refused),
# and the signature is over SHA-512 as ever; SHA1 is refused
ok 0 "--digest-algo SHA256, as rpm passes it" "$nq" gpg --digest-algo \
  SHA256 -u "$fa" -b -o d256.sig Release
ok 0 "which verifies" "$nq" gpgv --keyring ./home/a.pub d256.sig Release
ok 2 "--digest-algo SHA1" "$nq" gpg --digest-algo SHA1 -u "$fa" -b \
  -o d1.sig Release
ok 2 "gpgv does not sign" "$nq" gpgv -u A Release
ok 0 "--dump-options, as apt asks" "$nq" gpgv --dump-options
has out "^--status-fd\$" "an option listed"

# gpgv's options, as apt passes them once --dump-options lists them:
# --assert-pubkey-algo is taken and answered (ASSERT_PUBKEY_ALGO), a key
# of noqtis refused when the list names other post-quantum algorithms
# and not its own; the others are taken (they were refused, so apt
# never passed the algorithm policy on to the system's gpgv)
apl='>=rsa2048,ed25519,ed448,nistp256,nistp384,nistp512,brainpoolP512r1,>=dsa2048'
ok 0 "--dump-options lists --assert-pubkey-algo" "$nq" gpgv --dump-options
has out "^--assert-pubkey-algo\$" "listed"
ok 0 "gpgv --assert-pubkey-algo, apt's list" "$nq" gpgv --status-fd 1 \
  --ignore-time-conflict --assert-pubkey-algo="$apl" --keyring ./ring.asc \
  Release.gpg Release
# taken, with no ASSERT_PUBKEY_ALGO line: apt's list names no
# post-quantum algorithm, and apt held a named one against its Next
# list and warned "uses weak algorithm (mldsa87)" on every update
hasnt out "ASSERT_PUBKEY_ALGO" "no line for a list that knows no such key"
has out "^\[GNUPG:\] GOODSIG " "and the file passes"
ok 0 "a list that names this post-quantum algorithm" "$nq" gpgv \
  --status-fd 1 --assert-pubkey-algo=mldsa87,slhdsa128f \
  --keyring ./ring.asc Release.gpg Release
has out "^\[GNUPG:\] ASSERT_PUBKEY_ALGO $fa 1 mldsa87\$" "mldsa87 taken"
has out "^\[GNUPG:\] ASSERT_PUBKEY_ALGO $fb 1 slhdsa128f\$" "slhdsa taken"
ok 1 "a list that names other post-quantum algorithms" "$nq" gpgv \
  --status-fd 1 --assert-pubkey-algo=mldsa65,slhdsa128f \
  --keyring ./ring.asc Release.gpg Release
has out "^\[GNUPG:\] ASSERT_PUBKEY_ALGO $fa 0 mldsa87\$" "mldsa87 denied"
ok 0 "gpgv's other options" "$nq" gpgv --weak-digest SHA1 --logger-fd 2 \
  --debug none --keyring ./ring.asc Release.gpg Release
ok 0 "--enable-special-filenames" sh -c "'$nq' gpgv \
  --enable-special-filenames --keyring ./ring.asc -- '-&3' '-&4' \
  3<Release.gpg 4<Release"
if command -v gpg >/dev/null 2>&1 && [ -x /usr/bin/gpgv ]; then
  # an RSA-1024 signature, which the system's gpgv checks: apt's list
  # reaches it, and it refuses the key
  mkdir -m 700 gh
  if GNUPGHOME="$w/gh" gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key "R1 <r1@example.org>" rsa1024 sign never \
    >/dev/null 2>&1; then
    GNUPGHOME="$w/gh" gpg --export R1 > r1.gpg
    GNUPGHOME="$w/gh" gpg --batch -u R1 -b -o r1.sig Release 2>/dev/null
    # a key under 2048 bits is refused by noqtis itself, as gpgv-sq's
    # policy refuses it, whichever gpgv is installed (GnuPG's takes it)
    ok 2 "an RSA-1024 signature, no list" "$nq" gpgv --status-fd 1 \
      --keyring ./r1.gpg r1.sig Release
    has out "^\[GNUPG:\] ERRSIG .* 6 " "an ERRSIG in its place"
    hasnt out "^\[GNUPG:\] GOODSIG" "no GOODSIG"
    ok 2 "an RSA-1024 signature under apt's list" "$nq" gpgv \
      --status-fd 1 --assert-pubkey-algo="$apl" --keyring ./r1.gpg \
      r1.sig Release
    # a SHA-1 signature by a key of 3072 bits: refused alike
    if GNUPGHOME="$w/gh" gpg --batch --pinentry-mode loopback \
      --passphrase '' --quick-gen-key "R2 <r2@example.org>" rsa3072 sign \
      never >/dev/null 2>&1; then
      GNUPGHOME="$w/gh" gpg --export R2 > r2.gpg
      GNUPGHOME="$w/gh" gpg --batch -u R2 --digest-algo SHA1 -b \
        -o r2s1.sig Release 2>/dev/null
      GNUPGHOME="$w/gh" gpg --batch -u R2 -b -o r2.sig Release 2>/dev/null
      ok 2 "a SHA-1 signature" "$nq" gpgv --keyring ./r2.gpg r2s1.sig \
        Release
      ok 0 "the same key, SHA-256" "$nq" gpgv --keyring ./r2.gpg r2.sig \
        Release
      # the list held against the key by noqtis, whether the system's
      # gpgv knows it or not
      ok 1 "an RSA-3072 signature, --assert-pubkey-algo=>=rsa4096" "$nq" \
        gpgv --status-fd 1 --assert-pubkey-algo='>=rsa4096' \
        --keyring ./r2.gpg r2.sig Release
      has out "ASSERT_PUBKEY_ALGO [0-9A-F]* 0 rsa3072" "denied, said"
      ok 0 "an RSA-3072 signature under apt's list" "$nq" gpgv \
        --assert-pubkey-algo="$apl" --keyring ./r2.gpg r2.sig Release
    fi
  fi
  # apt puts every keyring it trusts into one: classical keys beside
  # those of noqtis are no part of what must sign (every source was
  # refused, the keyring "could not be read"). Post-quantum first: over
  # a keyring with post-quantum keys, a source signed by a classical key
  # alone is refused; over one without (classical keys, or beside them
  # version 6 Ed25519 keys alone) it goes to the system's gpgv with the
  # classical keys alone, which GnuPG's gpgv can read
  if GNUPGHOME="$w/gh" gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key "R3 <r3@example.org>" rsa3072 sign never \
    >/dev/null 2>&1; then
    GNUPGHOME="$w/gh" gpg --export R3 > r3.gpg
    GNUPGHOME="$w/gh" gpg --batch -u R3 -b -o r3.sig Release 2>/dev/null
    "$nq" dearmor < home/a.pub > a.bin
    "$nq" dearmor < home/b.pub > b.bin
    cat a.bin r3.gpg b.bin > merged.gpg
    ok 0 "a merged keyring, both keys of noqtis signed" "$nq" gpgv \
      --status-fd 1 --keyring ./merged.gpg Release.gpg Release
    hasnt out "ERROR noqtis-gpg-keyring" "the classical key not counted"
    ok 1 "a merged keyring, one key of noqtis signed" "$nq" gpgv \
      --keyring ./merged.gpg one.asc Release
    ok 1 "a merged keyring, a classical source" "$nq" gpgv --status-fd 1 \
      --keyring ./merged.gpg r3.sig Release
    has out "^\[GNUPG:\] ERROR noqtis-gpg-classical 1" "refused, said"
    hasnt out "GOODSIG" "not checked by the system's gpgv"
    has err "a classical signature alone is not accepted" "the reason"
    ok 1 "a merged keyring, a classical source, --signatures 1" "$nq" \
      gpgv --signatures 1 --keyring ./merged.gpg r3.sig Release
    ok 0 "a classical keyring, a classical source" "$nq" gpgv \
      --status-fd 1 --keyring ./r3.gpg r3.sig Release
    has out "^\[GNUPG:\] VALIDSIG " "checked by the system's gpgv"
    "$nq" dearmor < x.pub > x.bin
    cat x.bin r3.gpg > edmix.gpg
    ok 0 "an Ed25519 key of noqtis beside, a classical source" "$nq" gpgv \
      --status-fd 1 --keyring ./edmix.gpg r3.sig Release
    has out "^\[GNUPG:\] VALIDSIG " "checked by the system's gpgv"
    ok 1 "an Ed25519 key of noqtis beside, a classical source changed" \
      "$nq" gpgv --keyring ./edmix.gpg r3.sig Changed
    # the keyring folder (no --keyring): the system's gpgv gets the
    # folder's classical keys as its keyring, never GnuPG's default one
    # (trustedkeys.kbx), which decided when the folder held no key of
    # noqtis; and a key of noqtis there that cannot be read may be the
    # post-quantum one, so a classical source is refused, --signatures
    # or not (it went to the system's gpgv and passed)
    GNUPGHOME="$w/gh" gpg --no-default-keyring \
      --keyring "$w/gh/trustedkeys.kbx" --import r3.gpg 2>/dev/null
    mkdir -m 700 kc kc0
    cp r3.gpg kc/
    ok 2 "an empty keyring folder, a key in GnuPG's default keyring" env \
      GNUPGHOME="$w/gh" "$nq" gpgv --homedir kc0 r3.sig Release
    has err "holds no key" "no key, said"
    ok 2 "an empty NOQTIS_PGP_HOME, a key in GnuPG's default keyring" env \
      GNUPGHOME="$w/gh" NOQTIS_PGP_HOME="$w/kc0" "$nq" gpgv r3.sig Release
    ok 2 "no keyring folder, a key in GnuPG's default keyring" env \
      GNUPGHOME="$w/gh" NOQTIS_PGP_HOME="$w/none" "$nq" gpgv r3.sig Release
    ok 0 "a keyring folder of a classical key, a classical source" env \
      GNUPGHOME="$w/gh" "$nq" gpgv --homedir kc r3.sig Release
    # a --keyring name without a slash is read from the keyring folder:
    # the system's gpgv gets what was read there, not the file of that
    # name in its own home (here R3's, while the folder's is another key)
    if GNUPGHOME="$w/gh" gpg --batch --pinentry-mode loopback \
      --passphrase '' --quick-gen-key "R4 <r4@example.org>" ed25519 sign \
      never >/dev/null 2>&1; then
      mkdir -m 700 kn
      GNUPGHOME="$w/gh" gpg --export R4 > kn/ring.gpg
      cp r3.gpg gh/ring.gpg
      ok 2 "a --keyring name, the folder's key did not sign" env \
        GNUPGHOME="$w/gh" NOQTIS_PGP_HOME="$w/kn" "$nq" gpgv \
        --keyring ring.gpg r3.sig Release
      cp r3.gpg kn/ring.gpg
      ok 0 "a --keyring name, the folder's key signed" env \
        GNUPGHOME="$w/gh" NOQTIS_PGP_HOME="$w/kn" "$nq" gpgv \
        --keyring ring.gpg r3.sig Release
    fi
    cp home/a.pub kc/
    ok 1 "a keyring folder, a post-quantum key, a classical source" env \
      GNUPGHOME="$w/gh" "$nq" gpgv --homedir kc r3.sig Release
    if [ "$(id -u)" != 0 ]; then
      chmod 000 kc/a.pub
      ok 2 "the post-quantum key unreadable, a classical source" env \
        GNUPGHOME="$w/gh" "$nq" gpgv --status-fd 1 --homedir kc r3.sig \
        Release
      has out "^\[GNUPG:\] ERROR noqtis-gpg-keyring 1" "a key not read, said"
      has err "may be post-quantum" "the reason"
      ok 2 "the post-quantum key unreadable, --signatures 1" env \
        GNUPGHOME="$w/gh" "$nq" gpgv --signatures 1 --homedir kc r3.sig \
        Release
      chmod 644 kc/a.pub
    fi
    printf '\231\0\1x' > kc/a.pub
    ok 2 "the post-quantum key damaged, NOQTIS_GPG_SIGNATURES=1" env \
      GNUPGHOME="$w/gh" NOQTIS_GPG_SIGNATURES=1 "$nq" gpgv --homedir kc \
      r3.sig Release
    { printf '\231\0\1x'; cat r3.gpg; } > dmix.gpg
    ok 2 "a merged keyring, a damaged key, a classical source" "$nq" gpgv \
      --signatures 1 --keyring ./dmix.gpg r3.sig Release
    # --signatures n holds for classical signatures too: the signers the
    # system's gpgv reports (GOODSIG with its VALIDSIG) are counted, each
    # key once; expired and revoked signers do not count (n=2 passed on
    # one classical signer)
    gq() {
      GNUPGHOME="$w/gh" gpg -q --batch --pinentry-mode loopback \
        --passphrase '' "$@" 2>/dev/null
    }
    if gq --quick-gen-key "K1 <k1@example.org>" ed25519 sign never &&
      gq --quick-gen-key "K2 <k2@example.org>" ed25519 sign never &&
      gq --quick-gen-key "K3 <k3@example.org>" ed25519 sign never &&
      gq --faked-system-time 20200101T000000 \
        --quick-gen-key "KE <ke@example.org>" ed25519 sign 2d &&
      gq --quick-gen-key "KR <kr@example.org>" ed25519 sign never; then
      gq -u K1 -b -o c1.sig Release
      gq -u K1 -u K2 -b -o c2.sig Release
      gq -u K1 -u K2 -u K3 -b -o c3.sig Release
      gq -u K1 -b -o c1b.sig Release
      cat c1.sig c1b.sig > cdup.sig
      gq --faked-system-time 20200101T120000 -u KE -b -o ce.sig Release
      gq -u KR -b -o cr.sig Release
      kfp=$(GNUPGHOME="$w/gh" gpg --with-colons --list-keys KR 2>/dev/null |
        awk -F: '/^fpr/ { print $10; exit }')
      sed 's/^:-----/-----/' "$w/gh/openpgp-revocs.d/$kfp.rev" |
        gq --import 2>/dev/null
      gq --export K1 K2 K3 KE KR > cls.gpg
      cat c1.sig ce.sig > c1e.sig
      cat c1.sig cr.sig > c1r.sig
      # an expired key's signature, dated inside its life: noqtis judges
      # the key by the system clock from the keyring, so it counts under
      # no gpgv (gpgv-sq judged it at the time of the signature and said
      # GOODSIG)
      for t in "1 c1 0" "2 c1 1" "1 c2 0" "2 c2 0" "3 c2 1" "3 c3 0" \
        "2 cdup 1" "1 ce 1" "2 c1e 1" "1 cr 1" "2 c1r 1"; do
        # shellcheck disable=SC2086 # three fields, split on purpose
        set -- $t
        ok "$3" "classical, --signatures $1, $2" "$nq" gpgv --signatures "$1" \
          --keyring ./cls.gpg "$2.sig" Release
      done
      ok 1 "classical, NOQTIS_GPG_SIGNATURES=2, one signer" env \
        NOQTIS_GPG_SIGNATURES=2 "$nq" gpgv --status-fd 1 --keyring ./cls.gpg \
        c1.sig Release
      has out "^\[GNUPG:\] ERROR noqtis-gpg-signatures 1/2" "too few, said"
      has out "^\[GNUPG:\] VALIDSIG " "the system's status lines passed on"
      ok 0 "classical, the status lines passed on" "$nq" gpgv --status-fd 1 \
        --keyring ./cls.gpg c2.sig Release
      has out "^\[GNUPG:\] GOODSIG " "GOODSIG passed on"
      mkdir -m 700 kcl
      cp cls.gpg kcl/
      ok 1 "classical, a keyring folder, --signatures 2, one signer" \
        "$nq" gpgv --signatures 2 --homedir kcl c1.sig Release
      ok 0 "classical, a keyring folder, --signatures 2, two signers" \
        "$nq" gpgv --signatures 2 --homedir kcl c2.sig Release
      # a classical cleartext is held to noqtis's header rules before
      # any system gpgv sees it (gpgv-sq took all of these)
      gq -u K1 --digest-algo SHA512 --clearsign -o cc.asc Release
      sed 's/^Hash: SHA512$/Hash: SHA256/' cc.asc > cc256.asc
      sed '/^Hash: /d' cc.asc > ccnone.asc
      sed 's/^Hash: SHA512$/Hash: SHA512\nOrigin: evil/' cc.asc > ccorig.asc
      sed 's/^Hash: SHA512$/Hash: sha512/' cc.asc > cclow.asc
      ok 0 "classical cleartext" "$nq" gpgv --keyring ./cls.gpg cc.asc
      ok 0 "classical cleartext, standard input" sh -c \
        "'$nq' gpgv --keyring ./cls.gpg - < cc.asc"
      for f in cc256 ccnone ccorig cclow; do
        ok 2 "classical cleartext $f" "$nq" gpgv --keyring ./cls.gpg "$f.asc"
        ok 2 "classical cleartext $f, a keyring folder" "$nq" gpgv \
          --homedir kcl "$f.asc"
        ok 2 "classical cleartext $f, standard input" sh -c \
          "'$nq' gpgv --keyring ./cls.gpg - < $f.asc"
      done
      mkdir hk
      ln -s "$nq" hk/apt-gpgv
      ok 1 "the apt hook, classical, --signatures 2, one signer" \
        "$w/hk/apt-gpgv" --signatures 2 --keyring ./cls.gpg c1.sig Release
      # a version 5 key (GnuPG 2.4's Ed448) in apt's keyrings: a classical
      # key, whose presence refused every source as a key that could not
      # be read
      if gq --compliance=gnupg --quick-gen-key "E5 <e5@example.org>" ed448 \
        sign never; then
        gq --export E5 > e5.gpg
        ok 0 "a classical source, a version 5 key in a second keyring" \
          "$nq" gpgv --status-fd 1 --keyring ./cls.gpg --keyring ./e5.gpg \
          c1.sig Release
        hasnt out "ERROR noqtis-gpg-keyring" "the version 5 key not counted"
      fi
      # one answer whichever system gpgv is installed, where gpgv-sq and
      # GnuPG's gpgv judged apart: an armored detached signature is held
      # to the armor rules (its header lines, its checksum line) before
      # any hand-over, as a cleartext one is; a signature dated in the
      # future is BAD; a missing file, or bytes after a binary signature,
      # exit status 2 (gpgv-sq gave 1); copies of one key in two keyrings
      # are merged (GnuPG's gpgv took the first)
      gq -u K1 -a -b -o c1.asc Release
      sed 's/^=....$/=AAAA/' c1.asc > c1crc.asc
      sed '/^-----BEGIN PGP SIGNATURE-----$/a\
Comment:x' c1.asc > c1hdr.asc
      sed 's/^=....$/=AAAA/' cc.asc > cccrc.asc
      cp c1.asc Release.asc
      ok 0 "classical armored detached" "$nq" gpgv --keyring ./cls.gpg \
        c1.asc Release
      ok 0 "classical armored detached, the data by its name" "$nq" gpgv \
        --keyring ./cls.gpg Release.asc
      if ! cmp -s c1.asc c1crc.asc; then
        ok 2 "classical armored detached, a wrong checksum line" "$nq" \
          gpgv --keyring ./cls.gpg c1crc.asc Release
        has err "CRC error" "said"
      fi
      ok 2 "classical armored detached, a Comment:x header" "$nq" gpgv \
        --keyring ./cls.gpg c1hdr.asc Release
      if ! cmp -s cc.asc cccrc.asc; then
        ok 2 "classical cleartext, a wrong checksum line" "$nq" gpgv \
          --keyring ./cls.gpg cccrc.asc
        ok 2 "classical cleartext, a wrong checksum line, standard input" \
          sh -c "'$nq' gpgv --keyring ./cls.gpg - < cccrc.asc"
      fi
      ok 2 "classical, a missing signature file" "$nq" gpgv \
        --keyring ./cls.gpg nosuch.sig Release
      ok 2 "classical, a missing data file" "$nq" gpgv --keyring ./cls.gpg \
        c1.sig nosuch
      ok 2 "classical armored, a missing data file" "$nq" gpgv \
        --keyring ./cls.gpg c1.asc nosuch
      { cat c1.sig; printf x; } > c1t.sig
      ok 2 "classical, a byte after the signature" "$nq" gpgv \
        --keyring ./cls.gpg c1t.sig Release
      gq --faked-system-time 20300101T000000 -u K1 -b -o cfut.sig Release
      ok 1 "classical, a signature dated 2030" "$nq" gpgv --status-fd 1 \
        --keyring ./cls.gpg cfut.sig Release
      has out "^\[GNUPG:\] BADSIG " "BADSIG"
      hasnt out "^\[GNUPG:\] GOODSIG" "no GOODSIG"
      if gq --faked-system-time 20200101T000000 \
        --quick-gen-key "KN <kn@example.org>" ed25519 sign 1d; then
        knf=$(GNUPGHOME="$w/gh" gpg --with-colons --list-keys KN \
          2>/dev/null | awk -F: '/^fpr/ { print $10; exit }')
        gq --export KN > knold.gpg
        gq --quick-set-expire "$knf" 0
        gq --export KN > knnew.gpg
        gq -u KN -b -o kn.sig Release
        ok 1 "a renewed key, the expired copy alone" "$nq" gpgv \
          --keyring ./knold.gpg kn.sig Release
        ok 0 "a renewed key, the expired copy first" "$nq" gpgv \
          --keyring ./knold.gpg --keyring ./knnew.gpg kn.sig Release
        ok 0 "a renewed key, the renewed copy first" "$nq" gpgv \
          --keyring ./knnew.gpg --keyring ./knold.gpg kn.sig Release
        cat knold.gpg knnew.gpg > knboth.gpg
        ok 0 "a renewed key, both copies in one keyring" "$nq" gpgv \
          --keyring ./knboth.gpg kn.sig Release
        mkdir -m 700 knh
        cp knold.gpg knnew.gpg knh/
        ok 0 "a renewed key, both copies in a keyring folder" "$nq" gpgv \
          --homedir knh kn.sig Release
      fi
      # a weak primary key binds the strong subkey that signs, and a
      # self-signature dated in the future is none yet: both refused by
      # noqtis itself (2), as gpgv-sq refuses them (GnuPG's gpgv took
      # them)
      pf() {
        GNUPGHOME="$w/gh" gpg --with-colons --list-keys "$1" 2>/dev/null |
          awk -F: '/^fpr/ { print $10; exit }'
      }
      if gq --quick-gen-key "WP <wp@example.org>" rsa1024 cert never &&
        gq --quick-add-key "$(pf WP)" rsa3072 sign never; then
        gq --export WP > wp.gpg
        gq -u WP -b -o wp.sig Release
        ok 2 "an RSA-3072 subkey under an RSA-1024 primary key" "$nq" gpgv \
          --status-fd 1 --keyring ./wp.gpg wp.sig Release
        has out "^\[GNUPG:\] ERRSIG .* 6 " "an ERRSIG in its place"
      fi
      if gq --faked-system-time 20200101T000000 \
        --quick-gen-key "KF <kf@example.org>" ed25519 sign 1d &&
        gq --faked-system-time 20350101T000000 --quick-set-expire \
          "$(pf KF)" 0; then
        gq --export KF > kf.gpg
        gq --faked-system-time 20200101T000100 -u KF -b -o kf.sig Release
        ok 2 "an expired key with a self-signature dated 2035" "$nq" gpgv \
          --keyring ./kf.gpg kf.sig Release
      fi
      # post-quantum and classical signatures in one file: the classical
      # ones checked by the system's gpgv, their signers counted with
      # those of noqtis
      "$nq" gpg -u "$fa" -b -o pqa.sig Release
      cat pqa.sig c1.sig > mix.sig
      cat pqa.sig c2.sig > mix2.sig
      cat a.bin cls.gpg > mixk.gpg
      ok 0 "mixed, every key of noqtis signed" "$nq" gpgv \
        --keyring ./mixk.gpg mix.sig Release
      ok 0 "mixed, --signatures 2" "$nq" gpgv --signatures 2 \
        --keyring ./mixk.gpg mix.sig Release
      ok 1 "mixed, --signatures 3, two signers" "$nq" gpgv --signatures 3 \
        --keyring ./mixk.gpg mix.sig Release
      ok 0 "mixed, --signatures 3, three signers" "$nq" gpgv \
        --signatures 3 --keyring ./mixk.gpg mix2.sig Release
      ok 1 "mixed, the data changed" "$nq" gpgv --signatures 2 \
        --keyring ./mixk.gpg mix.sig Changed
      # a cleartext signature by both: its text goes to the system's gpgv
      # in a file of its own. The text has no line end after its last
      # line: GnuPG versions differ there (Arch's 2.4.9 signs a final
      # line end and shows it as an empty line, Fedora's does not), and
      # a file signed over two different texts is no test of noqtis
      printf '%s' "$(cat Release)" > relnn
      "$nq" gpg -u "$fa" --clearsign -o mix.in relnn
      gq -u K1 --clearsign -o k1.in relnn
      { cat mix.in; sed -n '/^-----BEGIN PGP SIGNATURE-----$/,$p' k1.in; } \
        > mixc.in
      ok 0 "mixed cleartext, --signatures 2" "$nq" gpgv --signatures 2 \
        --keyring ./mixk.gpg mixc.in
      ok 1 "mixed cleartext, --signatures 3" "$nq" gpgv --signatures 3 \
        --keyring ./mixk.gpg mixc.in
      # its text as RFC 9580 section 7.1 signs it: trailing spaces and
      # tabs cut, CR LF between lines, dash-escaped lines, no line end
      # after the last (the classical part went to gpgv with LF alone,
      # which GnuPG's gpgv hashes as it is: BAD)
      printf 'a line  \t\n- a dash line\n-- two\n\ttab first\nend' > tx1
      printf 'crlf one \r\n- dash\r\nlast' > tx2
      printf 'one line, no end' > tx3
      printf '\n\nblank lines first\n\nlast \t' > tx4
      for f in tx1 tx2 tx3 tx4; do
        "$nq" gpg -u "$fa" --clearsign -o "$f.n" "$f"
        gq -u K1 --clearsign -o "$f.g" "$f"
        { cat "$f.n"; sed -n '/^-----BEGIN PGP SIGNATURE-----/,$p' "$f.g"; } \
          > "$f.in"
        ok 0 "mixed cleartext $f, --signatures 2" "$nq" gpgv --signatures 2 \
          --keyring ./mixk.gpg "$f.in"
      done
      # with a Hash: line, it must name the hash of every signature, the
      # classical one's too
      sed '1a\
Hash: SHA256' tx1.in > tx1h.in
      ok 2 "mixed cleartext, a Hash: line not naming every hash" \
        "$nq" gpgv --signatures 2 --keyring ./mixk.gpg tx1h.in
      # the post-quantum key of apt's merged keyring damaged (a byte in
      # its middle changed), or given as a second --keyring file: a
      # classical signature is refused before any system gpgv (gpgv-sq
      # skipped the bad key and passed it)
      sz=$(wc -c < a.bin)
      cp a.bin ad.bin
      printf '\377' | dd of=ad.bin bs=1 seek=$((sz / 2)) conv=notrunc 2>/dev/null
      cat cls.gpg ad.bin > mixd.gpg
      ok 2 "a merged keyring, its post-quantum key damaged" "$nq" gpgv \
        --ignore-time-conflict --keyring ./mixd.gpg --status-fd 1 c1.sig Release
      ok 2 "two keyrings, the post-quantum one damaged" "$nq" gpgv \
        --keyring ./cls.gpg --keyring ./ad.bin c1.sig Release
      # an armored keyring of classical keys is read by no system gpgv,
      # whichever is installed (GnuPG's gpgv reads none, gpgv-sq read it)
      gq --export -a K1 > k1.asc
      ok 2 "an armored keyring of a classical key" "$nq" gpgv \
        --keyring ./k1.asc c1.sig Release
      has err "armored keyring" "said"
      # --assert-pubkey-algo is held against the classical signers by
      # noqtis, whichever gpgv is installed (gpgv-sq does not know it)
      ok 1 "a classical Ed25519 signature, --assert-pubkey-algo=rsa4096" \
        "$nq" gpgv --assert-pubkey-algo=rsa4096 --keyring ./cls.gpg \
        c1.sig Release
      ok 0 "a classical Ed25519 signature, --assert-pubkey-algo=ed25519" \
        "$nq" gpgv --assert-pubkey-algo=ed25519 --keyring ./cls.gpg \
        c1.sig Release
      cat a.bin b.bin cls.gpg > mixk2.gpg
      ok 1 "mixed, a key of noqtis did not sign" "$nq" gpgv \
        --keyring ./mixk2.gpg mix2.sig Release
      # an older gpgv (GnuPG 2.3 of EL9), and one that reports no
      # VALIDSIG: a stand-in mounted over /usr/bin/gpgv (and gpgv-sq) in
      # a user namespace, which writes the status lines it is told to;
      # noqtis judges each VALIDSIG's key from the keyring itself
      if unshare -rm true 2>/dev/null; then
        cat > fakegpgv <<'EOF'
#!/bin/sh
[ "$1" = --dump-options ] && { printf -- '--keyring\n--status-fd\n'; exit 0; }
fd=
while [ $# -gt 0 ]; do
  [ "$1" = --status-fd ] && fd=$2
  shift
done
[ -n "$fd" ] || exit 2
printf '%b' "$FAKESTATUS" | sed 's/^/[GNUPG:] /' >&"$fd"
exit 0
EOF
        chmod 755 fakegpgv
        fake() {
          FAKESTATUS=$1
          export FAKESTATUS
          shift
          # shellcheck disable=SC2016 # expanded by the inner shell
          unshare -rm sh -c 'mount --bind "$1" /usr/bin/gpgv &&
            { [ ! -e /usr/bin/gpgv-sq ] ||
              mount --bind "$1" /usr/bin/gpgv-sq; } && shift &&
            exec "$@"' sh "$w/fakegpgv" "$@"
        }
        kf() {
          GNUPGHOME="$w/gh" gpg --with-colons --list-keys "$1" 2>/dev/null |
            awk -F: '/^fpr/ { print $10; exit }'
        }
        f1=$(kf K1)
        f2=$(kf K2)
        fe=$(kf KE)
        k1=$(printf %s "$f1" | cut -c25-40)
        k2=$(printf %s "$f2" | cut -c25-40)
        ke=$(printf %s "$fe" | cut -c25-40)
        v1="VALIDSIG $f1 2026-01-01 1 0 4 0 22 10 00 $f1"
        v2="VALIDSIG $f2 2026-01-01 1 0 4 0 22 10 00 $f2"
        g1="NEWSIG\nGOODSIG $k1 A\n$v1\n"
        g2="NEWSIG\nGOODSIG $k2 B\n$v2\n"
        ok 0 "an old gpgv, two signers, --signatures 2" fake "$g1$g2" "$nq" \
          gpgv --signatures 2 --keyring ./cls.gpg c2.sig Release
        ok 1 "an old gpgv, one key twice, --signatures 2" fake \
          "$g1$g1" "$nq" gpgv --signatures 2 --keyring ./cls.gpg c2.sig \
          Release
        ok 1 "an old gpgv, a GOODSIG of another key than the VALIDSIG" \
          fake "GOODSIG 9999999999999999 X\n$v1\n" \
          "$nq" gpgv --keyring ./cls.gpg c1.sig Release
        ok 1 "an old gpgv, EXPKEYSIG" fake "EXPKEYSIG $k1 A\n$v1\n" \
          "$nq" gpgv --keyring ./cls.gpg c1.sig Release
        ok 1 "a gpgv that calls an expired key's signature good" fake \
          "NEWSIG\nGOODSIG $ke E\nVALIDSIG $fe 2020-01-01 1 0 4 0 22 10 00 $fe\n" \
          "$nq" gpgv --status-fd 1 --keyring ./cls.gpg ce.sig Release
        has out "^\[GNUPG:\] EXPKEYSIG $ke E" "said EXPKEYSIG"
        hasnt out "^\[GNUPG:\] GOODSIG" "its GOODSIG not passed on"
        ok 2 "a gpgv that names a key not in the keyring" fake \
          "NEWSIG\nGOODSIG 1111111111111111 A\nVALIDSIG AAAA1111111111111111 2026-01-01 1 0 4 0 22 10 00 AAAA1111111111111111\n" \
          "$nq" gpgv --keyring ./cls.gpg c1.sig Release
        has err "does not find in the keyring" "said"
        ok 1 "a gpgv without VALIDSIG" fake "GOODSIG $k1 A\n" "$nq" gpgv \
          --keyring ./cls.gpg c1.sig Release
        has err "reports no VALIDSIG" "the reason"
        ok 1 "a gpgv without VALIDSIG, two signers asked for" fake \
          "GOODSIG $k1 A\nGOODSIG $k2 B\n" "$nq" \
          gpgv --signatures 2 --keyring ./cls.gpg c2.sig Release
      else
        echo "skip an old gpgv: no user namespace here"
      fi
    fi
    ok 0 "no keyring left behind" sh -c \
      "! ls '${TMPDIR:-/tmp}' | grep -q '^noqtis-gpgv\\.'"
  fi
fi

# every key of a keyring folder must sign: a file there that cannot be
# opened (not by root: the mode stops no one there) or that is not a
# file counts as a key that could not be read, as a link does (both
# were passed over, and a file signed by the other keys passed)
mkdir -m 700 kd
cp home/a.pub home/b.pub kd/
ok 0 "a keyring folder, both keys signed" "$nq" gpgv --homedir kd \
  Release.gpg Release
cp other/c.pub kd/
ok 1 "a keyring folder, a third key did not sign" "$nq" gpgv --homedir kd \
  Release.gpg Release
if [ "$(id -u)" != 0 ]; then
  chmod 000 kd/c.pub
  ok 2 "a keyring folder, a key that cannot be opened" "$nq" gpgv \
    --status-fd 1 --homedir kd Release.gpg Release
  has out "^\[GNUPG:\] ERROR noqtis-gpg-keyring 1" "a key not read, said"
  has err "kd/c.pub" "which key"
  chmod 644 kd/c.pub
fi
rm kd/c.pub
mkdir kd/sub
ok 2 "a keyring folder, a folder in it" "$nq" gpgv --status-fd 1 \
  --homedir kd Release.gpg Release
has out "^\[GNUPG:\] ERROR noqtis-gpg-keyring 1" "a folder there, said"
rmdir kd/sub
# ... and a signed message (--sign) is held to it too: a key of the
# keyring that could not be read refuses it as it refuses a detached
# signature (it passed, signed by the key that was read)
mkdir -m 700 kd2
cp home/a.pub kd2/
printf '\231\0\1x' > kd2/damaged.pgp
ok 2 "a damaged key, a detached signature" "$nq" gpgv --homedir kd2 \
  -- one.asc Release
ok 2 "a damaged key, a signed message" "$nq" gpgv --status-fd 1 \
  --homedir kd2 signed.gpg
has out "^\[GNUPG:\] ERROR noqtis-gpg-keyring 1" "the signed message, said"
hasnt out "GOODSIG" "no GOODSIG for the signed message"
ok 0 "a damaged key, a signed message, --signatures 1" "$nq" gpgv \
  --signatures 1 --homedir kd2 signed.gpg
# a keyring folder with no key, or none at all, never passes (the
# system's gpgv was run without a keyring, and its default one decided)
mkdir -m 700 k0
ok 2 "an empty keyring folder" "$nq" gpgv --homedir k0 Release.gpg Release
has err "holds no key" "no key, said"
ok 2 "no keyring folder" env NOQTIS_PGP_HOME="$w/none" "$nq" gpgv \
  Release.gpg Release

# cleartext armor headers: Hash: alone, as GnuPG takes them, up to a
# line of white space alone (a tab there ended them for apt and dpkg,
# not here, and the lines after it were taken as headers and left
# out of the signed text)
{ head -n 1 InRelease; printf '\t\nOrigin: Evil\n'; tail -n +2 InRelease; } \
  > tab.in
ok 1 "a cleartext signature, a tab line in its headers" "$nq" gpgv \
  --keyring ./ring.asc tab.in
{ head -n 1 InRelease; printf 'Comment: x\n'; tail -n +2 InRelease; } \
  > cmt.in
ok 2 "a cleartext signature, a Comment header" "$nq" gpgv \
  --keyring ./ring.asc cmt.in
has err "an armor header other than Hash:" "the header refused, said"
{ head -n 1 InRelease; printf 'Hash: SHA512\n'; tail -n +2 InRelease; } \
  > hash.in
ok 0 "a cleartext signature, a second Hash header" "$nq" gpgv \
  --keyring ./ring.asc hash.in
# a Hash: header is checked as GnuPG checks it: names it knows, in
# capitals, after a space, with commas between (any value was taken)
for h in 'Hash: FOO' 'Hash:' 'Hash:SHA512' 'Hash: SHA512, BOGUS' \
  'Hash: sha512' 'Hash: ,SHA512' 'Hash: SHA256 SHA512' 'Hash: SHA51'; do
  { head -n 1 InRelease; printf '%s\n' "$h"; tail -n +2 InRelease; } \
    > hash.in
  ok 2 "a cleartext signature, the header $h" "$nq" gpgv \
    --keyring ./ring.asc hash.in
done
has err "names no hash GnuPG knows" "a bad Hash: header refused, said"
for h in 'Hash: SHA256, SHA512' 'Hash: SHA384,SHA512,' \
  'Hash:  RIPEMD160 , SHA512, SHA224'; do
  { head -n 1 InRelease; printf '%s\n' "$h"; tail -n +2 InRelease; } \
    > hash.in
  ok 0 "a cleartext signature, the header $h" "$nq" gpgv \
    --keyring ./ring.asc hash.in
done
# the signatures (over SHA-512) must be over a hash the header names,
# as GnuPG has it ("signature digest conflict in message", exit 2)
for h in 'Hash: SHA256' 'Hash: RIPEMD160 , SHA1, SHA224'; do
  { head -n 1 InRelease; printf '%s\n' "$h"; tail -n +2 InRelease; } \
    > hash.in
  ok 2 "a cleartext signature over SHA-512, the header $h" "$nq" gpgv \
    --keyring ./ring.asc hash.in
  ok 2 "the same through gpg --verify" "$nq" gpg --verify hash.in
done
has err "signature digest conflict" "the conflict, said"
awk 'x == 0 && $0 == "" { $0 = " \t"; x = 1 } { print }' InRelease > ws.in
ok 0 "a cleartext signature, its headers ended by white space" "$nq" \
  gpgv --keyring ./ring.asc ws.in

# a file already larger than 1 GiB is refused before it is read (1 GiB
# of it was read first, 2 GiB of memory)
if truncate -s 1025M huge 2>/dev/null; then
  ok 2 "clearsign 1025 MiB, unread" "$nq" gpg -u "$fa" --clearsign \
    -o huge.in huge
  has err "larger than 1 GiB, the limit for cleartext signatures" \
    "the reason, before reading"
  ok 2 "sign 1025 MiB, its memory" peak rss.h "$nq" \
    gpg -u "$fa" --sign -o huge.gpg huge
  lowmem "sign 1025 MiB, little memory" rss.h
  rm -f huge
fi
# a pipe is read in blocks, joined once whole: 3 MiB of text through
# standard input is signed as it is
awk 'BEGIN { for (i = 0; i < 60000; i++)
  printf "%sline %d of the text, long enough", i ? "\n" : "", i }' > big.txt
ok 0 "clearsign 3 MiB from a pipe" sh -c "cat big.txt | '$nq' gpg -u '$fa' \
  --clearsign -o big.in"
ok 0 "and it verifies" "$nq" gpgv --keyring ./ring.asc --signatures 1 big.in
ok 0 "the text, whole" sh -c "'$nq' gpgv --keyring ./ring.asc --signatures 1 \
  -o big.out big.in && [ \"\$('$nq' hash < big.out)\" = \"\$('$nq' hash < big.txt)\" ]"
# a device or pipe, whose size is not known, is held up to the limit:
# about 1 GiB of memory, not the 2 GiB a buffer doubled past it took
if [ -r /dev/zero ]; then
  ok 2 "clearsign a device, its memory" peak rss.z "$nq" gpg -u "$fa" \
    --clearsign -o zero.in /dev/zero
  has err "larger than 1 GiB" "the limit, said"
  if [ -s rss.z ] && [ -n "$(cat rss.z)" ]; then
    ok 0 "clearsign a device, at most 1.5 GiB ($(cat rss.z) KiB)" \
      test "$(cat rss.z)" -lt 1572864
  fi
  # an allocator that keeps freed pages resident (FreeBSD's jemalloc
  # until they decay; here jemalloc told never to purge): the peak is
  # still the input, as no buffer is grown by copying
  for j in /usr/lib64/libjemalloc.so.2 /usr/lib/x86_64-linux-gnu/libjemalloc.so.2 \
    /usr/lib/libjemalloc.so.2 /usr/local/lib/libjemalloc.so.2; do
    [ -r "$j" ] || continue
    if env LD_PRELOAD="$j" "$nq" --version >/dev/null 2>&1; then
      ok 2 "clearsign a device, jemalloc keeping freed pages" peak rss.j \
        env LD_PRELOAD="$j" MALLOC_CONF=dirty_decay_ms:-1,muzzy_decay_ms:-1 \
        "$nq" gpg -u "$fa" --clearsign -o zero.in /dev/zero
      if [ -s rss.j ] && [ -n "$(cat rss.j)" ]; then
        ok 0 "jemalloc keeping freed pages, at most 1.5 GiB ($(cat rss.j) KiB)" \
          test "$(cat rss.j)" -lt 1572864
      fi
    fi
    break
  done
  # with less memory than the limit and its growth take (OpenBSD's
  # default login class allows 1536 MiB of data), the input is still
  # told past the limit,
  # not "cannot read" with no reason; where ulimit -v is not taken, or
  # the tool cannot start under it (sanitizers), skipped
  if sh -c 'ulimit -v 786432 && exec "$1" --version' sh "$nq" \
    >/dev/null 2>&1; then
    ok 2 "clearsign a device, 768 MiB of memory" sh -c \
      'ulimit -v 786432 && exec "$@"' sh "$nq" gpg -u "$fa" --clearsign \
      -o zero.in /dev/zero
    has err "larger than 1 GiB" "the limit, said, with too little memory"
  fi
fi

# run as gpg and gpgv by name; rpm's command line
ln -s "$nq" bin/gpg
ln -s "$nq" bin/gpgv
ok 0 "a link named gpg, rpm's options" "$w/bin/gpg" --no-verbose --no-armor \
  --no-secmem-warning -u "$fa" -sbo rpm.sig -- Release
ok 0 "a link named gpgv" "$w/bin/gpgv" --signatures 1 --keyring ./ring.asc \
  rpm.sig Release

# a checksum file, as release scripts sign one
printf 'abc  x.tar.gz\n' > SHA256SUMS
ok 0 "SHA256SUMS signed by both" "$nq" gpg -u "$fa" -u "$fb" -ab SHA256SUMS
ok 0 "SHA256SUMS.asc verifies" "$nq" gpgv --keyring ./ring.asc \
  SHA256SUMS.asc SHA256SUMS
# armor headers of a signature are a key, a colon and a space, as
# GnuPG has them; one without ("Comment:x", no colon) is refused
for h in 'Comment: x' 'Version: 1' 'Comment:'; do
  { head -n 1 SHA256SUMS.asc; printf '%s\n' "$h"; tail -n +2 SHA256SUMS.asc; } \
    > hdr.asc
  ok 0 "an armor header $h" "$nq" gpgv --keyring ./ring.asc hdr.asc \
    SHA256SUMS
done
for h in 'Comment:x' 'no colon'; do
  { head -n 1 SHA256SUMS.asc; printf '%s\n' "$h"; tail -n +2 SHA256SUMS.asc; } \
    > hdr.asc
  ok 2 "an armor header $h" "$nq" gpgv --keyring ./ring.asc hdr.asc \
    SHA256SUMS
done

# apt sign: InRelease and Release.gpg of a suite folder
mkdir -p dists/stable
cp Release dists/stable/
ok 0 "apt sign with two key files" "$nq" apt sign -k home/a -k home/b \
  dists/stable
ok 0 "its InRelease" "$nq" gpgv --keyring ./ring.asc dists/stable/InRelease
ok 0 "its Release.gpg" "$nq" gpgv --keyring ./ring.asc \
  dists/stable/Release.gpg dists/stable/Release
ok 2 "apt sign without keys" "$nq" apt sign dists/stable
# as many keys as -k takes (32), named without a slash: their arguments
# once overran the list they were put in, and a bare name was looked
# for in the keyring folder
mkdir -p many/dists/s
cp Release many/dists/s/
i=0
ks=
while [ $i -lt 32 ]; do
  "$nq" pgp keygen -a ed25519 --sign-only -n "K$i <k$i@example.org>" \
    -o many/k$i >/dev/null || exit 2
  ks="$ks -k k$i"
  i=$((i + 1))
done
ok 0 "apt sign with 32 key files" sh -c "cd many && '$nq' apt sign $ks dists/s"
ok 2 "apt sign with one key file twice" "$nq" apt sign -k home/a -k home/a \
  dists/stable
has err "is the key of -k home/a again" "the repeated key named"

# run as apt's hook (the link apt hook install makes, named apt-gpgv),
# NOQTIS_GPG_SIGNATURES in the environment does not lower what apt
# asks, and is said to be ignored
ln -s "$nq" bin/apt-gpgv
ok 1 "the apt hook ignores NOQTIS_GPG_SIGNATURES" env \
  NOQTIS_GPG_SIGNATURES=1 "$w/bin/apt-gpgv" --keyring ./ring.asc one.asc \
  Release
has err "NOQTIS_GPG_SIGNATURES is ignored" "said to be ignored"
ok 0 "the apt hook, both keys signed" env NOQTIS_GPG_SIGNATURES=1 \
  "$w/bin/apt-gpgv" --keyring ./ring.asc Release.gpg Release

# apt hook: the link goes between quotes into apt.conf, so one that
# would end them is refused (it once wrote any text there)
if [ -x /usr/bin/gpgv ]; then
  ok 2 "apt hook install, a link with a quote" "$nq" apt hook install \
    --link "$w/l\";APT::Get::AllowUnauthenticated \"true" --conf "$w/hook.conf"
  ok 1 "nothing written for it" test -e "$w/hook.conf"
  ok 2 "apt hook install, a relative link" "$nq" apt hook install \
    --link gpgv-link --conf "$w/hook.conf"
  ok 2 "apt hook install, a link not named apt-gpgv" "$nq" apt hook \
    install --link "$w/hl/gpgv" --conf "$w/hook.conf"
  ok 1 "nothing written for it either" test -e "$w/hook.conf"
  # run as root (a container), the hook is refused for a program another
  # user could replace, such as one in a build folder that user owns:
  # then that refusal is what is checked
  if [ "$(id -u)" = 0 ] && ! "$nq" apt hook install --link "$w/hl/apt-gpgv" \
    --conf "$w/hook.conf" >/dev/null 2>"$w/err"; then
    has "$w/err" "is not root's alone" "apt hook install as root, a program others own"
    ok 1 "nothing written as root" test -e "$w/hook.conf"
  else
    ok 0 "apt hook install, a link and a conf of the test's" "$nq" apt hook \
      install --link "$w/hl/apt-gpgv" --conf "$w/hook.conf"
    has hook.conf "^APT::Key::GPGVCommand \"$w/hl/apt-gpgv\";\$" "the conf line"
    ok 0 "apt hook install again" "$nq" apt hook install --link "$w/hl/apt-gpgv" \
      --conf "$w/hook.conf"
    ok 0 "apt hook remove" "$nq" apt hook remove --link "$w/hl/apt-gpgv" \
      --conf "$w/hook.conf"
    ok 1 "the conf removed" test -e "$w/hook.conf"
    ok 0 "apt hook remove again" "$nq" apt hook remove --link "$w/hl/apt-gpgv" \
      --conf "$w/hook.conf"
  fi
fi

# rpm sign through a stand-in rpmsign that records what it is given:
# the passphrase reaches noqtis gpg through a pipe, never the
# environment (rpmsign and all it runs once saw NOQTIS_PGP_PASS); key
# names reach rpm's macros with % doubled; the temporary folder goes
# even when a later argument fails; the package keeps no signature it
# had (rpm 4 would still see an RSA one) unless --keep-signatures: the
# stand-in writes a line to it for each signature, and --resign drops
# the ones there
mkdir -p locked rb
printf 'a passphrase for rpm\n' > pw
"$nq" pgp keygen -a mldsa87-ed448 --sign-only -n "Locked <l@example.org>" \
  --pass-fd 3 -o locked/l 3<pw >/dev/null || exit 2
"$nq" pgp keygen -a slh-shake-128f --sign-only -n "Locked 2 <m@example.org>" \
  --pass-fd 3 -o locked/m 3<pw >/dev/null || exit 2
cat > rb/rpmsign <<'EOF'
#!/bin/sh
env > "$RPMLOG.env"
: > "$RPMLOG.args"
for a in "$@"; do
  printf '%s\n' "$a" >> "$RPMLOG.args"
  case $a in
  "__gpg "*) dirname "${a#__gpg }" > "$RPMLOG.dir" ;;
  _gpg_sign_cmd_extra_args*--passphrase-fd*)
    fd=${a##*--passphrase-fd }
    eval "cat <&$fd" > "$RPMLOG.pw" ;;
  esac
done
case " $* " in *" --resign "*) : > "$a" ;; esac
echo sig >> "$a"
exit 0
EOF
chmod +x rb/rpmsign
: > pkg.rpm
export RPMLOG="$w/rpmlog"
ok 0 "rpm sign, a key under a passphrase" env PATH="$w/rb:$PATH" "$nq" rpm \
  sign -k locked/l --passphrase-fd 3 pkg.rpm 3<pw
hasnt rpmlog.env "NOQTIS_PGP_PASS" "no passphrase in rpmsign's environment"
hasnt rpmlog.env "a passphrase for rpm" "no passphrase in the environment"
has rpmlog.pw "^a passphrase for rpm\$" "the passphrase through a pipe"
ok 1 "the temporary folder removed" test -e "$(cat rpmlog.dir)"
echo rsa > old.rpm
ok 0 "rpm sign, a package signed before" env PATH="$w/rb:$PATH" "$nq" rpm \
  sign -k locked/l -k locked/m --passphrase-fd 3 old.rpm 3<pw
ok 0 "its old signature gone, the two new ones there" test \
  "$(cat old.rpm)" = "$(printf 'sig\nsig')"
echo rsa > old.rpm
ok 0 "rpm sign --keep-signatures" env PATH="$w/rb:$PATH" "$nq" rpm sign \
  --keep-signatures -k locked/l -k locked/m --passphrase-fd 3 old.rpm 3<pw
ok 0 "its old signature kept" test \
  "$(cat old.rpm)" = "$(printf 'rsa\nsig\nsig')"
# --passphrase-file: its first line, as gpg reads it
printf 'a passphrase for rpm\nanother line\n' > pw2
ok 0 "--passphrase-file, the first line" "$nq" gpg --keyring locked/l \
  --passphrase-file pw2 -u Locked -ab -o pw2.asc Release
# while it holds a key and its passphrase, no core file, and on Linux
# no other process of the user reads its memory or environment: the
# passphrase file is a FIFO, so the run waits there to be looked at
if [ -r /proc/self/limits ] && command -v mkfifo >/dev/null 2>&1; then
  mkfifo pwfifo
  "$nq" gpg --keyring locked/l --passphrase-file pwfifo -u Locked -ab \
    -o fifo.asc Release >/dev/null 2>&1 &
  pid=$!
  i=0
  while [ $i -lt 100 ]; do
    grep -q '^Max core file size  *0  *0 ' "/proc/$pid/limits" 2>/dev/null &&
      break
    sleep 0.1 2>/dev/null || sleep 1
    i=$((i + 1))
  done
  ok 0 "no core file while it waits" grep -q \
    '^Max core file size  *0  *0 ' "/proc/$pid/limits"
  # PR_SET_DUMPABLE closes /proc/<pid>/environ to the user's other
  # programs on Linux (root reads it anyway); the procfs of the BSDs
  # follows its own rules
  if [ "$(uname -s)" = Linux ] && [ "$(id -u)" != 0 ]; then
    ok 1 "its environment not readable" sh -c "cat /proc/$pid/environ"
  fi
  printf 'a passphrase for rpm\n' > pwfifo
  wait "$pid"
  ok 0 "and it signed" "$nq" gpgv --keyring locked/l.pub fifo.asc Release
fi
cp locked/l 'locked/l%{lua:x}'
ok 0 "rpm sign, a % in the key file's name" env PATH="$w/rb:$PATH" "$nq" \
  rpm sign -k 'locked/l%{lua:x}' --passphrase-fd 3 pkg.rpm 3<pw
has rpmlog.args "^_gpg_sign_cmd_extra_args --keyring locked/l%%{lua:x} " \
  "% doubled for rpm"
cp locked/l 'locked/l x'
ok 2 "rpm sign, a space in the key file's name" env PATH="$w/rb:$PATH" \
  "$nq" rpm sign -k 'locked/l x' --passphrase-fd 3 pkg.rpm 3<pw
rm -f rpmlog.dir
ok 2 "rpm sign, a later argument not a package" env PATH="$w/rb:$PATH" \
  "$nq" rpm sign -k locked/l --passphrase-fd 3 pkg.rpm nothing.txt 3<pw
ok 1 "the temporary folder removed after a failure" test -e \
  "$(cat rpmlog.dir)"
unset RPMLOG

# the secret part alone (pgp export --secret-only): small, joined to its
# certificate in the keyring folder, refused without it
mkdir -p so so2
chmod 700 so so2
ok 0 "pgp export --secret-only" "$nq" pgp export --secret-only home/b -o so/b
ok 0 "pgp show, a secret part alone" "$nq" pgp show so/b
has "$w/out" "secret part alone" "pgp show names a secret part alone"
[ "$(wc -c < so/b)" -lt 2048 ] || { bad=$((bad + 1)); echo "FAIL secret part: $(wc -c < so/b) bytes" >&2; }
n=$((n + 1))
cp home/b.pub so/b.pub
ok 0 "gpg, a secret part and its certificate" "$nq" gpg --homedir "$w/so" \
  -u "$fb" -ab -o so.asc Release
ok 0 "gpgv of what it signed" "$nq" gpgv --keyring home/b.pub so.asc Release
cp so/b so2/b
ok 2 "gpg, a secret part alone" "$nq" gpg --homedir "$w/so2" -u "$fb" -ab \
  -o so2.asc Release
has "$w/err" "its certificate is not beside it" "the missing certificate is named"
ok 2 "pgp export --secret-only of a certificate" "$nq" pgp export \
  --secret-only home/b.pub -o so/x

# git, through gpg.program
if command -v git >/dev/null 2>&1; then
  git init -q g && cd g || exit 2
  git config user.name T
  git config user.email t@example.org
  git config gpg.format openpgp
  git config gpg.program "$w/bin/gpg"
  git config user.signingkey "$fa"
  echo x > x
  git add x
  ok 0 "git commit -S" git commit -q -S -m one
  ok 0 "git tag -s" git tag -s -m v1 v1
  ok 0 "git verify-commit" env NOQTIS_GPG_SIGNATURES=1 git verify-commit HEAD
  ok 0 "git verify-tag" env NOQTIS_GPG_SIGNATURES=1 git verify-tag v1
  ok 0 "git log %G?" env NOQTIS_GPG_SIGNATURES=1 git log -1 \
    --format='%G? %GF %GT'
  has "$w/out" "^G $fa fully\$" "git reads G, the fingerprint and the trust"
  ok 1 "git verify-commit, both keys asked" git verify-commit HEAD
  cd "$w" || exit 2
else
  echo "gpg.sh: no git; its checks skipped"
fi

echo "gpg.sh: $n checks, $bad failed"
[ "$bad" = 0 ]
