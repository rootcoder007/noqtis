#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# noqtis gpgv and noqtis gpg --verify beside GnuPG's gpgv and gpg (and
# Sequoia's sqv where it is installed), on the same inputs and the same
# command lines: apt's (apt-pkg/contrib/gpgv.cc: gpgv
# --ignore-time-conflict --keyring merged --status-fd 3 sig data, the
# keyring every Signed-By file made binary and joined; apt-key's with
# --homedir first), git's (gpg --status-fd=1 --keyid-format=long
# --verify sig -) and a person's. Every key GnuPG makes here (RSA,
# Ed25519, one expired, one revoked, one not in the keyring) is GnuPG's
# to judge: noqtis gpgv hands such a keyring to the system's gpgv, so
# the exit status and the [GNUPG:] lines apt and git read (GOODSIG,
# VALIDSIG, BADSIG, ERRSIG, NO_PUBKEY, EXPKEYSIG, REVKEYSIG, NODATA,
# TRUST_*) must be gpgv's own. The files: detached, armored, cleartext
# and inline signatures, over text with CRLF and with no newline at its
# end, and empty, garbage and cut signatures, the data changed, on
# standard input too. The rule: noqtis never accepts what the reference
# refuses (FAIL); where it refuses what the reference accepts, or says
# other lines, the line starts DIFF and the run goes on (NQCOMPATSTRICT=1
# makes each DIFF a failure). The post-quantum keys of noqtis pgp, which
# GnuPG does not read, go to sqv when it takes them, else to what
# noqtis-gpg(1) says. Exits 77 (skipped) without gpg and gpgv.
# POSIX sh only.
#   tests/compat/run.sh <noqtis>
# shellcheck disable=SC2086,SC2015 # $A and $PA are lists of options
set -u
unset SOURCE_DATE_EPOCH
nq=$1
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
if ! command -v gpg >/dev/null 2>&1 || [ ! -x /usr/bin/gpgv ]; then
  echo "compat: no gpg or no /usr/bin/gpgv; skipped"
  exit 77
fi
w=$(mktemp -d "${TMPDIR:-/tmp}/nqcompat.XXXXXX") || exit 2
trap 'gpgconf --homedir "$w/gs" --kill all >/dev/null 2>&1; rm -rf "$w"' \
  EXIT INT TERM
cd "$w" || exit 2
mkdir -m 700 gs gv pq
GNUPGHOME=$w/gs
NOQTIS_PGP_HOME=$w/pq
export GNUPGHOME NOQTIS_PGP_HOME
n=0
bad=0
dif=0
sqv=$(command -v sqv 2>/dev/null || :)

kws='^(GOODSIG|VALIDSIG|BADSIG|ERRSIG|NO_PUBKEY|EXPKEYSIG|EXPSIG|'\
'REVKEYSIG|NODATA|TRUST_[A-Z]+)$'
# kw <file>: the status lines apt and git read, keyword and first word
kw() {
  awk '$1 == "[GNUPG:]" && $2 ~ k { print $2, $3 }' k="$kws" "$1" |
    LC_ALL=C sort -u
}
# cls <status>: 0, 1, or 2 for anything else
cls() { case $1 in 0 | 1) echo "$1" ;; *) echo 2 ;; esac; }
diffl() {
  dif=$((dif + 1))
  echo "DIFF $1"
  [ -z "${NQCOMPATSTRICT:-}" ] || bad=$((bad + 1))
}

# judge <what> <ref status> <ref lines> <noqtis status> <noqtis lines>
judge() {
  n=$((n + 1))
  a=$(cls "$2")
  b=$(cls "$4")
  if [ "$a" != 0 ] && [ "$b" = 0 ]; then
    bad=$((bad + 1))
    echo "FAIL $1: noqtis accepts (0) what the reference refuses ($2)"
    sed 's/^/  ref: /' "$3"
    sed 's/^/  nq:  /' "$5"
  elif [ "$a" != "$b" ]; then
    diffl "$1: exit $4, the reference $2"
  elif [ "$(cat "$3")" != "$(cat "$5")" ]; then
    # the same verdict, other lines: what apt and git read differs (no
    # cmp or diff: a small container image has neither)
    diffl "$1: other status lines"
    sed 's/^/  ref: /' "$3"
    sed 's/^/  nq:  /' "$5"
  fi
}

# v <what> <args...>: gpgv and noqtis gpgv, the status on descriptor 3,
# standard input from $in (default /dev/null)
v() {
  what=$1
  shift
  /usr/bin/gpgv "$@" 3>r.st >r.out 2>r.err <"${in:-/dev/null}"
  rs=$?
  "$nq" gpgv "$@" 3>q.st >q.out 2>q.err <"${in:-/dev/null}"
  qs=$?
  kw r.st >r.kw
  kw q.st >q.kw
  judge "gpgv $what" $rs r.kw $qs q.kw
}
# g <what> <args...>: gpg --verify and noqtis gpg --verify as git runs
# them, the status on standard output
g() {
  what=$1
  shift
  GNUPGHOME=$w/gv gpg --status-fd=1 --keyid-format=long "$@" >r.st \
    2>r.err <"${in:-/dev/null}"
  rs=$?
  "$nq" gpg --status-fd=1 --keyid-format=long "$@" >q.st 2>q.err \
    <"${in:-/dev/null}"
  qs=$?
  kw r.st >r.kw
  kw q.st >q.kw
  judge "gpg $what" $rs r.kw $qs q.kw
}

# ---- GnuPG's keys and signatures ----
G="gpg --batch --quiet --no-tty --pinentry-mode loopback --passphrase="
$G --quick-gen-key "Rsa <rsa@example.org>" rsa3072 sign never 2>/dev/null &&
  $G --quick-gen-key "Ed <ed@example.org>" ed25519 sign never 2>/dev/null &&
  $G --quick-gen-key "Other <o@example.org>" ed25519 sign never \
    2>/dev/null &&
  $G --quick-gen-key "Rev <rev@example.org>" ed25519 sign never \
    2>/dev/null &&
  $G --faked-system-time 20200101T000000 --quick-gen-key \
    "Exp <exp@example.org>" ed25519 sign 1d >/dev/null 2>&1 ||
  { echo "compat: gpg cannot make keys" >&2; exit 2; }
fp() {
  gpg --batch --with-colons --list-keys "$1" |
    awk -F: '$1 == "fpr" { print $10; exit }'
}
frsa=$(fp rsa@example.org)
fed=$(fp ed@example.org)
foth=$(fp o@example.org)
frev=$(fp rev@example.org)
fexp=$(fp exp@example.org)

printf 'Origin: compat\nSuite: stable\nDate: Mon, 07 Dec 2026 00:00:00 UTC\n' >d
printf 'Origin: compat\r\nSuite: stable\r\n' >crlf
printf 'Origin: compat\nno newline at the end' >nonl
: >empty
sed 's/compat/changed/' d >d2

# sigs <name> <fpr> [<gpg options>]: name.sig (binary), name.asc
# (armored), name.clr (cleartext), name.gpg (inline), over d
sigs() {
  s=$1
  f=$2
  shift 2
  $G "$@" -u "$f" -b -o "$s.sig" d &&
    $G "$@" -u "$f" -ba -o "$s.asc" d &&
    $G "$@" -u "$f" --clearsign -o "$s.clr" d &&
    $G "$@" -u "$f" -s -o "$s.gpg" d ||
    { echo "compat: gpg cannot sign with $s" >&2; exit 2; }
}
sigs rsa "$frsa"
sigs ed "$fed"
sigs oth "$foth"
sigs rev "$frev"
sigs exp "$fexp" --faked-system-time 20200101T000100 2>/dev/null
for t in crlf nonl empty; do
  $G -u "$fed" -b -o "$t.sig" "$t" &&
    $G -u "$fed" --clearsign -o "$t.clr" "$t" ||
    { echo "compat: gpg cannot sign $t" >&2; exit 2; }
done
# revoked after signing: the revocation GnuPG made with the key
sed 's/^:-----/-----/' "$GNUPGHOME/openpgp-revocs.d/$frev.rev" >rev.rev
$G --import rev.rev >/dev/null 2>&1
gpg --batch --check-trustdb >/dev/null 2>&1
# the keyrings as apt passes them: binary, joined
gpg --batch --export "$frsa" "$fed" "$frev" "$fexp" >ring.gpg
gpg --batch --export "$frsa" >rsa.gpg
gpg --batch --export "$fed" >ed.gpg
gpg --batch --armor --export "$frsa" "$fed" >ring.asc
K=$w/ring.gpg
# cut and broken signatures
head -c 40 ed.sig >cut.sig
head -c 200 ed.asc >cut.asc
printf 'not a signature\n' >garbage.sig
: >empty.sig
# the cleartext with its text changed
sed 's/Suite: stable/Suite: unstable/' ed.clr >bad.clr

# ---- gpgv as apt runs it: classical keys go to the system's gpgv ----
A="--ignore-time-conflict --keyring $K --status-fd 3"
for s in rsa ed; do
  v "apt, $s detached" $A $s.sig d
  v "apt, $s armored detached" $A $s.asc d
  v "apt, $s cleartext" $A $s.clr
  v "apt, $s inline" $A $s.gpg
  v "apt, $s detached, data changed" $A $s.sig d2
  v "apt-key, $s detached" --homedir "$w/gv" --keyring "$K" \
    --ignore-time-conflict --status-fd 3 $s.sig d
done
v "a key not in the keyring" $A oth.sig d
v "an expired key" $A exp.sig d
v "a revoked key" $A rev.sig d
v "garbage" $A garbage.sig d
v "an empty signature" $A empty.sig d
v "a cut signature" $A cut.sig d
v "a cut armored signature" $A cut.asc d
v "a changed cleartext" $A bad.clr
for t in crlf nonl empty; do
  v "$t detached" $A $t.sig $t
  v "$t cleartext" $A $t.clr
done
v "two keyrings" --keyring "$w/rsa.gpg" --keyring "$w/ed.gpg" --status-fd 3 \
  ed.sig d
v "the signer's keyring left out" --keyring "$w/rsa.gpg" --status-fd 3 \
  ed.sig d
v "an empty keyring" --keyring "$w/empty" --status-fd 3 ed.sig d
in=d v "data on standard input" $A ed.sig -
in=ed.clr v "cleartext on standard input" $A -
v "no file" $A
v "a missing file" $A missing.sig d
# options gpgv takes that apt's Acquire::gpgv::Options may add
v "--weak-digest sha1" $A --weak-digest sha1 ed.sig d
# apt passes --assert-pubkey-algo only to a gpgv whose --dump-options
# lists it: against a reference that does not (gpgv-sq), not compared
if /usr/bin/gpgv --dump-options 2>/dev/null | grep -q '^--assert-pubkey-algo$'; then
  v "--assert-pubkey-algo" $A --assert-pubkey-algo=ed25519 ed.sig d
fi
v "--enable-special-filenames" $A --enable-special-filenames ed.sig d
v "--quiet" $A -q ed.sig d
v "an armored keyring" --ignore-time-conflict --keyring "$w/ring.asc" \
  --status-fd 3 ed.sig d
# apt asks the verifier for --dump-options, and takes it only when that
# lists something
n=$((n + 1))
if ! "$nq" gpgv --dump-options | grep -q -- '^--status-fd$'; then
  bad=$((bad + 1))
  echo "FAIL gpgv --dump-options lists no --status-fd (apt would not run it)"
fi

# ---- gpg --verify, as git and a person run it ----
for s in rsa ed; do
  g "$s detached" --keyring "$K" --verify $s.asc d
  g "$s cleartext" --keyring "$K" --verify $s.clr
  in=d g "$s detached, data on standard input (git)" --keyring "$K" \
    --verify $s.asc -
done
g "data changed" --keyring "$K" --verify ed.asc d2
g "a key not in the keyring" --keyring "$K" --verify oth.asc d
g "garbage" --keyring "$K" --verify garbage.sig d

# ---- post-quantum keys: noqtis's own, beside sqv where it takes them ----
"$nq" pgp keygen -a mldsa87-ed448 --sign-only -n "Pq <pq@example.org>" \
  -o pq/a >/dev/null 2>&1 &&
  "$nq" pgp keygen -a slh-shake-128f --sign-only -n "Pq2 <pq2@example.org>" \
    -o pq/b >/dev/null 2>&1 &&
  "$nq" pgp keygen -a mldsa65-ed25519 --sign-only -n "No <no@example.org>" \
    -o pq/c >/dev/null 2>&1 ||
  { echo "compat: noqtis pgp keygen failed" >&2; exit 2; }
# in capitals, as noqtis gpg writes them in its status lines
pf() { "$nq" pgp show "$1" | sed -n 's/^fingerprint *//p' | tr a-f A-F; }
fa=$(pf pq/a.pub)
fb=$(pf pq/b.pub)
fc=$(pf pq/c.pub)
cat pq/a.pub pq/b.pub >pq.asc
# binary, as apt joins them (GnuPG 2.4's --dearmor reads no version 6)
"$nq" dearmor <pq/a.pub >pqa.gpg 2>/dev/null &&
  "$nq" dearmor <pq/b.pub >pqb.gpg 2>/dev/null && cat pqa.gpg pqb.gpg >pq.gpg ||
  { echo "compat: noqtis dearmor failed" >&2; exit 2; }
"$nq" gpg -u "$fa" -u "$fb" -bsa -o pq.sig d >/dev/null 2>&1 &&
  "$nq" gpg -u "$fa" -bsa -o pqa.sig d >/dev/null 2>&1 &&
  "$nq" gpg -u "$fc" -bsa -o pqc.sig d >/dev/null 2>&1 &&
  "$nq" gpg -u "$fa" -u "$fb" --clearsign -o pq.clr d >/dev/null 2>&1 ||
  { echo "compat: noqtis gpg cannot sign" >&2; exit 2; }
head -c 300 pq.sig >pqcut.sig
sed 's/Suite: stable/Suite: unstable/' pq.clr >pqbad.clr

# p <what> <want> <args...>: noqtis gpgv, and sqv where it reads these
# keys; <want> is the exit status noqtis-gpg(1) gives
sqok=
if [ -n "$sqv" ] &&
  "$sqv" --signatures 2 --keyring pq.asc pq.sig d >/dev/null 2>&1; then
  sqok=1
elif [ -n "$sqv" ]; then
  echo "compat: $sqv does not take noqtis's keys;" \
    "post-quantum checks against noqtis-gpg(1) only"
else
  echo "compat: no sqv; post-quantum checks against noqtis-gpg(1) only"
fi
p() {
  what=$1
  want=$2
  shift 2
  n=$((n + 1))
  "$nq" gpgv "$@" 3>q.st >q.out 2>q.err <"${in:-/dev/null}"
  qs=$?
  if [ "$qs" != "$want" ]; then
    bad=$((bad + 1))
    echo "FAIL gpgv $what: exit $qs, noqtis-gpg(1) says $want"
    sed 's/^/  /' q.st q.err
  fi
  # GnuPG does not read these keys: it must not accept, and noqtis must
  # not accept what it is not documented to
  if /usr/bin/gpgv "$@" 3>/dev/null >/dev/null 2>&1 <"${in:-/dev/null}"; then
    echo "compat: note: GnuPG's gpgv accepts gpgv $what"
  fi
}
# s <what> <sqv args...>: sqv's verdict beside noqtis's last ($qs)
s() {
  [ -n "$sqok" ] || return 0
  what=$1
  shift
  "$sqv" "$@" >/dev/null 2>&1 <"${in:-/dev/null}"
  ss=$?
  : >e.kw
  judge "sqv $what" $ss e.kw "$qs" e.kw
}
PA="--ignore-time-conflict --keyring $w/pq.gpg --status-fd 3"
p "pq, both keys (apt)" 0 $PA pq.sig d
s "pq, both keys" --signatures 2 --keyring pq.asc pq.sig d
n=$((n + 1))
grep -q "^\[GNUPG:\] VALIDSIG $fa " q.st &&
  grep -q "^\[GNUPG:\] GOODSIG " q.st ||
  { bad=$((bad + 1)); echo "FAIL gpgv pq: no GOODSIG and VALIDSIG"; }
p "pq cleartext, both keys" 0 $PA pq.clr
p "pq, armored keyring" 0 --keyring "$w/pq.asc" --status-fd 3 pq.sig d
p "pq, one key of two" 1 $PA pqa.sig d
s "pq, one key of two" --signatures 2 --keyring pq.asc pqa.sig d
p "pq, one key of two, --signatures 1" 0 $PA --signatures 1 pqa.sig d
p "pq, by a key not in the keyring" 2 $PA pqc.sig d
s "pq, by a key not in the keyring" --keyring pq.asc pqc.sig d
p "pq, data changed" 1 $PA pq.sig d2
s "pq, data changed" --keyring pq.asc pq.sig d2
p "pq, cleartext changed" 1 $PA pqbad.clr
p "pq, cut" 2 $PA pqcut.sig d
s "pq, cut" --keyring pq.asc pqcut.sig d
p "pq, garbage" 2 $PA garbage.sig d
p "pq, empty signature" 2 $PA empty.sig d
in=d p "pq, data on standard input" 0 $PA pq.sig -
# apt joins every Signed-By file into one keyring, and with no
# Signed-By every file of trusted.gpg.d: a classical key beside the
# post-quantum ones. By noqtis-gpg(1) the classical key is no part of
# the keys that must sign: the post-quantum keys' signatures pass, with
# --signatures 2 or without; GnuPG's gpgv reads no version 6 key. Post-
# quantum first: a signature by the classical key alone is refused (1),
# never handed to the system's gpgv, as the post-quantum keys did not
# sign
for o in "pq ed" "ed pq"; do
  set -- $o
  cat "$w/$1.gpg" "$w/$2.gpg" >mixed.gpg
  v "a mixed keyring ($o), signed by Ed25519" --ignore-time-conflict \
    --keyring "$w/mixed.gpg" --status-fd 3 ed.sig d
  p "a mixed keyring ($o), signed by Ed25519" 1 --ignore-time-conflict \
    --keyring "$w/mixed.gpg" --status-fd 3 ed.sig d
  p "a mixed keyring ($o), signed by the post-quantum keys" 0 \
    --ignore-time-conflict --keyring "$w/mixed.gpg" --status-fd 3 pq.sig d
  p "a mixed keyring ($o), signed by the post-quantum keys, --signatures 2" \
    0 --ignore-time-conflict --keyring "$w/mixed.gpg" --status-fd 3 \
    --signatures 2 pq.sig d
done

echo "compat: $n checks, $bad failed, $dif differences"
[ $bad = 0 ]
