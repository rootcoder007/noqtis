#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# noqtis vault and noqtis recovery through the tool: a folder in and
# out again (an empty file, files of one chunk, of exactly one, of
# several), names and sizes not in the file, a wrong passphrase, the
# passphrase check and --weak, the 1 GiB floor on open, a key file and a
# PKCS #11 token key (the software token of tests/p11/tok.c) as factors,
# each left out or wrong, rekey and recover with a recovery key, and
# tampering: every region of the file changed, the file cut and
# lengthened, two files' bodies swapped; a refused extract leaves no
# file. The Argon2id memory is 8 MiB (--kdf-mib 8 --weak) so it runs
# fast. POSIX sh only.
#   tests/cli/vault.sh <noqtis> [<token module>]
set -u
nq=$1
tok=${2:-}
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
w=${TMPDIR:-/tmp}/nqvault.$$
rm -rf "$w"
mkdir -p "$w" || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
cd "$w" || exit 2
# the versions seen (~/.noqtis/vault-state) go here, not to the user's
HOME=$w
export HOME
n=0
bad=0
W="--kdf-mib 8 --weak"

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
# has <file> <text> <what>
has() {
  n=$((n + 1))
  grep -q -- "$2" "$1" || { bad=$((bad + 1)); echo "FAIL $3: no \"$2\" in $1" >&2; sed 's/^/  /' "$1" >&2; }
}
# same <a> <b> <what>: cmp, or (no diffutils) their CRCs
same() {
  n=$((n + 1))
  if command -v cmp >/dev/null 2>&1; then
    cmp -s "$1" "$2"
  else
    [ -f "$1" ] && [ -f "$2" ] && [ "$(cksum < "$1")" = "$(cksum < "$2")" ]
  fi || { bad=$((bad + 1)); echo "FAIL $3: files differ" >&2; }
}
no() {
  n=$((n + 1))
  if [ -e "$1" ]; then bad=$((bad + 1)); echo "FAIL $2: $1 exists" >&2; fi
}
empty() {
  n=$((n + 1))
  if [ -n "$(ls -A "$1" 2>/dev/null)" ]; then
    bad=$((bad + 1)); echo "FAIL $2: $1 is not empty" >&2; ls -la "$1" >&2
  fi
}
# flip <file> <offset>
flip() {
  # awk reads the number (OpenBSD's od pads it with zeros, octal to ksh;
  # macOS's writes a second, empty line), as in prof.sh
  v=$(od -An -tu1 -j "$2" -N1 "$1" | awk 'NF { print ($1 + 1) % 256; exit }')
  printf "\\$(printf %o "$v")" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}
size() { wc -c < "$1" | tr -d ' '; }
# hc <n> <file>: its first n bytes (OpenBSD's head has no -c)
hc() { dd if="$2" bs="$1" count=1 2>/dev/null; }
# a passphrase on descriptor 3
P='correct horse battery staple vault'
Q='another five words for rekey'
v() { "$nq" vault "$@" 3<<EOF
$P
EOF
}
vq() { "$nq" vault "$@" 3<<EOF
$Q
EOF
}

# the folder
mkdir -p d/sub/deep
echo hello > d/a.txt
: > d/empty
dd if=/dev/urandom of=d/sub/one.bin bs=65536 count=1 2>/dev/null
dd if=/dev/urandom of=d/sub/deep/big.bin bs=1000 count=300 2>/dev/null
printf 'secret-name-marker' > d/sub/secret-name-marker.txt

# the passphrase check: digits, a word, refused without --weak
ok 2 "six digits refused" sh -c "echo 123456 | '$nq' vault create v0 --pass-fd 0 --kdf-mib 8 --weak --gpus x"
has err "gpus" "--gpus wants a number"
ok 2 "six digits refused" sh -c "echo 123456 | '$nq' vault create v0 --pass-fd 0"
has err "6 digits" "the estimate names the digits"
has err "refused" "and refuses"
no v0 "nothing written for a refused passphrase"
ok 2 "a word and digits refused" sh -c "echo Password123 | '$nq' vault create v0 --pass-fd 0"
has err "a word" "a dictionary word is seen"
ok 2 "one word six times refused" sh -c "echo 'zebra zebra zebra zebra zebra zebra' | '$nq' vault create v0 --pass-fd 0"
no v0 "nothing written for a repeated word"
ok 2 "the check before any factor is asked" sh -c "echo 123456 | '$nq' vault create v0 --pass-fd 0 --key-file nothere"
has err "6 digits" "the passphrase is judged first"
ok 2 "kdf under 1 GiB wants --weak" v create v0 --pass-fd 3 --kdf-mib 8
has err "weak" "the reason names --weak"
no v0 "nothing written"

# create, add, list, extract
ok 0 "create" v create v.nqv --pass-fd 3 $W
has err "words" "five words are words"
ok 2 "create again refused" v create v.nqv --pass-fd 3 $W
ok 0 "add a folder" v add v.nqv --pass-fd 3 --weak d
ok 0 "add a file under a name" v add v.nqv --pass-fd 3 --weak --as x/hello.txt d/a.txt
ok 2 "the same name again refused" v add v.nqv --pass-fd 3 --weak --as x/hello.txt d/empty
ok 2 "a name with .. refused" v add v.nqv --pass-fd 3 --weak --as ../up d/a.txt
ok 2 "a name with a backslash refused" v add v.nqv --pass-fd 3 --weak --as 'a\b' d/a.txt
ok 0 "list" v list v.nqv --pass-fd 3 --weak
has out "d/sub/deep/big.bin" "list names the files"
has out "300000" "and their sizes"
ok 0 "list --json" v list v.nqv --pass-fd 3 --weak --json
has out '"name":"x/hello.txt"' "list --json"
n=$((n + 1))
if grep -q "secret-name-marker" v.nqv || grep -q "deep/big" v.nqv; then
  bad=$((bad + 1)); echo "FAIL a file name is in the vault in clear" >&2
fi
n=$((n + 1))
case $(ls -l v.nqv) in -rw-------*) ;; *) bad=$((bad + 1)); echo "FAIL the vault is not owner-only" >&2 ;; esac
mkdir o1
ok 0 "extract all" v extract v.nqv --pass-fd 3 --weak -C o1
for f in a.txt empty sub/one.bin sub/deep/big.bin sub/secret-name-marker.txt; do
  same "d/$f" "o1/d/$f" "extract $f"
done
same d/a.txt o1/x/hello.txt "extract the renamed file"
mkdir o2
ok 0 "extract one folder" v extract v.nqv --pass-fd 3 --weak -C o2 d/sub/deep
same d/sub/deep/big.bin o2/d/sub/deep/big.bin "extract a folder by name"
no o2/d/a.txt "only what was named"
ok 1 "extract a name not there" v extract v.nqv --pass-fd 3 --weak -C o2 nothere
ok 2 "extract over a file refused" v extract v.nqv --pass-fd 3 --weak -C o2 d/sub/deep
ok 0 "extract over it with --force" v extract v.nqv --pass-fd 3 --weak -C o2 --force d/sub/deep
ok 0 "replace with --force" v add v.nqv --pass-fd 3 --weak --force --as x/hello.txt d/sub/one.bin
mkdir o3
ok 0 "extract the replaced file" v extract v.nqv --pass-fd 3 --weak -C o3 x/hello.txt
same d/sub/one.bin o3/x/hello.txt "the new file under the old name"
# one name twice in one add with --force: the later one only, and the
# body of the earlier one not left in the file
mkdir r1 r2
echo one > r1/same
echo two > r2/same
ok 0 "one name twice, --force" v add v.nqv --pass-fd 3 --weak --force r1/same r2/same
mkdir o3b
ok 0 "extract all after it" v extract v.nqv --pass-fd 3 --weak -C o3b
same r2/same o3b/same "the later file kept"
same d/sub/deep/big.bin o3b/d/sub/deep/big.bin "and the others whole"

# a wrong passphrase, the floor, missing options
ok 1 "a wrong passphrase" vq list v.nqv --pass-fd 3 --weak
has err "wrong passphrase" "says so"
ok 1 "under the 1 GiB floor without --weak" v list v.nqv --pass-fd 3
has err "floor" "names the floor"
ok 2 "no passphrase" "$nq" vault list v.nqv
ok 2 "enrolling options on list" v list v.nqv --pass-fd 3 --weak --fido2
ok 2 "unknown subcommand" "$nq" vault frob v.nqv

# tampering: every region; a refused extract writes nothing
cp v.nqv t.nqv
sz=$(size t.nqv)
for off in 0 4 5 22 30 60 90 120 200 $((sz / 2)) $((sz - 40)) $((sz - 1)); do
  cp v.nqv t.nqv
  flip t.nqv "$off"
  rm -rf ot
  mkdir ot
  ok 1 "byte $off changed" v extract t.nqv --pass-fd 3 --weak -C ot
  n=$((n + 1))
  if [ -n "$(find ot -type f 2>/dev/null)" ]; then
    bad=$((bad + 1)); echo "FAIL byte $off changed: a file was written" >&2
    find ot -type f >&2
  fi
done
cp v.nqv t.nqv
hc $((sz - 1)) v.nqv > t.nqv
rm -rf ot; mkdir ot
ok 1 "cut by a byte" v extract t.nqv --pass-fd 3 --weak -C ot
hc $((sz - 70000)) v.nqv > t.nqv
ok 1 "cut by a chunk" v extract t.nqv --pass-fd 3 --weak -C ot
cp v.nqv t.nqv
printf 'x' >> t.nqv
ok 1 "a byte after the end" v extract t.nqv --pass-fd 3 --weak -C ot
ok 1 "the header only" sh -c "dd if=v.nqv bs=60 count=1 2>/dev/null > h.nqv && '$nq' vault list h.nqv --pass-fd 3 --weak 3<<EOF
$P
EOF"
ok 1 "not a vault" sh -c "echo hello > nv && '$nq' vault list nv --pass-fd 3 --weak 3<<EOF
$P
EOF"
# two files of one size, bodies swapped: each is under its own key
mkdir s
dd if=/dev/urandom of=s/1 bs=100 count=1 2>/dev/null
dd if=/dev/urandom of=s/2 bs=100 count=1 2>/dev/null
ok 0 "a vault of two" v create sw.nqv --pass-fd 3 $W
ok 0 "add two" v add sw.nqv --pass-fd 3 --weak s/1 s/2
sz=$(size sw.nqv)
a=$((sz - 232))
b=$((sz - 116))
hc "$a" sw.nqv > sw2.nqv
tail -c 116 sw.nqv >> sw2.nqv
dd if=sw.nqv bs=1 skip="$a" count=116 2>/dev/null >> sw2.nqv
n=$((n + 1))
[ "$(size sw2.nqv)" = "$sz" ] || { bad=$((bad + 1)); echo "FAIL swap: sizes" >&2; }
rm -rf ot; mkdir ot
ok 1 "two bodies swapped" v extract sw2.nqv --pass-fd 3 --weak -C ot
: "$b"

# a key file as a second factor
dd if=/dev/urandom of=kf bs=64 count=1 2>/dev/null
dd if=/dev/urandom of=kf2 bs=64 count=1 2>/dev/null
hc 16 kf > kfs
ok 2 "a short key file refused" v create k.nqv --pass-fd 3 $W --key-file kfs
ok 0 "create with a key file" v create k.nqv --pass-fd 3 $W --key-file kf
has err "key file" "the factor is named"
ok 0 "add with it" v add k.nqv --pass-fd 3 --weak --key-file kf d/a.txt
ok 2 "the key file left out" v list k.nqv --pass-fd 3 --weak
has err "key-file" "asks for it"
ok 1 "another key file" v list k.nqv --pass-fd 3 --weak --key-file kf2
ok 1 "the key file, a wrong passphrase" vq list k.nqv --pass-fd 3 --weak --key-file kf
ok 0 "both right" v list k.nqv --pass-fd 3 --weak --key-file kf
has out "a.txt" "lists"

# a recovery key: wrap, unwrap, recover
ok 2 "recovery keygen wants a choice" "$nq" recovery keygen -o rk
ok 0 "recovery keygen" "$nq" recovery keygen -o rk --no-pass
ok 0 "another recovery key" "$nq" recovery keygen -o rk2 --no-pass
ok 2 "a weak passphrase on a recovery key" sh -c "echo 1234 | '$nq' recovery keygen -o rk3 --pass-fd 0"
no rk3 "nothing written"
ok 0 "wrap" "$nq" recovery wrap -p rk.pub -o wr kf
ok 0 "unwrap" "$nq" recovery unwrap -k rk -o kf.back wr
same kf kf.back "unwrap gives the secret back"
ok 1 "unwrap with another key" "$nq" recovery unwrap -k rk2 -o kf.x wr
no kf.x "nothing written"
cp wr wr2
flip wr2 100
ok 1 "a changed wrapping" "$nq" recovery unwrap -k rk -o kf.x wr2
flip wr2 100
flip wr2 $(($(size wr2) - 3))
ok 1 "a changed tag" "$nq" recovery unwrap -k rk -o kf.x wr2
ok 2 "a signature key is no recovery key" sh -c "'$nq' keygen -a ML-DSA-44 -o sk >/dev/null && '$nq' recovery wrap -p sk.pub -o x kf"

ok 0 "create with a recovery key" v create r.nqv --pass-fd 3 $W --key-file kf --recovery-pub rk.pub
ok 0 "add" v add r.nqv --pass-fd 3 --weak --key-file kf d
ok 1 "recover with another recovery key" vq recover r.nqv --recovery-key rk2 --new-pass-fd 3 --new-kdf-mib 8 --weak
ok 1 "recover from a vault without one" vq recover v.nqv --recovery-key rk --new-pass-fd 3 --new-kdf-mib 8 --weak
ok 2 "recover with old factors" vq recover r.nqv --recovery-key rk --new-pass-fd 3 --key-file kf --weak
ok 0 "recover with the recovery key" vq recover r.nqv --recovery-key rk --new-pass-fd 3 --new-kdf-mib 8 --weak
ok 1 "the old passphrase and key file no longer" v list r.nqv --pass-fd 3 --weak --key-file kf
ok 0 "the new passphrase alone" vq list r.nqv --pass-fd 3 --weak
mkdir o4
ok 0 "extract after recovery" vq extract r.nqv --pass-fd 3 --weak -C o4
same d/sub/deep/big.bin o4/d/sub/deep/big.bin "the files after recovery"
ok 0 "recovery works again (the wrapping kept)" v recover r.nqv --recovery-key rk --new-pass-fd 3 --new-kdf-mib 8 --weak
# the recovery wrapping changed: the header's MAC fails
cp r.nqv rt.nqv
flip rt.nqv 300
ok 1 "a changed recovery wrapping" v list rt.nqv --pass-fd 3 --weak

# rekey: another passphrase and a key file
ok 0 "rekey" sh -c "'$nq' vault rekey k.nqv --pass-fd 3 --key-file kf --new-pass-fd 4 --new-key-file kf2 --new-kdf-mib 8 --weak 3<<EOF 4<<EOG
$P
EOF
$Q
EOG"
ok 1 "the old ones no longer" v list k.nqv --pass-fd 3 --weak --key-file kf
ok 1 "the new passphrase, the old key file" vq list k.nqv --pass-fd 3 --weak --key-file kf
ok 0 "the new ones" vq list k.nqv --pass-fd 3 --weak --key-file kf2
ok 2 "rekey without --new-pass-fd" v rekey k.nqv --pass-fd 3 --weak

# a PKCS #11 token key as the factor; the module the record names is a
# copy here, writable by no one else, as the loader wants (as root, a
# build tree another user owns is refused, rightly)
if [ -n "$tok" ]; then
  cp "$tok" "$w/tok.so" && chmod 700 "$w/tok.so" && tok=$w/tok.so
fi
if [ -n "$tok" ]; then
  export NQTOKFILE="$w/tok.keys"
  ok 0 "a token key" sh -c "echo 1234 | '$nq' token keygen -m '$tok' --pin-fd 0 -a ML-KEM-768 -n vaultkey"
  ok 0 "create with the token" sh -c "'$nq' vault create tk.nqv --pass-fd 3 $W --token-module '$tok' --token-label vaultkey --pin-fd 4 3<<EOF 4<<EOG
$P
EOF
1234
EOG"
  has err "PKCS #11" "the factor is named"
  ok 0 "open with the PIN" sh -c "'$nq' vault add tk.nqv --pass-fd 3 --weak --pin-fd 4 d/a.txt 3<<EOF 4<<EOG
$P
EOF
1234
EOG"
  ok 2 "a wrong PIN" sh -c "'$nq' vault list tk.nqv --pass-fd 3 --weak --pin-fd 4 3<<EOF 4<<EOG
$P
EOF
4321
EOG"
  has err "PIN" "says the PIN"
  ok 1 "the token, a wrong passphrase" sh -c "'$nq' vault list tk.nqv --pass-fd 3 --weak --pin-fd 4 3<<EOF 4<<EOG
$Q
EOF
1234
EOG"
  NQTOKFILE="$w/other.keys"
  ok 2 "the token key absent" sh -c "'$nq' vault list tk.nqv --pass-fd 3 --weak --pin-fd 4 3<<EOF 4<<EOG
$P
EOF
1234
EOG"
  NQTOKFILE="$w/tok.keys"
  ok 0 "the token back" sh -c "'$nq' vault list tk.nqv --pass-fd 3 --weak --pin-fd 4 3<<EOF 4<<EOG
$P
EOF
1234
EOG"
  has out "a.txt" "lists"
  unset NQTOKFILE
fi

# rollback: an older copy put back is refused, --allow-rollback opens
# it, and a changed line of the state is said and ignored
ok 0 "a vault for rollback" v create rb.nqv --pass-fd 3 $W
cp rb.nqv rb.old
ok 0 "a write after the copy" v add rb.nqv --pass-fd 3 --weak d/a.txt
cp rb.nqv rb.new
cp rb.old rb.nqv
ok 1 "the older copy refused" v list rb.nqv --pass-fd 3 --weak
has err "older copy" "says it is older"
ok 2 "--allow-rollback is not for create" v create rb2.nqv --pass-fd 3 $W --allow-rollback
ok 0 "the older copy with --allow-rollback" v list rb.nqv --pass-fd 3 --weak --allow-rollback
ok 0 "a write of it with --allow-rollback" v add rb.nqv --pass-fd 3 --weak --allow-rollback d/empty
ok 0 "that write is now the newest" v list rb.nqv --pass-fd 3 --weak
cp rb.new rb.nqv
ok 1 "and the copy before it is older" v list rb.nqv --pass-fd 3 --weak
n=$((n + 1))
case $(ls -l .noqtis/vault-state) in -rw-------*) ;; *) bad=$((bad + 1)); echo "FAIL the vault state is not owner-only" >&2 ;; esac
sed 's/ [0-9][0-9]* / 99 /' .noqtis/vault-state > st && cp st .noqtis/vault-state
ok 0 "a changed state line is ignored" v list rb.nqv --pass-fd 3 --weak
has err "was changed" "and said"

# two writers at once: the second waits for the first, and both files
# are in the vault (no rename lost the other's)
if command -v mkfifo >/dev/null 2>&1; then
  ok 0 "a vault for two writers" v create lk.nqv --pass-fd 3 $W
  mkfifo lkfifo
  "$nq" vault add lk.nqv --pass-fd 3 --weak d/a.txt 3<>lkfifo >/dev/null 2>lk1.err &
  p1=$!
  sleep 1
  v add lk.nqv --pass-fd 3 --weak d/empty >/dev/null 2>lk2.err &
  p2=$!
  i=0
  while [ $i -lt 100 ] && ! grep -q waiting lk2.err 2>/dev/null; do
    sleep 0.1 2>/dev/null || sleep 1
    i=$((i + 1))
  done
  has lk2.err "waiting" "the second writer waits"
  printf '%s\n' "$P" > lkfifo
  wait "$p1"
  wait "$p2"
  ok 0 "both writes in the vault" v list lk.nqv --pass-fd 3 --weak
  has out "a.txt" "the first writer's file"
  has out "empty" "the second writer's file"
fi

# while it waits for the passphrase: no core file, and on Linux no
# other process of the user reads its memory or environment
if [ -r /proc/self/limits ] && command -v mkfifo >/dev/null 2>&1; then
  mkfifo pwfifo
  "$nq" vault list v.nqv --pass-fd 3 --weak 3<>pwfifo >/dev/null 2>&1 &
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
  ok 1 "its environment not readable" sh -c "cat /proc/$pid/environ"
  printf '%s\n' "$P" > pwfifo
  wait "$pid"
fi

# no temporary file left anywhere
n=$((n + 1))
if [ -n "$(find . -name '.noqtis.*' 2>/dev/null)" ]; then
  bad=$((bad + 1)); echo "FAIL temporary files left:" >&2; find . -name '.noqtis.*' >&2
fi

echo "vault: $n checks, $bad failed"
[ "$bad" = 0 ]
