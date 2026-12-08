#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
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
# fast. Rekey to a new vault key: the old header spliced onto the new
# file opens nothing, the contents stay whole, an older copy is still
# refused, --keep-key keeps the key, and a rekey stopped half-way
# (SIGTERM, SIGKILL, through the tool's test hooks) leaves the vault as
# it was. POSIX sh; on Windows (Git's or MSYS2's sh) the passphrases go
# through --pass-env, as no descriptor but 0-2 reaches a Windows
# program, and the checks of file modes, /proc and signals are skipped.
#   tests/cli/vault.sh <noqtis> [<token module> | - [<noqtis with test hooks>]]
set -u
nq=$1
tok=${2:-}
nqt=${3:-}
[ "$tok" = - ] && tok=
win=
case $(uname -s) in MINGW* | MSYS* | UCRT* | CLANG* | CYGWIN*) win=1 ;; esac
case $nq in /* | ?:[/\\]*) ;; *) nq=$(pwd)/$nq ;; esac
case $nqt in "" | /* | ?:[/\\]*) ;; *) nqt=$(pwd)/$nqt ;; esac
w=${TMPDIR:-/tmp}/nqvault.$$
rm -rf "$w"
mkdir -p "$w" || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
cd "$w" || exit 2
# the versions seen (~/.noqtis/vault-state) go here, not to the user's
# (USERPROFILE on Windows, as a Windows path)
HOME=$w
USERPROFILE=$w
wn=$w
if [ -n "$win" ]; then
  USERPROFILE=$(cygpath -w "$w")
  wn=$(cygpath -m "$w")
fi
export HOME USERPROFILE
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
# skip <what>: a check that cannot run here, said
skip() { echo "skipped on Windows: $1" >&2; }
# run <a> <b> <args...>: the tool with a on descriptor 3 and b on 4. A
# Windows program gets no descriptor but 0-2 from sh: there --pass-fd
# and --new-pass-fd <n> become --pass-env and --new-pass-env, and a PIN's
# descriptor standard input.
run() {
  r3=$1
  r4=$2
  shift 2
  if [ -z "$win" ]; then
    "$nq" "$@" 3<<EOF 4<<EOG
$r3
EOF
$r4
EOG
    return
  fi
  NQP3=$r3
  NQP4=$r4
  export NQP3 NQP4
  o=
  in=
  for x do
    shift
    case $o in
      --pass-fd | --new-pass-fd)
        set -- "$@" "${o%-fd}-env" "NQP$x"
        o=
        continue
        ;;
      --pin-fd | --fido2-pin-fd)
        case $x in 3) in=$r3 ;; 4) in=$r4 ;; esac
        set -- "$@" "$o" 0
        o=
        continue
        ;;
    esac
    case $x in
      --pass-fd | --new-pass-fd | --pin-fd | --fido2-pin-fd) o=$x ;;
      *) set -- "$@" "$x" ;;
    esac
  done
  printf '%s\n' "$in" | "$nq" "$@"
}
# a passphrase on descriptor 3
P='correct horse battery staple vault'
Q='another five words for rekey'
v() { run "$P" "" vault "$@"; }
vq() { run "$Q" "" vault "$@"; }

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
if [ -n "$win" ]; then
  skip "the vault's mode (an ACL there, not 0600)"
else
  n=$((n + 1))
  case $(ls -l v.nqv) in -rw-------*) ;; *) bad=$((bad + 1)); echo "FAIL the vault is not owner-only" >&2 ;; esac
fi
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
hc 60 v.nqv > h.nqv
ok 1 "the header only" v list h.nqv --pass-fd 3 --weak
echo hello > nv
ok 1 "not a vault" v list nv --pass-fd 3 --weak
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
ok 0 "recover with the recovery key" vq recover r.nqv --recovery-key rk --new-pass-fd 3 --new-kdf-mib 8 --weak --recovery-pub rk.pub
ok 1 "the old passphrase and key file no longer" v list r.nqv --pass-fd 3 --weak --key-file kf
ok 0 "the new passphrase alone" vq list r.nqv --pass-fd 3 --weak
mkdir o4
ok 0 "extract after recovery" vq extract r.nqv --pass-fd 3 --weak -C o4
same d/sub/deep/big.bin o4/d/sub/deep/big.bin "the files after recovery"
ok 2 "a new vault key wants --recovery-pub" v recover r.nqv --recovery-key rk --new-pass-fd 3 --new-kdf-mib 8 --weak
has err "recovery-pub" "says so"
ok 0 "recovery works again (the wrapping kept, --keep-key)" v recover r.nqv --recovery-key rk --new-pass-fd 3 --new-kdf-mib 8 --weak --keep-key
has out "the vault key kept" "says the key is kept"
ok 0 "and again, a new key sealed to the recovery key" v recover r.nqv --recovery-key rk --new-pass-fd 3 --new-kdf-mib 8 --weak --recovery-pub rk.pub
has out "a new vault key" "says the key is new"
ok 0 "the recovery key opens the new key" vq recover r.nqv --recovery-key rk --new-pass-fd 3 --new-kdf-mib 8 --weak --keep-key
mkdir o4b
ok 0 "extract after both" vq extract r.nqv --pass-fd 3 --weak -C o4b
same d/sub/deep/big.bin o4b/d/sub/deep/big.bin "the files after a recovery to a new key"
# the recovery wrapping changed: the header's MAC fails
cp r.nqv rt.nqv
flip rt.nqv 300
ok 1 "a changed recovery wrapping" v list rt.nqv --pass-fd 3 --weak

# rekey: another passphrase and a key file
ok 0 "rekey" run "$P" "$Q" vault rekey k.nqv --pass-fd 3 --key-file kf --new-pass-fd 4 --new-key-file kf2 --new-kdf-mib 8 --weak
ok 1 "the old ones no longer" v list k.nqv --pass-fd 3 --weak --key-file kf
ok 1 "the new passphrase, the old key file" vq list k.nqv --pass-fd 3 --weak --key-file kf
ok 0 "the new ones" vq list k.nqv --pass-fd 3 --weak --key-file kf2
ok 2 "rekey without --new-pass-fd" v rekey k.nqv --pass-fd 3 --weak

# rekey to a new vault key
# be32 <file> <offset>: the big-endian 32-bit number there; awk reads
# od's numbers (the BSDs' od pads them with zeros, octal to sh)
be32() {
  od -An -tu1 -j"$2" -N4 "$1" | awk '{ for (i = 1; i <= NF; i++) v = v * 256 + $i } END { print v + 0 }'
}
# hlen <vault>: the header's length, through its MAC
hlen() {
  rl=$(be32 "$1" 29)
  echo $((33 + rl + 4 + $(be32 "$1" $((33 + rl))) + 32))
}
# splice <old> <new> <out>: the old file's header on the new file's rest
splice() {
  hc "$(hlen "$1")" "$1" > "$3"
  tail -c +$(($(hlen "$2") + 1)) "$2" >> "$3"
}
# wver <vault>: the write count (its low 32 bits)
wver() { be32 "$1" 25; }
ok 0 "a vault to rekey" v create nk.nqv --pass-fd 3 $W --recovery-pub rk.pub
ok 0 "its files" v add nk.nqv --pass-fd 3 --weak d
cp nk.nqv nk.old
ok 2 "a new key wants --recovery-pub" run "$P" "$Q" vault rekey nk.nqv --pass-fd 3 --new-pass-fd 4 --new-kdf-mib 8 --weak
has err "recovery-pub" "says so"
same nk.old nk.nqv "nothing written"
ok 0 "rekey to a new vault key" run "$P" "$Q" vault rekey nk.nqv --pass-fd 3 --new-pass-fd 4 --new-kdf-mib 8 --weak --recovery-pub rk.pub
has out "a new vault key" "says the key is new"
n=$((n + 1))
[ "$(wver nk.nqv)" = $(($(wver nk.old) + 1)) ] || { bad=$((bad + 1)); echo "FAIL the write count: $(wver nk.old) then $(wver nk.nqv)" >&2; }
splice nk.old nk.nqv nk.spl
n=$((n + 1))
[ "$(size nk.spl)" -gt 1000 ] || { bad=$((bad + 1)); echo "FAIL the splice" >&2; }
ok 1 "the old header and passphrase on the new file" v list nk.spl --pass-fd 3 --weak --allow-rollback
has err "index" "its index does not open"
rm -rf ot; mkdir ot
ok 1 "nor does extract" v extract nk.spl --pass-fd 3 --weak --allow-rollback -C ot
empty ot "nothing extracted"
ok 1 "the old header's recovery wrapping on the new file" vq recover nk.spl --recovery-key rk --new-pass-fd 3 --new-kdf-mib 8 --weak --keep-key --allow-rollback
ok 1 "the old passphrase on the new file" v list nk.nqv --pass-fd 3 --weak
ok 1 "the copy from before the rekey is older" v list nk.old --pass-fd 3 --weak
has err "older copy" "says so"
mkdir o5
ok 0 "the new passphrase extracts it all" vq extract nk.nqv --pass-fd 3 --weak -C o5
for f in a.txt empty sub/one.bin sub/deep/big.bin sub/secret-name-marker.txt; do
  same "d/$f" "o5/d/$f" "after the rekey: $f"
done
ok 0 "a write after it" vq add nk.nqv --pass-fd 3 --weak --as later d/a.txt
n=$((n + 1))
[ "$(wver nk.nqv)" = $(($(wver nk.old) + 2)) ] || { bad=$((bad + 1)); echo "FAIL the write count after an add" >&2; }
ok 0 "the recovery key opens the new key" vq recover nk.nqv --recovery-key rk --new-pass-fd 3 --new-kdf-mib 8 --weak --recovery-pub rk.pub
ok 0 "and the vault after it" vq list nk.nqv --pass-fd 3 --weak
has out "later" "the file added after the rekey"
# --keep-key: the old header still opens the new file, which is what a
# new key stops
cp nk.nqv kk.old
ok 0 "rekey --keep-key" run "$Q" "$P" vault rekey nk.nqv --pass-fd 3 --new-pass-fd 4 --new-kdf-mib 8 --weak --keep-key
has out "the vault key kept" "says the key is kept"
splice kk.old nk.nqv kk.spl
ok 0 "--keep-key: the old header opens the new file" vq list kk.spl --pass-fd 3 --weak --allow-rollback
has out "later" "lists it"
ok 2 "--keep-key is for rekey and recover" v add nk.nqv --pass-fd 3 --weak --keep-key d/a.txt
# a body changed: the rekey fails at it and the vault stays as it was
cp nk.nqv nc.nqv
flip nc.nqv $(($(size nc.nqv) - 20))
cp nc.nqv nc.before
ok 1 "a rekey over a changed body" run "$P" "$Q" vault rekey nc.nqv --pass-fd 3 --new-pass-fd 4 --new-kdf-mib 8 --weak --recovery-pub rk.pub
has err "changed or cut" "names the file"
same nc.before nc.nqv "the vault as it was"
# stopped half-way (the test hooks): SIGTERM and SIGKILL leave the vault
# as it was, and the old passphrase opens it
if [ -n "$nqt" ] && [ -z "$win" ]; then
  for sg in 15 9; do
    cp nk.nqv ns.nqv
    cp ns.nqv ns.before
    env NQTESTKILL=vault:2 NQTESTSIG=$sg "$nqt" vault rekey ns.nqv --pass-fd 3 --new-pass-fd 4 --new-kdf-mib 8 --weak --recovery-pub rk.pub >/dev/null 2>&1 3<<EOF 4<<EOG
$P
EOF
$Q
EOG
    e=$?
    n=$((n + 1))
    [ "$e" = $((128 + sg)) ] || { bad=$((bad + 1)); echo "FAIL the rekey stopped by signal $sg: exit $e" >&2; }
    same ns.before ns.nqv "a rekey stopped by signal $sg: the vault as it was"
    ok 0 "and the old passphrase opens it" v list ns.nqv --pass-fd 3 --weak
    has out "later" "with its files"
    ok 1 "the new one does not" vq list ns.nqv --pass-fd 3 --weak
    find . -name '.noqtis.*' -exec rm -f {} + 2>/dev/null
  done
else
  echo "vault: no tool with test hooks, or Windows: the stopped rekey skipped" >&2
fi

# a folder added while it changes (the test hooks): a folder swapped for
# a link after the walk, or a file swapped for a link after it was
# added, is refused, and nothing the link leads to reaches the vault
if [ -n "$nqt" ] && [ -z "$win" ]; then
  mkdir -p rs/S/sub rs/sec
  echo kept12 >rs/S/sub/f1
  echo secret >rs/sec/f1
  nq0=$nq
  nq=$nqt
  for sw in rs/S/sub:../sec rs/S/sub/f1:../../sec/f1; do
    p=${sw%%:*}
    rm -f rs.nqv
    ok 0 "$p: a vault" v create rs.nqv --pass-fd 3 $W
    NQTESTSWAP=$p
    NQTESTSWAPTO=${sw#*:}
    export NQTESTSWAP NQTESTSWAPTO
    ok 2 "$p: swapped for a link while added, refused" v add rs.nqv --pass-fd 3 --weak rs/S
    unset NQTESTSWAP NQTESTSWAPTO
    rm -f "$p" && mv "$p.was" "$p"
    ok 0 "$p: the vault opens" v list rs.nqv --pass-fd 3 --weak
    n=$((n + 1))
    if grep -q f1 out; then
      bad=$((bad + 1))
      echo "FAIL $p: a file through the link is in the vault" >&2
    fi
  done
  nq=$nq0
fi

# a vault named through a link is not written: the lock is taken on the
# file the link leads to, but the new vault would replace the link
if [ -z "$win" ]; then
  rm -f lr.nqv lv.nqv
  ok 0 "a vault for the link" v create lr.nqv --pass-fd 3 $W
  ln -s lr.nqv lv.nqv
  cp lr.nqv lr.before
  ok 2 "add through a link to the vault, refused" v add lv.nqv --pass-fd 3 --weak d/a.txt
  same lr.before lr.nqv "the vault the link leads to as it was"
  n=$((n + 1))
  [ -L lv.nqv ] || { bad=$((bad + 1)); echo "FAIL the link replaced" >&2; }
fi

# what is written reaches the disk (the test hooks note each sync in
# NQTESTSYNC): new files, then the folder or the file system; a file put
# over another is synced itself before its rename
if [ -n "$nqt" ] && [ -z "$win" ]; then
  nq0=$nq
  nq=$nqt
  rm -rf sy sy.nqv && mkdir sy
  ok 0 "a vault to extract" v create sy.nqv --pass-fd 3 $W
  ok 0 "with files" v add sy.nqv --pass-fd 3 --weak d
  NQTESTSYNC=$w/sync.log
  export NQTESTSYNC
  : >sync.log
  ok 0 "extract, new files" v extract sy.nqv --pass-fd 3 --weak -C sy
  has sync.log "^[ds]$" "new files: their folders or file system synced"
  : >sync.log
  ok 0 "extract over them" v extract sy.nqv --pass-fd 3 --weak --force -C sy
  has sync.log "^f$" "files put over others: each synced"
  has sync.log "^[ds]$" "and their folders"
  unset NQTESTSYNC
  nq=$nq0
fi

# a PKCS #11 token key as the factor; the module the record names is a
# copy here, writable by no one else, as the loader wants (as root, a
# build tree another user owns is refused, rightly)
if [ -n "$tok" ] && [ -z "$win" ]; then
  cp "$tok" "$w/tok.so" && chmod 700 "$w/tok.so" && tok=$w/tok.so
fi
if [ -n "$tok" ]; then
  export NQTOKFILE="$wn/tok.keys"
  ok 0 "a token key" sh -c "echo 1234 | '$nq' token keygen -m '$tok' --pin-fd 0 -a ML-KEM-768 -n vaultkey"
  ok 0 "create with the token" run "$P" 1234 vault create tk.nqv --pass-fd 3 $W --token-module "$tok" --token-label vaultkey --pin-fd 4
  has err "PKCS #11" "the factor is named"
  ok 0 "open with the PIN" run "$P" 1234 vault add tk.nqv --pass-fd 3 --weak --pin-fd 4 d/a.txt
  ok 2 "a wrong PIN" run "$P" 4321 vault list tk.nqv --pass-fd 3 --weak --pin-fd 4
  has err "PIN" "says the PIN"
  ok 1 "the token, a wrong passphrase" run "$Q" 1234 vault list tk.nqv --pass-fd 3 --weak --pin-fd 4
  NQTOKFILE="$wn/other.keys"
  ok 2 "the token key absent" run "$P" 1234 vault list tk.nqv --pass-fd 3 --weak --pin-fd 4
  NQTOKFILE="$wn/tok.keys"
  ok 0 "the token back" run "$P" 1234 vault list tk.nqv --pass-fd 3 --weak --pin-fd 4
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
if [ -n "$win" ]; then
  skip "the vault state's mode"
else
  n=$((n + 1))
  case $(ls -l .noqtis/vault-state) in -rw-------*) ;; *) bad=$((bad + 1)); echo "FAIL the vault state is not owner-only" >&2 ;; esac
fi
sed 's/ [0-9][0-9]* / 99 /' .noqtis/vault-state > st && cp st .noqtis/vault-state
ok 0 "a changed state line is ignored" v list rb.nqv --pass-fd 3 --weak
has err "was changed" "and said"

# two writers at once: the second waits for the first. The first holds
# the lock while it waits for its passphrase on standard input, given
# once the second says it waits. Both files are then in the vault: no
# rename lost the other's, on Windows too (NTFS renames over the file
# the second holds open, and the second, seeing a new file there, opens
# that one)
ok 0 "a vault for two writers" v create lk.nqv --pass-fd 3 $W
{
  i=0
  while [ ! -e lkgo ] && [ $i -lt 600 ]; do
    sleep 0.1 2>/dev/null || sleep 1
    i=$((i + 1))
  done
  printf '%s\n' "$P"
} | "$nq" vault add lk.nqv --pass-fd 0 --weak d/a.txt >/dev/null 2>lk1.err &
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
: > lkgo
wait "$p1"
e1=$?
wait "$p2"
e2=$?
n=$((n + 1))
[ "$e2" = 0 ] || { bad=$((bad + 1)); echo "FAIL the second writer: exit $e2" >&2; sed 's/^/  /' lk2.err >&2; }
n=$((n + 1))
[ "$e1" = 0 ] || { bad=$((bad + 1)); echo "FAIL the first writer: exit $e1" >&2; sed 's/^/  /' lk1.err >&2; }
ok 0 "the vault after both" v list lk.nqv --pass-fd 3 --weak
has out "a.txt" "the first writer's file"
has out "empty" "the second writer's file"

# while it waits for the passphrase: no core file, and on Linux no
# other process of the user reads its memory or environment
if [ -z "$win" ] && [ -r /proc/self/limits ] && command -v mkfifo >/dev/null 2>&1; then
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
  # PR_SET_DUMPABLE closes /proc/<pid>/environ to the user's other
  # programs on Linux (root reads it anyway); NetBSD's procfs has its own
  # rules (as gpg.sh)
  if [ "$(uname -s)" = Linux ] && [ "$(id -u)" != 0 ]; then
    ok 1 "its environment not readable" sh -c "cat /proc/$pid/environ"
  fi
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
