#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# noqtis gpgv's rules (noqtis-gpg(1), noqtis-gpgv(1)) under every system
# gpgv it may hand classical signatures to: GnuPG's gpgv beside Sequoia's
# gpgv-sq (noqtis prefers gpgv-sq), GnuPG's alone, gpgv-sq alone (as
# /usr/bin/gpgv too), and a GnuPG gpgv too old to know
# --assert-pubkey-algo. Each case has one documented exit status, and
# every setup must give it: expired, revoked and subkey-expired keys
# (the signatures dated inside the keys' lives), weak hashes and keys,
# --assert-pubkey-algo, --signatures, cleartext headers (file and
# standard input), armored keyrings, post-quantum keys first, an
# unreadable key and a version 5 key beside the others, the armor of
# detached signatures (headers, checksum), signatures dated in the
# future, missing files, copies of one key in two keyrings, a weak
# primary key under a strong signing subkey and a self-signature dated
# in the future. Keys gpgv-sq refuses and noqtis's rules take (SHA-1
# self-signatures from before 2023, brainpool, secp256k1, version 5) are
# not here: their answer follows the installed gpgv (noqtis-gpg(1)). It swaps /usr/bin/gpgv and /usr/bin/gpgv-sq, so it
# runs as root in a throwaway Debian 13 container: given NQVMIN=1 it
# runs where it is (CI's compat-sequoia job), else it starts one with
# docker (debian:trixie with gnupg, gpgv and sequoia-chameleon-gnupg).
#   tests/compat/vmat.sh <noqtis built for Debian 13>
# POSIX sh only.
set -u
N=${1:?usage: vmat.sh <noqtis>}
case $N in /*) ;; *) N=$(pwd)/$N ;; esac
if [ -z "${NQVMIN:-}" ]; then
  command -v docker >/dev/null || { echo "vmat: no docker: skipped"; exit 77; }
  img=nqvmat:trixie
  if ! docker image inspect "$img" >/dev/null 2>&1; then
    printf 'FROM debian:trixie\nRUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends gnupg gpgv sequoia-chameleon-gnupg && rm -rf /var/lib/apt/lists/*\n' |
      docker build -q -t "$img" - >/dev/null || exit 2
  fi
  s=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
  exec docker run --rm -e NQVMIN=1 -v "$s:/vmat.sh:ro" -v "$N:/nq/noqtis:ro" \
    "$img" sh /vmat.sh /nq/noqtis
fi
[ "$(id -u)" = 0 ] && [ -x /usr/bin/gpgv-sq ] && [ -x /usr/bin/gpgv ] || {
  echo "vmat: needs root, /usr/bin/gpgv and /usr/bin/gpgv-sq" >&2
  exit 2
}
unset SOURCE_DATE_EPOCH NOQTIS_GPG_SIGNATURES NOQTIS_PGP_HOME
W=$(mktemp -d)
B=$W/bin
mkdir "$B"
cp /usr/bin/gpgv "$B/gnupg"
cp /usr/bin/gpgv-sq "$B/sq"
restore() {
  cp "$B/gnupg" /usr/bin/gpgv
  cp "$B/sq" /usr/bin/gpgv-sq
  rm -rf "$W"
}
trap restore EXIT INT TERM
# a GnuPG gpgv of before 2.4: no --assert-pubkey-algo
cat > "$B/old" <<EOF
#!/bin/sh
for a; do
  case \$a in
  --dump-options) "$B/gnupg" --dump-options | grep -vx -- --assert-pubkey-algo; exit 0 ;;
  --assert-pubkey-algo*) echo "gpgv: invalid option \$a" >&2; exit 2 ;;
  esac
done
exec "$B/gnupg" "\$@"
EOF
chmod 755 "$B/old"
cd "$W" || exit 2
export GNUPGHOME="$W/gh"
mkdir -m 700 "$GNUPGHOME"
g() { gpg -q --batch --passphrase '' --pinentry-mode loopback "$@" 2>/dev/null; }
fpr() { gpg --with-colons -k "$1" 2>/dev/null | awk -F: '/^fpr/ { f = $10 } END { print f }'; }
old=20200101T000000
g --quick-gen-key 'K <k@x>' ed25519 sign never
g --quick-gen-key 'R <r@x>' rsa3072 sign never
g --quick-gen-key 'W <w@x>' rsa1024 sign never
g --quick-gen-key 'D <d@x>' dsa2048 sign never
g --cert-digest-algo SHA1 --quick-gen-key 'H <h@x>' rsa3072 sign never
g --faked-system-time $old --quick-gen-key 'E <e@x>' ed25519 sign 1d
g --quick-gen-key 'V <v@x>' ed25519 sign never
g --faked-system-time $old --quick-gen-key 'X <x@x>' ed25519 sign never
g --faked-system-time $old --quick-add-key "$(fpr x@x | head -1)" ed25519 sign 1d
xp=$(gpg --with-colons -k x@x | awk -F: '/^fpr/ { print $10; exit }')
xs=$(fpr x@x)
[ "$xp" != "$xs" ] || { echo "vmat: no subkey made" >&2; exit 2; }
printf 'released today\nsecond line\n' > t
g -u k@x -b -o k.sig t
g -u r@x -b -o r.sig t
g -u w@x -b -o w.sig t
g -u d@x -b -o d.sig t
g -u h@x -b -o h.sig t
g -u r@x --digest-algo SHA1 -b -o s1.sig t
g -u k@x --digest-algo RIPEMD160 -b -o rmd.sig t
g -u e@x --faked-system-time 20200101T000100 -b -o e.sig t
g -u "$xs!" --faked-system-time 20200101T000100 -b -o xs.sig t
g -u v@x -b -o v.sig t
vf=$(fpr v@x)
g --export v@x > v0.gpg
sed 's/^:-----/-----/' "$GNUPGHOME/openpgp-revocs.d/$vf.rev" | g --import
cat k.sig r.sig > kr.sig
g -u k@x --digest-algo SHA512 --clearsign -o c.asc t
sed 's/^Hash: SHA512$/Hash: SHA256/' c.asc > c256.asc
sed '/^Hash: /d' c.asc > cnone.asc
sed 's/^Hash: SHA512$/Hash: SHA512\nOrigin: evil/' c.asc > corig.asc
sed 's/^Hash: SHA512$/Hash: FOO/' c.asc > cfoo.asc
sed 's/^Hash: SHA512$/Hash: sha512/' c.asc > clow.asc
g --export > cls.gpg
g --armor --export k@x > k.asc
mkdir -m 700 home
cp cls.gpg home/
"$N" pgp keygen -n 'P <p@x>' -a mldsa65-ed25519 --sign-only -o p.key \
  >/dev/null 2>&1 || exit 2
"$N" dearmor -o p.bin p.key.pub 2>/dev/null || cp p.key.pub p.bin
mkdir -m 700 ph
cp p.key p.key.pub ph/
NOQTIS_PGP_HOME=$W/ph "$N" gpg --detach-sign -o p.sig t >/dev/null 2>&1 ||
  exit 2
cat cls.gpg p.bin > mix.gpg
cat p.sig e.sig > pe.sig
cat p.sig k.sig > pk.sig
{ printf '\231\0\1x'; cat cls.gpg; } > dmg.gpg
# a version 5 key (LibrePGP's, GnuPG 2.4's Ed448), in a keyring of its own
g --compliance=gnupg --quick-gen-key 'F <f@x>' ed448 sign never
g --export f@x > v5.gpg
# a key renewed after it expired: the expired copy and the renewed one
g --faked-system-time $old --quick-gen-key 'N <n@x>' ed25519 sign 1d
g --export n@x > nold.gpg
g --quick-set-expire "$(fpr n@x)" 0
g --export n@x > nnew.gpg
g -u n@x -b -o n.sig t
# armor: a detached one, a wrong checksum line, a Comment:x header; a
# signature dated 2030; a byte after a binary signature
g -u k@x -a -b -o ka.asc t
sed 's/^=....$/=AAAA/' ka.asc > kacrc.asc
sed '/^-----BEGIN PGP SIGNATURE-----$/a\
Comment:x' ka.asc > kahdr.asc
sed 's/^=....$/=AAAA/' c.asc > ccrc.asc
g -u k@x --faked-system-time 20300101T000000 -b -o fut.sig t
{ cat k.sig; printf x; } > ktr.sig
# an RSA-1024 primary key signing through an RSA-3072 subkey; an expired
# key with a self-signature dated 2035
g --quick-gen-key 'WP <wp@x>' rsa1024 cert never
g --quick-add-key "$(gpg --with-colons -k wp@x | awk -F: '/^fpr/ { print $10; exit }')" rsa3072 sign never
g --export wp@x > wp.gpg
g -u "$(fpr wp@x)!" -b -o wp.sig t
g --faked-system-time $old --quick-gen-key 'FS <fs@x>' ed25519 sign 1d
g --faked-system-time 20350101T000000 --quick-set-expire "$(fpr fs@x)" 0
g --export fs@x > fs.gpg
g -u fs@x --faked-system-time 20200101T000100 -b -o fs.sig t

# want, what, then the arguments of noqtis gpgv; a case ending in "<f"
# reads standard input from f
cat > cases <<'EOF'
0 good ed25519|--keyring ./cls.gpg k.sig t
0 good rsa3072|--keyring ./cls.gpg r.sig t
0 good dsa2048|--keyring ./cls.gpg d.sig t
1 expired key, signature dated in its life|--keyring ./cls.gpg e.sig t
1 expired signing subkey, signature dated in its life|--keyring ./cls.gpg xs.sig t
1 revoked key|--keyring ./cls.gpg v.sig t
1 revoked key, the revocation in a second copy of it|--keyring ./v0.gpg --keyring ./cls.gpg v.sig t
2 rsa1024 key|--keyring ./cls.gpg w.sig t
2 key bound by SHA-1 self-signatures|--keyring ./cls.gpg h.sig t
2 SHA-1 data signature|--keyring ./cls.gpg s1.sig t
2 RIPEMD-160 data signature|--keyring ./cls.gpg rmd.sig t
1 expired key, keyring folder|--homedir home e.sig t
1 expired key, status lines asked|--status-fd 2 --keyring ./cls.gpg e.sig t
0 --signatures 2, two keys|--signatures 2 --keyring ./cls.gpg kr.sig t
1 --signatures 2, one key|--signatures 2 --keyring ./cls.gpg k.sig t
0 post-quantum + classical, --signatures 2|--signatures 2 --keyring ./mix.gpg pk.sig t
1 post-quantum + expired classical, --signatures 2|--signatures 2 --keyring ./mix.gpg pe.sig t
1 classical alone over a post-quantum keyring|--keyring ./mix.gpg k.sig t
2 an unreadable key beside classical ones|--keyring ./dmg.gpg k.sig t
0 classical signature, a version 5 key in a second keyring|--keyring ./cls.gpg --keyring ./v5.gpg k.sig t
0 post-quantum signature, a version 5 key beside|--keyring ./p.bin --keyring ./v5.gpg p.sig t
1 renewed key, the expired copy alone|--keyring ./nold.gpg n.sig t
0 renewed key, the expired copy first|--keyring ./nold.gpg --keyring ./nnew.gpg n.sig t
0 renewed key, the renewed copy first|--keyring ./nnew.gpg --keyring ./nold.gpg n.sig t
0 armored detached signature|--keyring ./cls.gpg ka.asc t
2 armored detached, a wrong checksum line|--keyring ./cls.gpg kacrc.asc t
2 armored detached, a Comment:x header|--keyring ./cls.gpg kahdr.asc t
2 cleartext, a wrong checksum line|--keyring ./cls.gpg ccrc.asc
2 cleartext, a wrong checksum line, standard input|--keyring ./cls.gpg - <ccrc.asc
1 signature dated 2030|--keyring ./cls.gpg fut.sig t
2 a byte after a binary signature|--keyring ./cls.gpg ktr.sig t
2 missing signature file|--keyring ./cls.gpg nosuch.sig t
2 missing data file|--keyring ./cls.gpg k.sig nosuch
2 rsa1024 primary key, rsa3072 signing subkey|--keyring ./wp.gpg wp.sig t
2 expired key with a self-signature dated 2035|--keyring ./fs.gpg fs.sig t
2 classical key in an armored keyring|--keyring ./k.asc k.sig t
1 --assert-pubkey-algo >=rsa2048, ed25519 signer|--assert-pubkey-algo >=rsa2048 --keyring ./cls.gpg k.sig t
0 --assert-pubkey-algo >=rsa2048, rsa3072 signer|--assert-pubkey-algo >=rsa2048 --keyring ./cls.gpg r.sig t
0 --assert-pubkey-algo apt's list, ed25519|--assert-pubkey-algo >=rsa2048,ed25519,ed448,nistp256,nistp384,nistp512,brainpoolP256r1,brainpoolP320r1,brainpoolP384r1,brainpoolP512r1,secp256k1 --keyring ./cls.gpg k.sig t
1 --assert-pubkey-algo ed25519, expired key|--assert-pubkey-algo ed25519 --keyring ./cls.gpg e.sig t
1 --assert-pubkey-algo >=rsa4096, rsa3072 signer|--assert-pubkey-algo=>=rsa4096 --keyring ./cls.gpg r.sig t
0 cleartext as signed|--keyring ./cls.gpg c.asc
2 cleartext Hash: SHA256 over SHA-512|--keyring ./cls.gpg c256.asc
2 cleartext without a Hash: line|--keyring ./cls.gpg cnone.asc
2 cleartext with an Origin: header|--keyring ./cls.gpg corig.asc
2 cleartext Hash: FOO|--keyring ./cls.gpg cfoo.asc
2 cleartext Hash: sha512|--keyring ./cls.gpg clow.asc
2 cleartext Hash: SHA256, keyring folder|--homedir home c256.asc
0 cleartext on standard input|--keyring ./cls.gpg - <c.asc
2 cleartext Origin: on standard input|--keyring ./cls.gpg - <corig.asc
2 cleartext Hash: SHA256 over a post-quantum keyring|--keyring ./mix.gpg c256.asc
EOF

setup() {
  case $1 in
  both) cp "$B/gnupg" /usr/bin/gpgv; cp "$B/sq" /usr/bin/gpgv-sq ;;
  gnupg) cp "$B/gnupg" /usr/bin/gpgv; rm -f /usr/bin/gpgv-sq ;;
  sequoia) cp "$B/sq" /usr/bin/gpgv; cp "$B/sq" /usr/bin/gpgv-sq ;;
  old) cp "$B/old" /usr/bin/gpgv; rm -f /usr/bin/gpgv-sq ;;
  esac
}
n=0
bad=0
for set in both gnupg sequoia old; do
  setup $set
  while IFS='|' read -r head args; do
    want=${head%% *}
    what=${head#* }
    in=/dev/null
    case $args in *' <'*) in=${args##* <}; args=${args% <*} ;; esac
    n=$((n + 1))
    # shellcheck disable=SC2086 # the arguments, split on purpose
    "$N" gpgv $args < "$in" > out 2>&1
    got=$?
    if [ "$got" != "$want" ]; then
      bad=$((bad + 1))
      echo "FAIL $set: $what: exit $got, documented $want"
      sed 's/^/  /' out
    else
      echo "ok   $set: $what: $got"
    fi
  done < cases
done
# the status lines of an expired key's signature are GnuPG's, whichever
# gpgv checked it: EXPKEYSIG, never GOODSIG
for set in both gnupg sequoia old; do
  setup $set
  n=$((n + 1))
  "$N" gpgv --status-fd 1 --keyring ./cls.gpg e.sig t > st 2>/dev/null
  if grep -q '^\[GNUPG:\] GOODSIG' st || ! grep -q '^\[GNUPG:\] EXPKEYSIG' st; then
    bad=$((bad + 1))
    echo "FAIL $set: an expired key's status lines"
    sed 's/^/  /' st
  else
    echo "ok   $set: an expired key's status lines say EXPKEYSIG"
  fi
done
echo "vmat: $n checks, $bad failed"
[ "$bad" = 0 ]
