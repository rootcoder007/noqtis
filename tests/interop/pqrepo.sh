#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# apt and dnf themselves against repositories signed by noqtis with two
# post-quantum keys of different families (ML-DSA-87+Ed448 and
# SLH-DSA-SHAKE-128f). Each repository is served over HTTP from this
# host and fetched by apt in Ubuntu 24.04, Debian 12, 13 and sid, and by
# dnf and rpm in Fedora, first as the distribution ships them (native),
# then on Debian and Ubuntu with `noqtis apt hook install`. A row says
# whether the client took the repository:
#   good       InRelease and Release.gpg signed by both keys
#   detached   Release and Release.gpg only (no InRelease)
#   one        signed by one of the two keys
#   badone     both signatures there, one over other text
#   tampered   InRelease changed after signing (a field)
#   tamprel    Release changed after signing (no InRelease)
#   wrongkey   signed by two other keys
#   classic    signed by an RSA key of gpg (only with the hook: the
#              system's gpgv must still check other sources)
#   userbin    (hook only) the hook installed by root from a noqtis
#              that another user owns: refused, as apt would run it
#              as root
# Needs podman, python3 (its http.server), gpg (for the RSA key), and a
# network for the container images and Debian 13's gpgv package; without
# podman it exits 77. Prints the matrix and exits 1 when a row is not
# what it must be.
#   tests/interop/pqrepo.sh <noqtis>
set -u
nq=$1
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
command -v podman >/dev/null 2>&1 || {
  echo "pqrepo: no podman; skipped"
  exit 77
}
w=$(mktemp -d "${TMPDIR:-/tmp}/nqrepo.XXXXXX") || exit 2
port=$((18000 + $$ % 1000))
srv=
cleanup() {
  [ -n "$srv" ] && kill "$srv" 2>/dev/null
  rm -rf "$w"
}
trap cleanup EXIT INT TERM
cd "$w" || exit 2
mkdir -p keys other www out
export NOQTIS_PGP_HOME="$w/keys"
"$nq" pgp keygen -a mldsa87-ed448 --sign-only -n "PQ repo A <a@example.org>" \
  -o keys/a >/dev/null || exit 2
"$nq" pgp keygen -a slh-shake-128f --sign-only -n "PQ repo B <b@example.org>" \
  -o keys/b >/dev/null || exit 2
"$nq" pgp keygen -a mldsa87-ed448 --sign-only -n "Other C" -o other/c \
  >/dev/null || exit 2
"$nq" pgp keygen -a slh-shake-128f --sign-only -n "Other D" -o other/d \
  >/dev/null || exit 2
cat keys/a.pub keys/b.pub > www/nq.asc
fa=$("$nq" pgp show keys/a.pub | sed -n 's/^fingerprint  //p')
fb=$("$nq" pgp show keys/b.pub | sed -n 's/^fingerprint  //p')

# a suite with an empty package list for all and amd64, and its Release
suite() {
  d=$1
  mkdir -p "$d/main/binary-all" "$d/main/binary-amd64"
  : > "$d/main/binary-all/Packages"
  : > "$d/main/binary-amd64/Packages"
  {
    echo "Origin: noqtis-test"
    echo "Label: noqtis-test"
    echo "Suite: stable"
    echo "Codename: stable"
    echo "Date: $(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S UTC')"
    echo "Architectures: all amd64"
    echo "Components: main"
    echo "SHA256:"
    for f in main/binary-all/Packages main/binary-amd64/Packages; do
      printf ' %s %s %s\n' "$(sha256sum < "$d/$f" | cut -d' ' -f1)" \
        "$(wc -c < "$d/$f" | tr -d ' ')" "$f"
    done
  } > "$d/Release"
}

# the signature armor of a cleartext file
armor() {
  sed -n '/^-----BEGIN PGP SIGNATURE-----/,/^-----END PGP SIGNATURE-----/p' \
    "$1"
}

for c in good detached one badone tampered tamprel wrongkey; do
  d=www/$c/dists/stable
  suite "$d"
  case $c in
  good | detached | tampered | tamprel)
    "$nq" apt sign -k keys/a -k keys/b "$d" >/dev/null || exit 2 ;;
  one)
    "$nq" gpg -u "$fa" --clearsign -o "$d/InRelease" "$d/Release" &&
      "$nq" gpg -u "$fa" -abs -o "$d/Release.gpg" "$d/Release" || exit 2 ;;
  badone)
    printf 'Origin: elsewhere\n' > "$w/other.txt"
    "$nq" gpg -u "$fb" --clearsign -o "$w/other.in" "$w/other.txt" &&
      "$nq" gpg -u "$fb" -abs -o "$w/other.asc" "$w/other.txt" &&
      "$nq" gpg -u "$fa" --clearsign -o "$w/one.in" "$d/Release" &&
      "$nq" gpg -u "$fa" -abs -o "$w/one.asc" "$d/Release" || exit 2
    { cat "$w/one.in"; armor "$w/other.in"; } > "$d/InRelease"
    cat "$w/one.asc" "$w/other.asc" > "$d/Release.gpg" ;;
  wrongkey)
    "$nq" apt sign -k other/c -k other/d "$d" >/dev/null || exit 2 ;;
  esac
  case $c in
  detached) rm "$d/InRelease" ;;
  tampered)
    sed 's/^Label: noqtis-test/Label: changed/' "$d/InRelease" > "$w/t" &&
      mv "$w/t" "$d/InRelease" ;;
  tamprel)
    rm "$d/InRelease"
    sed 's/^Label: noqtis-test/Label: changed/' "$d/Release" > "$w/t" &&
      mv "$w/t" "$d/Release" ;;
  esac
done

# a source signed with RSA, as distributions still sign
if command -v gpg >/dev/null 2>&1; then
  g=$w/gnupg
  mkdir -m 700 "$g"
  gpg --homedir "$g" --batch --passphrase '' --quick-gen-key \
    "Classic <c@example.org>" rsa3072 sign never >/dev/null 2>&1 &&
    gpg --homedir "$g" --armor --export > www/classic.asc &&
    suite www/classic/dists/stable &&
    gpg --homedir "$g" --batch --yes --clearsign \
      -o www/classic/dists/stable/InRelease www/classic/dists/stable/Release \
      2>/dev/null || exit 2
fi

(cd www && exec python3 -m http.server -b 127.0.0.1 "$port") \
  >/dev/null 2>&1 &
srv=$!
i=0
until python3 -c "import urllib.request as u; u.urlopen('http://127.0.0.1:$port/nq.asc')" 2>/dev/null; do
  i=$((i + 1))
  [ $i -gt 50 ] && { echo "pqrepo: the HTTP server did not start"; exit 2; }
  sleep 0.2
done

# the script run in each Debian or Ubuntu container: every case native,
# then with the hook; one line per case to stdout
cat > client.sh <<'EOF'
#!/bin/sh
port=$1
mech=$2
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
mkdir -p /etc/apt/keyrings
v=$(dpkg-query -W -f '${Version}' apt)
gv=$(dpkg-query -W -f '${Version}' gpgv 2>/dev/null || echo none)
sv=$(dpkg-query -W -f '${Version}' sqv 2>/dev/null || echo none)
if [ "$mech" = hook ]; then
  mkdir -p /home/u && cp /opt/nq/noqtis /home/u/nq && chown 1000 /home/u/nq
  if /home/u/nq apt hook install >/tmp/log 2>&1; then r=accepted; else r=refused; fi
  echo "ROW apt=$v gpgv=$gv sqv=$sv $mech userbin $r | $(head -c 150 /tmp/log)"
  /home/u/nq apt hook remove >/dev/null 2>&1
  /opt/nq/noqtis apt hook install >/dev/null || { echo "hook install failed"; exit 1; }
fi
for c in good detached one badone tampered tamprel wrongkey classic; do
  [ -d /srv/www/$c ] || continue
  k=nq.asc
  [ "$c" = classic ] && k=classic.asc
  cp /srv/www/$k /etc/apt/keyrings/$k
  echo "deb [signed-by=/etc/apt/keyrings/$k] http://127.0.0.1:$port/$c stable main" \
    > /etc/apt/sources.list.d/nq.list
  rm -rf /var/lib/apt/lists/*
  if apt-get update -q > /tmp/log 2>&1 && ls /var/lib/apt/lists/*Release >/dev/null 2>&1 &&
     ! grep -q '^[WE]: .*\(GPG\|sign\|not signed\|NO_PUBKEY\)' /tmp/log; then r=accepted; else r=refused; fi
  why=$(grep -m1 -E '^(E|W): ' /tmp/log | cut -c1-150)
  echo "ROW apt=$v gpgv=$gv sqv=$sv $mech $c $r | $why"
done
EOF

row() {
  # row <client> <mechanism> <case> <expected> <got> <why>
  printf '%-16s %-7s %-9s %-9s %-9s %s\n' "$1" "$2" "$3" "$4" "$5" "$6"
}
fail=0
for img in ubuntu:24.04 debian:12 debian:13 debian:sid; do
  # Debian 13 and sid ship sqv alone; the hook hands other sources to
  # gpgv, so it is installed first (native apt still runs sqv)
  prep=true
  case $img in debian:13 | debian:sid)
    prep="apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq gpgv >/dev/null 2>&1" ;;
  esac
  for mech in native hook; do
    podman run --rm --network host -v "$w/www:/srv/www:ro,Z" \
      -v "$nq:/opt/nq/noqtis:ro,Z" -v "$w/client.sh:/client.sh:ro,Z" \
      "docker.io/library/$img" sh -c "$prep && sh /client.sh $port $mech" \
      > "out/$img.$mech" 2>&1
    grep '^ROW ' "out/$img.$mech" | while read -r _ av gv sv m c r _ why; do
      want=refused
      case $m.$c in
      hook.good | hook.detached | hook.classic | native.classic) want=accepted ;;
      esac
      echo "$img $av $gv $sv $m $c $want $r $why"
    done
  done
done > matrix.apt

# Fedora: rpm 6 and dnf against version 6 signatures, and sqv. The
# repositories are made in the container, into www-rpm, which the host
# serves as www/rpm-<case>.
#   repomd cases (repodata/repomd.xml.asc): good, one, badone, tampered
#   (repomd.xml changed after signing), wrongkey, unsigned
#   package cases (the rpm's own signatures): good, one, tampered (a
#   byte of the payload changed), wrongkey, unsigned
cat > fclient.sh <<'EOF2'
#!/bin/sh
port=$1
cd /tmp || exit 2
export NOQTIS_PGP_HOME=/srv/keys
v="rpm=$(rpm -q --qf '%{VERSION}' rpm) dnf5=$(rpm -q --qf '%{VERSION}' dnf5) librepo=$(rpm -q --qf '%{VERSION}' librepo) sqv=$(rpm -q --qf '%{VERSION}' sequoia-sqv) rpm-sequoia=$(rpm -q --qf '%{VERSION}' rpm-sequoia)"
mkdir -p rb && cat > h.spec <<'S'
Name: nqhello
Version: 1.0
Release: 1
Summary: t
License: MIT
BuildArch: noarch
%description
t
%install
mkdir -p %{buildroot}/usr/share/nqhello
echo hi > %{buildroot}/usr/share/nqhello/hi
%files
/usr/share/nqhello/hi
S
rpmbuild -bb --define "_topdir /tmp/rb" h.spec >/dev/null 2>&1 || { echo "rpmbuild failed"; exit 1; }
rpmkeys --import /srv/www/nq.asc 2>/dev/null
nq=/opt/nq/noqtis
dnfrow() {
  # dnfrow <mechanism> <case> <repo_gpgcheck> <gpgcheck>
  cat > /etc/yum.repos.d/nq.repo <<R
[nq]
name=nq
baseurl=http://127.0.0.1:$port/rpm-$2/
enabled=1
gpgcheck=$4
repo_gpgcheck=$3
gpgkey=file:///srv/www/nq.asc
R
  rm -rf /var/cache/libdnf5
  dnf5 -y --disablerepo='*' --enablerepo=nq install nqhello >/tmp/d 2>&1 && s=accepted || s=refused
  rpm -q nqhello >/dev/null 2>&1 && rpm -e nqhello >/dev/null 2>&1
  echo "ROW $v $1 $2 $s | $(grep -m1 -iE 'signature|not ok|error' /tmp/d | cut -c1-120)"
}
for c in good one badone tampered wrongkey unsigned; do
  r=/srv/out/repo-$c
  mkdir -p $r
  cp rb/RPMS/noarch/nqhello-1.0-1.noarch.rpm $r/
  p=$r/nqhello-1.0-1.noarch.rpm
  case $c in
  good | badone) $nq rpm sign -k /srv/keys/a -k /srv/keys/b $p >/dev/null ;;
  one) $nq rpm sign -k /srv/keys/a $p >/dev/null ;;
  tampered)
    $nq rpm sign -k /srv/keys/a -k /srv/keys/b $p >/dev/null
    # a byte near the end, in the compressed payload
    sz=$(wc -c < $p)
    printf 'X' | dd of=$p bs=1 seek=$((sz - 40)) conv=notrunc 2>/dev/null ;;
  wrongkey) $nq rpm sign -k /srv/other/c -k /srv/other/d $p >/dev/null ;;
  esac
  createrepo_c -q $r
  md=$r/repodata/repomd.xml
  case $c in
  good | tampered) $nq rpm sign -k /srv/keys/a -k /srv/keys/b $r >/dev/null ;;
  one) $nq gpg --keyring /srv/keys/a -u A -abs -o $md.asc $md ;;
  badone)
    echo other > /tmp/o
    $nq gpg --keyring /srv/keys/a -u A -abs -o /tmp/a.asc $md
    $nq gpg --keyring /srv/keys/b -u B -abs -o /tmp/b.asc /tmp/o
    cat /tmp/a.asc /tmp/b.asc > $md.asc ;;
  wrongkey) $nq rpm sign -k /srv/other/c -k /srv/other/d $r >/dev/null ;;
  esac
  if [ $c = tampered ]; then
    # the repository metadata changed after it was signed
    cp $md /tmp/md0
    sed -i 's|<revision>\([0-9]*\)</revision>|<revision>\11</revision>|' $md
    cmp -s $md /tmp/md0 && { echo "repomd.xml did not change"; exit 1; }
  fi
  if [ -f $md.asc ]; then
    sqv --signatures 2 --keyring /srv/www/nq.asc $md.asc $md >/dev/null 2>&1 && s=accepted || s=refused
    $nq gpgv --keyring /srv/www/nq.asc $md.asc $md >/dev/null 2>&1 && g=accepted || g=refused
  else s=refused; g=refused; fi
  echo "ROW $v sqv-2 repomd-$c $s |"
  echo "ROW $v noqtis-gpgv repomd-$c $g |"
  if [ $c != badone ]; then
    rpm -K $p >/tmp/k 2>&1 && s=accepted || s=refused
    echo "ROW $v rpm-K pkg-$c $s | $(tr '\n' ' ' < /tmp/k | cut -c1-120)"
    dnfrow dnf-gpgcheck pkg-$c 0 1
  fi
  dnfrow dnf-repo_gpgcheck repomd-$c 1 0
done
EOF2

mkdir -p www-rpm
for c in good one badone tampered wrongkey unsigned; do
  ln -s "../www-rpm/repo-$c" "www/rpm-pkg-$c"
  ln -s "../www-rpm/repo-$c" "www/rpm-repomd-$c"
done
fimg=registry.fedoraproject.org/fedora:latest
podman image exists localhost/nqfed 2>/dev/null && fimg=localhost/nqfed
podman run --rm --network host -v "$w/www:/srv/www:ro,Z" \
  -v "$w/keys:/srv/keys:ro,Z" -v "$w/other:/srv/other:ro,Z" \
  -v "$w/www-rpm:/srv/out:Z" -v "$nq:/opt/nq/noqtis:ro,Z" \
  -v "$w/fclient.sh:/fclient.sh:ro,Z" "$fimg" sh -c "
  rpm -q sequoia-sqv rpm-sign createrepo_c rpm-build >/dev/null 2>&1 ||
    dnf5 -y -q install sequoia-sqv rpm-sign createrepo_c rpm-build >/dev/null 2>&1
  sh /fclient.sh $port" > out/fedora 2>&1
# required: what must hold; "any" where the client as shipped has no way
# to ask for both keys (rpm and dnf take one good signature), or cannot
# verify version 6 signatures at all (librepo)
grep '^ROW ' out/fedora | while read -r _ rv dv lv sv qv mech c r _ why; do
  case $mech.$c in
  rpm-K.pkg-one | dnf-gpgcheck.pkg-one | dnf-repo_gpgcheck.*) want=any ;;
  *.repomd-good | rpm-K.pkg-good | dnf-gpgcheck.pkg-good) want=accepted ;;
  *) want=refused ;;
  esac
  echo "fedora $rv $dv $lv $sv $qv $mech $c $want $r $why"
done > matrix.rpm

echo "client           apt / gpgv / sqv versions; mechanism; case; required; got"
cat matrix.apt
echo
echo "client           rpm / dnf5 / librepo / sqv / rpm-sequoia; check; case; required; got"
cat matrix.rpm
for f in matrix.apt matrix.rpm; do
  [ -s "$f" ] || { echo "pqrepo: $f is empty; see the logs:"; cat out/*; fail=1; }
done
# a row whose result is not the expected one fails, except the native
# rows of a client that cannot read these keys at all (recorded, not
# required): those are the reason for the hook
awk '$0 ~ /^fedora/ { if ($9 != "any" && $9 != $10) bad = 1 }
     $0 !~ /^fedora/ && $5 == "hook" { if ($7 != $8) bad = 1 }
     $0 !~ /^fedora/ && $5 == "native" && $8 == "accepted" && $7 == "refused" { bad = 1 }
     END { exit bad }' matrix.apt matrix.rpm || fail=1
[ "$fail" = 0 ] || { echo "pqrepo: logs:"; for f in out/*; do echo "== $f"; cat "$f"; done; }
exit "$fail"
