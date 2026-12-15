#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# dnf of Rocky Linux 8 and 9 against repositories signed by noqtis, through
# the dnf plug-in (packaging/dnf/noqtis.py). rpm 6 in a Fedora container
# signs the packages; each Rocky container builds noqtis from this source.
#   good       signed by both keys: installs
#   one        the index signed by one of the two keys
#   wrongkey   the index signed by two other keys
#   unsigned   no signature on the index
#   tampindex  the index changed after signing
#   tamppkg    a package changed after the index was signed
#   noplugin   a good repository without the plug-in
#   gpgoff     a bad index while the repository says gpgcheck=0
# Everything but "good" must be refused. Needs podman and a network; without
# podman it exits 77.
#   tests/interop/dnfhook.sh <source folder>
set -u
src=$(cd "${1:-.}" && pwd) || exit 2
command -v podman >/dev/null 2>&1 || {
  echo "dnfhook: no podman; skipped"
  exit 77
}
w=$(mktemp -d "${TMPDIR:-/tmp}/nqdnf.XXXXXX") || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
mkdir -p "$w/repos" "$w/keys" "$w/other"

cat > "$w/make.sh" <<'EOF'
set -e
rpm -q rpm-sign createrepo_c rpm-build cmake gcc make >/dev/null 2>&1 ||
  dnf -y -q install rpm-sign createrepo_c rpm-build cmake gcc make >/dev/null 2>&1
cmake -S /src -B /tmp/b -DCMAKE_BUILD_TYPE=Release >/tmp/c.log 2>&1
cmake --build /tmp/b -j4 --target nqcli >/tmp/m.log 2>&1
nq=/tmp/b/bin/noqtis
export NOQTIS_PGP_HOME=/w/keys
$nq pgp keygen -a mldsa87-ed448 --sign-only -n "Repo A <a@example.org>" -o /w/keys/a >/dev/null
$nq pgp keygen -a slh-shake-128f --sign-only -n "Repo B <b@example.org>" -o /w/keys/b >/dev/null
$nq pgp keygen -a mldsa87-ed448 --sign-only -n "Other C" -o /w/other/c >/dev/null
$nq pgp keygen -a slh-shake-128f --sign-only -n "Other D" -o /w/other/d >/dev/null
cat /w/keys/a.pub /w/keys/b.pub > /w/repo.asc
cd /tmp
cat > h.spec <<'S'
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
rpmbuild -bb --define "_topdir /tmp/rb" --define "_binary_payload w9.gzdio" h.spec >/dev/null 2>&1
for c in good one wrongkey unsigned tampindex tamppkg; do
  r=/w/repos/$c
  mkdir -p $r
  cp rb/RPMS/noarch/*.rpm $r/
  $nq rpm sign -k /w/keys/a -k /w/keys/b $r/*.rpm >/dev/null 2>&1
  createrepo_c -q --general-compress-type=gz $r
  case $c in
  one) $nq rpm sign -k /w/keys/a $r >/dev/null ;;
  wrongkey) $nq rpm sign -k /w/other/c -k /w/other/d $r >/dev/null ;;
  unsigned) ;;
  *) $nq rpm sign -k /w/keys/a -k /w/keys/b $r >/dev/null ;;
  esac
done
sed -i 's|<revision>\([0-9]*\)</revision>|<revision>\11</revision>|' /w/repos/tampindex/repodata/repomd.xml
# a byte near the end, in the compressed payload: the size stays the same
p=$(ls /w/repos/tamppkg/*.rpm)
printf 'X' | dd of="$p" bs=1 seek=$(($(wc -c < "$p") - 40)) conv=notrunc 2>/dev/null
EOF

cat > "$w/client.sh" <<'EOF'
set -e
dnf -y -q install gcc make cmake findutils >/dev/null 2>&1
cmake -S /src -B /tmp/b -DCMAKE_BUILD_TYPE=Release >/tmp/c.log 2>&1
cmake --build /tmp/b -j4 --target nqcli >/tmp/m.log 2>&1
cp /tmp/b/bin/noqtis /usr/bin/noqtis
dir=$(ls -d /usr/lib/python3*/site-packages/dnf-plugins | head -1)
el=$(rpm -q --qf '%{VERSION}' rpm)
printf '[main]\nenabled=1\n\n[nq]\nkeyring=/w/repo.asc\n' > /etc/dnf/plugins/noqtis.conf
try() { # case, the repository it uses, gpgcheck, with the plug-in, wanted
  printf '[nq]\nname=nq\nbaseurl=file:///w/repos/%s\nenabled=1\ngpgcheck=%s\nrepo_gpgcheck=0\ngpgkey=file:///w/repo.asc\n' \
    "$2" "$3" > /etc/yum.repos.d/nq.repo
  rm -rf /var/cache/dnf
  if [ "$4" = yes ]; then cp /src/packaging/dnf/noqtis.py "$dir/"; else rm -f "$dir/noqtis.py"; fi
  if dnf -y --disablerepo='*' --enablerepo=nq install nqhello >/tmp/d 2>&1 &&
    rpm -q nqhello >/dev/null 2>&1; then got=installed; else got=refused; fi
  rpm -q nqhello >/dev/null 2>&1 && rpm -e nqhello
  why=$(grep -m1 -E '^noqtis:|Error|GPG' /tmp/d | cut -c1-110 || true)
  echo "ROW rpm-$el $1 want=$5 got=$got | $why"
}
try good good 1 yes installed
for c in one wrongkey unsigned tampindex tamppkg; do try $c $c 1 yes refused; done
try noplugin good 1 no refused
try gpgoff wrongkey 0 yes refused
EOF

fimg=registry.fedoraproject.org/fedora:latest
podman image exists localhost/nqfed 2>/dev/null && fimg=localhost/nqfed
podman run --rm -v "$src:/src:ro,z" -v "$w:/w:z" "$fimg" sh /w/make.sh || {
  echo "dnfhook: could not make the repositories"
  exit 1
}
fail=0
for img in quay.io/rockylinux/rockylinux:8 quay.io/rockylinux/rockylinux:9; do
  ok=0
  for attempt in 1 2 3; do
    podman run --rm -v "$src:/src:ro,z" -v "$w:/w:ro,z" "$img" \
      sh /w/client.sh > "$w/out" 2>&1 || true
    if grep -q '^ROW ' "$w/out"; then ok=1; break; fi
    echo "dnfhook: no results from $img (attempt $attempt)"
    sleep $((attempt * 10))
  done
  grep '^ROW ' "$w/out" || { echo "dnfhook: no results from $img:"; tail -20 "$w/out"; fail=1; }
  [ "$ok" = 1 ] || fail=1
  [ "$(grep -c '^ROW ' "$w/out")" = 8 ] || fail=1
  awk '/^ROW / { split($4, a, "="); split($5, b, "="); if (a[2] != b[2]) bad = 1 } END { exit bad }' "$w/out" || fail=1
done
[ "$fail" = 0 ] && echo "dnfhook: all as required"
exit "$fail"
