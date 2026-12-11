#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Builds one of the packaging/ recipes from a local source tarball, installs
# the package it makes and runs the consumer program against the installed
# package (pkg-config and find_package). Run from the source root:
#   packaging/pkgtest.sh arch|alpine|rpm|rpmel|debian|gentoo|void
#                                                as root, in that distro
#   packaging/pkgtest.sh brew                    where brew is (not root)
#   packaging/pkgtest.sh wolfi                   on a host with docker or
#                                                podman (NQOCI=podman)
# The tarball comes from packaging/tarball.sh unless NQTAR names one.
set -eu
kind=$1
root=$(pwd)
w=${NQWORK:-/tmp/nqpkg}
rm -rf "$w"
mkdir -p "$w"
tar=${NQTAR:-$(packaging/tarball.sh "$w")}
v=$(sed -n 's/^project(noqtis VERSION \([0-9.]*\).*/\1/p' CMakeLists.txt)
sum=$(sha256sum "$tar" 2>/dev/null || shasum -a 256 "$tar")
sum=${sum%% *}
# A package is tested at its own version: a recipe under packaging/community
# carries none (packaging/community/fill.py fills in a published release).
consumer() {
  NQWANT=installed sh "$root/tests/consumer/run.sh" "$1" "$w/use"
}

case $kind in
arch)
  pacman -Syu --noconfirm --needed base-devel cmake pkgconf
  id nqb >/dev/null 2>&1 || useradd -m nqb
  mkdir -p "$w/b"
  cp packaging/arch/PKGBUILD "$w/b/"
  cp "$tar" "$w/b/noqtis-$v.tar.gz"
  sed -i "s/^sha256sums=('SKIP')/sha256sums=('$sum')/" "$w/b/PKGBUILD"
  chown -R nqb "$w"
  su nqb -c "cd '$w/b' && makepkg --noconfirm"
  pacman -U --noconfirm "$w"/b/noqtis-"$v"-*.pkg.tar.*
  pacman -Ql noqtis
  consumer /usr
  ;;
alpine)
  apk add --no-cache alpine-sdk cmake samurai pkgconf
  # abuild 3.18 keeps the pair in ~/.config/abuild, older ones in
  # ~/.abuild (-i would install it through doas, which is not here)
  abuild-keygen -a -n
  for k in "$HOME"/.config/abuild/*.rsa.pub "$HOME"/.abuild/*.rsa.pub; do
    if [ -f "$k" ]; then cp "$k" /etc/apk/keys/; fi
  done
  mkdir -p "$w/b"
  # the recipe's whole folder: APKBUILD names files beside it (install=)
  cp packaging/alpine/* "$w/b/"
  # abuild takes a source already in SRCDEST instead of downloading it
  cp "$tar" "$w/b/noqtis-$v.tar.gz"
  (cd "$w/b" && export SRCDEST="$w/b" &&
    abuild -F checksum && abuild -F -P "$w/repo")
  apk add --no-cache --allow-untrusted "$w"/repo/*/*/noqtis-"$v"-*.apk \
    "$w"/repo/*/*/noqtis-dev-"$v"-*.apk
  apk info -L noqtis noqtis-dev
  consumer /usr
  ;;
rpm | rpmel)
  # rpm on Fedora, rpmel on Rocky Linux (the EPEL builds COPR makes)
  # python3-devel: on RHEL 8 and 9 the spec also builds the dnf plug-in
  dnf -y install rpm-build gcc cmake make pkgconf-pkg-config python3-devel
  mkdir -p "$w/rpm/SOURCES"
  cp "$tar" "$w/rpm/SOURCES/noqtis-$v.tar.gz"
  rpmbuild --define "_topdir $w/rpm" -ba packaging/rpm/noqtis.spec
  dnf -y install "$w"/rpm/RPMS/*/noqtis-*.rpm
  rpm -ql noqtis noqtis-devel
  # the dnf plug-in, where it was built: it installs and dnf still runs
  if ls "$w"/rpm/RPMS/*/python3-dnf-plugin-noqtis-*.rpm >/dev/null 2>&1; then
    dnf -y install "$w"/rpm/RPMS/*/python3-dnf-plugin-noqtis-*.rpm
    rpm -ql python3-dnf-plugin-noqtis
    dnf -q repolist
  fi
  consumer /usr
  ;;
debian)
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential debhelper cmake pkgconf
  # the layout of an archive upload: the release tarball repacked as
  # uscan does it (debian/copyright's Files-Excluded: the RFC 8448 text,
  # under BCP 78) as the +dfsg orig tarball, packaging/debian copied to
  # debian/ in the unpacked tree, and the source package built as well as
  # the binaries
  dv="$v+dfsg"
  mkdir "$w/x"
  tar -C "$w/x" -xzf "$tar"
  rm -f "$w/x/noqtis-$v/tests/vectors/tls/rfc8448.txt"
  mv "$w/x/noqtis-$v" "$w/noqtis-$dv"
  tar -C "$w" -czf "$w/noqtis_$dv.orig.tar.gz" "noqtis-$dv"
  cp -R packaging/debian "$w/noqtis-$dv/debian"
  (cd "$w/noqtis-$dv" && dpkg-buildpackage -us -uc)
  # one package per SONAME (Debian policy 8.1)
  if dpkg-deb -c "$w"/libnoqtis0_"$dv"-*.deb | grep -q libnqd; then
    echo "pkgtest: libnoqtis0 holds libnqd" >&2
    exit 1
  fi
  DEBIAN_FRONTEND=noninteractive apt-get install -y \
    "$w"/libnoqtis0_"$dv"-*.deb "$w"/libnqd0_"$dv"-*.deb \
    "$w"/libnoqtis-dev_"$dv"-*.deb
  dpkg -L libnoqtis0 libnqd0 libnoqtis-dev
  consumer /usr
  ;;
gentoo)
  # cmake comes from Gentoo's binary package host, as in the distro job
  emerge-webrsync -q
  getuto
  emerge -q --getbinpkg --usepkg --noreplace dev-build/cmake
  # a local overlay holding the ebuild; the tarball stands in for the
  # download
  o=$w/overlay
  mkdir -p "$o/metadata" "$o/profiles" "$o/dev-libs/noqtis" \
    /etc/portage/repos.conf /var/cache/distfiles
  echo noqtis > "$o/profiles/repo_name"
  printf 'masters = gentoo\nthin-manifests = true\n' > "$o/metadata/layout.conf"
  printf '[noqtis]\nlocation = %s\n' "$o" > /etc/portage/repos.conf/noqtis.conf
  cp "packaging/gentoo/noqtis-$v.ebuild" packaging/gentoo/metadata.xml \
    "$o/dev-libs/noqtis/"
  cp "$tar" "/var/cache/distfiles/noqtis-$v.tar.gz"
  (cd "$o/dev-libs/noqtis" && ebuild "noqtis-$v.ebuild" manifest)
  # src_test runs ctest; a container has no ptrace for the sandbox
  FEATURES="test -sandbox -usersandbox -network-sandbox" \
    ACCEPT_KEYWORDS="~amd64 ~arm64" USE=test \
    emerge -q --oneshot "=dev-libs/noqtis-$v"
  cat "/var/db/pkg/dev-libs/noqtis-$v/CONTENTS"
  consumer /usr
  ;;
void)
  # xbps-src in a throwaway container as void-packages' CI has run it: the
  # "ethereal" chroot style, the container itself as the masterdir (no
  # mounts, so no privileges needed). The first Void mirror whose index
  # xbps-install can fetch serves both this container and xbps-src.
  mkdir -p /etc/xbps.d
  mirror=""
  for m in https://repo-default.voidlinux.org https://repo-de.voidlinux.org https://repo-fi.voidlinux.org https://repo-fastly.voidlinux.org https://mirrors.dotsrc.org/voidlinux https://ftp.lysator.liu.se/pub/voidlinux https://mirror.clarkson.edu/voidlinux; do
    echo "repository=$m/current" > /etc/xbps.d/00-repository-main.conf
    if xbps-install -S; then
      mirror="$m"
      break
    fi
  done
  [ -n "$mirror" ] || { echo "pkgtest: no Void mirror answers" >&2; exit 1; }
  xbps-install -Syu xbps
  xbps-install -yu
  xbps-install -y base-devel bash git curl cmake pkgconf
  git clone --depth 1 https://github.com/void-linux/void-packages "$w/vp"
  printf 'XBPS_CHROOT_CMD=ethereal\nXBPS_ALLOW_CHROOT_BREAKOUT=yes\nXBPS_MIRROR=%s/current\n' \
    "$mirror" > "$w/vp/etc/conf"
  ln -s / "$w/vp/masterdir"
  xbps-uhelper arch > /.xbps_chroot_init
  mkdir -p "$w/vp/srcpkgs/noqtis" "$w/vp/hostdir/sources/noqtis-$v"
  sed "s/^checksum=SKIP/checksum=$sum/" packaging/void/template \
    > "$w/vp/srcpkgs/noqtis/template"
  ln -s noqtis "$w/vp/srcpkgs/noqtis-devel"
  # the tarball stands in for the download
  cp "$tar" "$w/vp/hostdir/sources/noqtis-$v/v$v.tar.gz"
  (cd "$w/vp" && ./xbps-src -Q pkg noqtis)
  xbps-install -y -R "$w/vp/hostdir/binpkgs" noqtis noqtis-devel
  xbps-query -f noqtis
  xbps-query -f noqtis-devel
  consumer /usr
  ;;
brew)
  # deps (cmake, pkgconf) come from the formula API, as for users
  # the runner is thrown away: no autoremove of deps after the uninstall
  export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_AUTOREMOVE=1
  export HOMEBREW_NO_ANALYTICS=1
  brew tap-new --no-git nqlocal/noqtis >/dev/null
  f=$(brew --repository nqlocal/noqtis)/Formula/noqtis.rb
  sed -e "s|^  url .*|  url \"file://$tar\"|" \
      -e "s|^  sha256 .*|  sha256 \"$sum\"|" packaging/brew/noqtis.rb > "$f"
  # the formula has no bottle, so brew builds it from source as it does
  # for users; --build-from-source would only add brew's warning that
  # building from source is not supported
  brew install --include-test --verbose nqlocal/noqtis/noqtis
  brew test nqlocal/noqtis/noqtis
  brew audit --formula nqlocal/noqtis/noqtis || true
  consumer "$(brew --prefix noqtis)"
  brew uninstall noqtis
  brew untap nqlocal/noqtis
  ;;
wolfi)
  oci=${NQOCI:-docker}
  img=${NQMELANGE:?set NQMELANGE to the melange image}
  mkdir -p "$w/src"
  cp "$tar" "$w/src/noqtis-$v.tar.gz"
  # the fetch step becomes an unpack of the local tarball
  awk -v t="noqtis-$v.tar.gz" '
    /# nqsrc end/ { skip = 0; next }
    /# nqsrc:/ { skip = 1
      print "  - runs: tar -xzf " t " --strip-components=1 && rm " t
      next }
    skip != 1' packaging/wolfi/melange.yaml > "$w/melange.yaml"
  z=
  case $oci in *podman*) z=:Z ;; esac  # SELinux label for the mount
  "$oci" run --rm -u 0 -v "$w:/work$z" -w /work "$img" keygen
  "$oci" run --rm -u 0 --privileged -v "$w:/work$z" -w /work "$img" build \
    melange.yaml --arch "$(uname -m)" --source-dir src \
    --signing-key melange.rsa --out-dir packages
  "$oci" run --rm -u 0 --privileged -v "$w:/work$z" -w /work "$img" test \
    melange.yaml --arch "$(uname -m)" --source-dir src \
    --repository-append /work/packages --keyring-append melange.rsa.pub
  for a in "$w"/packages/*/*.apk; do
    echo "== $a"
    tar -tzf "$a" 2>/dev/null | grep -v '^\.' || true
  done
  ;;
*)
  echo "pkgtest.sh: unknown recipe $kind" >&2
  exit 2
  ;;
esac
echo "== $kind package ok"
