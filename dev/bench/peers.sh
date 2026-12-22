#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Installs the peers dev/bench/run.sh times noqtis against, without root,
# under PEERS/<name>-<version>; sources, builds, toolchains and caches
# all stay under PEERS (_dl, _src, _b, rustup, cargo, gopath, gocache).
# Each archive must match the SHA-256 pinned here (taken when it was
# first checked), and, where the project signs its releases, an OpenPGP
# signature by the pinned key fingerprint (the key is fetched from
# keyserver.ubuntu.com; only its fingerprint is trusted). git checkouts
# are at a tag or commit, and must be at the pinned commit. Builds run
# under nice with JOBS jobs (default 2), one at a time; a failed one is
# logged in PEERS/_logs and the next starts. Needs cc, c++, cmake, ninja,
# make, perl, python3, git, curl, gpg and, for Nettle, GMP.
#   PEERS=<dir> [JOBS=2] dev/bench/peers.sh [<peer>...]
# Peers: liboqs wolfssl openssl libressl boringssl aws-lc mlkem-native
# mldsa-native pqclean tweetnacl mbedtls libsodium monocypher nettle
# libgcrypt bearssl libtomcrypt cryptopp botan symcrypt hacl rust go
# java (default: all). POSIX sh.
set -u
: "${PEERS:?set PEERS to the directory to install into}"
JOBS=${JOBS:-2}
P=$PEERS
D=$P/_dl S=$P/_src B=$P/_b L=$P/_logs
mkdir -p "$D" "$S" "$B" "$L" || exit 2
export GNUPGHOME=$P/_gnupg MAKEFLAGS=-j$JOBS
mkdir -p "$GNUPGHOME" && chmod 700 "$GNUPGHOME"

# get <dir> <url>...: each URL into $D/<dir>
get() {
  d=$D/$1
  shift
  mkdir -p "$d" && (cd "$d" && for u in "$@"; do
    [ -f "${u##*/}" ] || curl -fsSLO "$u" || exit 1
  done)
}
# sig <file> <fingerprint>: its .asc or .sig is a good signature by the
# key with that primary fingerprint
sig() {
  s=$1.asc
  [ -f "$s" ] || s=$1.sig
  curl -fsS "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$2" |
    gpg -q --import 2>/dev/null
  f=$(gpg --status-fd 1 --verify "$s" "$1" 2>/dev/null |
    awk '/ VALIDSIG /{print $NF}')
  [ "$f" = "$2" ] || { echo "sig: ${1##*/}: no good signature by $2"; return 1; }
}
# sum <file> <sha256>
sum() {
  echo "$2  $1" | sha256sum -c -
}
# tag <dir> <url> <tag or commit> <commit>: a shallow checkout, which
# must be at the commit
tag() {
  if [ ! -d "$S/$1" ]; then
    git init -q "$S/$1" && git -C "$S/$1" fetch -q --depth 1 "$2" "$3" &&
      git -C "$S/$1" checkout -q FETCH_HEAD || return 1
  fi
  [ "$(git -C "$S/$1" rev-parse HEAD)" = "$4" ] ||
    { echo "tag: $1 is not at $4"; return 1; }
}
# cm <source> <build> <cmake option>...: configure (Release) and build
cm() {
  cs=$1
  cb=$2
  shift 2
  cmake -S "$cs" -B "$cb" -G Ninja -DCMAKE_BUILD_TYPE=Release "$@" &&
    nice ninja -j"$JOBS" -C "$cb"
}

p_liboqs() {
  get oqs https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.16.0.tar.gz
  # no signature is published; the tag is commit 5a1a854b
  sum "$D/oqs/0.16.0.tar.gz" 162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae
  tar -C "$S" -xzf "$D/oqs/0.16.0.tar.gz"
  cmake -S "$S/liboqs-0.16.0" -B "$B/oqs" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_INSTALL_PREFIX="$P/liboqs-0.16.0" &&
    nice ninja -j"$JOBS" -C "$B/oqs" install
}

wolfcfg() {
  ./configure --prefix="$P/wolfssl-5.9.4" --disable-shared --enable-static \
    --enable-all-crypto --enable-mlkem --enable-mldsa \
    --enable-slhdsa=yes,sha2 --enable-experimental --enable-frodokem \
    --enable-frodokem-aes --enable-ed25519 --enable-ed448 \
    --enable-curve25519 --enable-curve448 --enable-sha3 \
    --enable-shake128 --enable-shake256 --enable-intelasm
}
p_wolfssl() {
  get wolf https://github.com/wolfSSL/wolfssl/archive/refs/tags/v5.9.4-stable.tar.gz \
    https://github.com/wolfSSL/wolfssl/releases/download/v5.9.4-stable/wolfssl-5.9.4-stable.tar.gz.asc
  mv -f "$D/wolf/v5.9.4-stable.tar.gz" "$D/wolf/wolfssl-5.9.4-stable.tar.gz" 2>/dev/null
  sum "$D/wolf/wolfssl-5.9.4-stable.tar.gz" 7256bfc89b183a75183806c7debfa203443873b0b4a562e1b80d68e01b45ac57 &&
    sig "$D/wolf/wolfssl-5.9.4-stable.tar.gz" A2A48E7BCB96C5BECB987314EBC80E415CA29677 || return 1
  tar -C "$S" -xzf "$D/wolf/wolfssl-5.9.4-stable.tar.gz"
  (cd "$S/wolfssl-5.9.4-stable" && ./autogen.sh && wolfcfg && nice make &&
    make install)
}

p_openssl() {
  get ossl https://github.com/openssl/openssl/releases/download/openssl-4.1.1/openssl-4.1.1.tar.gz \
    https://github.com/openssl/openssl/releases/download/openssl-4.1.1/openssl-4.1.1.tar.gz.asc
  sum "$D/ossl/openssl-4.1.1.tar.gz" cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62 &&
    sig "$D/ossl/openssl-4.1.1.tar.gz" B146647E45A7B33947AB226B2A2C87D161692D40 || return 1
  tar -C "$S" -xzf "$D/ossl/openssl-4.1.1.tar.gz"
  (cd "$S/openssl-4.1.1" && ./Configure --prefix="$P/openssl-4.1.1" \
    --libdir=lib no-shared no-tests no-docs && nice make && make install_sw)
}

p_libressl() {
  get libressl https://cdn.openbsd.org/pub/OpenBSD/LibreSSL/libressl-4.4.1.tar.gz
  # SHA256 from the same directory; its signify signature is not checked
  sum "$D/libressl/libressl-4.4.1.tar.gz" 290cdf1b53c086255dc302f118b98602a444e9ae6d11e9bfdd8c9b1b60aa3a22
  tar -C "$S" -xzf "$D/libressl/libressl-4.4.1.tar.gz"
  cm "$S/libressl-4.4.1" "$B/libressl" -DLIBRESSL_APPS=OFF \
    -DLIBRESSL_TESTS=OFF -DCMAKE_INSTALL_PREFIX="$P/libressl-4.4.1" &&
    ninja -C "$B/libressl" install
}

p_boringssl() {
  tag boringssl https://boringssl.googlesource.com/boringssl 0.20261105.0 \
    3dc4b63808921e914a3fb1fa61869abc3938781b || return 1
  cmake -S "$S/boringssl" -B "$B/boringssl" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release &&
    nice ninja -j"$JOBS" -C "$B/boringssl" crypto || return 1
  o=$P/boringssl-0.20261105.0
  mkdir -p "$o/lib" && cp -r "$S/boringssl/include" "$o/" &&
    cp "$B/boringssl/libcrypto.a" "$o/lib/"
}

p_aws_lc() {
  tag aws-lc https://github.com/aws/aws-lc v5.15.0 \
    4378134b6206a0a0fa62f31367d0729ca0780e4c || return 1
  cm "$S/aws-lc" "$B/aws-lc" -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF \
    -DBUILD_LIBSSL=OFF -DCMAKE_INSTALL_PREFIX="$P/aws-lc-5.15.0" &&
    ninja -C "$B/aws-lc" install
}

# source trees, compiled by the drivers themselves
p_mlkem_native() {
  tag mlkem-native https://github.com/pq-code-package/mlkem-native v2.1.0 \
    4d69d6b0358e678e3a694ea1bb8404a41770f68e &&
    ln -sfn "_src/mlkem-native" "$P/mlkem-native-2.1.0"
}
p_mldsa_native() {
  tag mldsa-native https://github.com/pq-code-package/mldsa-native v2.1.0 \
    c9999d77599a9f0f0281ad745ad59a83f177b22c &&
    ln -sfn "_src/mldsa-native" "$P/mldsa-native-2.1.0"
}
p_pqclean() {
  # PQClean makes no releases: a pinned commit, its date as version
  c=0586a824fc0d49df0b6b6e9179d8d15d06d0974f
  tag PQClean https://github.com/PQClean/PQClean $c $c || return 1
  ln -sfn _src/PQClean "$P/pqclean-$(git -C "$S/PQClean" log -1 --format=%cs | tr -d -)"
}
p_tweetnacl() {
  get tweetnacl https://tweetnacl.cr.yp.to/20140427/tweetnacl.c \
    https://tweetnacl.cr.yp.to/20140427/tweetnacl.h
  sum "$D/tweetnacl/tweetnacl.c" 02e65bc3013ff2168983365e55906bc783c4c7e0a60d8100f17bb303a17175c4 &&
    mkdir -p "$P/tweetnacl-20140427" &&
    cp "$D"/tweetnacl/tweetnacl.[ch] "$P/tweetnacl-20140427/"
}

p_mbedtls() {
  get mbedtls https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.3.0/mbedtls-4.3.0.tar.bz2
  # the SHA-256 the release notes give
  sum "$D/mbedtls/mbedtls-4.3.0.tar.bz2" 1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18
  tar -C "$S" -xjf "$D/mbedtls/mbedtls-4.3.0.tar.bz2"
  cm "$S/mbedtls-4.3.0" "$B/mbedtls" -DENABLE_TESTING=OFF \
    -DENABLE_PROGRAMS=OFF -DCMAKE_INSTALL_PREFIX="$P/mbedtls-4.3.0" &&
    ninja -C "$B/mbedtls" install
}

p_libsodium() {
  get libsodium https://download.libsodium.org/libsodium/releases/libsodium-1.0.22.tar.gz
  # its minisign signature is not checked (no minisign here)
  sum "$D/libsodium/libsodium-1.0.22.tar.gz" adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349
  tar -C "$S" -xzf "$D/libsodium/libsodium-1.0.22.tar.gz"
  (cd "$S/libsodium-1.0.22" && ./configure --prefix="$P/libsodium-1.0.22" \
    --disable-shared && nice make && make install)
}

p_monocypher() {
  get monocypher https://monocypher.org/download/monocypher-4.0.3.tar.gz
  sum "$D/monocypher/monocypher-4.0.3.tar.gz" 8cc9bc341a66249016db9bd70e9142d8d0aef9945973744b1ac05dbc55d8ee66
  tar -C "$S" -xzf "$D/monocypher/monocypher-4.0.3.tar.gz"
  o=$P/monocypher-4.0.3
  (cd "$S/monocypher-4.0.3" && nice make static-library CFLAGS=-O3) &&
    mkdir -p "$o/lib" "$o/include" &&
    cp "$S/monocypher-4.0.3/lib/libmonocypher.a" "$o/lib/" &&
    cp "$S/monocypher-4.0.3/src/monocypher.h" \
      "$S/monocypher-4.0.3/src/optional/monocypher-ed25519.h" "$o/include/"
}

p_nettle() {
  get nettle https://ftp.gnu.org/gnu/nettle/nettle-4.0.tar.gz \
    https://ftp.gnu.org/gnu/nettle/nettle-4.0.tar.gz.sig
  sum "$D/nettle/nettle-4.0.tar.gz" 3addbc00da01846b232fb3bc453538ea5468da43033f21bb345cb1e9073f5094 &&
    sig "$D/nettle/nettle-4.0.tar.gz" 343C2FF0FBEE5EC2EDBEF399F3599FF828C67298 || return 1
  tar -C "$S" -xzf "$D/nettle/nettle-4.0.tar.gz"
  (cd "$S/nettle-4.0" && ./configure --prefix="$P/nettle-4.0" \
    --libdir="$P/nettle-4.0/lib" --disable-shared --enable-fat \
    --disable-documentation && nice make && make install)
}

p_libgcrypt() {
  u=https://gnupg.org/ftp/gcrypt
  get gcrypt $u/libgpg-error/libgpg-error-1.62.tar.bz2 \
    $u/libgpg-error/libgpg-error-1.62.tar.bz2.sig \
    $u/libgcrypt/libgcrypt-1.12.5.tar.bz2 $u/libgcrypt/libgcrypt-1.12.5.tar.bz2.sig
  k=6DAA6E64A76D2840571B4902528897B826403ADA
  sum "$D/gcrypt/libgpg-error-1.62.tar.bz2" d83366a8b18ed79fcd8225bf5711bf7091edde40728b6a490b8ad0a7c012efd7 &&
    sum "$D/gcrypt/libgcrypt-1.12.5.tar.bz2" e44f3071bd66b6b06b7982af42bef28001984f7ea240f9fa74b575202686cbdd &&
    sig "$D/gcrypt/libgpg-error-1.62.tar.bz2" $k &&
    sig "$D/gcrypt/libgcrypt-1.12.5.tar.bz2" $k || return 1
  tar -C "$S" -xjf "$D/gcrypt/libgpg-error-1.62.tar.bz2"
  tar -C "$S" -xjf "$D/gcrypt/libgcrypt-1.12.5.tar.bz2"
  o=$P/libgcrypt-1.12.5
  (cd "$S/libgpg-error-1.62" && ./configure --prefix="$o" --disable-shared \
    --disable-doc --disable-tests && nice make && make install) &&
    (cd "$S/libgcrypt-1.12.5" && ./configure --prefix="$o" --disable-shared \
      --disable-doc --with-libgpg-error-prefix="$o" && nice make &&
      make install)
}

p_bearssl() {
  get bearssl https://www.bearssl.org/bearssl-0.6.tar.gz
  sum "$D/bearssl/bearssl-0.6.tar.gz" 6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14
  tar -C "$S" -xzf "$D/bearssl/bearssl-0.6.tar.gz"
  o=$P/bearssl-0.6
  (cd "$S/bearssl-0.6" && nice make lib) && mkdir -p "$o/lib" &&
    cp "$S/bearssl-0.6/build/libbearssl.a" "$o/lib/" &&
    cp -r "$S/bearssl-0.6/inc" "$o/include"
}

p_libtomcrypt() {
  get tomcrypt https://github.com/libtom/libtomcrypt/releases/download/v1.18.2/crypt-1.18.2.tar.xz \
    https://github.com/libtom/libtomcrypt/releases/download/v1.18.2/crypt-1.18.2.tar.xz.asc
  sum "$D/tomcrypt/crypt-1.18.2.tar.xz" 96ad4c3b8336050993c5bc2cf6c057484f2b0f9f763448151567fbab5e767b84 &&
    sig "$D/tomcrypt/crypt-1.18.2.tar.xz" C4386A237ED43A475541B9427B2CD0DD4BCFF59B || return 1
  tar -C "$S" -xJf "$D/tomcrypt/crypt-1.18.2.tar.xz"
  o=$P/libtomcrypt-1.18.2
  (cd "$S/libtomcrypt-1.18.2" && nice make library CFLAGS="-O3 -DNDEBUG") &&
    mkdir -p "$o/lib" && cp "$S/libtomcrypt-1.18.2/libtomcrypt.a" "$o/lib/" &&
    cp -r "$S/libtomcrypt-1.18.2/src/headers" "$o/include"
}

p_cryptopp() {
  get cryptopp https://github.com/weidai11/cryptopp/releases/download/CRYPTOPP_8_9_0/cryptopp890.zip \
    https://github.com/weidai11/cryptopp/releases/download/CRYPTOPP_8_9_0/cryptopp890.zip.sig
  sum "$D/cryptopp/cryptopp890.zip" 4cc0ccc324625b80b695fcd3dee63a66f1a460d3e51b71640cdbfc4cd1a3779c &&
    sig "$D/cryptopp/cryptopp890.zip" B8CC19802062211A508B2F5CCE0586AF1F8E37BD || return 1
  mkdir -p "$S/cryptopp-8.9.0" && (cd "$S/cryptopp-8.9.0" &&
    unzip -oq "$D/cryptopp/cryptopp890.zip" &&
    nice make static CXXFLAGS="-DNDEBUG -O3 -fPIC" &&
    make install PREFIX="$P/cryptopp-8.9.0")
}

p_botan() {
  get botan https://botan.randombit.net/releases/Botan-3.14.1.tar.xz \
    https://botan.randombit.net/releases/Botan-3.14.1.tar.xz.asc
  sum "$D/botan/Botan-3.14.1.tar.xz" 5b85cba0f014d344eb8e9919aee0a3bdc31e16acb05816410025be9bee1e0930 &&
    sig "$D/botan/Botan-3.14.1.tar.xz" 621DAF6411E1851C4CF9A2E16211EBF1EFBADFBC || return 1
  tar -C "$S" -xJf "$D/botan/Botan-3.14.1.tar.xz"
  (cd "$S/Botan-3.14.1" && python3 configure.py --prefix="$P/botan-3.14.1" \
    --disable-shared-library --without-documentation --build-targets=static \
    --build-tool=ninja && nice ninja -j"$JOBS" && ninja install)
}

p_symcrypt() {
  tag SymCrypt https://github.com/microsoft/SymCrypt v103.13.0 \
    286762b7730e2b780678f5ab11fef2b1bad639e0 || return 1
  # SymCrypt links 3rdparty/jitterentropy-library/libjitterentropy.a as a
  # prebuilt artefact and has no rule that builds it, so ninja fails with
  # "missing and no known rule to make it" unless the submodule's own Makefile
  # has produced it first.
  (cd "$S/SymCrypt" &&
    git submodule update --init --depth 1 3rdparty/jitterentropy-library &&
    nice make -C 3rdparty/jitterentropy-library -j"$JOBS") &&
    # The module build finishes by running scripts/process_fips_module.py,
    # which imports elftools; the benchmark only needs the shared library,
    # so that step is off.
    cm "$S/SymCrypt" "$B/symcrypt" -DSYMCRYPT_FIPS_POSTPROCESS=OFF || return 1
  o=$P/symcrypt-103.13.0
  mkdir -p "$o/lib" && cp -r "$S/SymCrypt/inc" "$o/" &&
    find "$B/symcrypt" -name 'libsymcrypt.so*' -exec cp -P {} "$o/lib/" \;
}

p_hacl() {
  c=05c3d8fb321ed65e3db3a6a8b853019e86fb40a2
  tag hacl-packages https://github.com/cryspen/hacl-packages $c $c ||
    return 1
  (cd "$S/hacl-packages" && nice python3 mach build --release) || return 1
  o=$P/hacl-$(git -C "$S/hacl-packages" rev-parse --short HEAD)
  mkdir -p "$o/lib" && cp -r "$S/hacl-packages/include" "$o/" &&
    cp -r "$S/hacl-packages/karamel" "$o/" &&
    find "$S/hacl-packages/build" -name '*.a' -exec cp {} "$o/lib/" \;
}

p_rust() {
  get rustup https://sh.rustup.rs
  RUSTUP_HOME=$P/rustup CARGO_HOME=$P/cargo sh "$D/rustup/sh.rustup.rs" -y \
    --no-modify-path --profile minimal --default-toolchain stable
}

p_go() {
  v=go1.27.4
  get go https://go.dev/dl/$v.linux-amd64.tar.gz
  sum "$D/go/$v.linux-amd64.tar.gz" 7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
  mkdir -p "$P/go-1.27.4" &&
    tar -C "$P/go-1.27.4" --strip-components=1 -xzf "$D/go/$v.linux-amd64.tar.gz"
}

p_java() {
  get jdk "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz"
  j=$D/jdk/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz
  sum "$j" 760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0
  mkdir -p "$P/jdk-25.0.5.1" &&
    tar -C "$P/jdk-25.0.5.1" --strip-components=1 -xzf "$j" || return 1
  m=https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87
  get bc $m/bcprov-jdk18on-1.87.jar $m/bcprov-jdk18on-1.87.jar.asc
  sum "$D/bc/bcprov-jdk18on-1.87.jar" 12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa &&
    sig "$D/bc/bcprov-jdk18on-1.87.jar" 7B121B76A7ED6CE6E60AD51784E913A8E3A748C0 || return 1
  mkdir -p "$P/bc-1.87" && cp "$D/bc/bcprov-jdk18on-1.87.jar" "$P/bc-1.87/"
}

all="liboqs wolfssl openssl libressl boringssl aws-lc mlkem-native
mldsa-native pqclean tweetnacl mbedtls libsodium monocypher nettle libgcrypt
bearssl libtomcrypt cryptopp botan symcrypt hacl rust go java"
[ $# -gt 0 ] && all=$*
for n in $all; do
  echo "== $n $(date +%T)"
  if (set -e; "p_$(echo "$n" | tr '-' '_')") >"$L/$n.txt" 2>&1; then
    echo "ok $n"
  else
    echo "FAIL $n (see $L/$n.txt)"
  fi
done
