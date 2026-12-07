#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# Installs the noqtis command, library, header and manual pages from a
# GitHub release of rootcoder007/noqtis, on Linux and macOS.
#
#   curl -fsSL https://github.com/rootcoder007/noqtis/releases/latest/download/install.sh | sh
#   sh install.sh [--prefix DIR] [--version X.Y.Z] [--shared]
#
# What it does, in order, stopping at the first failure:
#   1. picks the archive for this OS and CPU (linux or macos, x86_64 or
#      arm64; on Linux the static build unless --shared);
#   2. downloads the release's SHA256SUMS and its post-quantum signatures
#      (SHA256SUMS.asc, both release keys), required when a noqtis of
#      0.3.0 or later or Sequoia's sqv 1.5 or later is installed to check
#      them; then, when cosign is installed,
#      checks its Sigstore signature: signed by this repository's release
#      workflow for that very tag (without cosign it says so and goes on),
#      and its SSH signature (SHA256SUMS.sig) with ssh-keygen against the
#      release key in SECURITY.md, which is required: with neither
#      ssh-keygen nor cosign it stops, unless NOQTIS_VERIFY=0;
#   3. downloads the archive and checks its SHA-256 against SHA256SUMS;
#   4. checks every path in the archive stays inside its top directory;
#   5. copies bin/, include/, lib/ and share/ into the prefix.
# Nothing from the archive runs before step 3 passes, and nothing is
# installed if any step fails. It never calls sudo: pick a prefix you can
# write to.
#
# Environment (the options win):
#   NOQTIS_PREFIX   where to install (default: $HOME/.local)
#   NOQTIS_VERSION  a release such as 0.1.1 (default: the latest release)
#   NOQTIS_SHARED   1 for the shared-library archive (Linux only)
#   NOQTIS_COSIGN   auto (default): check with cosign when it is installed;
#                   1: require cosign; 0: skip the Sigstore check
#   NOQTIS_VERIFY   0: install without checking who signed the release
#                   (not recommended; the SHA-256 is still checked)
#   NOQTIS_SSHKEY   the release key, as an allowed-signers line (default:
#                   the key in SECURITY.md); for forks and tests
#   NOQTIS_RELKEYS  a file of the post-quantum release keys (default: the
#                   two below, packaging/release-keys.asc); for forks and
#                   tests
#   NOQTIS_BASE     the releases URL (default:
#                   https://github.com/rootcoder007/noqtis/releases); only
#                   https, or http to localhost for testing
#
# The whole script is one function called on its last line, so a download
# cut short runs nothing.
set -eu

nqrepo=rootcoder007/noqtis
nqissuer=https://token.actions.githubusercontent.com
# the release signing key (SECURITY.md); a new key is announced there,
# signed by the old one
nqsigner='noqtis ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIITExiNM+YezpSqyif5ZOhFb+abk4iy7CadyZnUMLRMj'
# the post-quantum release keys (packaging/release-keys.asc, written here
# by dev/relkeys.sh; empty until the keys exist)
# BEGIN RELEASE KEYS
nqrelkeys=''
# END RELEASE KEYS

# On a terminal the steps are numbered, results are marked and coloured,
# the archive shows a progress bar and a table sums the files up; piped
# or in CI (no terminal, TERM=dumb or NO_COLOR set) every line is plain
# "noqtis install: ..." text, as it always was.
nqtty=0
if [ -t 2 ] && [ "${TERM:-dumb}" != dumb ] && [ -z "${NO_COLOR:-}" ]; then
  nqtty=1
fi
nqstep=0
say() {
  if [ "$nqtty" = 0 ]; then
    printf 'noqtis install: %s\n' "$*" >&2
    return
  fi
  case $* in
    error:*) printf '\033[1;31m  error\033[0m %s\n' "${*#error: }" >&2 ;;
    *"NOT checked"* | *"not checked"* | *" not the one in "*)
      printf '\033[33m   note\033[0m %s\n' "$*" >&2 ;;
    *": good"* | *" matches "*) printf '\033[32m     ok\033[0m %s\n' "$*" >&2 ;;
    *) printf '        %s\n' "$*" >&2 ;;
  esac
}
# step <title> [plain line]: one of the five steps; the plain line is
# what is said where there is no terminal
step() {
  nqstep=$((nqstep + 1))
  if [ "$nqtty" = 1 ]; then
    printf '\033[1m[%d/5]\033[0m %s\n' "$nqstep" "$1" >&2
  else
    [ -z "${2:-}" ] || say "$2"
  fi
}
# the size of a file as people read it
hsize() {
  wc -c < "$1" | awk '{ b = $1
    if (b >= 1048576) printf "%.1f MiB", b / 1048576
    else if (b >= 1024) printf "%.1f KiB", b / 1024
    else printf "%d B", b }'
}
die() {
  say "error: $*"
  if [ "${nqcopied:-0}" = 1 ]; then
    say "the install into the prefix may be incomplete"
  else
    say "nothing was installed"
  fi
  exit 1
}

usage() {
  cat >&2 <<'EOF'
usage: sh install.sh [--prefix DIR] [--version X.Y.Z] [--shared]
options: --prefix DIR  --version X.Y.Z  --shared  --help
environment: NOQTIS_PREFIX NOQTIS_VERSION NOQTIS_SHARED NOQTIS_COSIGN
             NOQTIS_VERIFY NOQTIS_SSHKEY NOQTIS_BASE
EOF
}

fetch() { # fetch <url> <file> [bar]: with bar, a progress bar on a terminal
  nqq=-sS
  nqw=-q
  if [ "${3:-}" = bar ] && [ "$nqtty" = 1 ]; then
    nqq=-#
    nqw='-q --show-progress'
  fi
  case $1 in
    https://*)
      if command -v curl >/dev/null 2>&1; then
        curl -fL "$nqq" --proto '=https' --tlsv1.2 -o "$2" "$1"
      elif command -v wget >/dev/null 2>&1; then
        # shellcheck disable=SC2086
        wget $nqw --https-only -O "$2" "$1"
      else
        die "neither curl nor wget is installed"
      fi ;;
    *)
      # plain http only to this machine (checked by nqmain), and no
      # redirects, which could lead anywhere
      if command -v curl >/dev/null 2>&1; then
        curl -f "$nqq" --proto '=http' --max-redirs 0 -o "$2" "$1"
      elif command -v wget >/dev/null 2>&1; then
        # shellcheck disable=SC2086
        wget $nqw --max-redirect=0 -O "$2" "$1"
      else
        die "neither curl nor wget is installed"
      fi ;;
  esac
}

sha256() { # prints the lowercase hex SHA-256 of a file
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 -r "$1" | awk '{print $1}'
  else
    die "no sha256sum, shasum or openssl to check the download with"
  fi
}

nqmain() {
  prefix=${NOQTIS_PREFIX:-}
  ver=${NOQTIS_VERSION:-}
  shared=${NOQTIS_SHARED:-0}
  sigmode=${NOQTIS_COSIGN:-auto}
  verify=${NOQTIS_VERIFY:-1}
  sshkey=${NOQTIS_SSHKEY:-$nqsigner}
  if [ -n "${NOQTIS_RELKEYS:-}" ]; then
    nqrelkeys=$(cat "$NOQTIS_RELKEYS") || die "cannot read NOQTIS_RELKEYS"
  fi
  base=${NOQTIS_BASE:-https://github.com/$nqrepo/releases}
  while [ $# -gt 0 ]; do
    case $1 in
      --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"
                prefix=$2; shift 2 ;;
      --prefix=*) prefix=${1#--prefix=}; shift ;;
      --version) [ $# -ge 2 ] || die "--version needs a version"
                 ver=$2; shift 2 ;;
      --version=*) ver=${1#--version=}; shift ;;
      --shared) shared=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) usage; die "unknown option: $1" ;;
    esac
  done
  if [ -z "$prefix" ]; then
    [ -n "${HOME:-}" ] || die "HOME is not set; give --prefix"
    prefix=$HOME/.local
  fi
  ver=${ver#v}
  if [ -n "$ver" ] &&
     ! printf '%s\n' "$ver" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'
  then
    die "not a release version: $ver"
  fi
  case $sigmode in auto|0|1) ;; *) die "NOQTIS_COSIGN must be auto, 0 or 1" ;; esac
  case $verify in 0|1) ;; *) die "NOQTIS_VERIFY must be 0 or 1" ;; esac
  base=${base%/}
  # http only to this machine, with the host parsed whole: no user info
  # ("http://localhost:@other/" names the host "other"), only a port
  case $base in
    https://*) ;;
    *)
      printf '%s\n' "$base" |
        grep -Eq '^http://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?(/[^@]*)?$' ||
        die "NOQTIS_BASE must be an https URL (or http to localhost): $base" ;;
  esac
  [ "$sshkey" = "$nqsigner" ] ||
    say "the release key is NOQTIS_SSHKEY, not the one in SECURITY.md"

  # 1. the archive for this machine
  case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=macos ;;
    MINGW*|MSYS*|CYGWIN*|Windows_NT)
      die "on Windows use install.ps1 (see the install page)" ;;
    *) die "no release archive for $(uname -s); build from source" ;;
  esac
  case $(uname -m) in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "no release archive for the $(uname -m) CPU; build from source" ;;
  esac
  # an x86-64 shell under Rosetta on Apple silicon: take the native build
  if [ "$os" = macos ] && [ "$arch" = x86_64 ] &&
     [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
    arch=arm64
  fi
  target=$os-$arch
  if [ "$shared" = 1 ]; then
    [ "$os" = linux ] || die "the shared-library archive is built for Linux only"
    target=$target-shared
  fi

  if [ -n "$ver" ]; then
    url=$base/download/v$ver
  else
    url=$base/latest/download
  fi

  tmp=$(mktemp -d 2>/dev/null || mktemp -d -t noqtis)
  [ -n "$tmp" ] && [ -d "$tmp" ] || die "cannot make a temporary directory"
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' INT TERM HUP

  # 2. the sums, and their signature
  step "Fetch SHA256SUMS" "fetching $url/SHA256SUMS"
  fetch "$url/SHA256SUMS" "$tmp/SHA256SUMS" || die "cannot download SHA256SUMS"
  names=$(awk '{f=$2; sub(/^\*/, "", f); print f}' "$tmp/SHA256SUMS" |
    grep -E "^noqtis-[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?-$target\.tar\.gz\$" || true)
  if [ -n "$ver" ]; then
    name=noqtis-$ver-$target.tar.gz
    printf '%s\n' "$names" | grep -qxF "$name" ||
      die "SHA256SUMS of v$ver lists no $name"
  else
    [ -n "$names" ] || die "the latest release lists no archive for $target"
    [ "$(printf '%s\n' "$names" | wc -l | tr -d ' ')" = 1 ] ||
      die "SHA256SUMS lists more than one archive for $target"
    name=$names
    ver=${name#noqtis-}
    ver=${ver%-"$target".tar.gz}
  fi
  want=$(awk -v n="$name" '{f=$2; sub(/^\*/, "", f); if (f == n) print tolower($1)}' \
    "$tmp/SHA256SUMS")
  printf '%s\n' "$want" | grep -Eqx '[0-9a-f]{64}' ||
    die "SHA256SUMS has no single valid SHA-256 for $name"

  step "Check who signed it"
  if [ "$sigmode" = 0 ]; then
    say "NOQTIS_COSIGN=0: the Sigstore signature of SHA256SUMS is NOT checked"
  elif command -v cosign >/dev/null 2>&1; then
    say "checking the Sigstore signature of SHA256SUMS with cosign"
    fetch "$url/SHA256SUMS.sigstore.json" "$tmp/SHA256SUMS.sigstore.json" ||
      die "cosign is installed but SHA256SUMS.sigstore.json cannot be downloaded"
    cosign verify-blob --bundle "$tmp/SHA256SUMS.sigstore.json" \
      --certificate-identity \
      "https://github.com/$nqrepo/.github/workflows/release.yml@refs/tags/v$ver" \
      --certificate-oidc-issuer "$nqissuer" "$tmp/SHA256SUMS" >&2 ||
      die "the Sigstore signature of SHA256SUMS does not verify"
    say "Sigstore signature: good (release workflow of $nqrepo, tag v$ver)"
    cosok=1
  elif [ "$sigmode" = 1 ]; then
    die "NOQTIS_COSIGN=1 but cosign is not installed"
  else
    say "cosign not found: the Sigstore signature of SHA256SUMS is NOT checked"
  fi
  # the post-quantum signatures: SHA256SUMS.asc by both release keys,
  # required wherever something here can check them (a noqtis that has
  # gpgv, or sqv 1.5 or later); on a machine with neither, the first
  # install, only the classical signatures below are checked
  pqok=0
  if [ "$verify" != 0 ] && [ -n "$nqrelkeys" ]; then
    pqv=
    if command -v noqtis >/dev/null 2>&1 && noqtis gpgv --help >/dev/null 2>&1; then
      pqv=noqtis
    elif command -v sqv >/dev/null 2>&1; then
      sv=$(sqv --version 2>/dev/null | sed -n 's/^sqv \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
      # shellcheck disable=SC2086 # major and minor, split on purpose
      set -- x $sv
      if [ $# -eq 3 ] && { [ "$2" -gt 1 ] || { [ "$2" -eq 1 ] && [ "$3" -ge 5 ]; }; }; then
        pqv=sqv
      fi
    fi
    if [ -n "$pqv" ]; then
      fetch "$url/SHA256SUMS.asc" "$tmp/SHA256SUMS.asc" ||
        die "this release has no post-quantum signature (SHA256SUMS.asc)"
      printf '%s\n' "$nqrelkeys" > "$tmp/relkeys.asc"
      if [ "$pqv" = noqtis ]; then
        noqtis gpgv --signatures 2 --keyring "$tmp/relkeys.asc" \
          "$tmp/SHA256SUMS.asc" "$tmp/SHA256SUMS" > "$tmp/pq.log" 2>&1
      else
        sqv --signatures 2 --keyring "$tmp/relkeys.asc" \
          "$tmp/SHA256SUMS.asc" "$tmp/SHA256SUMS" > "$tmp/pq.log" 2>&1
      fi || { cat "$tmp/pq.log" >&2; die "the post-quantum signatures of SHA256SUMS do not verify"; }
      say "post-quantum signatures: good (both release keys, checked with $pqv)"
      pqok=1
    else
      say "no noqtis or sqv 1.5 here: the post-quantum signatures are not checked on this first install; the classical ones are"
    fi
  fi

  # the SSH signature: who published the sums, not only that the archive
  # matches them
  if [ "$verify" = 0 ]; then
    say "NOQTIS_VERIFY=0: who signed this release is NOT checked"
  elif command -v ssh-keygen >/dev/null 2>&1; then
    fetch "$url/SHA256SUMS.sig" "$tmp/SHA256SUMS.sig" ||
      die "SHA256SUMS.sig cannot be downloaded"
    printf '%s\n' "$sshkey" > "$tmp/signers"
    ssh-keygen -Y verify -f "$tmp/signers" -I noqtis -n file \
      -s "$tmp/SHA256SUMS.sig" < "$tmp/SHA256SUMS" > "$tmp/ssh.log" 2>&1 ||
      { cat "$tmp/ssh.log" >&2; die "the SSH signature of SHA256SUMS does not verify"; }
    say "SSH signature: good (the noqtis release key)"
  elif [ "$pqok" = 1 ]; then
    say "ssh-keygen not found: the SSH signature is not checked (the post-quantum ones were)"
  elif [ "${cosok:-0}" = 1 ]; then
    say "ssh-keygen not found: the SSH signature is not checked (Sigstore was)"
  else
    die "ssh-keygen (OpenSSH) is not installed, so who signed this release cannot be checked; install it (or cosign), or set NOQTIS_VERIFY=0 to go on without"
  fi

  # 3. the archive, checked before anything else touches it
  step "Fetch $name" "fetching $url/$name"
  fetch "$url/$name" "$tmp/$name" bar || die "cannot download $name"
  got=$(sha256 "$tmp/$name")
  if [ "$got" != "$want" ]; then
    say "SHA256SUMS says $want"
    say "the download is $got"
    die "SHA-256 mismatch for $name"
  fi
  say "SHA-256 of $name matches SHA256SUMS"

  step "Check and unpack"
  # 4. every entry inside noqtis-<version>-<target>/, no absolute or ..
  top=noqtis-$ver-$target
  tar -tzf "$tmp/$name" > "$tmp/list" || die "cannot read $name"
  bad=$(grep -Ev "^$top(/|\$)" "$tmp/list" || true)
  [ -z "$bad" ] || die "$name has entries outside $top/"
  if grep -Eq '(^|/)\.\.(/|$)' "$tmp/list"; then
    die "$name has a .. path"
  fi
  mkdir "$tmp/x"
  tar -xzf "$tmp/$name" -C "$tmp/x" || die "cannot unpack $name"
  [ -f "$tmp/x/$top/bin/noqtis" ] || die "$name has no bin/noqtis"

  step "Install into $prefix"
  # 5. into the prefix: the library, header and pages first, the command last
  mkdir -p "$prefix" 2>/dev/null && [ -w "$prefix" ] ||
    die "cannot write to $prefix; choose another with --prefix or NOQTIS_PREFIX (this script never uses sudo)"
  nqcopied=1
  for d in include lib share bin; do
    if [ -d "$tmp/x/$top/$d" ]; then
      mkdir -p "$prefix/$d"
      cp -RP "$tmp/x/$top/$d/." "$prefix/$d/" || die "copy into $prefix/$d failed"
    fi
  done
  if [ "$nqtty" = 1 ]; then
    printf '\n\033[1m %-40s %-10s %s\033[0m\n' File Size Check >&2
    printf ' %-40s %-10s %s\n' SHA256SUMS "$(hsize "$tmp/SHA256SUMS")" \
      "signature: see step 2" "$name" "$(hsize "$tmp/$name")" \
      "SHA-256 matches" >&2
    printf '\n\033[1;32m noqtis %s\033[0m (%s) installed into %s\n' \
      "$ver" "$target" "$prefix" >&2
  else
    say "installed noqtis $ver ($target) into $prefix"
  fi
  "$prefix/bin/noqtis" version >&2 || die "the installed noqtis does not run"
  case ":${PATH:-}:" in
    *":$prefix/bin:"*) ;;
    *) say "add $prefix/bin to PATH, for example:"
       say "  export PATH=\"$prefix/bin:\$PATH\"" ;;
  esac
}

nqmain "$@"
