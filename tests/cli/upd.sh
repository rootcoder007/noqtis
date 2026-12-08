#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# `noqtis version --check` and `noqtis update` (cli/upd.c). The plain
# tool asks the network, so both ends pass, an answer or none; and no
# other command asks or says anything of a newer release. The tool with
# its test hooks (NQTEST) then asks a local server (tsad, www) for a
# release laid out as GitHub's: NQTESTREL and NQTESTMIR name it in place
# of GitHub and the mirror, NQTESTEXE where this copy is. POSIX sh only
# (runs under busybox).
#   tests/cli/upd.sh <noqtis> [<noqtis with NQTEST> <tsad>]
set -u
nq=$1
nqt=${2:-}
tsad=${3:-}
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
case $nqt in /* | "") ;; *) nqt=$(pwd)/$nqt ;; esac
case $tsad in /* | "") ;; *) tsad=$(pwd)/$tsad ;; esac
w=${TMPDIR:-/tmp}/nqupd.$$
rm -rf "$w"
mkdir -p "$w" || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
n=0
bad=0

# is <what> <got> <want>
is() {
  n=$((n + 1))
  [ "$2" = "$3" ] && return 0
  bad=$((bad + 1))
  echo "FAIL $1: got '$2', want '$3'"
}

# a command that did its work writes nothing to standard error, and keeps
# nothing in the cache directory
XDG_CACHE_HOME=$w/cache
export XDG_CACHE_HOME
"$nq" algs >/dev/null 2>"$w/err"
is "algs: status" "$?" 0
is "algs: standard error" "$(wc -c <"$w/err" | tr -d ' ')" 0
n=$((n + 1))
[ ! -e "$w/cache" ] || { bad=$((bad + 1)); echo "FAIL something was kept in the cache directory"; }

# version --check: one line on standard output and status 0 with an
# answer; one line on standard error and status 1 without
"$nq" version --check >"$w/out" 2>"$w/err"
s=$?
n=$((n + 1))
case $s in
0) [ "$(wc -l <"$w/out" | tr -d ' ')" = 1 ] && grep -Eq '^noqtis [0-9.]+ is (up to date|available )' "$w/out" && [ ! -s "$w/err" ] ||
  { bad=$((bad + 1)); echo "FAIL --check answer: $(cat "$w/out" "$w/err")"; } ;;
1) grep -q '^noqtis version: the latest release could not be asked for' "$w/err" && [ ! -s "$w/out" ] ||
  { bad=$((bad + 1)); echo "FAIL --check without an answer: $(cat "$w/out" "$w/err")"; } ;;
*) bad=$((bad + 1)); echo "FAIL --check status $s" ;;
esac
# its usage errors
"$nq" version --check extra >/dev/null 2>&1
is "version --check extra" "$?" 2
"$nq" version --nope >/dev/null 2>&1
is "version --nope" "$?" 2

# ---- against a local server: the tool with its test hooks ----

# has <what> <file> <text>: the file holds the text
has() {
  n=$((n + 1))
  grep -qF -- "$3" "$2" && return 0
  bad=$((bad + 1))
  echo "FAIL $1: no '$3' in $(cat "$2")"
}

# none <what> <file>: the file does not exist (the installer did not run)
none() {
  n=$((n + 1))
  [ ! -e "$2" ] && return 0
  bad=$((bad + 1))
  echo "FAIL $1: $2 is there: $(cat "$2")"
}

if [ -z "$nqt" ] || [ -z "$tsad" ]; then
  echo "upd.sh: no tool with test hooks or no tsad; the local checks skipped"
elif ! command -v curl >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then
  echo "upd.sh: no curl or no ssh-keygen; the local checks skipped"
else
  www=$w/www
  mkdir -p "$www/gh/latest/download" "$w/pfx/bin" "$w/fake" "$w/empty"
  printf 'echo @PORT@ @DEAD@ >"%s/port"; while [ ! -f "%s/stop" ]; do sleep 1; done' \
    "$w" "$w" >"$w/q.cmd"
  "$tsad" "$w/q.cmd" www "$www" >"$w/tsad.log" 2>&1 &
  srv=$!
  i=0
  while [ ! -s "$w/port" ] && [ $i -lt 30 ]; do
    sleep 1
    i=$((i + 1))
  done
  read -r P D <"$w/port"
  U=http://127.0.0.1:$P
  X=http://127.0.0.1:$D
  # the server answers before anything asks it (a 404 for a name not
  # there), so a slow start (ASan) is not taken for a refusal
  i=0
  until [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/ready" 2>/dev/null)" = 404 ]; do
    i=$((i + 1))
    [ $i -lt 100 ] || { echo "upd.sh: tsad does not answer on $U" >&2; sed 's/^/  /' "$w/tsad.log" >&2; exit 2; }
    sleep 0.1 2>/dev/null || sleep 1
  done
  # alive: said once when tsad is gone before its time, with its log
  gone=
  alive() {
    if [ -z "$gone" ] && ! kill -0 "$srv" 2>/dev/null; then
      gone=1
      n=$((n + 1))
      bad=$((bad + 1))
      echo "FAIL tsad stopped before the checks were done:" >&2
      sed 's/^/  /' "$w/tsad.log" >&2
    fi
  }
  cur=$("$nqt" version | sed 's/^noqtis //')
  NQTESTREL=$U/gh/
  NQTESTMIR=$U/mir
  NQUPDLOG=$w/inst
  export NQTESTREL NQTESTMIR NQUPDLOG
  # the classical checks first: no post-quantum release keys (an empty
  # file in place of those built in); they have their own cases below
  : >"$w/nokeys"
  NQTESTRELKEYS=$w/nokeys
  export NQTESTRELKEYS

  # the release key: the test's own, given as NOQTIS_SSHKEY
  ssh-keygen -q -t ed25519 -N '' -C t -f "$w/k" || exit 2
  ssh-keygen -q -t ed25519 -N '' -C t -f "$w/k2" || exit 2
  NOQTIS_SSHKEY="noqtis $(cat "$w/k.pub")"
  export NOQTIS_SSHKEY
  # the installer: says how it was run, and ends with $NQUPDRC
  cat >"$w/i.sh" <<'EOF'
printf '%s %s %s\n' "$NOQTIS_BASE" "$1" "$2" >"$NQUPDLOG"
exit "${NQUPDRC:-0}"
EOF
  # rel <dir> <version> [<star>] [<key>]: a release in <dir>, its
  # SHA256SUMS naming <version> (in binary form with <star> "*"), signed
  rel() {
    d=$www/$1/latest/download
    mkdir -p "$d"
    cp "$w/i.sh" "$d/install.sh"
    hf=$d/install.sh
    h=$( (sha256sum "$hf" || shasum -a 256 "$hf" || sha256 -q "$hf" ||
      openssl dgst -sha256 -r "$hf") 2>/dev/null | cut -d' ' -f1)
    if [ "${3:-}" = "*" ]; then sp=' *'; else sp='  '; fi
    printf '%s%sinstall.sh\n%s%snoqtis-%s-linux-x86_64.tar.gz\n' "$h" "$sp" \
      0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
      "$sp" "$2" >"$d/SHA256SUMS"
    rm -f "$d/SHA256SUMS.sig"
    ssh-keygen -q -Y sign -f "$w/${4:-k}" -n file "$d/SHA256SUMS" >/dev/null 2>&1 ||
      { echo "upd.sh: ssh-keygen -Y sign failed"; exit 2; }
  }
  # tag <version>: what the page of the latest release redirects to
  tag() { printf '%s/gh/tag/v%s\n' "$U" "$1" >"$www/gh/latest.302"; }
  # up <what> <want status> [<env>...]: noqtis update, as <exe>
  # (--insecure first among them: given to update, not to env)
  up() {
    m=$1
    s=$2
    shift 2
    a=
    if [ "${1:-}" = --insecure ]; then
      a=--insecure
      shift
    fi
    rm -f "$w/inst"
    env "$@" "$nqt" update $a >"$w/out" 2>"$w/err" </dev/null
    r=$?
    alive
    # run as root (a CI container), --insecure is refused whatever the
    # case: the refusal is checked and up returns 1, so that the case's
    # own checks are skipped
    if [ -n "$a" ] && [ "$(id -u)" = 0 ]; then
      is "$m, as root: status" "$r" 1
      has "$m, as root" "$w/err" "--insecure is refused when run as root"
      none "$m, as root" "$w/inst"
      return 1
    fi
    is "$m: status" "$r" "$s"
    return 0
  }
  # chk <what> <want status>: version --check
  chk() {
    "$nqt" version --check >"$w/out" 2>"$w/err"
    is "$1: status" "$?" "$2"
    alive
  }

  rel gh 99.0.0
  rel mir 99.0.0
  pb=NQTESTEXE=$w/pfx/bin/noqtis

  # ---- version --check ----
  tag 99.0.0
  chk "check, newer" 0
  has "check, newer" "$w/out" "noqtis 99.0.0 is available (this is $cur)"
  tag "$cur"
  chk "check, the same" 0
  has "check, the same" "$w/out" "noqtis $cur is up to date"
  tag 0.0.1
  chk "check, older" 0
  has "check, older" "$w/out" "is up to date"
  # no redirect at all (404): libcurl has no answer, nor the curl program
  rm -f "$www/gh/latest.302"
  chk "check, no redirect" 1
  has "check, no redirect" "$w/err" "the latest release could not be asked for"
  printf 'http://elsewhere.example/x\n' >"$www/gh/latest.302"
  chk "check, elsewhere" 1
  tag 1.2.3-rc1
  chk "check, not a version" 1
  tag 1234567890123456789012345.0
  chk "check, too long a version" 1
  printf "%s/gh/tag/v1.0.0/%0200d\n" "$U" 0 >"$www/gh/latest.302"
  chk "check, too long an address" 1
  NQTESTREL=$X/ "$nqt" version --check >"$w/out" 2>"$w/err"
  is "check, refused: status" "$?" 1

  # ---- update: nothing to do, or not ours to do ----
  tag 0.0.1
  up "older release" 0 "$pb"
  has "older release" "$w/out" "noqtis $cur is up to date"
  none "older release" "$w/inst"
  tag 99.0.0
  up "nowhere" 1 NQTESTEXE=
  has "nowhere" "$w/err" "cannot tell where this program is"
  up "too long a path" 1 "NQTESTEXE=/$(printf "%05000d" 0)/bin/noqtis"
  has "too long a path" "$w/err" "cannot tell where this program is"
  # where it really is: the build folder, not a PREFIX/bin
  up "the build folder" 1
  has "the build folder" "$w/err" "is not in a PREFIX/bin"
  # shellcheck disable=SC2016 # the fake brew expands them
  printf '#!/bin/sh\necho "$@" >"$NQUPDLOG"\n' >"$w/fake/brew"
  chmod +x "$w/fake/brew"
  up "Homebrew" 0 NQTESTEXE=/opt/homebrew/Cellar/noqtis/1/bin/noqtis \
    PATH="$w/fake:$PATH"
  has "Homebrew" "$w/inst" "upgrade noqtis"
  has "Homebrew" "$w/err" "installed by Homebrew"
  up "Homebrew, no brew" 1 NQTESTEXE=/home/linuxbrew/.linuxbrew/bin/noqtis \
    PATH="$w/empty"
  has "Homebrew, no brew" "$w/err" "brew could not be run"
  for e in /usr/bin/noqtis /nix/store/x-noqtis/bin/noqtis /snap/bin/noqtis; do
    up "$e" 1 NQTESTEXE=$e
    has "$e" "$w/err" "belongs to a package manager"
  done
  up "winget" 1 'NQTESTEXE=C:\Users\u\AppData\Local\Microsoft\WinGet\Packages\noqtis\noqtis.exe'
  has "winget" "$w/err" "winget upgrade noqtis"
  up "Scoop" 1 'NQTESTEXE=C:\Users\u\scoop\apps\noqtis\current\noqtis.exe'
  has "Scoop" "$w/err" "scoop update noqtis"
  for e in /opt/noqtis/lib/noqtis noqtis bin/noqtis; do
    up "$e" 1 NQTESTEXE=$e
    has "$e" "$w/err" "is not in a PREFIX/bin"
  done
  rm -f "$w/inst"
  "$nqt" update extra >/dev/null 2>&1
  is "update extra: status" "$?" 2
  none "update extra" "$w/inst"

  # ---- update: the installer of the release ----
  up "install" 0 "$pb"
  has "install" "$w/err" "noqtis: $cur -> 99.0.0"
  has "install" "$w/inst" "$U/gh --prefix $w/pfx"
  # the mirror built in is named, if not asked: GitHub (here) answers first
  unset NQTESTMIR
  up "install, the mirror built in" 0 "$pb"
  has "install, the mirror built in" "$w/inst" "$U/gh --prefix $w/pfx"
  NQTESTMIR=$U/mir
  export NQTESTMIR
  up "install, /usr/local" 0 NQTESTEXE=/usr/local/bin/noqtis
  has "install, /usr/local" "$w/inst" "$U/gh --prefix /usr/local"
  up "GitHub refused" 0 "$pb" NQTESTREL="$X/"
  has "GitHub refused" "$w/err" "$X did not answer; trying the next source"
  has "GitHub refused" "$w/inst" "$U/mir --prefix $w/pfx"
  up "both refused" 1 "$pb" NQTESTREL="$X/" NQTESTMIR="$X/m"
  has "both refused" "$w/err" "neither GitHub nor noqtis.dev could be reached"
  none "both refused" "$w/inst"
  for f in SHA256SUMS SHA256SUMS.sig install.sh; do
    mv "$www/gh/latest/download/$f" "$w/away"
    up "no $f on GitHub" 0 "$pb"
    has "no $f on GitHub" "$w/inst" "$U/mir --prefix"
    rm -rf "$www/mir"
    up "no $f anywhere" 1 "$pb"
    has "no $f anywhere" "$w/err" "neither GitHub nor noqtis.dev"
    none "no $f anywhere" "$w/inst"
    mv "$w/away" "$www/gh/latest/download/$f"
    rel mir 99.0.0
  done
  up "installer fails" 3 "$pb" NQUPDRC=3
  has "installer fails" "$w/inst" "--prefix $w/pfx"

  # ---- update: what is refused ----
  # another key than the one asked for: the release key built in
  up "the release key" 1 "$pb" NOQTIS_SSHKEY=
  has "the release key" "$w/err" "the signature of SHA256SUMS does not verify"
  none "the release key" "$w/inst"
  rel gh 99.0.0 "" k2
  up "signed by another" 1 "$pb"
  has "signed by another" "$w/err" "does not verify; nothing was changed"
  none "signed by another" "$w/inst"
  # the environment no longer turns the check off: only the command
  # line does, with a warning
  up "signed by another, NOQTIS_VERIFY=0" 1 "$pb" NOQTIS_VERIFY=0
  has "signed by another, NOQTIS_VERIFY=0" "$w/err" "does not verify; nothing was changed"
  none "signed by another, NOQTIS_VERIFY=0" "$w/inst"
  up "signed by another, --insecure" 0 --insecure "$pb" && {
    has "signed by another, --insecure" "$w/inst" "--prefix $w/pfx"
    has "signed by another, --insecure" "$w/err" "WARNING: --insecure"
  }
  rel gh 99.0.0
  printf '0000  noqtis-99.0.1-x.tar.gz\n' >>"$www/gh/latest/download/SHA256SUMS"
  up "SHA256SUMS changed" 1 "$pb"
  has "SHA256SUMS changed" "$w/err" "does not verify"
  none "SHA256SUMS changed" "$w/inst"
  rel gh 99.0.0
  echo 'echo pwned' >>"$www/gh/latest/download/install.sh"
  up "install.sh changed" 1 "$pb"
  has "install.sh changed" "$w/err" "install.sh does not match SHA256SUMS"
  none "install.sh changed" "$w/inst"
  up "install.sh changed, --insecure" 1 --insecure "$pb" &&
    has "install.sh changed, --insecure" "$w/err" "install.sh does not match"
  rel gh 99.0.0
  d=$www/gh/latest/download
  grep -v install.sh "$d/SHA256SUMS" >"$w/s" && mv "$w/s" "$d/SHA256SUMS"
  rm -f "$d/SHA256SUMS.sig"
  ssh-keygen -q -Y sign -f "$w/k" -n file "$d/SHA256SUMS" >/dev/null 2>&1
  up "install.sh not listed" 1 "$pb"
  has "install.sh not listed" "$w/err" "install.sh does not match SHA256SUMS"
  none "install.sh not listed" "$w/inst"
  # no ssh-keygen: refused unless --insecure
  rel gh 99.0.0
  mkdir -p "$w/tools"
  # printf too: OpenBSD's ksh has it only as a program
  for t in sh mktemp rm curl awk sed head cut printf sha256sum shasum sha256 \
    openssl; do
    # a path, not the name of a builtin
    p=$(command -v "$t" 2>/dev/null) && case $p in /*) ln -sf "$p" "$w/tools/$t" ;; esac
  done
  up "no ssh-keygen" 1 "$pb" PATH="$w/tools"
  has "no ssh-keygen" "$w/err" "ssh-keygen (OpenSSH) is needed"
  none "no ssh-keygen" "$w/inst"
  up "no ssh-keygen, --insecure" 0 --insecure "$pb" PATH="$w/tools" &&
    has "no ssh-keygen, --insecure" "$w/inst" "--prefix $w/pfx"
  # never a release older than this copy, whatever the redirect said, and
  # whether SHA256SUMS is in text or in binary form
  for st in "" "*"; do
    rel gh 0.0.1 "$st"
    up "older SHA256SUMS ($st)" 0 "$pb"
    has "older SHA256SUMS ($st)" "$w/err" "noqtis $cur is up to date (the newest release found is 0.0.1)"
    none "older SHA256SUMS ($st)" "$w/inst"
    rel gh "$cur" "$st"
    up "the same SHA256SUMS ($st)" 0 "$pb"
    has "the same SHA256SUMS ($st)" "$w/err" "the newest release found is $cur"
    none "the same SHA256SUMS ($st)" "$w/inst"
    rel gh 99.0.0 "$st"
    up "newer SHA256SUMS ($st)" 0 "$pb"
    has "newer SHA256SUMS ($st)" "$w/inst" "$U/gh --prefix $w/pfx"
  done
  # no answer for the latest release: SHA256SUMS alone decides
  rm -f "$www/gh/latest.302"
  rel gh 0.0.1
  up "no redirect, older SHA256SUMS" 0 "$pb"
  has "no redirect, older SHA256SUMS" "$w/err" "the newest release found is 0.0.1"
  none "no redirect, older SHA256SUMS" "$w/inst"
  rel gh 99.0.0
  up "no redirect, newer SHA256SUMS" 0 "$pb"
  has "no redirect, newer SHA256SUMS" "$w/inst" "$U/gh --prefix $w/pfx"

  # ---- update: the post-quantum signatures (SHA256SUMS.asc) ----
  # the release's keys, the test's own (NQTESTRELKEYS): an ML-DSA-87+Ed448
  # and an SLH-DSA key (128f here: the 256s of a release takes minutes),
  # and two others; noqtis gpgv of this very program checks them
  for h in pq pq2; do
    mkdir -p "$w/$h"
    chmod 700 "$w/$h"
    NOQTIS_PGP_HOME=$w/$h "$nqt" pgp keygen -a mldsa87-ed448 --sign-only \
      -n "t <t@t>" -o "$w/$h/a" </dev/null >/dev/null 2>&1 &&
    NOQTIS_PGP_HOME=$w/$h "$nqt" pgp keygen -a slh-shake-128f --sign-only \
      -n "t <t@t>" -o "$w/$h/b" </dev/null >/dev/null 2>&1 ||
      { echo "upd.sh: noqtis pgp keygen failed"; exit 2; }
  done
  cat "$w/pq/a.pub" "$w/pq/b.pub" >"$w/pq.asc"
  # pqsig <home> [<key>...]: SHA256SUMS.asc of the release on GitHub, by
  # the keys named (a and b when none)
  pqsig() {
    hm=$w/$1
    shift
    [ $# -gt 0 ] || set -- a b
    us=
    for k in "$@"; do
      f=$("$nqt" pgp show "$hm/$k.pub" | sed -n 's/^fingerprint *//p')
      us="$us -u $f"
    done
    d=$www/gh/latest/download
    rm -f "$d/SHA256SUMS.asc"
    # shellcheck disable=SC2086 # the -u options, split on purpose
    NOQTIS_PGP_HOME=$hm "$nqt" gpg $us -ab -o "$d/SHA256SUMS.asc" \
      "$d/SHA256SUMS" </dev/null >/dev/null 2>&1 ||
      { echo "upd.sh: noqtis gpg failed"; exit 2; }
  }
  rk=NQTESTRELKEYS=$w/pq.asc
  rel gh 99.0.0
  pqsig pq
  up "post-quantum: both keys" 0 "$pb" "$rk"
  has "post-quantum: both keys" "$w/inst" "$U/gh --prefix $w/pfx"
  up "post-quantum and no ssh-keygen" 0 "$pb" "$rk" PATH="$w/tools"
  has "post-quantum and no ssh-keygen" "$w/inst" "--prefix $w/pfx"
  pqsig pq a
  up "post-quantum: one key of two" 1 "$pb" "$rk"
  has "post-quantum: one key of two" "$w/err" "post-quantum signatures of SHA256SUMS do not verify"
  none "post-quantum: one key of two" "$w/inst"
  pqsig pq2
  up "post-quantum: other keys" 1 "$pb" "$rk"
  has "post-quantum: other keys" "$w/err" "post-quantum signatures of SHA256SUMS do not verify"
  none "post-quantum: other keys" "$w/inst"
  pqsig pq
  printf '0000  noqtis-99.0.1-x.tar.gz\n' >>"$www/gh/latest/download/SHA256SUMS"
  rm -f "$www/gh/latest/download/SHA256SUMS.sig"
  ssh-keygen -q -Y sign -f "$w/k" -n file "$www/gh/latest/download/SHA256SUMS" >/dev/null 2>&1
  up "post-quantum: SHA256SUMS changed after" 1 "$pb" "$rk"
  has "post-quantum: SHA256SUMS changed after" "$w/err" "post-quantum signatures of SHA256SUMS do not verify"
  none "post-quantum: SHA256SUMS changed after" "$w/inst"
  rel gh 99.0.0
  rm -f "$www/gh/latest/download/SHA256SUMS.asc"
  up "post-quantum: no SHA256SUMS.asc" 1 "$pb" "$rk"
  has "post-quantum: no SHA256SUMS.asc" "$w/err" "has no post-quantum signature"
  none "post-quantum: no SHA256SUMS.asc" "$w/inst"
  up "post-quantum: no SHA256SUMS.asc, --insecure" 0 --insecure "$pb" "$rk" &&
    has "post-quantum: no SHA256SUMS.asc, --insecure" "$w/inst" "--prefix $w/pfx"
  # the release keys built in (packaging/release-keys.asc) are required
  # too: this release, signed by none of them, is refused
  if [ -s "$(dirname "$0")/../../packaging/release-keys.asc" ]; then
    up "the release keys built in" 1 -u NQTESTRELKEYS "$pb"
    has "the release keys built in" "$w/err" "has no post-quantum signature"
    none "the release keys built in" "$w/inst"
  fi

  : >"$w/stop"
  wait "$srv"
fi

echo "upd.sh: $n checks, $bad failed"
[ "$bad" -eq 0 ]
