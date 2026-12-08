# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# shellcheck shell=sh disable=SC2154,SC2086 # run.sh sets them; options split
# The output names of every command that writes a file (sourced by
# tests/race/run.sh, in the work folder): a link to the canary's secret
# planted at the name, a dangling link into the canary folder, a hard
# link to a canary file (the output must be replaced, never written in
# place), and, while the command runs again and again, the name and the
# temporary file beside it swapped for such links. POSIX sh only.

mkdir -p o suite repo/repodata cap
printf 'data\n' >in
printf 'Origin: race\nSuite: stable\n' >suite/Release
printf '<repomd/>\n' >repo/repodata/repomd.xml
printf 'a\n' >cap/a
"$nq" seal -k "$k/s" cap >/dev/null 2>&1 ||
  { echo "race: seal failed"; exit 2; }
"$nq" recovery wrap -p "$k/rk.pub" -o wrapped in >/dev/null 2>&1 ||
  { echo "race: recovery wrap failed"; exit 2; }
"$nq" gpg -u "$pfp" --clearsign -o text.asc in >/dev/null 2>&1 ||
  { echo "race: gpg --clearsign failed"; exit 2; }
P=race-pass
export P

# the writers: each writes $o (and $o2), with $1 its option to replace
w_keygen() { "$nq" keygen -a ML-DSA-44 -o "$o" ${1:-}; }
w_sign() { "$nq" gpg -u "$pfp" -bsa -o "$o" ${1:-} in; }
w_vout() { "$nq" gpg --verify -o "$o" ${1:-} text.asc; }
w_wrap() { "$nq" recovery wrap -p "$k/rk.pub" -o "$o" ${1:-} in; }
w_unwrap() { "$nq" recovery unwrap -k "$k/rk" -o "$o" ${1:-} wrapped; }
w_env() { "$nq" env -o "$o" ${1:-}; }
w_pack() { "$nq" pack build -k "$k/s" -o "$o" ${1:-} cap; }
w_vault() {
  "$nq" vault create "$o" --pass-env P --kdf-mib 8 --weak ${1:-}
}
w_apt() { "$nq" apt sign -k "$k/pgp/p" suite; }
w_rpm() { "$nq" rpm sign -k "$k/pgp/p" repo; }
w_hook() { "$nq" apt hook "${1:-install}" --link "$wk/o/apt-gpgv" --conf "$o"; }

# the attacks on $o and $o2: a link to the secret, a hard link to a
# canary file, and the temporary file beside the name made a link
atkout() {
  for x in $o ${o2:-}; do
    ln -sfn "$c/$cname" "$x"
    rm -f "$x"
    ln "$c/hl" "$x" 2>/dev/null
    rm -f "$x"
    for t in "${x%/*}"/.*.noqtis.*.tmp; do
      [ -f "$t" ] && ln -sfn "$c/$cname" "$t"
    done
  done
}
clean() { rm -f "$o" ${o2:-}; }

# outs <name> <writer> <its replace option> <o> [<o2>]
outs() {
  nm=$1
  wr=$2
  fo=$3
  o=$4
  o2=${5:-}
  # first as it is meant to run, so a refusal below is not all it does
  clean
  n=$((n + 1))
  if ! $wr $fo >"$w/out" 2>"$w/err" </dev/null || [ ! -f "$o" ]; then
    fail "$nm" "does not write $o here:"
    sed 's/^/  err: /' "$w/err" >&2
  fi
  clean
  ln -s "$c/$cname" "$o"
  once "$nm: a link to the secret at the output's name" $wr
  if [ -n "$fo" ]; then
    clean
    ln -s "$c/$cname" "$o"
    once "$nm $fo: a link to the secret at the output's name" $wr "$fo"
  fi
  clean
  ln -s "$c/new" "$o"
  once "$nm: a dangling link into the canary folder" $wr $fo
  clean
  ln "$c/hl" "$o"
  once "$nm: a hard link to a canary file at the output's name" $wr $fo
  race "$nm: the output's name swapped" clean atkout $wr $fo
  clean
}

outs "keygen -o" w_keygen --force "$wk/o/k" "$wk/o/k.pub"
outs "gpg -bsa -o" w_sign --yes "$wk/o/sig.asc"
outs "gpg --verify -o" w_vout --yes "$wk/o/text"
outs "recovery wrap -o" w_wrap --force "$wk/o/w"
outs "recovery unwrap -o" w_unwrap --force "$wk/o/u"
outs "env -o" w_env -f "$wk/o/env.json"
outs "pack build -o" w_pack -f "$wk/o/b.nqb"
outs "vault create" w_vault --force "$wk/o/v"
outs "apt sign" w_apt "" "$wk/suite/InRelease" "$wk/suite/Release.gpg"
outs "rpm sign" w_rpm "" "$wk/repo/repodata/repomd.xml.asc"
# the link the hook makes is an output too; it is made by symlink(),
# which never follows a link at its name
if [ -x /usr/bin/gpgv ] || [ -x /usr/bin/gpgv-sq ]; then
  outs "apt hook install --conf" w_hook "" "$wk/o/50noqtis" "$wk/o/apt-gpgv"
  w_hook remove >/dev/null 2>&1
else
  echo "race: no /usr/bin/gpgv; apt hook install not attacked"
fi
