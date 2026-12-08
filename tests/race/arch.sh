# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# shellcheck shell=sh disable=SC2154 # set by tests/race/run.sh
# Hostile names in what is unpacked (sourced by tests/race/run.sh, in
# the work folder): bundles (noqtis-capsule(5) section 14) made here
# byte by byte whose first entry is "..", "../x", "a/../../x", an
# absolute path into the canary folder, "./a", "a//b", a backslash, a
# colon, a newline, a byte that is not UTF-8, a name of 300 bytes, a
# path of 4097 bytes and one 70 folders deep; and vault entries named
# "../x" or with an absolute path through vault add --as. Each is
# refused or kept inside the folder: nothing is written beside it, and
# the canary stays as it was. A bundle holds no links (the format has
# none); the folders the commands walk with links in them are
# tests/race/tree.sh's. POSIX sh only.

LC_ALL=C
export LC_ALL
mkdir -p b u
# a capsule's seal and manifest, so the hostile entry is the only fault
mkdir -p cap
[ -f cap/a ] || printf 'a\n' >cap/a
"$nq" seal -k "$k/s" cap >/dev/null 2>&1 ||
  { echo "race: seal failed"; exit 2; }
js=$(cat cap/noqtis.json)
sg=$(cat cap/noqtis.sig)

# hb <file> <path>: a bundle whose first entry is <path>
hb() {
  {
    printf 'noqtis-bundle-1\n'
    ent "$2" "x"
    ent noqtis.json "$js"
    ent noqtis.sig "$sg"
    printf '\000\000'
  } >"$1"
}

# inside <what> <folder>: nothing but <folder> was made beside it
inside() {
  n=$((n + 1))
  for e in "${2%/*}"/* "${2%/*}"/.[!.]* "${2%/*}"/..?*; do
    [ -e "$e" ] || [ -h "$e" ] || continue
    [ "$e" = "$2" ] || fail "$1" "written beside ${2##*/}: ${e##*/}"
  done
}

long=$(printf '%0300d' 0)
deep=$(i=0; while [ $i -lt 70 ]; do printf 'd/'; i=$((i + 1)); done)x
huge=$(printf '%04097d' 0)
nl='a
b'
i=0
for p in .. ../esc a/../../esc "$c/abs" ./a a//b 'a\b' c:x "$nl" \
  "$(printf 'a\377b')" "$long" "$deep" "$huge" "../../../${c##*/}/esc2"; do
  i=$((i + 1))
  hb b/h$i.nqb "$p"
  rm -rf u
  mkdir u
  once "pack unpack, entry $i ($(printf '%.40s' "$p" | tr '\n' '?'))" \
    "$nq" pack unpack b/h$i.nqb u/out
  inside "pack unpack, entry $i" "$wk/u/out"
done
rm -rf u b

# vault add --as: the names a vault would give extract
printf 'x\n' >f
for p in ../esc a/../../esc "$c/abs" ..; do
  rm -rf v x
  mkdir x
  "$nq" vault create v --pass-env P --weak --kdf-mib 8 >/dev/null 2>&1 ||
    { echo "race: vault create failed"; exit 2; }
  once "vault add --as $p" "$nq" vault add v --pass-env P --weak --as "$p" f
  once "vault extract of $p" "$nq" vault extract v --pass-env P --weak -C x
  n=$((n + 1))
  [ -e "$wk/esc" ] && fail "vault extract of $p" "wrote $wk/esc"
done
rm -rf v x f
