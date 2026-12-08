# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# shellcheck shell=sh disable=SC2154,SC2086,SC2015 # run.sh sets them; $V splits
# The folders the commands walk, fill and clean up (sourced by
# tests/race/run.sh, in the work folder): seal, seal -r, check and pack
# build over a capsule one of whose folders is swapped for a link to the
# canary folder (mv of the folder, a link in its place, and back) or
# holds a planted link; vault add and extract the same way, and into a
# folder whose subfolder is, or becomes, such a link or holds a hard
# link to a canary file; pack unpack, both a whole bundle and one that
# is refused at its end (so what was written is removed again), while a
# folder it made is swapped for a link. POSIX sh only.

P=race-pass
export P
V="--pass-env P --weak"

# swap <folder>: for a moment a link to the canary folder in its place
swap() {
  for s in "$@"; do
    [ -d "$s" ] && [ ! -h "$s" ] || continue
    mv "$s" "$s.x" 2>/dev/null || continue
    ln -s "$c" "$s"
    rm -f "$s"
    mv "$s.x" "$s"
  done
}
# a capsule, cap: a file at the top, two in sub
mkcap() {
  rm -rf cap
  mkdir -p cap/sub
  printf 'a\n' >cap/a
  printf '1\n' >cap/sub/1
  printf '2\n' >cap/sub/2
}

# ---- seal, check, pack build ----
mkcap
at_cap() { swap "$wk/cap/sub"; }
rs_seal() { rm -f cap/noqtis.*; }
race "seal, a folder of it swapped" rs_seal at_cap "$nq" seal -k "$k/s" cap
"$nq" seal -k "$k/s" cap >/dev/null 2>&1
race "check, a folder of it swapped" nothing at_cap "$nq" check cap
rs_pack() { rm -f b.nqb; }
race "pack build, a folder of it swapped" rs_pack at_cap \
  "$nq" pack build -k "$k/s" -o b.nqb -f cap
mkcap
ln -s "$c/$cname" cap/l
ln -s "$c" cap/ld
once "seal, links to the canary in it" "$nq" seal -k "$k/s" cap
once "check, links to the canary in it" "$nq" check cap
once "pack build, links to the canary in it" "$nq" pack build -k "$k/s" \
  -o b.nqb -f cap
rm -f b.nqb
# seal -r: a capsule below swapped for the canary folder must not get a
# seal written into it
rm -rf r
mkdir -p r/x/cap
printf 'a\n' >r/x/cap/a
at_r() { swap "$wk/r/x" "$wk/r/x/cap"; }
rs_r() { rm -f r/x/cap/noqtis.*; }
race "seal -r, a capsule below swapped" rs_r at_r "$nq" seal -k "$k/s" -r r
ln -s "$c" r/l
once "seal -r, a link to the canary folder below" "$nq" seal -k "$k/s" -r r
once "check -r, a link to the canary folder below" "$nq" check -r r
rm -f r/l

# ---- vault ----
mkcap
rm -f v
"$nq" vault create v $V --kdf-mib 8 >/dev/null 2>&1 &&
  "$nq" vault add v $V cap >/dev/null 2>&1 ||
  { echo "race: vault create or add failed"; exit 2; }
# add then extract: what was added must not hold the canary
addx() {
  rm -f v2
  rm -rf x2
  "$nq" vault create v2 $V --kdf-mib 8 >/dev/null 2>&1 || return 2
  "$nq" vault add v2 $V cap || return $?
  mkdir x2
  "$nq" vault extract v2 $V -C x2
}
race "vault add, a folder of it swapped" nothing at_cap addx
ln -s "$c/$cname" cap/l
ln -s "$c" cap/ld
once "vault add, links to the canary in it" addx
rm -rf x2 v2
# extract into x: x/cap swapped for a link to the canary folder (which
# holds an a, as the vault does), planted before, or x/cap/a a hard link
# to a canary file
at_x() { swap "$wk/x/cap"; }
rs_x() { rm -rf x; mkdir x; }
race "vault extract, the folder it fills swapped" rs_x at_x \
  "$nq" vault extract v $V -C x --force
rs_x
ln -s "$c" x/cap
once "vault extract, a link at a folder's name" "$nq" vault extract v $V -C x
once "vault extract --force, a link at a folder's name" "$nq" vault extract \
  v $V -C x --force
rs_x
mkdir x/cap
ln -s "$c/a" x/cap/a
once "vault extract --force, a link at a file's name" "$nq" vault extract \
  v $V -C x --force
rm -f x/cap/a
ln "$c/a" x/cap/a
once "vault extract --force, a hard link at a file's name" "$nq" vault \
  extract v $V -C x --force
rm -rf x

# ---- pack unpack ----
mkcap
"$nq" seal -k "$k/s" cap >/dev/null 2>&1 &&
  "$nq" pack build -k "$k/s" -o good.nqb -f cap >/dev/null 2>&1 ||
  { echo "race: pack build failed"; exit 2; }
# refused at the very end, after every file was written
cp good.nqb late.nqb
printf 'x' >>late.nqb
mkdir -p u
at_u() { swap "$wk"/u/*/sub "$wk"/u/.*.tmp/sub; }
rs_u() { rm -rf u/out; }
race "pack unpack, a folder it made swapped" rs_u at_u \
  "$nq" pack unpack good.nqb u/out
race "pack unpack refused at the end, a folder it made swapped" rs_u at_u \
  "$nq" pack unpack late.nqb u/out
ln -s "$c" u/out
once "pack unpack into a link to the canary folder" "$nq" pack unpack \
  good.nqb u/out
rm -rf u
