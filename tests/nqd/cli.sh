#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The tool's data-layer commands, as a user runs them: exit codes,
# outputs, the files written, and every refusal saying what to do.
# POSIX sh only (runs under busybox).
#   tests/nqd/cli.sh <noqtis> <tests dir> [<noqtis built with NQTEST>
#                    [<tsad, the local server of tests/cli>]]
set -u
nq=$1
td=$2
nqt=${3:-}
tsad=${4:-}
# absolute, as one test runs the tool from another folder
case $nq in /*) ;; *) nq=$(pwd)/$nq ;; esac
case $nqt in /* | "") ;; *) nqt=$(pwd)/$nqt ;; esac
case $tsad in /* | "") ;; *) tsad=$(pwd)/$tsad ;; esac
v=$td/vectors/nqd
w=${TMPDIR:-/tmp}/nqdcli.$$
rm -rf "$w"
mkdir -p "$w" || exit 2
trap 'rm -rf "$w"' EXIT INT TERM
n=0
bad=0
export SOURCE_DATE_EPOCH=1767225600

# ok <want-exit> <what> <command...>: runs it, keeps stdout in $w/out and
# stderr in $w/err
ok() {
  want=$1
  what=$2
  shift 2
  n=$((n + 1))
  "$@" >"$w/out" 2>"$w/err"
  got=$?
  if [ "$got" != "$want" ]; then
    bad=$((bad + 1))
    echo "FAIL $what: exit $got, expected $want" >&2
    sed 's/^/  out: /' "$w/out" >&2
    sed 's/^/  err: /' "$w/err" >&2
  fi
}

# has <file> <text> <what>: the file holds the text
has() {
  n=$((n + 1))
  if ! grep -q -- "$2" "$1"; then
    bad=$((bad + 1))
    echo "FAIL $3: no '$2' in $(basename "$1")" >&2
    sed 's/^/  /' "$1" >&2
  fi
}

# same <file> <file> <what>: the two files hold the same bytes. Compared by
# the tool's own digest: a small container image has no cmp.
same() {
  n=$((n + 1))
  if [ "$("$nq" hash <"$1")" != "$("$nq" hash <"$2")" ] || [ ! -r "$1" ] || [ ! -r "$2" ]; then
    bad=$((bad + 1))
    echo "FAIL $3: $1 and $2 differ" >&2
  fi
}

# aa <n>: n bytes of the letter a
aa() {
  printf "%${1}s" "" | tr " " a
}

# ---- data: init, add, show, check ----

c=$w/cap
mkdir -p "$c/data"
cp "$v/cap/data/a.csv" "$v/cap/data/b.csv" "$c/data/"
ok 2 "data check without a record" "$nq" data check "$c"
has "$w/err" "noqtis data init" "no record says how to start one"
ok 0 "data init" "$nq" data init "$c"
ok 2 "data init twice" "$nq" data init "$c"
has "$w/err" "force" "init twice names --force"
ok 0 "data init -f" "$nq" data init -f "$c"
ok 0 "data add" "$nq" data add --url https://example.org/a.csv \
  --publisher "City of Example" --licence "OGL-Canada-2.0" \
  --retrieved now "$c" data/a.csv
ok 0 "data add second" "$nq" data add --synthetic "$c" data/b.csv
ok 0 "data add again keeps the url" "$nq" data add "$c" data/a.csv
ok 0 "data show" "$nq" data show "$c"
has "$w/out" "https://example.org/a.csv" "the url is kept"
has "$w/out" '"retrieved":"2026-01-01T00:00:00Z"' "retrieved now"
has "$w/out" '"synthetic":true' "synthetic flag"
ok 0 "data show --json" "$nq" data show --json "$c"
same "$c/noqtis.data.json" "$v/cap/noqtis.data.json" "the record is the vector"
ok 0 "data check" "$nq" data check "$c"
has "$w/out" "OK (3 checks passed)" "check passes"
has "$w/out" "data/b.csv \[synthetic\]" "synthetic rows say so"
ok 2 "data add a missing file" "$nq" data add "$c" data/none.csv
has "$w/err" "cannot be read" "missing file refused"
ok 2 "data add outside" "$nq" data add "$c" ../x.csv
has "$w/err" "not a path a capsule holds" "path outside refused"
ok 2 "data add a bad time" "$nq" data add --retrieved yesterday "$c" \
  data/a.csv
has "$w/err" "YYYY-MM-DDTHH:MM:SSZ" "bad time says the form"

# put, del, fmt
printf '{"name":"total","status":"pass","expected":12,"observed":12}' \
  >"$w/chk.json"
ok 0 "data put a check" "$nq" data put "$c" checks "$w/chk.json"
printf '{"name":"x","status":"maybe"}' >"$w/bad.json"
ok 2 "data put a bad check" "$nq" data put "$c" checks "$w/bad.json"
has "$w/err" "must be one of pass, warn, fail" "bad status says the names"
printf '{"title":"Example data","authors":["A. Author"],"year":2026}' \
  >"$w/cite.json"
ok 0 "data put cite from stdin" "$nq" data put "$c" cite - <"$w/cite.json"
ok 2 "data put to no member" "$nq" data put "$c" nope "$w/chk.json"
ok 0 "data del" "$nq" data del "$c" checks total
ok 2 "data del again" "$nq" data del "$c" checks total
ok 0 "data del cite" "$nq" data del "$c" cite
same "$c/noqtis.data.json" "$v/cap/noqtis.data.json" "back to the vector"
printf '{"name":"total","status":"fail","note":"12 != 13"}' >"$w/f.json"
ok 0 "data put a failed check" "$nq" data put "$c" checks "$w/f.json"
ok 1 "data check with a failed check" "$nq" data check "$c"
has "$w/out" "FAIL  recorded" "a recorded failure fails its row"
ok 0 "data del it" "$nq" data del "$c" checks total

# a record edited by hand
cp "$c/noqtis.data.json" "$w/keep.json"
printf '{ "format" : "noqtis-data-1" }\n' >"$c/noqtis.data.json"
ok 1 "data check, not canonical" "$nq" data check "$c"
has "$w/out" "canonical" "not canonical says so"
has "$w/err" "noqtis data fmt" "and how to fix it"
ok 0 "data fmt" "$nq" data fmt "$c"
printf '{"format":"noqtis-data-1"}' >"$w/want.json"
same "$c/noqtis.data.json" "$w/want.json" "fmt writes canonical form"
printf '{"format":"noqtis-data-1","sorces":[]}' >"$c/noqtis.data.json"
ok 2 "data fmt refuses an unknown member" "$nq" data fmt "$c"
has "$w/err" "sorces: not a member" "names the member"
printf '{"format":"noqtis-data-1","format":"noqtis-data-1"}' \
  >"$c/noqtis.data.json"
ok 2 "data fmt refuses a duplicate key" "$nq" data fmt "$c"
has "$w/err" "duplicate key" "says duplicate"
cp "$w/keep.json" "$c/noqtis.data.json"
# the record is never read through a link
mv "$c/noqtis.data.json" "$w/keep2.json"
ln -s "$w/keep2.json" "$c/noqtis.data.json"
ok 2 "data fmt through a link" "$nq" data fmt "$c"
has "$w/err" "a link or not a plain file, refused" "fmt refuses the link"
rm "$c/noqtis.data.json"
mv "$w/keep2.json" "$c/noqtis.data.json"

# a changed file
cp "$c/data/a.csv" "$w/a.csv"
printf '4,dan,1,2024-04-01\r\n' >>"$c/data/a.csv"
ok 1 "data check, a file changed" "$nq" data check "$c"
has "$w/out" "FAIL  source  data/a.csv: SHA-256 is" "changed file fails"
has "$w/err" "noqtis data add" "and says how to record it"
ok 1 "data check --json" "$nq" data check --json "$c"
has "$w/out" '"ok":false' "json says not ok"
has "$w/out" '"fix":' "json has the fix"
cp "$w/a.csv" "$c/data/a.csv"
rm "$c/data/b.csv"
ok 1 "data check, a file missing" "$nq" data check "$c"
has "$w/out" "data/b.csv \[synthetic\]: missing" "missing file fails"
cp "$v/cap/data/b.csv" "$c/data/"

# sealed with the record: the seal covers it, changes need a new seal
ok 0 "keygen" "$nq" keygen -a ML-DSA-44 -o "$w/k"
ok 0 "seal" "$nq" seal -k "$w/k" "$c"
ok 0 "check" "$nq" check -p "$w/k.pub" "$c"
ok 0 "data put after sealing" "$nq" data put "$c" checks "$w/chk.json"
has "$w/err" "seal it again" "sealed folder warns"
ok 1 "check after a change" "$nq" check -p "$w/k.pub" "$c"
has "$w/out" "noqtis.data.json" "the seal check names the record"

# ---- schema ----

s=$w/sch
mkdir -p "$s/data"
cp "$v/cap/data/a.csv" "$v/cap/data/b.csv" "$s/data/"
ok 0 "schema infer" "$nq" schema infer "$s" data/a.csv data/b.csv
has "$w/out" '"name":"score","nulls":true,"type":"real"' "infer types"
has "$w/out" '"path":"data/b.csv"' "infer second file"
ok 2 "schema check without a record" "$nq" schema check "$s"
ok 0 "schema infer --put" "$nq" schema infer --put --ranges "$s" data/a.csv
ok 0 "schema check" "$nq" schema check "$s"
has "$w/out" "3 rows, 4 columns as the schema says" "schema check passes"
ok 2 "schema check, file with no schema" "$nq" schema check "$s" data/b.csv
has "$w/err" "schema infer --put" "says how to pin one"
# a name with a control character is looked up in its JSON form (\u0009)
tb=$(printf 'data/t\tb.csv')
cp "$s/data/b.csv" "$s/$tb"
ok 2 "schema check, a name with a tab and no schema" "$nq" schema check "$s" "$tb"
rm -f "$s/$tb"
ok 0 "data check with the schema" "$nq" data check "$s"
printf '4,dan,9,2024-04-01\n' >>"$s/data/a.csv"
ok 1 "schema check, a changed file" "$nq" schema check "$s" data/a.csv
has "$w/out" 'line 5: column id: "4" is outside its range' "range row"
has "$w/out" "4 rows, the schema allows 3 to 3" "row count row"
has "$w/err" "schema infer" "and what to do"
ok 1 "schema check --json" "$nq" schema check --json "$s"
has "$w/out" '"check":"schema","ok":false' "json rows"
printf 'a;b\n1;x\n' >"$s/data/c.csv"
ok 0 "schema infer --delim" "$nq" schema infer -d ';' "$s" data/c.csv
has "$w/out" '"delim":";"' "delim kept"
printf 'a,"b\n' >"$s/data/d.csv"
ok 2 "schema infer, bad CSV" "$nq" schema infer "$s" data/d.csv
has "$w/err" "not closed" "bad CSV says why"
printf '{"path":"data/c.csv","kind":"csv","delim":";","rules":[{"kind":"unique","col":"a"},{"kind":"range","col":"a","min":2}]}' \
  >"$w/r.json"
ok 0 "data put a schema with rules" "$nq" data put "$s" schemas "$w/r.json"
ok 1 "schema check rules" "$nq" schema check "$s" data/c.csv
has "$w/out" "ok    rule    data/c.csv: unique(a): holds" "unique holds"
has "$w/out" "range(a): 1 rows fail, the first at line 2" "range fails"
ok 2 "schema nothing" "$nq" schema nothing "$s"

# ---- drift ----

f=$w/dft
mkdir -p "$f/data"
cp "$v/drift/ref.csv" "$f/data/a.csv"
cp "$v/drift/bigref.csv" "$f/data/big.csv"
ok 2 "drift check without summaries" "$nq" drift check "$f"
ok 0 "drift pin" "$nq" drift pin "$f" data/a.csv data/big.csv
ok 0 "drift check, unchanged" "$nq" drift check "$f"
has "$w/out" "OK (" "unchanged passes"
ok 3 "drift check, small sample: warns" "$nq" drift check "$f" \
  "data/a.csv=$v/drift/cur.csv"
has "$w/out" "drift.warn  data/a.csv: x: n 60 then 70; KS D 0.3857 (exact" "KS row"
has "$w/out" "chi-square 19.89 on 4 df" "chi-square row"
ok 1 "drift check --min-n 1: fails" "$nq" drift check --min-n 1 "$f" \
  "data/a.csv=$v/drift/cur.csv"
has "$w/err" "noqtis drift pin" "drift says what to do"
ok 1 "drift check --json" "$nq" drift check --json --min-n 1 "$f" \
  "data/a.csv=$v/drift/cur.csv"
has "$w/out" '"level":"fail"' "json level"
has "$w/out" '"ksexact":true' "json KS"
ok 3 "drift check big, --alpha 0.01" "$nq" drift check --alpha 0.01 "$f" \
  "data/big.csv=$v/drift/bigcur.csv"
has "$w/out" "from the sketch, D within 0.0010" "sketch error said"
ok 0 "drift check --alpha 0" "$nq" drift check --alpha 0 "$f" \
  "data/big.csv=$v/drift/bigcur.csv"
ok 2 "drift check --alpha 2" "$nq" drift check --alpha 2 "$f"
ok 2 "drift check unknown file" "$nq" drift check "$f" data/none.csv
ok 2 "drift cal without =" "$nq" drift cal "$f" data/a.csv
has "$w/err" "give <file>=<file known not to have drifted" "cal says the form"
ok 2 "drift cal, no summary" "$nq" drift cal "$f" "data/none.csv=$v/drift/cur.csv"
has "$w/err" "noqtis drift pin" "cal says how to pin"
ok 2 "drift cal, other columns" "$nq" drift cal "$f" \
  "data/a.csv=$v/cap/data/a.csv"
has "$w/err" "has the reference's columns" "cal refuses another file"
ok 0 "drift cal" "$nq" drift cal "$f" "data/a.csv=$v/drift/ref.csv" \
  "data/a.csv=$v/drift/cur.csv"
has "$w/out" "data/a.csv: calibrated on 2 files known not to have drifted" "cal says what it did"
ok 0 "show: cal recorded" "$nq" data show "$f"
has "$w/out" '"n":2,"p":0.00008379216300369308,"psi":0.7582422554889341}' "cal in the record"
ok 0 "drift check calibrated: no warning" "$nq" drift check "$f" \
  "data/a.csv=$v/drift/cur.csv"
has "$w/out" "calibrated: PSI 0.7582" "the detail says calibrated"
ok 3 "drift check calibrated: a larger shift warns" "$nq" drift check "$f" \
  "data/a.csv=$v/drift/cur2.csv"
printf 'x,c,b\n1,a\n' >"$w/ragged.csv"
ok 1 "drift check ragged" "$nq" drift check "$f" "data/a.csv=$w/ragged.csv"
has "$w/out" "line 2 has 2 fields" "ragged says the line"

# ---- data check recomputes what the record holds ----

ok 0 "data check: summaries recompute" "$nq" data check "$f"
has "$w/out" "data/a.csv: the summaries recompute from the file" "stats row"
cp "$f/data/a.csv" "$w/keepa.csv"
cp "$v/drift/cur.csv" "$f/data/a.csv"
ok 1 "data check: summaries differ" "$nq" data check "$f"
has "$w/out" "data/a.csv: the recorded summaries are not those of the file (column" "stats row fails"
has "$w/err" "noqtis drift pin" "stats row says what to do"
cp "$w/keepa.csv" "$f/data/a.csv"
printf 'a;b\n1;x\n2;y\n3;x\n' >"$f/data/s.csv"
printf '1,x\n2,y\n' >"$f/data/h.csv"
ok 0 "drift pin -d ;" "$nq" drift pin -d ';' "$f" data/s.csv
ok 0 "drift pin --no-header" "$nq" drift pin --no-header "$f" data/h.csv
ok 0 "show: pinned read options" "$nq" data show "$f"
has "$w/out" '"delim":";","path":"data/s.csv"' "stats keeps its delimiter"
has "$w/out" '"header":false,"path":"data/h.csv"' "stats keeps no header"
ok 0 "data check reads them the same way" "$nq" data check "$f"
has "$w/out" "data/s.csv: the summaries recompute" "delimiter used"
has "$w/out" "data/h.csv: the summaries recompute" "no header used"
ok 0 "drift check reads them the same way" "$nq" drift check "$f" \
  data/s.csv data/h.csv
has "$w/out" "data/s.csv: b: n 3 then 3" "drift reads with the delimiter"

k2=$w/rec
mkdir -p "$k2"
ok 0 "rec: init" "$nq" data init "$k2"
printf '{"name":"total","status":"pass","expected":1204,"observed":1203.5,"tol":0.5}' \
  >"$w/c1.json"
ok 0 "rec: put a check within tol" "$nq" data put "$k2" checks "$w/c1.json"
ok 0 "rec: check recomputed, holds" "$nq" data check "$k2"
has "$w/out" "total: pass (observed 1203.5, expected 1204, tolerance 0.5: holds)" "holds"
printf '{"name":"total","status":"pass","expected":1204,"observed":1203.5,"tol":0.4}' \
  >"$w/c1.json"
ok 0 "rec: put a check over tol" "$nq" data put "$k2" checks "$w/c1.json"
ok 1 "rec: pass that does not hold fails" "$nq" data check "$k2"
has "$w/out" "total: recorded as pass, but observed 1203.5 and expected 1204 differ by more than 0.4" "over tol"
printf '{"name":"total","status":"pass","expected":1204,"observed":1203.5}' \
  >"$w/c1.json"
ok 0 "rec: put a check, no tol" "$nq" data put "$k2" checks "$w/c1.json"
ok 1 "rec: no tol is 0" "$nq" data check "$k2"
has "$w/out" "differ by more than 0" "tol 0"
printf '{"name":"total","status":"warn","expected":1204,"observed":1203.5}' \
  >"$w/c1.json"
ok 0 "rec: put a warning" "$nq" data put "$k2" checks "$w/c1.json"
ok 0 "rec: a warning passes" "$nq" data check "$k2"
has "$w/out" "total: warn (observed 1203.5, expected 1204, tolerance 0: does not hold)" "warn row"
printf '{"name":"code","status":"pass","expected":"AB","observed":"Ab"}' \
  >"$w/c2.json"
ok 0 "rec: put a string check" "$nq" data put "$k2" checks "$w/c2.json"
ok 1 "rec: strings differ" "$nq" data check "$k2"
has "$w/out" 'code: recorded as pass, but observed "Ab" is not expected "AB"' "strings"
printf '{"name":"code","status":"pass","expected":"AB","observed":"AB"}' \
  >"$w/c2.json"
ok 0 "rec: put it equal" "$nq" data put "$k2" checks "$w/c2.json"
ok 0 "rec: strings equal" "$nq" data check "$k2"
has "$w/out" "code: pass (observed and expected equal)" "strings equal"
# a recorded result that cannot be recomputed fails, whatever its status
for c in '"expected":1,"observed":"1"' '"expected":1' '"observed":"5"' \
  '"expected":"5","observed":5,"tol":100'; do
  printf '{"name":"odd","status":"pass",%s}' "$c" >"$w/c4.json"
  ok 0 "rec: put a check of $c" "$nq" data put "$k2" checks "$w/c4.json"
  ok 1 "rec: $c cannot be recomputed" "$nq" data check "$k2"
  has "$w/out" "odd: recorded as pass, but cannot be recomputed" "$c fails"
done
ok 0 "rec: drop the check that cannot be recomputed" "$nq" data del "$k2" \
  checks odd
ok 0 "rec: and the rest passes again" "$nq" data check "$k2"
printf '{"name":"t","status":"pass","expected":1,"observed":1,"tol":-1}' \
  >"$w/c3.json"
ok 2 "rec: a negative tol" "$nq" data put "$k2" checks "$w/c3.json"
has "$w/err" "a tolerance is at least 0" "negative tol refused"
printf 'from,to\n1,a\n2,b\n' >"$k2/map.csv"
hm=$("$nq" hash <"$k2/map.csv" | cut -c1-64)
printf '{"kind":"recode","from":"code","to":"label","script":"map.csv","sha256":"%s"}' \
  "$hm" >"$w/s1.json"
ok 0 "rec: put a recode step" "$nq" data put "$k2" steps "$w/s1.json"
ok 0 "rec: the mapping checks" "$nq" data check "$k2"
has "$w/out" "step 1 (recode code -> label): map.csv has its recorded SHA-256" "step row"
printf '3,c\n' >>"$k2/map.csv"
ok 1 "rec: a changed mapping fails" "$nq" data check "$k2"
has "$w/out" "step 1 (recode code -> label): map.csv has SHA-256" "changed step"
has "$w/err" "the script or mapping of a step changed" "step says what to do"
rm "$k2/map.csv"
ok 1 "rec: a missing mapping fails" "$nq" data check "$k2"
has "$w/out" "map.csv missing or unreadable" "missing step"

# ---- diff ----

d1=$w/d1
mkdir -p "$d1/data"
cp "$v/cap/data/a.csv" "$v/cap/data/b.csv" "$d1/data/"
ok 0 "diff: data add" "$nq" data add --url https://example.org/a.csv "$d1" \
  data/a.csv
ok 0 "diff: data add b" "$nq" data add "$d1" data/b.csv
ok 0 "diff: schema" "$nq" schema infer --put "$d1" data/a.csv
ok 0 "diff: seal 1" "$nq" seal -k "$w/k" "$d1"
cp -R "$d1" "$w/d2"
d2=$w/d2
ok 0 "diff: same" "$nq" diff "$d1" "$d2"
has "$w/out" "the same" "diff says the same"
printf '4,dan,1.5,2024-04-01\r\n' >>"$d2/data/a.csv"
printf 'new\n' >"$d2/data/c.txt"
rm "$d2/data/b.csv"
ok 0 "diff: data add again" "$nq" data add --url https://example.org/a2.csv \
  "$d2" data/a.csv
ok 0 "diff: data del b" "$nq" data del "$d2" sources data/b.csv
ok 0 "diff: schema again" "$nq" schema infer --put "$d2" data/a.csv
printf '{"os":"linux","arch":"x86_64"}' >"$w/env.json"
ok 0 "diff: env" "$nq" data put "$d2" env "$w/env.json"
ok 0 "diff: seal 2" "$nq" seal -k "$w/k" "$d2"
ok 1 "diff: differs" "$nq" diff "$d1" "$d2"
has "$w/out" "data/a.csv changed: 89 -> 111 bytes" "file changed"
has "$w/out" "data/b.csv removed" "file removed"
has "$w/out" "data/c.txt added" "file added"
has "$w/out" 'url "https://example.org/a.csv" -> "https://example.org/a2.csv"' "source url"
has "$w/out" 'rows {"max":3,"min":3} -> {"max":4,"min":4}' "schema rows"
has "$w/out" "env.*added" "env added"
ok 1 "diff --json" "$nq" diff --json "$d1" "$d2"
has "$w/out" '"same":false' "json same false"
ok 2 "diff one folder" "$nq" diff "$d1"
# a summary whose path is longer than the message it is described in
l=$(aa 200)
for lp in ref cur; do
  mkdir -p "$w/lp$lp/data/$l"
  cp "$v/drift/$lp.csv" "$w/lp$lp/data/$l/$l.csv"
  ok 0 "diff: drift pin a long path ($lp)" "$nq" drift pin "$w/lp$lp" \
    "data/$l/$l.csv"
done
ok 1 "diff: a long summary path" "$nq" diff "$w/lpref" "$w/lpcur"
has "$w/out" "$l.csv: x: n 60 -> 70" "diff: the long path in full"
# summaries whose columns differ: renamed, dropped, none, reordered
mkdir -p "$w/dc1/data" "$w/dc2/data"
printf 'a,b\n1,x\n2,y\n3,z\n' >"$w/dc1/data/f.csv"
printf 'a,c\n1,x\n2,y\n3,z\n' >"$w/dc2/data/f.csv"
ok 0 "diff: pin a,b" "$nq" drift pin "$w/dc1" data/f.csv
ok 0 "diff: pin a,c" "$nq" drift pin "$w/dc2" data/f.csv
ok 1 "diff: a column renamed" "$nq" diff "$w/dc1" "$w/dc2"
has "$w/out" "data/f.csv: column b removed" "diff: the old name removed"
has "$w/out" "data/f.csv: column c added" "diff: the new name added"
has "$w/out" "neither is sealed: files not compared" "diff: no double negative"
# records that do not load cannot be compared: never "the same"
mkdir -p "$w/du1" "$w/du2" "$w/du3"
printf '{"cite":5,"format":"noqtis-data-1"}' >"$w/du1/noqtis.data.json"
printf 'not json' >"$w/du2/noqtis.data.json"
ok 2 "diff: neither record loads" "$nq" diff "$w/du1" "$w/du2"
has "$w/out" "the first's data record does not load" "diff: the first"
has "$w/out" "the second's data record does not load" "diff: the second"
has "$w/out" "cannot be compared" "diff: says so"
ok 2 "diff --json: neither record loads" "$nq" diff -j "$w/du1" "$w/du2"
has "$w/out" '"same":false' "diff --json: not the same"
ok 2 "diff: one record does not load" "$nq" diff "$w/dc1" "$w/du2"
ok 1 "diff: one has a record" "$nq" diff "$w/dc1" "$w/du3"
has "$w/out" "only the first has a data record" "diff: the record row"
mkdir -p "$w/du4"
ok 2 "diff: nothing to compare" "$nq" diff "$w/du3" "$w/du4"
has "$w/out" "nothing to compare" "diff: nothing compared"
printf 'x\n' >"$w/du3/f"
ok 0 "diff: seal one" "$nq" seal -k "$w/k" "$w/du3"
ok 1 "diff: only one sealed" "$nq" diff "$w/du3" "$w/du4"
has "$w/out" "only the first is sealed" "diff: the manifest row"
printf 'not a seal' >"$w/du4/noqtis.sig"
ok 2 "diff: a seal that does not read" "$nq" diff "$w/du3" "$w/du4"
has "$w/out" "the second's seal or manifest does not read" "diff: why"
printf 'a\n1\n2\n3\n' >"$w/dc2/data/f.csv"
ok 0 "diff: pin a" "$nq" drift pin "$w/dc2" data/f.csv
ok 1 "diff: a column dropped" "$nq" diff "$w/dc1" "$w/dc2"
has "$w/out" "data/f.csv: column b removed" "diff: the dropped column"
printf 'b,a\nx,1\ny,2\nz,3\n' >"$w/dc2/data/f.csv"
ok 0 "diff: pin b,a" "$nq" drift pin "$w/dc2" data/f.csv
ok 1 "diff: the columns reordered" "$nq" diff "$w/dc1" "$w/dc2"
has "$w/out" "another order" "diff: the order"
printf '{"format":"noqtis-data-1","stats":[{"path":"data/f.csv","rows":3}]}' \
  >"$w/dc2/noqtis.data.json"
ok 1 "diff: a summary without columns" "$nq" diff "$w/dc1" "$w/dc2"
has "$w/out" "column a removed" "diff: its columns are removed"
ok 1 "diff: and the other way" "$nq" diff "$w/dc2" "$w/dc1"
has "$w/out" "column a added" "diff: its columns are added"

# ---- report ----

p=$w/rpt
mkdir -p "$p/data"
printf 'id,code\n1,AB\n2,CD\n' >"$p/data/a.csv"
ok 2 "report: neither sealed nor recorded" "$nq" report "$p"
has "$w/err" "noqtis seal" "report says to seal"
ok 2 "report: not a folder" "$nq" report "$w/nope"
ok 0 "report: data add" "$nq" data add --licence 'CC|BY' "$p" data/a.csv
printf '{"title":"a\\nb|c*d"}' >"$w/rc.json"
ok 0 "report: put cite" "$nq" data put "$p" cite "$w/rc.json"
ok 1 "report: not sealed fails" "$nq" report "$p"
has "$w/out" "Failed.*: 1 of 3 checks failed (not sealed)" "unsealed counts"
has "$w/out" '^- title: a b\\|c\\\*d$' "a line break and markup in a value, escaped once"
has "$w/out" '| CC\\|BY |' "a | in a cell is escaped"
ok 0 "report: seal" "$nq" seal -k "$w/k" "$p"
ok 0 "report" "$nq" report -p "$w/k.pub" "$p"
has "$w/out" "Passed.*: 0 of 25 checks failed" "sealed report passes"
has "$w/out" "^| ok | data.source | data/a.csv: SHA-256 and size match |$" "data rows"
ok 0 "report -f txt -o" "$nq" report -p "$w/k.pub" -f txt -o "$w/r.txt" "$p"
has "$w/r.txt" "^Passed: 0 of 25 checks failed$" "text report to a file"
has "$w/r.txt" "^    title: a b|c\*d$" "text keeps the value on its line"
ok 2 "report -f html" "$nq" report -f html "$p"
has "$w/err" "md or txt" "format refused"
ok 0 "report --json" "$nq" report --json -p "$w/k.pub" "$p"
has "$w/out" '"status":"passed","sealed":true,"total":25,"failed":0,"verified":2,"changed":0' "json counts"
printf '{"name":"50%%\\nx","status":"fail"}' >"$w/rf.json"
ok 0 "report: a failed check" "$nq" data put "$p" checks "$w/rf.json"
ok 1 "report --json --github" "$nq" report --json --github -p "$w/k.pub" "$p"
has "$w/out" '^::error title=noqtis data.recorded::.*/rpt: 50%25%0Ax: fail$' "annotation escaped"
has "$w/out" '^::error title=noqtis file::.*: noqtis.data.json' "changed file annotated"
has "$w/out" '"status":"failed","sealed":true,"total":26,"failed":2,"verified":1,"changed":1' "json counts on failure"
has "$w/out" '"check":"data.recorded","ok":false,"detail":"50%\\u000ax: fail"' "json rows"

# ---- synthetic data ----

y=$w/syn
mkdir -p "$y/data"
ok 0 "syn: init" "$nq" data init "$y"
ok 2 "syn: no seed" "$nq" data syn "$y" data/s.csv
has "$w/err" "give --seed" "syn needs a seed"
ok 2 "syn: no schema" "$nq" data syn --seed 7 "$y" data/s.csv
has "$w/err" "no schema with columns" "syn needs a recipe"
has "$w/err" "schema infer --put" "and says how to make one"
ok 0 "syn: put the recipe" "$nq" data put "$y" schemas "$v/syn/schema.json"
ok 2 "syn: a bad seed" "$nq" data syn --seed 18446744073709551616 "$y" data/s.csv
ok 2 "syn: a bad row count" "$nq" data syn --seed 1 --rows -3 "$y" data/s.csv
# s7.csv was written by tests/vectors/nqd/syn's recipe with seed 7 and
# 16 rows by a separate implementation in Python (hashlib)
ok 0 "syn: seed 7, 16 rows" "$nq" data syn --seed 7 --rows 16 "$y" data/s.csv
same "$y/data/s.csv" "$v/syn/s7.csv" "syn is the reference vector"
ok 0 "syn: marked synthetic" "$nq" data show "$y"
has "$w/out" '"synthetic":true' "syn records the source as synthetic"
ok 0 "syn: data check" "$nq" data check "$y"
has "$w/out" "data/s.csv \[synthetic\]: 16 rows, 6 columns as the schema says" "syn fits its schema"
ok 0 "syn: again, over the synthetic file" "$nq" data syn --seed 7 --rows 16 "$y" data/s.csv
same "$y/data/s.csv" "$v/syn/s7.csv" "the same seed, the same bytes"
ok 0 "syn: rows from the schema" "$nq" data syn --seed 7 "$y" data/s.csv
ok 0 "syn: hash" sh -c '"$1" hash <"$2" >"$3"' sh "$nq" "$y/data/s.csv" "$w/h5"
ok 1 "syn: 5 rows, so not s7" test "$("$nq" hash <"$v/syn/s7.csv")" = "$(cat "$w/h5")"
ok 0 "syn: 3,000 rows" "$nq" data syn --seed 9 --rows 3000 "$y" data/s.csv
ok 0 "syn: 3,000 rows fit the schema" "$nq" schema check "$y"
has "$w/out" "data/s.csv: 3000 rows, 6 columns as the schema says" "every value fits"
# real data is never replaced
cp "$v/cap/data/a.csv" "$y/data/real.csv"
printf '{"path":"data/real.csv","kind":"csv","columns":[{"name":"id","type":"int"}]}' >"$w/rs.json"
ok 0 "syn: a schema for a real file" "$nq" data put "$y" schemas "$w/rs.json"
ok 2 "syn: refuses an unrecorded file" "$nq" data syn --seed 1 "$y" data/real.csv
has "$w/err" "the file is there and not recorded as synthetic" "unrecorded refused"
ok 0 "syn: record the real file" "$nq" data add "$y" data/real.csv
ok 2 "syn: refuses a real source" "$nq" data syn --seed 1 "$y" data/real.csv
has "$w/err" "its source is not marked synthetic" "real source refused"
same "$y/data/real.csv" "$v/cap/data/a.csv" "the real file is untouched"
ok 2 "syn: refuses a path outside" "$nq" data syn --seed 1 "$y" ../x.csv

# ---- a seal's own temporary files: never sealed in, removed when a seal
# is stopped ----

z=$w/stale
mkdir -p "$z"
i=0
while [ $i -lt 30 ]; do
  printf '%s\n' "$i" >"$z/file-$i-with-a-name-long-enough.txt"
  i=$((i + 1))
done
printf 'half a manifest' >"$z/.noqtis.json.12345.0.tmp"
printf 'not one of them' >"$z/.noqtis.json.x.tmp"
ok 0 "seal beside a stale temporary file" "$nq" seal -k "$w/k" "$z"
ok 1 "the stale file is not listed" grep -q 'noqtis.json.12345' \
  "$z/noqtis.json"
has "$z/noqtis.json" '"path":".noqtis.json.x.tmp"' "another name is sealed"
ok 1 "check fails the stale file" "$nq" check -p "$w/k.pub" "$z"
has "$w/out" ".noqtis.json.12345.0.tmp: not in the manifest" \
  "it is named as unlisted"
rm "$z/.noqtis.json.12345.0.tmp"
ok 0 "check without it" "$nq" check -p "$w/k.pub" "$z"
rm "$z/noqtis.json" "$z/noqtis.sig"
# stopped by SIGXFSZ while it writes the manifest (over 512 bytes)
ok 153 "a seal stopped while writing" sh -c 'ulimit -S -f 1; exec "$@"' sh \
  "$nq" seal -k "$w/k" "$z"
n=$((n + 1))
if ls -a "$z" | grep -q '^\.noqtis\.[a-z]*\.[0-9]*\.[0-9]*\.tmp$'; then
  bad=$((bad + 1))
  echo "FAIL a stopped seal left a temporary file:" >&2
  ls -a "$z" >&2
fi

# a re-seal stopped while it writes (the seal is over 1 KiB, the manifest
# not) leaves the old capsule whole: both new files are written before
# either is placed
r=$w/reseal
mkdir -p "$r"
printf 'a\n' >"$r/a"
ok 0 "re-seal: the first seal" "$nq" seal -k "$w/k" "$r"
cp "$r/noqtis.json" "$w/rs.json"
cp "$r/noqtis.sig" "$w/rs.sig"
printf 'b\n' >"$r/b"
ok 153 "re-seal: stopped while writing" sh -c 'ulimit -S -f 2; exec "$@"' sh \
  "$nq" seal -k "$w/k" "$r"
same "$r/noqtis.json" "$w/rs.json" "re-seal: the old manifest stays"
same "$r/noqtis.sig" "$w/rs.sig" "re-seal: the old seal stays"
rm "$r/b"
ok 0 "re-seal: the old capsule still checks" "$nq" check -p "$w/k.pub" "$r"

# a record writer stopped by SIGXFSZ leaves no temporary file, and a
# leftover of the tool's (.noqtis.<16 hex>.tmp, at any depth) is never
# sealed in
q=$w/rectmp
mkdir -p "$q/sub"
hd=c0
row=0
i=1
while [ $i -lt 40 ]; do
  hd="$hd,c$i"
  row="$row,$i"
  i=$((i + 1))
done
printf '%s\n%s\n%s\n' "$hd" "$row" "$row" >"$q/d.csv"
ok 153 "drift pin stopped while it writes the record" \
  sh -c 'ulimit -S -f 1; exec "$@"' sh "$nq" drift pin "$q" d.csv
n=$((n + 1))
if ls -a "$q" | grep -q 'tmp$'; then
  bad=$((bad + 1))
  echo "FAIL a stopped record writer left a temporary file:" >&2
  ls -a "$q" >&2
fi
ok 0 "drift pin" "$nq" drift pin "$q" d.csv
printf 'half\n' >"$q/sub/.noqtis.0123456789abcdef.tmp"
printf 'kept\n' >"$q/sub/.noqtis.FEDCBA9876543210.tmp"
ok 0 "seal beside a leftover output" "$nq" seal -k "$w/k" "$q"
ok 1 "the leftover is not listed" grep -q '0123456789abcdef' "$q/noqtis.json"
has "$q/noqtis.json" '"path":"sub/.noqtis.FEDCBA9876543210.tmp"' \
  "a name of another shape is sealed"
ok 1 "check fails the leftover" "$nq" check -p "$w/k.pub" "$q"
has "$w/out" "sub/.noqtis.0123456789abcdef.tmp: not in the manifest" \
  "it is named as unlisted"
has "$w/err" "left from a run that was interrupted" "with its advice"

# ---- seal -r, check -r ----

t=$w/tree
mkdir -p "$t/a/data" "$t/b/inner" "$t/c"
cp "$v/cap/data/b.csv" "$t/a/data/"
ok 0 "-r: data add a" "$nq" data add "$t/a" data/b.csv
printf 'x\n' >"$t/b/inner/f.txt"
ok 0 "-r: data init b" "$nq" data init "$t/b/inner"
printf 'no capsule\n' >"$t/c/g.txt"
ok 0 "seal -r" "$nq" seal -k "$w/k" -r "$t"
has "$w/err" "2 capsules, 2 sealed, 0 failed" "seal -r counts"
has "$w/out" "sealed b/inner with" "seal -r names the capsule sealed"
ok 1 "c not sealed" test -f "$t/c/noqtis.sig"
ok 0 "check -r" "$nq" check -p "$w/k.pub" -r "$t"
has "$w/err" "2 capsules, 2 OK, 0 failed" "check -r counts"
printf 'y\n' >>"$t/b/inner/f.txt"
ok 1 "check -r, one changed" "$nq" check -p "$w/k.pub" -r "$t"
has "$w/err" "2 capsules, 1 OK, 1 failed" "check -r finds it"
# each capsule is named by its path under the folder given
has "$w/out" "b/inner: FAILED" "check -r names the failed capsule"
has "$w/out" "^a: OK" "and the one that passed"
ok 1 "check -r -j, one changed" "$nq" check -j -p "$w/k.pub" -r "$t"
has "$w/out" '"capsule":"b/inner","ok":false' "-j names the failed capsule"
has "$w/out" '"capsule":"a","ok":true' "-j names the one that passed"
ok 2 "check -r, nothing" "$nq" check -r "$t/c"
has "$w/err" "no capsule under" "check -r says none"

# -r never follows a link: not one inside the tree, which is named and
# refused (exit 2), not the top folder, not a folder that turns into a
# link after the walk
o=$w/outside
mkdir -p "$o/cap" "$t/l"
printf 'z\n' >"$o/cap/f.txt"
ok 0 "-r: data init outside" "$nq" data init "$o/cap"
ln -s "$o" "$t/l/out"
ln -s "$o/cap/f.txt" "$t/l/file"
ok 2 "seal -r with a link inside" "$nq" seal -k "$w/k" -r "$t"
has "$w/err" "l/out is a link to a folder: refused" "seal -r names the link"
has "$w/err" "3 capsules, 2 sealed, 1 failed" "the link is not descended"
ok 1 "nothing written outside" test -f "$o/cap/noqtis.json"
ok 2 "check -r with a link inside" "$nq" check -p "$w/k.pub" -r "$t"
has "$w/err" "l/out is a link to a folder: refused" "check -r names the link"
has "$w/err" "3 capsules, 2 OK, 1 failed" "check -r refuses the link"
n=$((n + 1))
if grep -q "l/file" "$w/err"; then
  bad=$((bad + 1))
  echo "FAIL check -r: a link to a file is not a folder to refuse" >&2
fi
rm "$t/l/out" "$t/l/file"
ln -s "$t" "$w/tlink"
ok 2 "seal -r on a link" "$nq" seal -k "$w/k" -r "$w/tlink"
has "$w/err" "without following links" "a top link is refused"
ok 1 "nothing written through the top link" test -f "$o/cap/noqtis.sig"
# option paths relative to where the tool is run still work
ok 0 "check -r, relative paths" sh -c 'cd "$1" && "$2" check -p k.pub -r tree' \
  sh "$w" "$nq"
if [ -n "$nqt" ]; then
  # the test hook swaps $t/a for a link to $o/cap after the walk
  export NQTESTSWAP="$t/a" NQTESTSWAPTO="$o/cap"
  ok 2 "seal -r, a folder swapped for a link" "$nqt" seal -k "$w/k" -r "$t"
  has "$w/err" "is no longer a folder" "the swapped folder is refused"
  has "$w/err" "2 capsules, 1 sealed, 1 failed" "and counted as failed"
  ok 1 "nothing sealed through the swap" test -f "$o/cap/noqtis.sig"
  ok 1 "nor its manifest" test -f "$o/cap/noqtis.json"
  rm "$t/a"
  mv "$t/a.was" "$t/a"
  ok 2 "check -r, a folder swapped for a link" "$nqt" check -p "$w/k.pub" \
    -r "$t"
  has "$w/err" "is no longer a folder" "check -r refuses it too"
  rm "$t/a"
  mv "$t/a.was" "$t/a"
  unset NQTESTSWAP NQTESTSWAPTO
  ok 0 "check -r after the swaps" "$nq" check -p "$w/k.pub" -r "$t"
fi

# ---- an interrupt puts every capsule back ----
# The test hook (NQTESTKILL=<point>:<n>) sends SIGTERM at a set point:
# "between" two capsules of seal -r, or "sealed", a seal just written.
if [ -n "$nqt" ]; then
  r=$w/intr
  mkdir -p "$r/t/a" "$r/t/b" "$r/v"
  echo a >"$r/t/a/f"
  echo b >"$r/t/b/f"
  echo t >"$r/t/f"
  echo victim >"$r/v/noqtis.json"
  echo victim >"$r/v/noqtis.sig"
  "$nq" seal -k "$w/k" "$r/t/a" >/dev/null 2>&1
  "$nq" seal -k "$w/k" "$r/t/b" >/dev/null 2>&1
  "$nq" seal -k "$w/k" "$r/t" >/dev/null 2>&1
  for x in a/f b/f f; do echo n >>"$r/t/$x"; done
  mkdir "$r/was"
  for x in . a b; do
    mkdir -p "$r/was/$x"
    cp "$r/t/$x/noqtis.json" "$r/t/$x/noqtis.sig" "$r/was/$x/"
  done
  # every capsule's seal is the one it had, and no temporary file is left
  tsame() {
    for x in . a b; do
      same "$r/was/$x/noqtis.json" "$r/t/$x/noqtis.json" "$1: $x/noqtis.json"
      same "$r/was/$x/noqtis.sig" "$r/t/$x/noqtis.sig" "$1: $x/noqtis.sig"
    done
    ok 1 "$1: no temporary file left" sh -c 'ls -a "$1" "$1/a" "$1/b" |
      grep -q "\.tmp$"' sh "$r/t"
  }
  for p in between:1 between:2 sealed:1 sealed:2 sealed:3; do
    ok 143 "seal -r stopped at $p" env NQTESTKILL=$p "$nqt" seal \
      -k "$w/k" -r "$r/t"
    tsame "seal -r stopped at $p"
  done
  ok 143 "seal stopped once written" env NQTESTKILL=sealed:1 "$nqt" seal \
    -k "$w/k" "$r/t/a"
  tsame "seal stopped once written"
  # a capsule moved away and replaced by a link before the interrupt: the
  # put-back goes to the capsule where it now is, never through the link
  ok 143 "seal -r stopped after a capsule was swapped for a link" \
    env NQTESTKILL=between:2 NQTESTKILLMV="$r/t/a" NQTESTSWAPTO="$r/v" \
    "$nqt" seal -k "$w/k" -r "$r/t"
  has "$r/v/noqtis.json" victim "nothing put back through the link"
  has "$r/v/noqtis.sig" victim "nor its seal"
  same "$r/was/a/noqtis.json" "$r/t/a.was/noqtis.json" \
    "the moved capsule is put back"
  same "$r/was/a/noqtis.sig" "$r/t/a.was/noqtis.sig" "with its seal"
  rm "$r/t/a"
  mv "$r/t/a.was" "$r/t/a"
  tsame "after the swap"
  # the put-back keeps the group of the files
  g=$(id -G 2>/dev/null | awk '{print $2}')
  if [ -n "$g" ] && chgrp "$g" "$r/t/a/noqtis.json" "$r/t/a/noqtis.sig" \
    2>/dev/null; then
    ok 143 "seal -r stopped, files of another group" \
      env NQTESTKILL=between:2 "$nqt" seal -k "$w/k" -r "$r/t"
    ok 0 "the group is kept" test "$(ls -ln "$r/t/a/noqtis.json" |
      awk '{print $4}')" = "$g"
    ok 0 "for both files" test "$(ls -ln "$r/t/a/noqtis.sig" |
      awk '{print $4}')" = "$g"
  fi
  # a pack build stopped in its seal puts the record and the seal back
  p=$r/p
  "$nq" pack init "$p" >/dev/null 2>&1
  echo "{}" >"$p/renv.lock"
  echo x >"$p/data/x"
  (cd "$p" && "$nq" data add . data/x >/dev/null 2>&1)
  "$nq" pack build -k "$w/k" "$p" >/dev/null 2>&1
  echo "{\"a\":1}" >"$p/renv.lock"
  for x in noqtis.data.json noqtis.json noqtis.sig; do cp "$p/$x" "$r/p.$x"; done
  ok 143 "pack build stopped in its seal" env NQTESTKILL=sealed:1 "$nqt" \
    pack build -k "$w/k" "$p"
  for x in noqtis.data.json noqtis.json noqtis.sig; do
    same "$r/p.$x" "$p/$x" "pack build stopped: $x put back"
  done
  # a put-back that cannot be written (a file size limit under the
  # earlier noqtis.json) leaves the new pair whole and says so
  if (ulimit -S -f 30) 2>/dev/null; then
    q=$r/q
    mkdir -p "$q/a"
    i=0
    while [ $i -lt 600 ]; do
      echo $i >"$q/a/file_with_a_longish_name_$i"
      i=$((i + 1))
    done
    "$nq" seal -k "$w/k" "$q/a" >/dev/null 2>&1
    rm "$q"/a/file_with_a_longish_name_*
    echo a >"$q/a/f"
    ok 143 "seal -r stopped, the put-back cut by ulimit -f" sh -c \
      'ulimit -S -f 30; NQTESTKILL=between:1 exec "$1" seal -k "$2" -r "$3"' \
      sh "$nqt" "$w/k" "$q"
    has "$w/err" "could not be put back" "the failed put-back is named"
    ok 0 "the capsule keeps a whole new seal" "$nq" check -p "$w/k.pub" \
      "$q/a"
  fi
  # ---- every signal that ends the process, a closed pipe, few descriptors ----
  # back to the seals the tree had
  tback() {
    for x in . a b; do
      cp "$r/was/$x/noqtis.json" "$r/was/$x/noqtis.sig" "$r/t/$x/"
    done
  }
  # SIGQUIT (Ctrl-\), SIGPIPE, SIGUSR1, SIGALRM, SIGXCPU and, with glibc,
  # a real-time signal (34) at the hook's points: the exit status of the
  # signal, every capsule put back (no core dump: ulimit -c 0). The
  # numbers come from the names, as they differ between systems: 10 is
  # SIGUSR1 on Linux and SIGBUS, a fault, on macOS and the BSDs; 34 is
  # SIGRTMIN with glibc only (musl keeps it for itself).
  sl=""
  for nm in QUIT PIPE USR1 ALRM XCPU; do
    i=1
    while [ $i -lt 64 ] && [ "$(kill -l $i 2>/dev/null)" != $nm ]; do
      i=$((i + 1))
    done
    sl="$sl $i"
  done
  case $(getconf GNU_LIBC_VERSION 2>/dev/null) in glibc*) sl="$sl 34" ;; esac
  for s in $sl; do
    for pt in between:1 between:2 sealed:1 sealed:3; do
      ok $((128 + s)) "seal -r stopped by signal $s at $pt" sh -c \
        'ulimit -c 0 2>/dev/null; NQTESTKILL=$1 NQTESTSIG=$2 exec "$3" seal \
          -k "$4" -r "$5"' sh "$pt" "$s" "$nqt" "$w/k" "$r/t"
      tsame "seal -r stopped by signal $s at $pt"
    done
  done
  # a real closed pipe on standard output, then on standard error: the
  # tree is whole, old or new, and never a mix (the old seals do not
  # cover the changed files: new is what check -r passes)
  twhole() {
    o=1
    for x in . a b; do
      if [ "$("$nq" hash <"$r/was/$x/noqtis.json")" != \
        "$("$nq" hash <"$r/t/$x/noqtis.json")" ]; then
        o=0
      fi
    done
    if [ $o = 0 ]; then
      ok 0 "$1: the tree is all new" "$nq" check -p "$w/k.pub" -r "$r/t"
    fi
    ok 1 "$1: no temporary file left" sh -c 'ls -a "$1" "$1/a" "$1/b" |
      grep -q "\.tmp$"' sh "$r/t"
    tback
  }
  i=0
  while [ $i -lt 3 ]; do
    i=$((i + 1))
    ok 0 "seal -r | true" sh -c '"$1" seal -k "$2" -r "$3" | true' sh \
      "$nq" "$w/k" "$r/t"
    twhole "seal -r, standard output closed ($i)"
    ok 0 "seal -r 2>&1 >/dev/null | true" sh -c \
      '"$1" seal -k "$2" -r "$3" 2>&1 >/dev/null | true' sh "$nq" "$w/k" \
      "$r/t"
    twhole "seal -r, standard error closed ($i)"
  done
  # seal --tsa refused (nothing listens on port 1) with standard error a
  # closed pipe: the old seal comes back however the report of the
  # failure ends
  ok 0 "seal --tsa refused, stderr closed" sh -c \
    '"$1" seal -k "$2" --tsa http://127.0.0.1:1/ "$3" 2>&1 >/dev/null |
      true' sh "$nq" "$w/k" "$r/t/a"
  same "$r/was/a/noqtis.json" "$r/t/a/noqtis.json" \
    "seal --tsa refused, stderr closed: noqtis.json put back"
  same "$r/was/a/noqtis.sig" "$r/t/a/noqtis.sig" \
    "seal --tsa refused, stderr closed: noqtis.sig put back"
  # a pack build refused at -o, with standard error a closed pipe: the
  # record is put back with the seal (env rewrites it, TZ differs)
  for x in noqtis.data.json noqtis.json noqtis.sig; do cp "$p/$x" "$r/p.$x"; done
  ok 0 "pack build -o refused, stderr closed" sh -c \
    'TZ=Asia/Tokyo "$1" pack build -k "$2" -o "$3/nodir/x.nqb" "$4" 2>&1 \
      >/dev/null | true' sh "$nq" "$w/k" "$r" "$p"
  for x in noqtis.data.json noqtis.json noqtis.sig; do
    same "$r/p.$x" "$p/$x" "pack build -o refused, stderr closed: $x"
  done
  # set-ID bits come back with the file
  if chmod 2644 "$r/t/a/noqtis.json" "$r/t/a/noqtis.sig" 2>/dev/null &&
    [ "$(ls -l "$r/t/a/noqtis.json" | cut -c1-10)" = "-rw-r-Sr--" ]; then
    ok 143 "seal stopped, set-group-ID seal files" env \
      NQTESTKILL=sealed:1 "$nqt" seal -k "$w/k" "$r/t/a"
    ok 0 "the set-group-ID bit is put back" test \
      "$(ls -l "$r/t/a/noqtis.json" | cut -c1-10)" = "-rw-r-Sr--"
    ok 0 "on both files" test \
      "$(ls -l "$r/t/a/noqtis.sig" | cut -c1-10)" = "-rw-r-Sr--"
    chmod 644 "$r/t/a/noqtis.json" "$r/t/a/noqtis.sig"
  fi
  # few descriptors: a tree with more capsules than the limit allows is
  # refused before anything is written, and a capsule that finds none
  # left stops the run with every capsule put back
  if sh -c 'ulimit -n 18' 2>/dev/null; then
    ok 2 "seal -r over the open-file limit" sh -c \
      'ulimit -n 18; exec "$1" seal -k "$2" -r "$3"' sh "$nq" "$w/k" "$r/t"
    has "$w/err" "nothing was sealed" "the limit is named"
    tsame "seal -r over the open-file limit"
  fi
  for k in 1 3 5 6; do
    ok 2 "seal -r out of descriptors at its $k-th read" env \
      NQTESTFAIL=snap:$k "$nqt" seal -k "$w/k" -r "$r/t"
    has "$w/err" "open-file limit" "the reason is said ($k)"
    has "$w/err" "every capsule is put back" "and the put-back ($k)"
    tsame "seal -r out of descriptors ($k)"
  done
  ok 2 "seal out of descriptors" env NQTESTFAIL=snap:1 "$nqt" seal \
    -k "$w/k" "$r/t/a"
  has "$w/err" "open-file limit" "a seal out of descriptors says so"
  ok 1 "and never says to remove the seal" grep -q "remove it" "$w/err"
  i=5
  while [ $i -le 10 ]; do
    if sh -c "ulimit -n $i" 2>/dev/null; then
      sh -c 'ulimit -n $1; exec "$2" seal -k "$3" "$4"' sh $i "$nq" \
        "$w/k" "$r/t/a" >"$w/out" 2>"$w/err"
      ok 1 "ulimit -n $i: no advice to remove a valid seal" grep -q \
        "remove it" "$w/err"
    fi
    i=$((i + 1))
  done
  # the runs with enough descriptors resealed it
  tback
  # a file left under the name of a temporary file is never removed by a
  # signal: the one the command made is (record of nqd; seal's manifest)
  if (ulimit -S -f 30) 2>/dev/null; then
    d=$r/dd
    mkdir -p "$d"
    "$nq" data init "$d" >/dev/null 2>&1
    i=0
    l=""
    while [ $i -lt 301 ]; do
      echo "a,b" >"$d/x$i.csv"
      [ $i -lt 300 ] && l="$l x$i.csv"
      i=$((i + 1))
    done
    # shellcheck disable=SC2086
    (cd "$d" && "$nq" data add . $l) >/dev/null 2>&1
    ok 153 "data add stopped by ulimit -f, a temporary name taken" sh -c \
      'echo planted >"$1/.noqtis.$(printf %08x $$)00000000.tmp"
       ulimit -S -f 4; exec "$2" data add "$1" x300.csv' sh "$d" "$nq"
    ok 0 "the file that had the name is kept" sh -c \
      'ls -a "$1" | grep -q "^\.noqtis\.[0-9a-f]*00000000\.tmp$"' sh "$d"
    ok 0 "and nothing else is left" test "$(ls -a "$d" |
      grep -c '^\.noqtis\..*\.tmp$')" = 1
    # a manifest over 4 blocks, so its temporary file meets ulimit -f
    q=$r/qq
    mkdir -p "$q"
    i=0
    while [ $i -lt 600 ]; do
      echo $i >"$q/file_with_a_longish_name_$i"
      i=$((i + 1))
    done
    "$nq" seal -k "$w/k" "$q" >/dev/null 2>&1
    echo n >>"$q/file_with_a_longish_name_0"
    ok 153 "seal stopped by ulimit -f, a temporary name taken" sh -c \
      'echo planted >"$1/.noqtis.json.$$.0.tmp"
       ulimit -S -f 4; exec "$2" seal -k "$3" "$1"' sh "$q" "$nq" "$w/k"
    ok 0 "the seal's: the file that had the name is kept" sh -c \
      'ls -a "$1" | grep -q "^\.noqtis\.json\.[0-9]*\.0\.tmp$"' sh "$q"
    ok 0 "the seal's: nothing else is left" test "$(ls -a "$q" |
      grep -c '\.tmp$')" = 1
  fi
fi

# ---- env, commit, reveal, cite ----

e=$w/env
mkdir -p "$e"
printf 'x\n' >"$e/f.txt"
printf '{"R":{"Version":"4.6.2"}}' >"$e/renv.lock"
ok 0 "env" "$nq" env --rng Mersenne-Twister --seed 42 "$e"
ok 0 "env: show" "$nq" data show "$e"
has "$w/out" '"arch":' "env arch"
has "$w/out" '"path":"renv.lock","sha256":"' "env lock found"
has "$w/out" '"rng":{"kind":"Mersenne-Twister","seed":"42"}' "env rng"
ok 2 "env --seed alone" "$nq" env --seed 1 "$e"
ok 2 "env --lock missing" "$nq" env --lock nope.lock "$e"
ok 0 "data check with a lock file" "$nq" data check "$e"
has "$w/out" "renv.lock: SHA-256 matches" "the lock file is checked"
printf '{}' >"$e/renv.lock"
ok 1 "data check, a lock file changed" "$nq" data check "$e"
has "$w/err" "noqtis env" "a changed lock file says what to do"
printf '{"R":{"Version":"4.6.2"}}' >"$e/renv.lock"
printf 'arm,id\nA,1\nB,2\n' >"$w/list.csv"
ok 0 "commit" "$nq" commit --kind randomisation --label trial "$e" \
  "$w/list.csv"
has "$w/err" "keep it secret" "commit says to keep the salt"
ok 0 "commit: salt written" test -f "$w/list.csv.salt"
ok 2 "commit again: salt exists" "$nq" commit "$e" "$w/list.csv"
# a time seal would refuse is refused here too, and named
ok 2 "commit: SOURCE_DATE_EPOCH 1e9" env SOURCE_DATE_EPOCH=1e9 "$nq" commit \
  "$e" "$w/list.csv"
has "$w/err" "SOURCE_DATE_EPOCH is not a number" "commit names it"
ok 2 "commit: bad kind" "$nq" commit -f --kind lottery "$e" "$w/list.csv"
# lengths that fit one part of the entry but not the whole: refused
# whole, never written past the end
ok 2 "env: --rng of 1013 bytes" "$nq" env --rng "$(aa 1013)" "$e"
has "$w/err" "too long" "env says the rng is too long"
ok 2 "env: a LANG over the environment's room" env LC_ALL= \
  LANG="$(aa 17000)" "$nq" env "$e"
has "$w/err" "locale (from LANG) is too long" "env names LANG, not memory"
ok 2 "commit: --label and --after over the entry" "$nq" commit -f \
  --kind randomisation --label "$(aa 1870)" --after 2026-01-01T00:00:00Z \
  "$e" "$w/list.csv"
has "$w/err" "too long" "commit says the label is too long"
ok 0 "reveal" "$nq" reveal "$e" "$w/list.csv" "$w/list.csv.salt"
has "$w/out" "matches commitment 1" "reveal matches"
printf 'arm,id\nB,1\nA,2\n' >"$w/list2.csv"
ok 1 "reveal another list" "$nq" reveal "$e" "$w/list2.csv" \
  "$w/list.csv.salt"
has "$w/err" "not the list or plan recorded" "reveal says why"
ok 2 "reveal without its salt" "$nq" reveal "$e" "$w/list.csv" \
  "$w/no-such.salt"
has "$w/err" "(the salt) cannot be read" "reveal names the salt"
ok 2 "cite without cite" "$nq" cite "$e"
has "$w/err" "data put" "cite says how to add one"
printf '{"title":"Example","authors":["A. Author"],"year":2026}' \
  >"$w/cite.json"
ok 0 "put cite" "$nq" data put "$e" cite "$w/cite.json"
ok 0 "cite cff" "$nq" cite "$e"
has "$w/out" "cff-version: 1.2.0" "cff"
ok 0 "cite bibtex" "$nq" cite --format bibtex "$e"
has "$w/out" "@misc{data," "bibtex"
ok 2 "cite bad format" "$nq" cite --format ris "$e"

# ---- bundles: export --as bundle, check <file>, pack unpack ----

b=$w/bnd
mkdir -p "$b/data" "$w/tmp"
printf 'AAAA\n' >"$b/a.txt"
cp "$v/cap/data/a.csv" "$b/data/"
ok 0 "bundle: seal without a record" "$nq" seal -k "$w/k" "$b"
ok 2 "bundle --no-files without a record" "$nq" export --as bundle \
  --no-files -o "$w/b0.nqb" "$b"
has "$w/err" "no data record" "--no-files says the record is needed"
ok 0 "bundle: add a record" "$nq" data add "$b" data/a.csv
ok 0 "bundle: seal" "$nq" seal -k "$w/k" "$b"
ok 0 "export --as bundle" "$nq" export --as bundle -o "$w/b.nqb" "$b"
ok 2 "export --as bundle over a file" "$nq" export --as bundle \
  -o "$w/b.nqb" "$b"
has "$w/err" "force" "over a file names --force"
cp "$w/b.nqb" "$w/b1.nqb"
ok 0 "export --as bundle -f" "$nq" export --as bundle -f -o "$w/b.nqb" "$b"
same "$w/b.nqb" "$w/b1.nqb" "a bundle is the same bytes each time"
ok 2 "export --as bundle to stdout" "$nq" export --as bundle "$b"
ok 2 "--no-files elsewhere" "$nq" export --as intoto --no-files "$b"
TMPDIR=$w/tmp
export TMPDIR
ok 0 "check a bundle" "$nq" check -p "$w/k.pub" "$w/b.nqb"
has "$w/out" "b.nqb: OK" "the bundle checks, named as given"
has "$w/out" "data/a.csv" "its files are checked"
ok 0 "check a bundle --json" "$nq" check --json -p "$w/k.pub" "$w/b.nqb"
has "$w/out" '"ok":true' "json"
ok 0 "export --no-files" "$nq" export --as bundle --no-files \
  -o "$w/lean.nqb" "$b"
ok 0 "check a bundle without its files" "$nq" check -p "$w/k.pub" \
  "$w/lean.nqb"
has "$w/out" "partial" "a partial check, which the report says"
has "$w/out" "noqtis.data.json" "the record is checked"
has "$w/out" "lean.nqb: PARTIAL OK" "the summary says partial, not OK alone"
ok 0 "check a bundle without its files --json" "$nq" check --json \
  -p "$w/k.pub" "$w/lean.nqb"
has "$w/out" '"ok":true,"partial":true' "json says partial"
ok 0 "check a full bundle --json" "$nq" check --json -p "$w/k.pub" \
  "$w/b.nqb"
has "$w/out" '"ok":true,"partial":false' "a full check is not partial"
# a bundle is partial only in the shape --no-files writes. The entries of
# b.nqb, in order: a.txt (bytes from 16 + 2 + 5 + 8), data/a.csv,
# noqtis.data.json, noqtis.json, noqtis.sig; of lean.nqb: the last three
ac=$(wc -c <"$b/data/a.csv")
# one bit: a.txt becomes c.txt, a file the manifest does not list
cp "$w/b.nqb" "$w/m1.nqb"
printf 'c' | dd of="$w/m1.nqb" bs=1 seek=18 conv=notrunc 2>/dev/null
ok 1 "check a bundle with a listed file renamed" "$nq" check \
  -p "$w/k.pub" "$w/m1.nqb"
has "$w/out" "a.txt: missing" "the listed file is missing"
has "$w/out" "c.txt: not in the manifest" "the renamed file is extra"
ok 1 "the same, --json" "$nq" check --json -p "$w/k.pub" "$w/m1.nqb"
has "$w/out" '"ok":false' "json fails"
# one bit: noqtis.data.json becomes nOqtis.data.json
cp "$w/b.nqb" "$w/m2.nqb"
printf 'O' | dd of="$w/m2.nqb" bs=1 \
  seek=$((16 + 2 + 5 + 8 + 5 + 2 + 10 + 8 + ac + 2 + 1)) \
  conv=notrunc 2>/dev/null
ok 1 "check a bundle with the record renamed in case" "$nq" check \
  -p "$w/k.pub" "$w/m2.nqb"
# (the rows differ where the file system ignores case)
has "$w/out" "FAIL" "a row fails"
# a listed file left out: the bundle without its a.txt entry
{ dd if="$w/b.nqb" bs=16 count=1 2>/dev/null
  tail -c +37 "$w/b.nqb"; } >"$w/m3.nqb"
ok 1 "check a bundle with a listed file removed" "$nq" check \
  -p "$w/k.pub" "$w/m3.nqb"
has "$w/out" "a.txt: missing" "the removed file fails"
# an unlisted file added (b.txt sorts after a.txt)
{ dd if="$w/b.nqb" bs=36 count=1 2>/dev/null
  printf '\000\005b.txt\000\000\000\000\000\000\000\001x'
  tail -c +37 "$w/b.nqb"; } >"$w/m4.nqb"
ok 1 "check a bundle with an unlisted file added" "$nq" check \
  -p "$w/k.pub" "$w/m4.nqb"
has "$w/out" "b.txt: not in the manifest" "the added file fails"
# a --no-files bundle with a file added: unlisted, or one of its own
for f in b a; do
  { dd if="$w/lean.nqb" bs=16 count=1 2>/dev/null
    if [ $f = a ]; then
      printf '\000\005a.txt\000\000\000\000\000\000\000\005AAAA\n'
    else
      printf '\000\005b.txt\000\000\000\000\000\000\000\001x'
    fi
    tail -c +17 "$w/lean.nqb"; } >"$w/m5.nqb"
  ok 1 "check a --no-files bundle with $f.txt added" "$nq" check \
    -p "$w/k.pub" "$w/m5.nqb"
  has "$w/out" "data/a.csv: missing" "it is checked in full"
done
has "$w/out" "FAIL  file" "a listed file it lacks fails"
dd if="$w/b.nqb" bs=100 count=1 2>/dev/null >"$w/cut.nqb"
ok 1 "check a cut bundle" "$nq" check "$w/cut.nqb"
has "$w/err" "ends" "a cut bundle says where it ends"
printf 'hello\n' >"$w/junk.nqb"
ok 2 "check a file that is not a bundle" "$nq" check "$w/junk.nqb"
has "$w/err" "not a folder" "junk is neither a folder nor a bundle"
# a.txt is the first entry: its bytes start at 16 + 2 + 5 + 8
cp "$w/b.nqb" "$w/t.nqb"
printf 'Z' | dd of="$w/t.nqb" bs=1 seek=31 conv=notrunc 2>/dev/null
ok 1 "check a bundle with a changed file" "$nq" check -p "$w/k.pub" \
  "$w/t.nqb"
has "$w/out" "FAIL  file" "the changed file fails"
# paths that would leave the folder: ../x, /x, C:x
for p in '\000\004../x' '\000\002/x' '\000\003C:x'; do
  { printf 'noqtis-bundle-1\n'; printf "$p"
    printf '\000\000\000\000\000\000\000\001x\000\000'; } >"$w/evil.nqb"
  ok 1 "check refuses $p" "$nq" check "$w/evil.nqb"
  has "$w/err" "not a path a capsule holds" "the path is named as refused"
done
ok 1 "nothing left the folder" test -e "$w/tmp/x"
ok 0 "check leaves nothing in TMPDIR" test -z "$(ls -A "$w/tmp")"
unset TMPDIR

# ---- pack: unpack, init, build, check ----

ok 0 "pack unpack" "$nq" pack unpack "$w/b.nqb" "$w/u"
ok 0 "check the unpacked folder" "$nq" check -p "$w/k.pub" "$w/u"
ok 2 "pack unpack into a folder that is there" "$nq" pack unpack \
  "$w/b.nqb" "$w/u"
has "$w/err" "must not exist" "unpack never writes into a folder"
ok 1 "pack unpack a cut bundle" "$nq" pack unpack "$w/cut.nqb" "$w/u2"
ok 1 "a cut bundle leaves no folder" test -e "$w/u2"
for p in '\000\004../x' '\000\002/x' '\000\003C:x'; do
  { printf 'noqtis-bundle-1\n'; printf "$p"
    printf '\000\000\000\000\000\000\000\001x\000\000'; } >"$w/evil.nqb"
  ok 1 "pack unpack refuses $p" "$nq" pack unpack "$w/evil.nqb" "$w/u3"
  has "$w/err" "not a path a capsule holds" "the path is named as refused"
  ok 1 "nothing of $p is written" test -e "$w/u3"
done
ok 1 "nothing left the folder" test -e "$w/x"
p=$w/proj
ok 0 "pack init -t r" "$nq" pack init -t r "$p"
ok 0 "pack init made R/" test -d "$p/R"
ok 0 "pack init made data/" test -d "$p/data"
has "$p/README.md" "renv.lock" "the README names the lock file"
ok 2 "pack init twice" "$nq" pack init "$p"
has "$w/err" "already has a data record" "init twice says so"
ok 2 "pack init, unknown template" "$nq" pack init -t cobol "$w/p2"
has "$w/err" "plain, r or python" "the templates are listed"
ok 0 "pack init python" "$nq" pack init --template python "$w/py"
ok 0 "pack init python made src/" test -d "$w/py/src"
cp "$v/cap/data/a.csv" "$p/data/"
printf '{"R":{"Version":"4.6.2"}}\n' >"$p/renv.lock"
ok 0 "pack: data add" "$nq" data add "$p" data/a.csv
ok 1 "pack check before build" "$nq" pack check "$p"
has "$w/out" "not ready to ship" "unsealed is not ready"
ok 2 "pack build --no-files without -o" "$nq" pack build -k "$w/k" \
  --no-files "$p"
ok 2 "pack build without a key" "$nq" pack build "$p"
ok 0 "pack build" "$nq" pack build -k "$w/k" -o "$w/p.nqb" "$p"
has "$w/out" "bundle written" "build writes the bundle"
ok 0 "pack check the bundle" "$nq" pack check -p "$w/k.pub" "$w/p.nqb"
has "$w/out" "renv.lock: SHA-256 matches" "the lock file is checked"
has "$w/out" "1 lock files recorded" "the lock file is counted"
has "$w/out" "ready to ship" "the bundle is ready"
ok 0 "pack check the folder" "$nq" pack check -p "$w/k.pub" "$p"
ok 0 "check the pack bundle" "$nq" check -p "$w/k.pub" "$w/p.nqb"
printf '{"R":{"Version":"4.6.3"}}\n' >"$p/renv.lock"
ok 0 "pack: seal again without env" "$nq" seal -k "$w/k" "$p"
ok 1 "pack check, lock changed after env" "$nq" pack check -p "$w/k.pub" \
  "$p"
has "$w/out" "renv.lock: SHA-256 is" "the changed lock file fails"
has "$w/err" "noqtis env" "and says to record it again"
ok 0 "pack build again" "$nq" pack build -k "$w/k" "$p"
# a refused build leaves the folder as it was
c0=$(cksum <"$p/noqtis.data.json")
ok 2 "pack build, keys swapped" env TZ=Asia/Tokyo "$nq" pack build \
  -k "$w/k.pub" -p "$w/k" "$p"
ok 2 "pack build, the bundle exists" env TZ=Asia/Tokyo "$nq" pack build \
  -k "$w/k" -o "$w/p.nqb" "$p"
has "$w/err" "exists (use --force" "pack build says the bundle exists"
ok 2 "pack build, a bad format" env TZ=Asia/Tokyo "$nq" pack build \
  -k "$w/k" --format 4 "$p"
n=$((n + 1))
if [ "$c0" != "$(cksum <"$p/noqtis.data.json")" ]; then
  bad=$((bad + 1))
  echo "FAIL a refused pack build changed the record" >&2
fi
ok 0 "check after refused builds" "$nq" check -p "$w/k.pub" "$p"
# a step that refuses later (a link among the files, a bundle that cannot
# be written) is undone: the record and the seal are put back
s0=$(cksum <"$p/noqtis.sig")
if ln -s "$w/k.pub" "$p/lnk" 2>/dev/null && [ -L "$p/lnk" ]; then
  ok 2 "pack build, a link among the files" env TZ=Asia/Tokyo "$nq" \
    pack build -k "$w/k" "$p"
  has "$w/err" "is left as it was" "pack build says the folder is as it was"
fi
rm -f "$p/lnk"
ok 2 "pack build, a bundle in a missing folder" env TZ=Asia/Tokyo "$nq" \
  pack build -k "$w/k" -o "$w/nodir/b.nqb" "$p"
has "$w/err" "is left as it was" "pack build undoes a bundle it cannot write"
n=$((n + 1))
if [ "$c0" != "$(cksum <"$p/noqtis.data.json")" ] ||
  [ "$s0" != "$(cksum <"$p/noqtis.sig")" ]; then
  bad=$((bad + 1))
  echo "FAIL an undone pack build changed the record or the seal" >&2
fi
ok 0 "check after undone builds" "$nq" check -p "$w/k.pub" "$p"
# the files put back keep their mode
chmod 600 "$p/noqtis.data.json"
ok 2 "pack build, a bundle in a missing folder, a private record" \
  env TZ=Asia/Tokyo "$nq" pack build -k "$w/k" -o "$w/nodir/b.nqb" "$p"
n=$((n + 1))
case $(ls -l "$p/noqtis.data.json") in
-rw-------*) ;;
*)
  bad=$((bad + 1))
  echo "FAIL an undone pack build changed the record's mode" >&2
  ;;
esac
chmod 644 "$p/noqtis.data.json"
# a seal file that is a link is refused before the seal is rewritten
j0=$(cksum <"$p/noqtis.json")
mv "$p/noqtis.sig" "$w/sig.keep"
if ln -s "$w/sig.keep" "$p/noqtis.sig" 2>/dev/null && [ -L "$p/noqtis.sig" ]; then
  ok 2 "seal, noqtis.sig a link" "$nq" seal -k "$w/k" "$p"
  has "$w/err" "not a plain file" "seal says its seal file is no plain file"
  n=$((n + 1))
  if [ "$j0" != "$(cksum <"$p/noqtis.json")" ]; then
    bad=$((bad + 1))
    echo "FAIL a refused seal rewrote noqtis.json" >&2
  fi
fi
rm -f "$p/noqtis.sig"
mv "$w/sig.keep" "$p/noqtis.sig"
ok 0 "check after the refused seal" "$nq" check -p "$w/k.pub" "$p"
# a TSA that does not answer leaves the seal the folder had
ok 2 "seal --tsa, no TSA answers" "$nq" seal -k "$w/k" \
  --tsa http://127.0.0.1:1/ "$p"
ok 0 "the earlier seal is kept" "$nq" check -p "$w/k.pub" "$p"
ok 0 "pack check after build" "$nq" pack check -p "$w/k.pub" "$p"
ok 0 "pack build python, no lock" "$nq" pack build -k "$w/k" "$w/py"
ok 1 "pack check without a lock file" "$nq" pack check "$w/py"
has "$w/out" "0 lock files recorded" "no lock file fails"
# after a build, the advice is to make the lock file, not to build alone
has "$w/err" "no lock file is recorded: make the project's own" \
  "the advice names what is missing"
has "$w/err" "pack build --lock" "and how to name one"
ok 2 "pack nothing" "$nq" pack nothing
ok 0 "help pack" "$nq" help pack
has "$w/out" "noqtis pack build" "help lists build"

# ---- chunk: pin, check, a piece ----

k=$w/cnk
mkdir -p "$k"
i=0
while [ $i -lt 200 ]; do
  echo "line $i of a file read in pieces" >>"$k/big.txt"
  i=$((i + 1))
done
ok 0 "chunk pin" "$nq" chunk pin --size 1024 "$k" big.txt
ok 0 "chunk: show" "$nq" data show "$k"
has "$w/out" '"chunk":1024' "the chunk size is recorded"
ok 0 "chunk check" "$nq" chunk check "$k" big.txt
has "$w/out" "chunks 0 to" "every chunk matches"
dd if="$k/big.txt" of="$w/piece" bs=1024 skip=2 count=2 2>/dev/null
ok 0 "chunk check a piece" "$nq" chunk check --at 2048 "$k" big.txt \
  "$w/piece"
has "$w/out" "chunks 2 to 3" "the piece's chunks match"
ok 1 "chunk check a piece at the wrong place" "$nq" chunk check --at 1024 \
  "$k" big.txt "$w/piece"
has "$w/err" "chunk pin" "a differing chunk says what to do"
ok 1 "chunk check, not a chunk's start" "$nq" chunk check --at 5 "$k" \
  big.txt "$w/piece"
ok 2 "chunk check --at without a piece" "$nq" chunk check --at 0 "$k" \
  big.txt
ok 2 "chunk check --at not a number" "$nq" chunk check --at x "$k" \
  big.txt "$w/piece"
ok 2 "chunk pin --size too small" "$nq" chunk pin --size 10 "$k" big.txt
ok 2 "chunk pin a missing file" "$nq" chunk pin "$k" none.txt
ok 2 "chunk check, no chunks recorded" "$nq" chunk check "$k" none.txt
has "$w/err" "chunk pin" "no chunks says how to pin them"
ok 0 "data check with chunks" "$nq" data check "$k"
ok 0 "chunk: seal" "$nq" seal -k "$w/k" "$k"
mv "$k/big.txt" "$w/big.txt"
ok 0 "the record checks without the file" "$nq" check -p "$w/k.pub" \
  --only noqtis.data.json "$k"
ok 0 "and a piece against it" "$nq" chunk check --at 2048 "$k" big.txt \
  "$w/piece"
printf 'x' >>"$w/big.txt"
mv "$w/big.txt" "$k/big.txt"
ok 1 "chunk check, a changed file" "$nq" chunk check --json "$k" big.txt
has "$w/out" '"check":"chunk","ok":false' "json rows"
ok 1 "data check, a changed file" "$nq" data check "$k"
ok 2 "chunk nothing" "$nq" chunk nothing

# ---- a file of the capsule is never read through a link ----

# drift check, chunk check and env open a file of the folder from the
# folder, as data add and schema check do: a link to a file or a folder
# outside is refused, never followed; a file the user names is read by
# its path
q=$w/mb
mkdir -p "$q/sub" "$w/mbout"
printf 'x,y\n1,2\n3,4\n' >"$w/mbout/t.csv"
cp "$w/mbout/t.csv" "$q/t.csv"
cp "$w/mbout/t.csv" "$q/sub/t.csv"
ok 0 "links: data init" "$nq" data init "$q"
ok 0 "links: drift pin" "$nq" drift pin "$q" t.csv sub/t.csv
ok 0 "links: chunk pin" "$nq" chunk pin "$q" t.csv sub/t.csv
ok 0 "links: drift check" "$nq" drift check "$q"
ok 0 "links: chunk check" "$nq" chunk check "$q" sub/t.csv
rm "$q/t.csv"
rm -r "$q/sub"
ln -s "$w/mbout/t.csv" "$q/t.csv"
ln -s "$w/mbout" "$q/sub"
for lf in t.csv sub/t.csv; do
  ok 1 "drift check $lf through a link" "$nq" drift check "$q" "$lf"
  has "$w/out" "a link or not a plain file, refused" "drift: $lf refused"
  ok 1 "chunk check $lf through a link" "$nq" chunk check "$q" "$lf"
  has "$w/out" "a link or not a plain file, refused" "chunk: $lf refused"
done
ok 0 "drift check of a file named, a link" "$nq" drift check "$q" \
  "t.csv=$q/t.csv"
ok 0 "chunk check of a piece named, a link" "$nq" chunk check "$q" t.csv \
  "$q/t.csv"
printf 'lock\n' >"$w/mbout/renv.lock"
ln -s "$w/mbout/renv.lock" "$q/renv.lock"
ok 2 "env --lock through a link" "$nq" env --lock renv.lock "$q"
has "$w/err" "a link or not a plain file, refused" "env: the lock refused"
ok 2 "env, a known lock file a link" "$nq" env "$q"
has "$w/err" "renv.lock: a link or not a plain file" "env: found and refused"
ok 2 "env --lock in a linked folder" "$nq" env --lock sub/renv.lock "$q"
ok 0 "links: show" "$nq" data show "$q"
n=$((n + 1))
if grep -q '"locks"' "$w/out"; then
  bad=$((bad + 1))
  echo "FAIL a lock file recorded through a link" >&2
fi

# ---- chain ----

ok 0 "chain: second key" "$nq" keygen -a ML-DSA-44 -o "$w/k2"
for i in 1 2 3 4 5; do
  mkdir -p "$w/l$i"
  echo "$i" >"$w/l$i/f"
done
ok 0 "chain: start" "$nq" seal --format 3 -k "$w/k" "$w/l1"
ok 0 "chain: link 2" "$nq" seal -k "$w/k" --input prev="$w/l1" "$w/l2"
ok 0 "chain: link 3" "$nq" seal -k "$w/k" --input prev="$w/l2" "$w/l3"
ok 0 "chain" "$nq" chain -p "$w/k.pub" "$w/l1" "$w/l2" "$w/l3"
has "$w/out" "OK (5 checks passed)" "every link, the key and the head"
has "$w/out" "head" "the head is given"
ok 0 "chain --json" "$nq" chain --json "$w/l1" "$w/l2" "$w/l3"
has "$w/out" '"check":"head","ok":true' "json head"
ok 0 "chain from the middle" "$nq" chain "$w/l2" "$w/l3"
has "$w/out" "not part of what is checked" "the first link's inputs"
ok 1 "chain with a gap" "$nq" chain "$w/l1" "$w/l3"
has "$w/out" "a fork, or links out of order" "the gap is found"
ok 1 "chain out of order" "$nq" chain "$w/l2" "$w/l1"
ok 1 "chain, another key" "$nq" chain -p "$w/k2.pub" "$w/l1" "$w/l2"
ok 0 "chain: link by another key" "$nq" seal -k "$w/k2" \
  --input prev="$w/l3" "$w/l4"
ok 1 "chain with a link by another key" "$nq" chain "$w/l1" "$w/l2" \
  "$w/l3" "$w/l4"
has "$w/out" "sealed by another key" "the key row fails"
ok 0 "chain: two inputs" "$nq" seal -k "$w/k" --input a="$w/l3" \
  --input b="$w/l2" "$w/l5"
ok 1 "chain with a link of two inputs" "$nq" chain "$w/l1" "$w/l2" \
  "$w/l3" "$w/l5"
has "$w/out" "2 inputs" "two inputs are refused"
echo changed >"$w/l2/f"
ok 1 "chain with a changed link" "$nq" chain "$w/l1" "$w/l2" "$w/l3"
has "$w/out" "does not check" "the changed link fails"
ok 2 "chain, not a folder" "$nq" chain "$w/none"
ok 2 "chain, nothing" "$nq" chain
ok 0 "help chain" "$nq" help chain

# ---- src: sources fetched from a local server (tests/cli/tsad, www) ----

if [ -n "$tsad" ]; then
  s=$w/src
  ww=$w/www
  mkdir -p "$s" "$ww/m" "$ww/arc" "$ww/fs/FeatureServer/0" \
    "$ww/api/3/action" "$ww/api/views/abcd-1234"
  printf 'id,v\n1,2\n3,4\n' >"$ww/a.csv"
  cp "$ww/a.csv" "$ww/m/a.csv"
  cp "$ww/a.csv" "$ww/arc/a.csv"
  printf 'id,v\n1,2\n3,5\n' >"$ww/bad.csv"
  printf 'id,v\n1,2\n3,4\n5,6\n' >"$ww/big.csv"
  i=0
  while [ $i -lt 400 ]; do
    printf 'row,%s\n' "$i" >>"$ww/long.csv"
    i=$((i + 1))
  done
  cp "$ww/long.csv" "$ww/long.csv.cut"
  cp "$ww/long.csv" "$ww/long.csv.trunc"
  printf 'x' >"$ww/x.loop"
  printf 'x' >"$ww/x.away"
  printf 'c,1\n' >"$ww/c.csv"
  printf 'echo @PORT@ >"%s/port"; while [ ! -f "%s/stop" ]; do sleep 1; done' \
    "$w" "$w" >"$w/q.cmd"
  "$tsad" "$w/q.cmd" www "$ww" >"$w/tsad.log" 2>&1 &
  srv=$!
  i=0
  while [ ! -s "$w/port" ] && [ $i -lt 30 ]; do
    sleep 1
    i=$((i + 1))
  done
  P=$(cat "$w/port")
  U=http://127.0.0.1:$P

  ok 0 "src add --url fetches the file" "$nq" src add --url "$U/a.csv" \
    "$s" data/a.csv
  same "$s/data/a.csv" "$ww/a.csv" "src add wrote the bytes served"
  has "$w/err" "fetched 13 bytes from $U/a.csv" "src add says from where"
  ok 0 "src add: show" "$nq" data show "$s"
  has "$w/out" "\"etag\":\"\\\\\"e13\\\\\"\"" "the ETag is recorded"
  has "$w/out" '"modified":"Tue, 02 Jan 2024 03:04:05 GMT"' \
    "Last-Modified is recorded"
  has "$w/out" '"retrieved":"2026-01-01T00:00:00Z"' "the time is recorded"
  ok 0 "data check after src add" "$nq" data check "$s"
  ok 0 "src fetch, present" "$nq" src fetch "$s"
  has "$w/out" "present     data/a.csv" "a file there is not fetched"
  rm "$s/data/a.csv"
  ok 0 "src fetch, missing" "$nq" src fetch "$s"
  has "$w/out" "fetched     data/a.csv from url $U/a.csv" "fetched from url"
  same "$s/data/a.csv" "$ww/a.csv" "src fetch wrote the bytes"

  # the order: url, mirrors (one with other bytes), the archived copy
  ok 0 "data add: url gone, two mirrors, an archive" "$nq" data add \
    --url "$U/gone.csv" --mirror "$U/bad.csv" --mirror "$U/m/a.csv" \
    --archived "$U/arc/a.csv" "$s" data/a.csv
  ok 0 "src list" "$nq" src list "$s"
  has "$w/out" "1. url      $U/gone.csv" "list: the url first"
  has "$w/out" "3. mirror   $U/m/a.csv" "list: the mirrors next"
  has "$w/out" "4. archived $U/arc/a.csv" "list: the archive last"
  ok 0 "src list --json" "$nq" src list --json "$s"
  has "$w/out" '"sources":\[{"archived":' "list --json gives the elements"
  rm "$s/data/a.csv"
  ok 0 "src fetch falls back to a mirror" "$nq" src fetch "$s"
  has "$w/out" "fetched     data/a.csv from mirror $U/m/a.csv" \
    "the mirror with the recorded bytes"
  has "$w/err" "HTTP 404" "the url's failure is said"
  has "$w/err" "bad.csv: not the recorded bytes" "other bytes are refused"
  ok 0 "data del, mirrors" "$nq" data del "$s" sources data/a.csv
  ok 0 "data add again: url gone, the archive only" "$nq" data add \
    --url "$U/gone.csv" --archived "$U/arc/a.csv" "$s" data/a.csv
  rm "$s/data/a.csv"
  ok 0 "src fetch --json from the archive" "$nq" src fetch --json "$s"
  has "$w/out" '"status":"fetched","from":"archived"' "the archived copy"
  has "$w/out" '"ok":true' "fetch --json ok"
  # nothing gives the recorded bytes: nothing is written
  cp "$ww/bad.csv" "$ww/arc/a.csv"
  rm "$s/data/a.csv"
  ok 1 "src fetch, every copy differs" "$nq" src fetch "$s"
  has "$w/out" "unreachable data/a.csv: archived: the bytes differ" \
    "the last reason is given"
  ok 1 "and nothing was written" test -f "$s/data/a.csv"
  cp "$ww/a.csv" "$ww/arc/a.csv"
  # a file there that differs is kept, unless --force
  printf 'other\n' >"$s/data/a.csv"
  ok 1 "src fetch, a different file there" "$nq" src fetch "$s"
  has "$w/out" "differs" "a different file is reported"
  ok 0 "src fetch --force" "$nq" src fetch --force "$s"
  same "$s/data/a.csv" "$ww/a.csv" "--force restored the recorded bytes"

  # larger than recorded, cut short, redirects
  ok 0 "data del a.csv" "$nq" data del "$s" sources data/a.csv
  ok 0 "data add: a url with more bytes" "$nq" data add --url "$U/big.csv" \
    "$s" data/a.csv
  rm "$s/data/a.csv"
  ok 1 "src fetch, larger than recorded" "$nq" src fetch "$s" data/a.csv
  has "$w/err" "over 13 bytes" "a larger file is refused early"
  cp "$ww/a.csv" "$s/data/a.csv"
  ok 0 "src add, resumed" "$nq" src add --url "$U/long.csv.cut" "$s" l.csv
  has "$w/err" "(resumed)" "a cut transfer is resumed"
  same "$s/l.csv" "$ww/long.csv" "the resumed file is whole"
  ok 2 "src add, cut short" "$nq" src add --url "$U/long.csv.trunc" "$s" t.csv
  has "$w/err" "stopped after" "a cut reply that cannot resume is refused"
  ok 1 "and not written" test -f "$s/t.csv"
  ok 2 "src add, a redirect loop" "$nq" src add --url "$U/x.loop" "$s" x
  has "$w/err" "more than 5 redirects" "a loop stops"
  ok 2 "src add, a redirect away" "$nq" src add --url "$U/x.away" "$s" x
  has "$w/err" "another server refused" "a redirect to another server"
  ok 2 "src add --max" "$nq" src add --max 10 --url "$U/a.csv" "$s" y.csv
  has "$w/err" "over 10 bytes" "--max limits the file"
  ok 2 "src add, no address" "$nq" src add "$s" y.csv
  ok 2 "src add, a bad path" "$nq" src add --url "$U/a.csv" "$s" ../y.csv
  ok 2 "src add, a noqtis file" "$nq" src add --url "$U/a.csv" "$s" \
    noqtis.json
  ok 2 "src add, an ftp url" "$nq" src add --url ftp://x/a "$s" y.csv
  ok 2 "src add --timeout 0" "$nq" src add --timeout 0 --url "$U/a.csv" \
    "$s" y.csv
  ok 2 "src add, a dead port" "$nq" src add --url "http://127.0.0.1:1/a" \
    "$s" y.csv

  # refresh: unchanged, changed (and written), unreachable
  ok 0 "src add c" "$nq" src add --url "$U/c.csv" "$s" c.csv
  ok 0 "src refresh, unchanged" "$nq" src refresh "$s" c.csv
  has "$w/out" "unchanged   c.csv from url" "unchanged"
  printf 'c,2\nc,3\n' >"$ww/c.csv"
  ok 1 "src refresh, changed" "$nq" src refresh "$s" c.csv
  has "$w/out" "changed     c.csv" "changed"
  has "$w/out" "was 4 bytes, SHA-256" "the old digest and size"
  has "$w/out" "now 8 bytes, SHA-256" "the new digest and size"
  has "$w/err" "--write records" "refresh says how to record it"
  ok 0 "refresh wrote nothing" "$nq" data check "$s"
  ok 1 "src refresh --json" "$nq" src refresh --json "$s" c.csv
  has "$w/out" '"status":"changed"' "json: changed"
  has "$w/out" '"old":{"sha256":"' "json: old"
  has "$w/out" '"new":{"sha256":"' "json: new"
  has "$w/out" '"written":false' "json: nothing written"
  ok 1 "src refresh --write" "$nq" src refresh --write "$s" c.csv
  has "$w/err" "wrote the new bytes" "refresh --write says so"
  same "$s/c.csv" "$ww/c.csv" "the new bytes are in the capsule"
  ok 0 "the record holds them" "$nq" data check "$s"
  ok 0 "src refresh again, unchanged" "$nq" src refresh "$s" c.csv
  ok 0 "data add: c gone" "$nq" data add --url "$U/gone.csv" "$s" c.csv
  ok 3 "src refresh, unreachable" "$nq" src refresh "$s" c.csv
  has "$w/out" "unreachable c.csv" "unreachable"
  ok 2 "src refresh, not a source" "$nq" src refresh "$s" nope.csv
  # synthetic
  printf 'id\n1\n' >"$s/syn.csv"
  ok 0 "src add --synthetic" "$nq" src add --synthetic "$s" syn.csv
  ok 0 "src refresh, synthetic" "$nq" src refresh "$s" syn.csv
  has "$w/out" "synthetic   syn.csv \[synthetic\]" "synthetic is said"
  ok 0 "src list, synthetic" "$nq" src list "$s"
  has "$w/out" "syn.csv  5 bytes  sha256 [0-9a-f]*  \[synthetic\]" \
    "list says synthetic"
  ok 2 "src add --synthetic --url" "$nq" src add --synthetic --url "$U/a" \
    "$s" syn.csv

  # portals: CKAN, Socrata, ArcGIS. A reply naming an address on this
  # machine is refused, so CKAN (whose reply names the file) is refused
  # here; the replies of each portal are read in tdsrc
  sed "s|https://files.example.org/lib/2023.csv|$U/a.csv|" \
    "$v/src/ckan-pkg.json" >"$ww/api/3/action/package_show?id=lib"
  ok 2 "src add --portal ckan, a loopback file" "$nq" src add --portal ckan \
    --base "$U/" --id lib "$s" p/ckan.csv
  has "$w/err" "local network" "a reply cannot point at this machine"
  ok 1 "and nothing was fetched" test -f "$s/p/ckan.csv"
  cp "$v/src/soc.json" "$ww/api/views/abcd-1234.json"
  cp "$ww/a.csv" "$ww/api/views/abcd-1234/rows.csv?accessType=DOWNLOAD"
  ok 0 "src add --portal socrata" "$nq" src add --portal socrata \
    --base "$U" --id abcd-1234 "$s" p/soc.csv
  same "$s/p/soc.csv" "$ww/a.csv" "the Socrata export is fetched"
  ok 0 "src resolve, the same" "$nq" src resolve "$s" p/soc.csv
  has "$w/out" "same        p/soc.csv from portal $U/api/views/abcd-1234/rows.csv" \
    "resolve: same"
  ok 0 "data add: another url" "$nq" data add --url "$U/old.csv" "$s" p/soc.csv
  ok 0 "src resolve, moved" "$nq" src resolve --json "$s" p/soc.csv
  has "$w/out" '"status":"moved"' "resolve: moved"
  ok 0 "src resolve -w" "$nq" src resolve -w "$s" p/soc.csv
  has "$w/err" "url recorded: $U/api/views/abcd-1234/rows.csv" \
    "resolve -w says what it records"
  rm "$s/p/soc.csv"
  ok 0 "src fetch through the url resolved" "$nq" src fetch "$s" p/soc.csv
  same "$s/p/soc.csv" "$ww/a.csv" "the resolved url gives the file"
  cp "$v/src/arc-layer.json" "$ww/fs/FeatureServer/0?f=json"
  cp "$ww/a.csv" "$ww/fs/FeatureServer/0/query?where=1=1&outFields=*&f=geojson"
  ok 0 "src add --portal arcgis" "$nq" src add --portal arcgis \
    --base "$U/fs/FeatureServer" --layer 0 "$s" p/arc.json
  same "$s/p/arc.json" "$ww/a.csv" "the ArcGIS layer is fetched"
  ok 0 "show the resolver" "$nq" data show "$s"
  has "$w/out" '"resolver":{"base":"http://127.0.0.1:[0-9]*/fs/FeatureServer","kind":"arcgis","layer":0}' \
    "the resolver is recorded"
  # the portal is tried when the url fails
  ok 0 "data add: the url gone" "$nq" data add --url "$U/gone.csv" "$s" \
    p/soc.csv
  rm "$s/p/soc.csv"
  ok 0 "src fetch through the portal" "$nq" src fetch "$s" p/soc.csv
  has "$w/out" "from portal" "the portal after the url"
  ok 2 "src add --portal, a bad id" "$nq" src add --portal socrata \
    --base "$U" --id x "$s" p/x.csv
  has "$w/err" "four-by-four" "a bad Socrata id is refused before asking"
  ok 2 "src add --portal, unknown" "$nq" src add --portal dkan --base "$U" \
    --id x "$s" p/x.csv
  ok 2 "src add --id without --portal" "$nq" src add --id x "$s" p/x.csv
  ok 2 "src add --portal ckan, no such dataset" "$nq" src add \
    --portal ckan --base "$U" --id none "$s" p/x.csv
  has "$w/err" "HTTP 404" "a missing dataset is said"

  # the Wayback Machine (the test hook serves it locally)
  if [ -n "$nqt" ]; then
    export NQTESTWB=$U
    a="$ww/wayback/available?url=$U/gone/w.csv"
    mkdir -p "$(dirname "$a")" "$ww/web/20240102030405id_/$U/gone"
    printf '{"url":"x","archived_snapshots":{"closest":{"status":"200",' >"$a"
    printf '"available":true,"url":"http://web.archive.org/web/' >>"$a"
    printf '20240102030405/x","timestamp":"20240102030405"}}}' >>"$a"
    cp "$ww/a.csv" "$ww/web/20240102030405id_/$U/gone/w.csv"
    cp "$ww/a.csv" "$s/w.csv"
    ok 0 "src add --wayback" "$nqt" src add --url "$U/gone/w.csv" \
      --wayback "$s" w.csv
    has "$w/err" "archived copy of 2024-01-02T03:04:05Z" "the copy's time"
    ok 0 "show the archived copy" "$nq" data show "$s"
    has "$w/out" "\"archived\":{\"time\":\"2024-01-02T03:04:05Z\",\"url\":\"https://web.archive.org/web/20240102030405id_/$U/gone/w.csv\"}" \
      "the raw copy is pinned"
    rm "$s/w.csv"
    ok 0 "src fetch from the Wayback Machine" "$nqt" src fetch "$s" w.csv
    has "$w/out" "from archived" "the Wayback copy is used"
    same "$s/w.csv" "$ww/a.csv" "with the recorded bytes"
    ok 0 "src resolve --wayback" "$nqt" src resolve --wayback "$s" w.csv
    has "$w/out" "archived    w.csv" "resolve --wayback"
    rm "$a"
    ok 1 "src resolve --wayback, no copy" "$nqt" src resolve --wayback \
      "$s" w.csv
    unset NQTESTWB
  fi
  # a link in a capsule from elsewhere never takes fetched bytes out of
  # it: a link on the way to a source, or in its place, is refused before
  # anything is fetched or written, with --force too
  s3=$w/srclnk
  mkdir -p "$s3" "$w/srcout"
  printf 'kept\n' >"$w/srcout/old.csv"
  ln -s "$w/srcout" "$s3/sub"
  hs=$("$nq" hash <"$ww/a.csv" | cut -c1-64)
  sz=$(wc -c <"$ww/a.csv" | tr -d ' ')
  printf '{"format":"noqtis-data-1","sources":[{"path":"sub/new.csv","sha256":"%s","size":%s,"url":"%s/a.csv"},{"path":"sub/old.csv","sha256":"%s","size":%s,"url":"%s/a.csv"}]}' \
    "$hs" "$sz" "$U" "$hs" "$sz" "$U" >"$s3/noqtis.data.json"
  ok 1 "src fetch through a linked folder" "$nq" src fetch "$s3"
  has "$w/out" "refused" "the link is refused"
  ok 1 "src fetch wrote nothing outside" test -e "$w/srcout/new.csv"
  ok 1 "src fetch --force through a linked folder" "$nq" src fetch \
    --force "$s3"
  has "$w/srcout/old.csv" "kept" "the file outside is not replaced"
  ok 2 "src add through a linked folder" "$nq" src add --url "$U/a.csv" \
    "$s3" sub/added.csv
  ok 1 "src add wrote nothing outside" test -e "$w/srcout/added.csv"
  ok 2 "src refresh --write through a linked folder" "$nq" src refresh \
    --write "$s3"
  ok 1 "src refresh wrote nothing outside" test -e "$w/srcout/new.csv"
  rm "$s3/sub"
  mkdir "$s3/sub"
  ln -s "$w/srcout/old.csv" "$s3/sub/old.csv"
  ok 1 "src fetch --force over a link" "$nq" src fetch --force "$s3" \
    sub/old.csv
  has "$w/srcout/old.csv" "kept" "the link's target is not replaced"
  ok 0 "the link is left as it was" test -h "$s3/sub/old.csv"
  ok 0 "src fetch writes a new file beside it" "$nq" src fetch "$s3" \
    sub/new.csv
  same "$s3/sub/new.csv" "$ww/a.csv" "with the recorded bytes"
  # a link to a file that holds the recorded bytes is not the file: it is
  # refused, not reported present
  s4=$w/srcsame
  mkdir -p "$s4"
  cp "$ww/a.csv" "$w/srcout/same.csv"
  ln -s "$w/srcout/same.csv" "$s4/same.csv"
  printf '{"format":"noqtis-data-1","sources":[{"path":"same.csv","sha256":"%s","size":%s,"url":"%s/a.csv"}]}' \
    "$hs" "$sz" "$U" >"$s4/noqtis.data.json"
  ok 1 "src fetch, the recorded bytes behind a link" "$nq" src fetch "$s4"
  has "$w/out" "refused" "a link is not taken for the file"
  ok 0 "data check at the end" "$nq" data check "$s"
  ok 0 "help src" "$nq" help src
  has "$w/out" "noqtis src refresh" "help lists refresh"
  ok 2 "src nothing" "$nq" src nothing "$s"
  touch "$w/stop"
  wait "$srv"
fi

# ---- new files: not writable by everyone, never through a planted link ----

case $(uname -s 2>/dev/null) in
MINGW* | MSYS* | CYGWIN*) ;;
*)
  m=$w/mode
  mkdir -p "$m/data"
  cp "$v/cap/data/a.csv" "$m/data/"
  ok 0 "data add under umask 000" sh -c 'umask 000 && exec "$@"' sh \
    "$nq" data add "$m" data/a.csv
  ok 0 "a bundle under umask 000" sh -c 'umask 000 && exec "$@"' sh \
    "$nq" export --as bundle -o "$w/m.nqb" "$b"
  for f in "$m/noqtis.data.json" "$w/m.nqb"; do
    n=$((n + 1))
    if [ "$(ls -l "$f" | cut -c9)" = w ]; then
      bad=$((bad + 1))
      echo "FAIL $f is writable by everyone: $(ls -l "$f")" >&2
    fi
  done
  printf 'keep\n' >"$w/victim"
  cp "$w/victim" "$w/victim0"
  ln -s "$w/victim" "$m/noqtis.data.json.tmp"
  printf '{"name":"x","status":"pass"}\n' >"$w/x.json"
  ok 0 "data put beside a planted link" "$nq" data put "$m" checks "$w/x.json"
  same "$w/victim" "$w/victim0" "the link's target is not written"
  has "$m/noqtis.data.json" '"name":"x"' "the record is"
  ;;
esac

# ---- record paths never follow a link, at any component ----

lnok=0
ln -s "$w" "$w/lntry" 2>/dev/null && lnok=1
rm -f "$w/lntry"
if [ "$lnok" = 1 ]; then
  l=$w/lnk
  o=$w/outside
  mkdir -p "$l/data" "$o/data"
  cp "$v/cap/data/a.csv" "$l/data/"
  cp "$v/cap/data/a.csv" "$o/data/"
  ok 0 "links: the record" "$nq" data add "$l" data/a.csv
  ok 0 "links: schema" "$nq" schema infer --put "$l" data/a.csv
  ok 0 "links: drift pin" "$nq" drift pin "$l" data/a.csv
  ok 0 "links: without a link, data check" "$nq" data check "$l"
  mv "$l/data/a.csv" "$l/a.csv"
  ln -s "$o/data/a.csv" "$l/data/a.csv"
  ok 1 "links: a link to a file outside" "$nq" data check "$l"
  has "$w/out" "data/a.csv: a link or not a plain file, refused" \
    "the link outside is refused, by its path"
  ok 2 "links: drift pin through a link" "$nq" drift pin "$l" data/a.csv
  has "$w/err" "refused" "pin says the link is refused"
  ok 2 "links: schema infer through a link" "$nq" schema infer "$l" \
    data/a.csv
  rm "$l/data/a.csv"
  ln -s ../a.csv "$l/data/a.csv"
  ok 1 "links: a link inside the folder" "$nq" data check "$l"
  has "$w/out" "refused" "a link inside is refused too"
  rm "$l/data/a.csv"
  ln -s "$w/none.csv" "$l/data/a.csv"
  ok 1 "links: a dangling link" "$nq" data check "$l"
  has "$w/out" "refused" "a dangling link is refused"
  rm "$l/data/a.csv"
  mv "$l/data" "$l/data.real"
  ln -s "$o/data" "$l/data"
  ok 1 "links: a folder link on the way" "$nq" data check "$l"
  has "$w/out" "refused" "a linked folder on the way is refused"
  ok 2 "links: chunk pin through a linked folder" "$nq" chunk pin "$l" \
    data/a.csv
  ok 0 "links: a schema to make a stand-in from" "$nq" data put "$l" \
    schemas "$v/syn/schema.json"
  ok 2 "links: a stand-in written through a linked folder" "$nq" data syn \
    --seed 7 "$l" data/s.csv
  n=$((n + 1))
  if [ -e "$o/data/s.csv" ]; then
    bad=$((bad + 1))
    echo "FAIL a stand-in was written through the link" >&2
  fi
  ok 0 "links: the schema removed" "$nq" data del "$l" schemas data/s.csv
  rm "$l/data"
  mv "$l/data.real" "$l/data"
  mv "$l/a.csv" "$l/data/a.csv"
  ok 0 "links: the same capsule without links" "$nq" data check "$l"
  mv "$l/noqtis.data.json" "$o/rec.json"
  ln -s "$o/rec.json" "$l/noqtis.data.json"
  ok 1 "links: the record a link" "$nq" data check "$l"
  has "$w/out" "noqtis.data.json is a link" "the record as a link is refused"
  rm "$l/noqtis.data.json"
  mv "$o/rec.json" "$l/noqtis.data.json"
  ok 0 "links: and back" "$nq" data check "$l"
fi

# ---- members that must be objects: refused whatever else they are ----
# (data check fails its record row; a command that needs the record
# refuses it)

o=$w/vobj
mkdir -p "$o/data"
printf 'a\n1\n2\n3\n' >"$o/data/a.csv"
st='"counts":[1,1,1,0],"digits":[1,1,1,0,0,0,0,0,0],"edges":[1,2,3],"n":3,"name":"a","nulls":0,"q":[[1,1],[2,2],[3,3]]'
hx=0000000000000000000000000000000000000000000000000000000000000000
for x in 5 '"x"' '[1]' true null; do
  printf '{"format":"noqtis-data-1","stats":[{"columns":[{"cal":%s,%s}],"path":"data/a.csv","rows":3}]}' \
    "$x" "$st" >"$o/noqtis.data.json"
  ok 1 "data check, cal $x" "$nq" data check "$o"
  has "$w/out" "must be an object" "cal $x: the reason"
  ok 2 "drift check, cal $x" "$nq" drift check "$o"
  printf '{"cite":%s,"format":"noqtis-data-1"}' "$x" >"$o/noqtis.data.json"
  ok 1 "data check, cite $x" "$nq" data check "$o"
  ok 2 "cite, cite $x" "$nq" cite "$o"
  printf '{"env":%s,"format":"noqtis-data-1"}' "$x" >"$o/noqtis.data.json"
  ok 1 "data check, env $x" "$nq" data check "$o"
  for m in archived resolver; do
    if [ $m = archived ]; then
      el="\"archived\":$x,\"path\":\"data/a.csv\",\"sha256\":\"$hx\",\"size\":8"
    else
      el="\"path\":\"data/a.csv\",\"resolver\":$x,\"sha256\":\"$hx\",\"size\":8"
    fi
    printf '{"format":"noqtis-data-1","sources":[{%s}]}' "$el" \
      >"$o/noqtis.data.json"
    ok 1 "data check, $m $x" "$nq" data check "$o"
  done
done

# ---- many columns: a name given twice is found without comparing every
# pair (100,000 columns took hours before) ----

q=$w/many
mkdir -p "$q"
cols() {
  awk -v n="$1" -v d="$2" 'BEGIN {
    printf "{\"format\":\"noqtis-data-1\",\"schemas\":[{\"columns\":["
    for (i = 1; i <= n; i++)
      printf "%s{\"name\":\"c%d\",\"type\":\"int\"}", (i > 1 ? "," : ""), i
    if (d != "")
      printf ",{\"name\":\"c%d\",\"type\":\"int\"}", d
    printf "],\"kind\":\"csv\",\"path\":\"data/a.csv\"}]}"
  }' >"$q/noqtis.data.json"
}
# within <s> seconds: runs the command in the background, and kills it
# when it is not done by then
within() {
  lim=$1
  what=$2
  shift 2
  n=$((n + 1))
  "$@" >"$w/out" 2>"$w/err" &
  bp=$!
  i=0
  while kill -0 $bp 2>/dev/null && [ $i -lt $((lim * 10)) ]; do
    sleep 0.1
    i=$((i + 1))
  done
  if kill -0 $bp 2>/dev/null; then
    kill $bp
    wait $bp
    bad=$((bad + 1))
    echo "FAIL $what: not done in $lim s" >&2
  else
    wait $bp
  fi
}
cols 100000 ""
within 30 "data show, 100,000 columns" "$nq" data show "$q"
has "$w/out" '"c100000"' "the last column is read"
cols 3 2
ok 1 "data check, a column named twice" "$nq" data check "$q"
has "$w/out" 'columns\[3\]: name "c2" is there twice' "the second c2 is named"
printf 'a,b,a\n1,2,3\n' >"$q/d.csv"
ok 2 "schema infer, a header name twice" "$nq" schema infer "$q" d.csv
has "$w/err" 'names column "a" twice' "the name is given"

# ---- src add: portal options over their buffer are refused ----

mkdir -p "$w/sb"
bb=$(aa 9100)
ok 2 "src add, a --base over the options' room" "$nq" src add --portal ckan \
  --base "$bb" --id x "$w/sb" x
has "$w/err" "too long" "the options are too long"

# ---- a folder path too long for the record's: the reason says so ----

mkdir -p "$w/lp"
lp=$(awk 'BEGIN { s = ""; for (i = 0; i < 2100; i++) s = s "./"; printf "%slp", s }')
for cmd in "data show" "drift check"; do
  (cd "$w" && "$nq" $cmd "$lp") >"$w/out" 2>"$w/err"
  n=$((n + 1))
  if ! grep -q "path is too long" "$w/err"; then
    bad=$((bad + 1))
    echo "FAIL $cmd with a 4,202-byte folder path: not the reason" >&2
    od -c "$w/err" | head -5 >&2
  fi
done

# ---- a citation's control characters, a file that may not be read ----

mkdir -p "$w/ce"
ok 0 "cite: data init" "$nq" data init "$w/ce"
printf '{"title":"a\\u001bb","authors":["A"],"year":2026}' >"$w/ce.json"
ok 0 "cite: data put" "$nq" data put "$w/ce" cite "$w/ce.json"
ok 0 "cite, a control character" "$nq" cite "$w/ce"
has "$w/out" 'a\\x1Bb' "cite writes a control character escaped"
ok 0 "cite bibtex, a control character" "$nq" cite --format bibtex "$w/ce"
has "$w/out" "{a b}" "cite bibtex writes a space for it"
# a C1 control character and a lone brace
printf '{"title":"a\\u009bb{c","authors":["A"],"year":2026}' >"$w/ce.json"
ok 0 "cite: data put, C1 and a brace" "$nq" data put "$w/ce" cite "$w/ce.json"
ok 0 "cite, a C1 control character" "$nq" cite "$w/ce"
has "$w/out" 'a\\x9Bb{c' "cite writes a C1 control character escaped"
ok 0 "cite bibtex, a lone brace" "$nq" cite --format bibtex "$w/ce"
has "$w/out" 'a b\\textbraceleft{}c' "cite bibtex writes a lone brace as a command"
# a salt cannot be kept in a folder: refused before the record names it
c1=$(cksum <"$w/ce/noqtis.data.json")
ok 2 "commit -f -o a folder" "$nq" commit -f -o "$w/ce" "$w/ce" "$w/ce.json"
has "$w/err" "is a folder" "commit says the salt file is a folder"
# --force never replaces the record or the file committed to
cp "$w/ce.json" "$w/ce/f.json"
f0=$(cksum <"$w/ce/f.json")
ok 2 "commit -f -o the record" "$nq" commit -f -o "$w/ce/noqtis.data.json" \
  "$w/ce" "$w/ce/f.json"
has "$w/err" "the capsule's record" "commit refuses the record as its salt file"
ok 2 "commit -f -o the file committed to" "$nq" commit -f -o "$w/ce/f.json" \
  "$w/ce" "$w/ce/f.json"
n=$((n + 1))
if [ "$f0" != "$(cksum <"$w/ce/f.json")" ]; then
  bad=$((bad + 1))
  echo "FAIL commit --force replaced the file committed to" >&2
fi
# a salt file that cannot be named leaves the record as it was
if ln -s "$w/nowhere/salt" "$w/ce.dangling" 2>/dev/null &&
  [ -L "$w/ce.dangling" ]; then
  ok 2 "commit -o a dangling link" "$nq" commit -o "$w/ce.dangling" \
    "$w/ce" "$w/ce/f.json"
fi
rm -f "$w/ce/f.json"
n=$((n + 1))
if [ "$c1" != "$(cksum <"$w/ce/noqtis.data.json")" ]; then
  bad=$((bad + 1))
  echo "FAIL a refused commit changed the record" >&2
fi
printf 'a\n1\n' >"$w/ce/u.csv"
chmod 000 "$w/ce/u.csv"
# only where the mode keeps the file from being read: root reads it all the
# same, and the test -r of one shell answers by the mode bits alone
if ! cat "$w/ce/u.csv" >/dev/null 2>&1; then
  for cmd in "data add" "schema infer" "drift pin" "chunk pin"; do
    ok 2 "$cmd, a file that may not be read" "$nq" $cmd "$w/ce" u.csv
    has "$w/err" "u.csv: cannot be read" "$cmd says it cannot be read"
  done
fi
chmod 600 "$w/ce/u.csv"

# a build stopped by a file size limit leaves the record and the seal whole:
# the handler put back files the build had not replaced, and its own write
# was cut at the limit
if (ulimit -S -f 20) 2>/dev/null; then
  x="$w/xf"
  "$nq" keygen -a ML-DSA-44 -o "$w/xk" >/dev/null 2>&1
  "$nq" pack init "$x" >/dev/null 2>&1
  echo "{}" > "$x/renv.lock"
  i=0
  while [ $i -lt 300 ]; do
    echo $i > "$x/data/file_with_a_longish_name_$i"
    i=$((i + 1))
  done
  (cd "$x" && "$nq" data add . data/* >/dev/null 2>&1)
  "$nq" pack build -k "$w/xk" "$x" >/dev/null 2>&1
  s1=$(cksum < "$x/noqtis.data.json")
  s2=$(cksum < "$x/noqtis.json")
  (ulimit -S -f 20; exec "$nq" pack build -k "$w/xk" "$x") >/dev/null 2>&1
  ok 0 "a build cut by ulimit -f leaves the record whole" \
    test "$s1" = "$(cksum < "$x/noqtis.data.json")"
  ok 0 "and the seal" test "$s2" = "$(cksum < "$x/noqtis.json")"
  ok 0 "and the capsule checks" "$nq" check -p "$w/xk.pub" "$x"
fi

ok 0 "help data" "$nq" help data
has "$w/out" "noqtis data check" "help lists check"
ok 2 "data nothing" "$nq" data nothing "$c"

echo "tdcli: $n checks, $bad failed"
[ "$bad" = 0 ]
