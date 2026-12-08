#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Runs every command-line example of the manual pages (man/*.1) and the
# site, and checks the output they show. Usage: cli.sh <path to noqtis>
set -eu
NQ=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cd "$T"
fails=0
n=0

noqtis() { "$NQ" "$@"; }

# same <want> <got>: one example's output
same() {
  n=$((n + 1))
  if [ "$1" != "$2" ]; then
    fails=$((fails + 1))
    printf 'FAIL %s\n  want: %s\n  got:  %s\n' "$n" "$1" "$2"
  fi
}

# code <want> <command...>: the exit status
code() {
  w=$1
  shift
  set +e
  "$@" > /dev/null 2>&1
  c=$?
  set -e
  same "exit $w: $*" "exit $c: $*"
}

# ---- noqtis(1), noqtis-keygen(1), noqtis-seal(1), noqtis-check(1)
mkdir -p results/data
printf 'a,b\n' > results/data/in.csv
printf 'r\n' > results/report.txt
same "ML-DSA-65 key pair: me (secret), me.pub (public)" \
  "$(noqtis keygen -a ML-DSA-65 -o me)"
same "noqtis-key-1 ML-DSA-65 pub" "$(head -1 me.pub)"
same "noqtis-key-2 ML-DSA-65 sec" "$(head -1 me)"
echo '{"project":"demo"}' > meta.json
same "sealed results with ML-DSA-65" \
  "$(noqtis seal -k me -m meta.json results)"
same "data noqtis.json noqtis.sig report.txt" "$(ls results | tr '\n' ' ' |
  sed 's/ $//')"
same "results: OK (23 checks passed)" \
  "$(noqtis check -p me.pub results | tail -1)"
same "ok    signature           ML-DSA-65 signature over the manifest's head is valid" \
  "$(noqtis check -p me.pub results | grep '^ok    signature ')"
same "ok    key                 not pinned: accepted the public key in the seal (no trusted key given)" \
  "$(noqtis check results 2> /dev/null | grep '^ok    key ')"
same "results: OK (23 checks passed)" \
  "$(SOURCE_DATE_EPOCH=1767225600 noqtis seal -k me results > /dev/null &&
     noqtis check -p me.pub results | tail -1)"
same '{"created":"2026-01-01T00:00:00Z",' "$(cut -c1-34 results/noqtis.json)"
# the same folder, SOURCE_DATE_EPOCH, salt key and --meta give a
# byte-identical manifest (guides/seal.md); the signature differs, ML-DSA
# signs hedged
mkdir -p repro/data
printf 'a,b\n' > repro/data/in.csv
printf 'r\n' > repro/report.txt
head -c 32 /dev/urandom > salt.key
SOURCE_DATE_EPOCH=1767225600 noqtis seal -k me --salt-key salt.key \
  -m meta.json repro > /dev/null
cp repro/noqtis.json first.json
SOURCE_DATE_EPOCH=1767225600 noqtis seal -k me --salt-key salt.key \
  -m meta.json repro > /dev/null
same "manifests identical" \
  "$(cmp -s first.json repro/noqtis.json && echo manifests identical ||
     echo manifests differ)"
echo extra >> results/report.txt
code 1 noqtis check -p me.pub results
same "FAIL  file                report.txt: size differs" \
  "$(noqtis check -p me.pub results | grep '^FAIL' || true)"
same "results: FAILED (1 of 23 checks failed)" \
  "$(noqtis check -p me.pub results | tail -1 || true)"
touch results/new.txt
same "results: FAILED (2 of 24 checks failed)" \
  "$(noqtis check -p me.pub results | tail -1 || true)"
if command -v jq > /dev/null 2>&1; then
  same "report.txt: size differs new.txt: not in the manifest" \
    "$(noqtis check --json -p me.pub results |
       jq -r '.checks[] | select(.ok | not) | .detail' | tr '\n' ' ' |
       sed 's/ $//')"
fi
same '{"capsule":"results","ok":false,' \
  "$(noqtis check --json -p me.pub results | cut -c1-32 || true)"
code 2 noqtis seal -k me --tsa http://tsa.invalid results
code 2 noqtis check -p me.pub no-such-folder
noqtis keygen -a ML-DSA-44 -o other > /dev/null
code 1 noqtis check -p other.pub results

# ---- noqtis-prove(1); noqtis-check(1) --proof, --only, --lineage
mkdir -p r2/data
printf 'a,b\n' > r2/data/in.csv
printf 'r\n' > r2/report.txt
same "sealed r2 with ML-DSA-65" "$(noqtis seal --format 2 -k me r2)"
noqtis prove -p me.pub -o in.proof r2 data/in.csv
same "absent" "$(grep -q report.txt in.proof && echo present || echo absent)"
same "in.proof: PARTIAL OK (17 checks passed; not every file was checked)" \
  "$(noqtis check -p me.pub --proof in.proof | tail -1)"
same "in.proof: PARTIAL OK (19 checks passed; not every file was checked)" \
  "$(noqtis check -p me.pub --proof in.proof r2 | tail -1)"
code 1 noqtis check -p other.pub --proof in.proof
same "r2: PARTIAL OK (24 checks passed; not every file was checked)" \
  "$(noqtis check -p me.pub --only data/in.csv r2 | tail -1)"
# a format 1 capsule has no proofs
mkdir r1
printf 'r\n' > r1/report.txt
noqtis seal --format 1 -k me r1 > /dev/null
code 2 noqtis prove r1 report.txt
mkdir r3
printf 'x\n' > r3/sum.txt
noqtis seal -k me --input raw=r2 r3 > /dev/null
same "ok    lineage             raw: checks, in r2" \
  "$(noqtis check -p me.pub --lineage r2 r3 | grep '^ok    lineage')"

# ---- noqtis-idcard(1); noqtis-check(1) --card
noqtis idcard -k me --name "Ada Lovelace" --orcid 0000-0002-1825-0097 \
  --url https://example.org/ada -o me.card
same "name     Ada Lovelace" "$(noqtis idcard --verify me.card | head -1)"
same "orcid    0000-0002-1825-0097" \
  "$(noqtis idcard --verify me.card | grep '^orcid ')"
same "alg      ML-DSA-65" "$(noqtis idcard --verify me.card | grep '^alg ')"
same "me.card: OK (self-signed: compare the key with the one its holder gave)" \
  "$(noqtis idcard --verify me.card | tail -1)"
same "noqtis idcard: --orcid 0000-0002-1825-0098: give an ORCID iD such as 0000-0002-1825-0097 (or its https://orcid.org/ address) whose last character is its check digit" \
  "$(noqtis idcard -k me --name Ada --orcid 0000-0002-1825-0098 2>&1 || true)"
code 2 noqtis idcard -k me --name Ada --orcid 0000-0002-1825-0098
code 1 noqtis idcard --verify me.card -p other.pub
same "sealed by Ada Lovelace (ORCID 0000-0002-1825-0097, https://example.org/ada)" \
  "$(noqtis check -p me.pub --card me.card r2 | grep '^ok    card ' |
     sed 's/^ok    card  *//' | cut -d';' -f1)"
noqtis idcard -k other --name Other -o other.card
code 1 noqtis check -p me.pub --card other.card r2

# ---- noqtis-keygen(1)
same "ML-DSA-44 key pair: det (secret), det.pub (public)" \
  "$(noqtis keygen -a ml-dsa-44 -o det --seed \
    000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f)"
noqtis keygen -a ml-dsa-44 -o det2 --seed \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  > /dev/null
same "$(cat det.pub)" "$(cat det2.pub)"
code 2 noqtis keygen -a ml-dsa-44 -o det3 --seed 0001
code 2 noqtis keygen -a ML-DSA-65 -o me
same "ML-KEM-768 key pair: box (secret), box.pub (public)" \
  "$(noqtis keygen -a ML-KEM-768 -o box)"

# ---- noqtis-sign(1), noqtis-verify(1)
printf 'report\n' > report.pdf
same "" "$(noqtis sign -k me report.pdf)"
same "report.pdf: OK (ML-DSA-65)" \
  "$(noqtis verify -p me.pub -s report.pdf.sig report.pdf)"
printf 'notes\n' > notes.txt
noqtis sign -k me -c release-2026 -d -o notes.sig - < notes.txt
same "notes.txt: OK (ML-DSA-65)" \
  "$(noqtis verify -p me.pub -s notes.sig -c release-2026 notes.txt)"
noqtis sign -k me -c release-2026 -d -o notes2.sig notes.txt
same "$(noqtis hash notes.sig | cut -c1-64)" \
  "$(noqtis hash notes2.sig | cut -c1-64)"
code 1 noqtis verify -p me.pub -s notes.sig notes.txt
noqtis sign -k me -d -o a.sig notes.txt
noqtis sign -k me -d -o b.sig notes.txt
same "same" "$(cmp a.sig b.sig && echo same)"
tar cf - results | noqtis sign -k me -o results.tar.sig -
tar cf - results | noqtis verify -q -p me.pub -s results.tar.sig -
printf 'big\n' > big.tar
noqtis sign -k me --ph sha512 -o big.sig big.tar
same "big.tar: OK (ML-DSA-65)" \
  "$(noqtis verify -p me.pub -s big.sig --ph sha512 big.tar)"
code 1 noqtis verify -p me.pub -s big.sig big.tar
same "" "$(noqtis verify -q -p me.pub -s report.pdf.sig report.pdf)"
echo changed >> report.pdf
code 1 noqtis verify -p me.pub -s report.pdf.sig report.pdf
same "noqtis verify: report.pdf: FAILED: the signature does not verify" \
  "$(noqtis verify -p me.pub -s report.pdf.sig report.pdf 2>&1 || true)"
code 2 noqtis sign -k box report.pdf
code 2 noqtis sign -k me report.pdf

# ---- noqtis-enc(1), noqtis-dec(1)
noqtis enc -p box.pub -o msg.ct sender.ss
noqtis dec -k box -o receiver.ss msg.ct
same "same" "$(cmp sender.ss receiver.ss && echo same)"
same "65" "$(noqtis dec -k box --stdout msg.ct | wc -c | tr -d ' ')"
same "$(od -An -tx1 sender.ss | tr -d ' \n')" \
  "$(noqtis dec -k box --stdout msg.ct)"
same "-rw-------" "$(ls -l receiver.ss | cut -c1-10)"
same "-rw-------" "$(ls -l box | cut -c1-10)"
code 2 noqtis enc -p me.pub -o x.ct x.ss

# ---- noqtis-hash(1)
printf 'abc' > abc.txt
same "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  abc.txt" \
  "$(noqtis hash abc.txt)"
noqtis hash -a sha3-256 abc.txt > SUMS
same "abc.txt: OK" "$(noqtis hash -a sha3-256 -c SUMS)"
code 1 noqtis hash -c SUMS
if command -v sha256sum > /dev/null 2>&1; then
  same "abc.txt: OK" "$(sha256sum abc.txt | noqtis hash -c)"
fi
code 2 noqtis hash no-such-file

# ---- noqtis-export(1) --as bundle, noqtis-pack(1), noqtis-chunk(1),
# noqtis-chain(1)
mkdir -p ship/data
printf 'a,b\n' > ship/data/in.csv
code 0 noqtis seal -k me ship
code 0 noqtis export --as bundle -o ship.nqb ship
code 0 noqtis check -p me.pub ship.nqb
same "study: started from the r template" \
  "$(noqtis pack init --template r study)"
printf 'x,y\n1,2\n' > study/data/a.csv
printf '{}\n' > study/renv.lock
code 0 noqtis data add --url https://example.org/a.csv study data/a.csv
code 0 noqtis pack build -k me -o study.nqb study
same "study.nqb: ready to ship" \
  "$(noqtis pack check -p me.pub study.nqb | tail -1)"
i=0
mkdir -p large
while [ $i -lt 4096 ]; do echo "row $i"; i=$((i + 1)); done > large/big
code 0 noqtis chunk pin --size 4096 large big
code 0 noqtis seal -k me large
dd if=large/big of=part bs=4096 skip=2 count=2 2> /dev/null
code 0 noqtis check -p me.pub --only noqtis.data.json large
code 0 noqtis chunk check --at 8192 large big part
mkdir -p log/1 log/2 log/3
for i in 1 2 3; do echo "$i" > log/$i/entry; done
code 0 noqtis seal --format 2 -k me log/1
code 0 noqtis seal -k me --input prev=log/1 log/2
code 0 noqtis seal -k me --input prev=log/2 log/3
code 0 noqtis chain -p me.pub log/1 log/2 log/3
code 1 noqtis chain -p me.pub log/1 log/3

# ---- noqtis-algs(1), noqtis-version(1), noqtis(1)
same "ML-DSA-65                                    sig     1952    4032    3309    -" \
  "$(noqtis algs | grep '^ML-DSA-65 ')"
same "HQC-256                                      kem     7237      32   14421   32" \
  "$(noqtis algs | grep '^HQC-256 ')"
same "noqtis" "$(noqtis version | cut -d' ' -f1)"
same "$(noqtis version)" "$(noqtis --version)"
code 2 noqtis
code 2 noqtis frobnicate
code 0 noqtis help seal
# noqtis-env(1): a snapshot with two more files hashed (one may be
# missing: the notes say so) and one variable recorded
printf '{"config_paths": ["/etc/hosts", "/etc/R/Renviron"],\n "env_keys": ["LANG"]}\n' > env.json
code 0 noqtis env -c env.json -o snapshot.json
same "noqtis-env-1" "$(grep -o '"format":"[^"]*"' snapshot.json | cut -d'"' -f4)"
mkdir -p envcap && echo 1 > envcap/a.txt
code 0 noqtis seal -k me --env --env-config env.json envcap
same "env: " "$(noqtis check -p me.pub envcap | grep -o '^env: ')"

# ---- noqtis-gpg(1), noqtis-apt(1), docs/guides/pq-repo-signing.md:
# two keys of different families sign a suite's Release, a checksum
# file; noqtis gpgv takes them with both certificates
export NOQTIS_PGP_HOME="$T/repo-keys"
mkdir -m 700 "$T/repo-keys"
code 0 noqtis pgp keygen -a mldsa87-ed448 --sign-only \
  -n "Repo <repo@example.org>" -o "$T/repo-keys/mldsa"
code 0 noqtis pgp keygen -a slh-shake-256s --sign-only \
  -n "Repo <repo@example.org>" -o "$T/repo-keys/slh"
f1=$(noqtis pgp show repo-keys/mldsa.pub | sed -n 's/^fingerprint  //p')
f2=$(noqtis pgp show repo-keys/slh.pub | sed -n 's/^fingerprint  //p')
cat repo-keys/mldsa.pub repo-keys/slh.pub > repo.asc
mkdir -p repo/dists/stable
printf 'Origin: example\nSuite: stable\n' > repo/dists/stable/Release
cp repo/dists/stable/Release Release
code 0 noqtis gpg -u "$f1" -u "$f2" --clearsign -o InRelease Release
code 0 noqtis gpg -u "$f1" -u "$f2" -abs -o Release.gpg Release
code 0 noqtis gpgv --keyring ./repo.asc InRelease
code 0 noqtis gpgv --keyring ./repo.asc Release.gpg Release
same "repo/dists/stable/InRelease and repo/dists/stable/Release.gpg: signed by 2 keys, verified" \
  "$(noqtis apt sign -k repo-keys/mldsa -k repo-keys/slh repo/dists/stable)"
printf 'x\n' > x.tar.gz
if command -v sha256sum > /dev/null 2>&1; then
  sha256sum x.tar.gz > SHA256SUMS
else
  shasum -a 256 x.tar.gz > SHA256SUMS
fi
code 0 noqtis gpg -u "$f1" -u "$f2" -ab SHA256SUMS
code 0 noqtis gpgv --keyring ./repo.asc SHA256SUMS.asc SHA256SUMS
code 0 noqtis gpg -u "$f1" -ab -o one.asc SHA256SUMS
code 1 noqtis gpgv --keyring ./repo.asc one.asc SHA256SUMS
unset NOQTIS_PGP_HOME

echo "cli examples: $n checked, $fails failed"
[ "$fails" -eq 0 ]
