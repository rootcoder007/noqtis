<!-- SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception -->
<!-- Copyright 2026 Vansh Singh Ruhela (rootcoder007) -->
# Guards

Two kinds of bug have broken tools that stand in for system ones: a
file written or removed through a link someone swapped in while the tool
ran, and a stand-in that answers its callers differently from the
program it replaces. These checks keep noqtis from either. They run in
the guards workflow (`.github/workflows/guards.yml`) on every push and
pull request that touches the code, and in CTest when the build is
configured with `-DNQGUARDS=ON`.

## Races and hostile paths (`tests/race`, CTest `trace`, label `race`)

A canary folder sits beside the work folder: a secret file, a file to
hard-link to, and files named as the entries the commands write. Each
check passes when the canary comes through unchanged (names, kinds,
modes, bytes), no output holds the secret's bytes, name or SHA-256, and
the command ended by an exit status (no signal, no sanitizer report).

| file | what it attacks |
| --- | --- |
| `out.sh` | the output name of `keygen -o`, `gpg -bsa -o`, `gpg --verify -o`, `recovery wrap` and `unwrap -o`, `env -o`, `pack build -o`, `vault create`, `apt sign` (InRelease, Release.gpg), `rpm sign` (repomd.xml.asc) and `apt hook install` (`--conf`, `--link`, in a temporary folder, never `/etc`): a link to the secret at the name, with and without the option to replace, a dangling link into the canary folder, a hard link to a canary file, and the name and its temporary file swapped for links while the command runs again and again |
| `tree.sh` | `seal`, `seal -r`, `check`, `pack build` and `vault add` over a capsule whose folder is swapped for a link to the canary folder (`mv` and back) or holds links; `vault extract` into a folder whose subfolder is, or becomes, such a link or holds a hard link; `pack unpack` of a whole bundle and of one refused at its end (so what it wrote is removed again) while a folder it made is swapped |
| `arch.sh` | bundles made byte by byte whose entry is `..`, `../x`, `a/../../x`, an absolute path, `./a`, `a//b`, a backslash, a colon, a newline, a byte that is not UTF-8, a 300-byte name, a 4097-byte path or 70 folders; `vault add --as` with `../x` or an absolute path, then `vault extract` |
| `self.sh` | the judge itself: a write through a link and a copy of what a link points at must be caught |

Each race runs `NQRACE_SECS` seconds (10 by default, 20 in CI, in a
Release build and under ASan and UBSan). `noqtis luks` needs root and a
device mapper (`tests/cli/luks.sh` covers it in a container), and
`noqtis update` downloads into a folder of `mktemp -d` and leaves the
writing to the installer, so neither is attacked here.

```sh
cmake -S . -B build -DNQGUARDS=ON && cmake --build build --target nqcli
NQRACE_SECS=60 NQRACEV=1 ctest --test-dir build -L race -V
sh tests/race/run.sh build/bin/noqtis tree     # one file of cases
```

## gpg and gpgv as their callers see them (`tests/compat`, CTest `tcompat`, label `compat`)

noqtis gpgv and noqtis gpg stand in for GnuPG's under apt, git and rpm.
The test runs the same inputs through both on the same command lines,
apt's (from `apt-pkg/contrib/gpgv.cc`: `--ignore-time-conflict --keyring
merged --status-fd 3 sig data`, the keyring every Signed-By file made
binary and joined; apt-key's with `--homedir` first), git's
(`--status-fd=1 --keyid-format=long --verify sig -`) and a person's, and
compares the exit status (0, 1, other) and the `[GNUPG:]` lines apt and
git read: GOODSIG, VALIDSIG, BADSIG, ERRSIG, NO_PUBKEY, EXPKEYSIG,
REVKEYSIG, NODATA, TRUST_*. The keys are GnuPG's, made at test time
(RSA, Ed25519, one expired, one revoked, one not in the keyring), so a
keyring of them goes from noqtis gpgv to the system's gpgv unchanged.
The files are detached, armored, cleartext and inline signatures, text
with CRLF and with no final newline, empty, garbage and cut signatures,
changed data, and standard input.

noqtis must never accept what the reference refuses: that is a failure.
Where it refuses what the reference accepts, or gives other status lines,
the run prints a `DIFF` line and goes on (`NQCOMPATSTRICT=1` makes each a
failure). The post-quantum keys of `noqtis pgp`, which GnuPG does not
read, are checked against Sequoia's `sqv` where it reads them (Fedora's
sqv 1.5 does; the Fedora job insists on it), else against noqtis-gpg(1).
Without gpg and `/usr/bin/gpgv` the test exits 77 (skipped).

```sh
ctest --test-dir build -L compat -V
```

## apt and dnf end to end (`tests/interop/pqrepo.sh`, CTest `tpqrepo`)

apt of Ubuntu 24.04 and Debian 12, 13 and sid, native and through
`noqtis apt hook install`, and dnf and rpm of Fedora fetch repositories
noqtis signs, in podman. The pqrepo workflow runs it on every change to
`cli/gpg.c`, `cli/repo.c`, `cli/pgp.c` or the OpenPGP code; locally:

```sh
cmake -S . -B build -DNQPQREPO=ON && cmake --build build --target nqcli
ctest --test-dir build -R '^tpqrepo$' -V
```
