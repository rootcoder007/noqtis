# Post-quantum signed apt and rpm repositories

A package repository is trusted through one signature: apt checks the
`InRelease` (or `Release` and `Release.gpg`) of a suite, dnf and rpm
check each package and, if asked, `repodata/repomd.xml`. Today those
signatures are RSA or Ed25519, which a quantum computer would forge.
`noqtis apt`, `noqtis rpm` and `noqtis gpg` sign a repository with
OpenPGP version 6 keys of RFC 9980, and `noqtis apt hook` makes apt
check them. This guide is for the people who run a repository and for
the people who install from one.

Use two keys of different families: `mldsa87-ed448` (ML-DSA-87, a
lattice signature, together with Ed448) and `slh-shake-256s` (SLH-DSA,
built only on a hash function). Every file is signed by both, and
`noqtis gpgv` takes a file only when both signed it, so the repository
stays safe while either family holds.

## For the repository maintainer

### The keys

```sh
$ mkdir -m 700 ~/repo-keys
$ export NOQTIS_PGP_HOME=~/repo-keys
$ noqtis pgp keygen -a mldsa87-ed448 --sign-only \
    -n "Example repo <repo@example.org>" -o ~/repo-keys/mldsa
$ noqtis pgp keygen -a slh-shake-256s --sign-only \
    -n "Example repo <repo@example.org>" -o ~/repo-keys/slh
$ cat ~/repo-keys/mldsa.pub ~/repo-keys/slh.pub > repo.asc
$ KEY1=$(noqtis pgp show ~/repo-keys/mldsa.pub | sed -n 's/^fingerprint *//p')
$ KEY2=$(noqtis pgp show ~/repo-keys/slh.pub | sed -n 's/^fingerprint *//p')
```

`keygen` prints nothing when it succeeds; `noqtis pgp show` gives each
key's fingerprint, which the signing commands below take as `$KEY1` and
`$KEY2`. The SLH-DSA key takes up to a minute or so to make (44 s on the
laptop of the table below). Keep only keys in
the keyring folder (`~/repo-keys` here): every file in it is read as a
key.

`repo.asc` holds the two certificates: publish it beside the repository
and, better, somewhere users fetch it from independently (a project web
page over HTTPS). The secret keys stay with you; add `--pass-fd <n>` to
`keygen` to keep them under a passphrase, and give it to the signing
commands with `--passphrase-fd <n>`. Do not pass a passphrase in an
environment variable where you can avoid it: every program started from
that environment sees it.

### An apt repository

After `apt-ftparchive release` or `reprepro export` has written
`dists/<suite>/Release`:

```sh
$ noqtis apt sign -k ~/repo-keys/mldsa -k ~/repo-keys/slh repo/dists/stable
repo/dists/stable/InRelease and repo/dists/stable/Release.gpg: signed by 2 keys, verified
```

`InRelease` (the cleartext signature) and `Release.gpg` (the detached
one) each hold a signature of both keys; both are checked before the
command returns, and a file that does not check out is reported with
exit status 2. For reprepro, `SignWith: !/path/to/script` with this
script (reprepro gives the file to sign, the `InRelease` to make or an
empty argument, and the `Release.gpg` to make):

```sh
#!/bin/sh
set -e
k="-u $KEY1 -u $KEY2"
[ -z "$2" ] || noqtis gpg $k --yes --clearsign -o "$2" "$1"
noqtis gpg $k --yes -abs -o "$3" "$1"
```

`KEY1` and `KEY2` are the fingerprints `noqtis pgp show` prints.

### An rpm repository

Packages are signed through `rpmsign` (rpm 6 or later), one version 6
signature per key, in place of the signatures a package had (a version 4
RSA one too, which rpm 4 would still report as `NOKEY`; add
`--keep-signatures` to keep them); the repository metadata after
`createrepo_c`:

```sh
$ noqtis rpm sign -k ~/repo-keys/mldsa -k ~/repo-keys/slh *.rpm
$ createrepo_c repo
$ noqtis rpm sign -k ~/repo-keys/mldsa -k ~/repo-keys/slh repo
repo/repodata/repomd.xml.asc: signed by 2 keys, verified
```

### Checksums and git

A release's checksum file, signed by both and checked by anyone with
`repo.asc`:

```sh
$ sha256sum *.tar.gz > SHA256SUMS
$ noqtis gpg -u "$KEY1" -u "$KEY2" -ab SHA256SUMS    # writes SHA256SUMS.asc
$ noqtis gpgv --keyring ./repo.asc SHA256SUMS.asc SHA256SUMS
```

The exit status gives the result: 0 when both keys signed it, 1 when a
signature fails or too few keys signed, 2 when there is no signature or
a file is missing. On Fedora, `sqv --signatures 2 --keyring repo.asc
SHA256SUMS.asc SHA256SUMS` does the same check and prints only the
fingerprints.

git signs commits and tags through `gpg.program`; see
`noqtis-gpg(1)`.

## For a Debian or Ubuntu user

No apt release reads these signatures as shipped (the table below).
`noqtis apt hook install` sets `APT::Key::GPGVCommand`, so apt itself
runs `noqtis gpgv` for every source, before it reads anything a
`Release` file lists. A source whose `Signed-By` keyring holds no key
of noqtis (the archive of your distribution, signed with RSA or
Ed25519) is handed to the system's gpgv (`/usr/bin/gpgv-sq` or
`/usr/bin/gpgv`), and noqtis holds what that gpgv reports to its own
rules (expiry and revocation by the clock, weak hashes and keys, the
armor), so it is checked as before or more strictly, with the same
answer whichever gpgv is installed. Where Sequoia's `gpgv-sq` is the
system's gpgv it also refuses a few keys that GnuPG's gpgv takes (SHA-1
self-signatures from before 2023, the brainpool and secp256k1 curves,
version 5 keys); `noqtis-gpg(1)` lists them.

apt runs the program as root, so noqtis must be installed where only
root writes (the hook refuses one in a home folder, the default of
`install.sh`, or in `/tmp`):

```sh
# apt install curl ca-certificates gpgv  # gpgv: Debian 13 and later need it
# curl -fsSLO https://github.com/rootcoder007/noqtis/releases/latest/download/install.sh
# sh install.sh --prefix /usr/local
# noqtis apt hook install
# curl -o /etc/apt/keyrings/example.asc https://repo.example.org/repo.asc
# echo "deb [signed-by=/etc/apt/keyrings/example.asc] https://repo.example.org stable main" \
    > /etc/apt/sources.list.d/example.list
# apt update
```

`install.sh` is a file of its own on the release page, not inside the
archives. If you already have an archive (checked against the release's
`SHA256SUMS`), unpack it into the prefix instead of running the script:
`tar -xzf noqtis-*.tar.gz -C /usr/local --strip-components=1`.
`dpkg -s gpgv` says whether gpgv is installed; Ubuntu 24.04 and Debian 12
have it already.

The hook changes apt's setting for every source at once. apt then
sends every source to `noqtis gpgv`, which hands those signed with other
keys on to `/usr/bin/gpgv`.

Without the hook, apt cannot read these signatures, and `apt update`
stops on the source with:

```
Err:1 https://repo.example.org stable InRelease
E: GPG error: https://repo.example.org stable InRelease: Signed file isn't valid, got 'NODATA' (does the network require authentication?)
```

apt's question about the network is misleading here. Install noqtis and
run `noqtis apt hook install`.

Keep the certificates in `/etc/apt/keyrings/` and name them with
`signed-by`; never put them in `/etc/apt/trusted.gpg.d/`, which apt
checks every source against. `noqtis apt hook remove` takes the setting
and the link away again.

## For a Fedora user

rpm 6 verifies version 6 ML-DSA-87+Ed448 and SLH-DSA package signatures
once the certificates are imported. dnf's `repo_gpgcheck` cannot be used
with them yet (librepo, below), so a repository is set with
`gpgcheck=1` and `repo_gpgcheck=0`:

```sh
# rpmkeys --import https://repo.example.org/repo/repo.asc
# cat > /etc/yum.repos.d/example.repo <<EOF
[example]
name=example
baseurl=https://repo.example.org/repo/
gpgcheck=1
repo_gpgcheck=0
gpgkey=https://repo.example.org/repo/repo.asc
EOF
# dnf install foo
```

rpm accepts a package signed by either key: it asks for one good
signature and cannot be told to require two. What enforces two is the
check of `repomd.xml.asc` with `sqv --signatures 2`, by mirrors and
auditors:

```sh
$ sqv --signatures 2 --keyring repo.asc repomd.xml.asc repomd.xml
```

Which rpm reads the signatures:

- RHEL, Rocky and Alma Linux 8 and 9 (rpm 4.14 and 4.16) cannot read
  version 6 signatures at all.
- EL10 (rpm 4.19), Fedora 44 and Fedora 45 can.
- Fedora 44's crypto policy (crypto-policies 20251128-3) rejects
  SLH-DSA-SHAKE-256s keys: `rpmkeys --import` of a file holding both
  certificates fails for that key ("Policy rejected asymmetric
  algorithm, because SLHDSA256s is not considered secure"). The
  ML-DSA-87+Ed448 key is still imported, and packages install, verified
  by that one key. Fedora 45 imports both.

## What it costs

Measured on 2026-12-08 with the `noqtis` command of this release
(a Release build) on l14, a laptop with an Intel Core i5-10310U at
1.70 GHz under Fedora 44 (Linux 7.3.7), shared with other jobs at the
time; each time is the median of three runs, for a detached signature
of a 1 MiB file (the time hardly depends on the file's size):

| | ML-DSA-87+Ed448 | SLH-DSA-SHAKE-256s | both |
|---|---|---|---|
| make the key | 0.1 s | 44 s | |
| sign (`noqtis gpg -b`) | 1.2 s | 22 s | 19 to 22 s |
| verify (`noqtis gpgv`) | 0.07 s | 0.08 s | 0.12 s |
| signature | 4,832 bytes | 29,886 bytes | 34,718 bytes |
| certificate (armored) | 16,799 bytes | 81,153 bytes | |
| secret key (armored) | 16,923 bytes | 81,330 bytes | |
| secret part alone (`--secret-only`) | | 356 bytes | |

Signing is the SLH-DSA-SHAKE-256s key's: a few seconds to a minute per
file, depending on the machine. `InRelease` and `Release.gpg` are two
signatures of each key, so a suite takes twice that; verifying is fast
for both keys.

## What each client did

Measured by `tests/interop/pqrepo.sh` on 2026-12-06 against
repositories signed with one ML-DSA-87+Ed448 key and one
SLH-DSA-SHAKE-128f key, before the guide settled on SLH-DSA-SHAKE-256s;
what each client did turns on the packet forms and on whether it
knows the algorithms of RFC 9980, which are the same for both
parameter sets, but the run has not been repeated with
SLH-DSA-SHAKE-256s. The cases: **good**, `InRelease` and
`Release.gpg` signed by both keys; **detached**, `Release` and
`Release.gpg` only; **one**, signed by one of the two; **badone**, both
signatures there, one over other text; **tampered**, `InRelease`
changed after signing; **tamprel**, `Release` changed after signing;
**wrongkey**, signed by two other keys; **classic**, a source signed by
an RSA key of gpg.

apt, as shipped ("native") and with `noqtis apt hook install` ("hook"):

| client | | good | detached | one | badone | tampered | tamprel | wrongkey | classic |
|---|---|---|---|---|---|---|---|---|---|
| Ubuntu 24.04: apt 2.8.4ubuntu0.1, gpgv 2.4.4 | native | refused | refused | refused | refused | refused | refused | refused | accepted |
| | hook | accepted | accepted | refused | refused | refused | refused | refused | accepted |
| Debian 12: apt 2.6.2, gpgv 2.2.40 | native | refused | refused | refused | refused | refused | refused | refused | accepted |
| | hook | accepted | accepted | refused | refused | refused | refused | refused | accepted |
| Debian 13: apt 3.0.4, gpgv 2.4.7, sqv 1.3.0 | native | refused | refused | refused | refused | refused | refused | refused | accepted |
| | hook | accepted | accepted | refused | refused | refused | refused | refused | accepted |
| Debian sid: apt 3.3.8, gpgv 2.4.9, sqv 1.5.0 | native | refused | refused | refused | refused | refused | refused | refused | accepted |
| | hook | accepted | accepted | refused | refused | refused | refused | refused | accepted |

Native, gpgv 2.2 and 2.4 find no signature they know (`NODATA`), and
the sqv of Debian 13 and sid fails on them. With the hook every apt
takes the repository both keys signed and refuses every other case,
while the RSA-signed source is still checked by the system's gpgv.

Fedora 45 (rpm 6.1.0 on rpm-sequoia 1.10.3, dnf5 5.4.9.0, librepo
1.22.1, sqv 1.5.0); for packages, **tampered** is a byte of the payload
changed after signing and **unsigned** a package with no signature; for
the metadata, `repomd.xml` changed after signing, or no
`repomd.xml.asc`:

| check | good | one | badone | tampered | wrongkey | unsigned |
|---|---|---|---|---|---|---|
| `rpm -K` (package) | accepted | accepted | | refused | refused | refused |
| dnf, `gpgcheck=1` (package) | accepted | accepted | | refused | refused | refused |
| dnf, `repo_gpgcheck=1` (`repomd.xml.asc`) | refused | refused | refused | refused | refused | refused |
| `sqv --signatures 2` (`repomd.xml.asc`) | accepted | refused | refused | refused | refused | refused |
| `noqtis gpgv` (`repomd.xml.asc`) | accepted | refused | refused | refused | refused | refused |

rpm and dnf take a package one of the two keys signed (one good
signature is all they ask for). librepo refuses every version 6
`repomd.xml.asc`, a good one too, hence `repo_gpgcheck=0` above.

## See also

`noqtis-apt(1)`, `noqtis-rpm(1)`, `noqtis-gpg(1)`, `noqtis-pgp(1)`;
RFC 9580 (OpenPGP) and RFC 9980 (post-quantum OpenPGP).
