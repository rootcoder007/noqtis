

# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="NOQTIS hex logo" />

<div align="center">
  
[![Website](https://img.shields.io/badge/website-noqtis.dev-12706b)](https://noqtis.dev/)
[![ci](https://github.com/rootcoder007/noqtis/actions/workflows/ci.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/ci.yml)
[![coverage](https://github.com/rootcoder007/noqtis/actions/workflows/cov.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/cov.yml)
[![R-CMD-check](https://github.com/rootcoder007/noqtis/actions/workflows/r.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/r.yml)
[![fuzz](https://github.com/rootcoder007/noqtis/actions/workflows/fuzz.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/fuzz.yml)
[![docs](https://github.com/rootcoder007/noqtis/actions/workflows/docs.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/docs.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16049/badge)](https://www.bestpractices.dev/projects/16049)
[![Release](https://img.shields.io/github/v/release/rootcoder007/noqtis?label=release&color=2ea44f)](https://github.com/rootcoder007/noqtis/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/noqtis?label=PyPI&color=3775a9)](https://pypi.org/project/noqtis/)
[![npm](https://img.shields.io/npm/v/noqtis?label=npm&color=cb3837)](https://www.npmjs.com/package/noqtis)
[![crates.io](https://img.shields.io/crates/v/noqtis?label=crates.io&color=f0b400)](https://crates.io/crates/noqtis)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.rootcoder007/noqtis?label=Maven%20Central&color=6f42c1)](https://central.sonatype.com/artifact/io.github.rootcoder007/noqtis)
[![Go Reference](https://pkg.go.dev/badge/github.com/rootcoder007/noqtis/bindings/go.svg)](https://pkg.go.dev/github.com/rootcoder007/noqtis/bindings/go)
[![r-universe](https://rootcoder007.r-universe.dev/badges/noqtis)](https://rootcoder007.r-universe.dev/noqtis)
[![COPR](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fcopr.fedorainfracloud.org%2Fapi_3%2Fpackage%2F%3Fownername%3Drootcoder007%26projectname%3Dnoqtis%26packagename%3Dnoqtis%26with_latest_build%3Dtrue&query=%24.builds.latest.state&label=COPR%20build&color=2ea44f)](https://copr.fedorainfracloud.org/coprs/rootcoder007/noqtis/)
[![OBS](https://build.opensuse.org/projects/home:rootcoder007/packages/noqtis/badge.svg?type=default)](https://build.opensuse.org/package/show/home:rootcoder007/noqtis)

<div align="center">

**English** · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

</div>

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals **(nɑːktɪs) seals the exact files behind a result with a post-quantum signature, so anyone can check later, offline, that nothing changed — or see exactly what did.**

</div>

![NOQTIS in a minute and a half: make a key, pin a table schema, seal a folder, check it, change one file, the check fails, then a table that no longer fits its schema; then the report sealed to two people and signed, a key kept in the key store, signed mail and an OpenPGP signature](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

A sealed folder (a capsule) carries a manifest of every file and a
signature over it, so a check finds any file that changed, was added or
removed, and shows which key sealed it. NOQTIS is one C11 library with no
dependencies, and a command-line tool. It implements ML-DSA (FIPS 204),
SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 and SHA-3, byte-identical to
the NIST test vectors, and HQC (experimental, matching its reference
known-answer files). For key encapsulation on plain, unstructured lattices
it has FrodoKEM (ISO/IEC 18033-2 Amd 2, all twelve parameter sets, every
reference known answer), and the hybrids X-Wing (X25519 with ML-KEM-768)
and X25519 or X448 with FrodoKEM. The
[KEM guide](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) says which to pick. It has bindings
for Python, JavaScript, R, Rust, Go and Java.

## What is claimed, tested and audited

The cryptography in NOQTIS is its own C, written for this project. It
does not hand the work to OpenSSL, liboqs or any other library.

Every push runs NIST's ACVP vectors and Project Wycheproof's against each
algorithm; the counts are on the
[security page](https://noqtis.dev/security/#test-vectors), and
`ctest --test-dir build` runs the same tests on your machine (see
[Build](#build)). Matching the vectors is not FIPS validation: NOQTIS has
no CAVP or CMVP certificate. The same CI compares NOQTIS with OpenSSL 3.5
on the same inputs, runs apt and dnf themselves against repositories
NOQTIS signed (Ubuntu 24.04, Debian 12, 13 and sid, and Fedora's rpm on
rpm-sequoia; the results are in
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)),
signs and verifies git commits and tags through `noqtis gpg`, and builds
the Linux release archives a second time on a fresh runner, failing if
the two builds differ by a byte.

Two kinds of proof cover parts of the code.
[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) shows that the parsers of untrusted bytes
(DER, base64, JSON) stay in bounds and never overflow, for every input
up to a stated size. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) proves the arithmetic
the C relies on: the reductions, roundings, NTT and encodings. Neither
is a proof of the whole C program, and each README says where its proofs
stop.

Nobody outside the project has audited the code yet.
[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) sets out a first, bounded
scope for an independent audit: key-file and sealed-record parsing, algorithm identity and
malformed input, with a published method and a reproducer for every
finding.

To report a vulnerability privately, see [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Protections

What NOQTIS does by default that OpenSSL 4.1.1, wolfSSL 5.9.4 and
liboqs 0.16.0 do not, each checked against their sources
([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) has the whole table and
where each cell comes from; nobody outside the project has reviewed
it):

| By default | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| ML-KEM decapsulation and ML-DSA signing masked (first order) | yes | no | no | no |
| Every signature verified before it is returned (fault check) | yes | no | opt-in, partial | no |
| Constant-time check (valgrind) and dudect in CI | every push | valgrind daily | not found | valgrind weekly |
| Hybrid and three-part profile KEMs and signatures | yes | hybrid KEMs for TLS | hybrid KEMs for TLS | no |

The protections cost time: on one x86-64 machine, before the faster
masking and the vector code of 0.3.0, masked ML-KEM-768 decapsulation
ran about 18 times slower than unmasked, and masked, checked ML-DSA-44
signing about 10 times slower than neither.
[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) says why, what changed since, and how to
get the table beside other libraries, and `noqtis speed` measures
noqtis on your machine. The ML-KEM
and ML-DSA code that liboqs ships has machine-checked proofs (CBMC over
all its C, HOL Light for its assembly) that NOQTIS does not have.

## API and ABI stability

0.3.0 is the first release whose C interface is meant to last. From it
on, the functions, types and constants of `include/noqtis.h` and
`include/nqd.h` keep their meaning, and the shared library keeps the
soname `libnoqtis.so.0` and the symbol version `NOQTIS_0`. A program
built against 0.3.0 runs against every later 0.x release: later
releases add to the interface and do not remove or change what is
there. CI compares each build's ABI with the last release (libabigail's
abidiff, `packaging/abi.sh`) and fails on an incompatible change. Files
that 0.3.0 writes (capsules, key files, signatures) stay readable by
later releases.


```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Security guarantees

- Every file the seal lists is in the folder, byte for byte: same size,
  same SHA-256 and same SHA3-256 (to change a file without changing both
  digests would need a collision in SHA-256 and in SHA3-256).
- No file was added, removed or renamed, and no link or special file was
  slipped in.
- The list itself is exactly what the holder of the secret key signed,
  with a signature (ML-DSA or SLH-DSA) designed to resist attacks by
  quantum computers, which would break RSA and elliptic-curve signatures.
- With `-p key.pub`, it was that key that sealed it; without `-p`, only
  that *someone* did (anyone can make a capsule that checks without
  `-p`), and the report says so.
- Anything NOQTIS cannot check is a failed check, never a silent pass.

It does **not** prove that a result is correct, when it was sealed
(unless it carries a timestamp), or who owns a key: see
[what a check proves](https://noqtis.dev/guides/others/)
and the [threat model](https://noqtis.dev/security/).

## Design principles

- **Evidence that outlives its certificates**: `noqtis ers` keeps an RFC 4998
  evidence record beside the seal, renewed before a time-stamping
  authority's certificate expires or a hash weakens, so when a folder was
  sealed stays provable for decades.
- **First-order masking**: ML-DSA signing, ML-KEM and HQC
  decapsulation (FrodoKEM's is constant time, not masked), SLH-DSA's secret-keyed hash and Ed25519 signing work on
  two random shares of the key, checked by a simulated first-order power
  analysis (TVLA) in CI; no measurement on hardware has been made.
- **Signatures checked before release**: with a key file of version 2
  (`noqtis keygen` and `noqtis passwd` write it from 0.3.0), a single fault
  in any stored byte of a signing key, or a single skipped check while it
  signs, ends in NQEFLT and no signature is released. Outside this
  check are two coordinated faults, keys on a token, KEM keys, and
  version 1 keys, whose randomness-only fields can still give a valid
  signature.
- **A self-test**: `noqtis selftest` (and `nqselftest()` in every binding)
  runs known answers for every algorithm family (SLH-DSA by its key
  generation only; `nqselftest(3)` lists the tests) in about a tenth of a
  second.
- **HTTPS with nothing else**: `noqtis get` and `nqhreq` (in every
  binding except JavaScript) fetch over TLS 1.3, or TLS 1.2 for a server
  without it, with the library's own TLS client and the system's trust
  anchors (on macOS the Keychain's trust settings): no OpenSSL, no
  libcurl, one deadline over the whole request, an http:// proxy when
  asked ([what it checks](https://noqtis.dev/security/)).
- **Ciphers and hashes for other protocols**: AES-SIV (RFC 5297) and
  AES-GCM-SIV (RFC 8452), which stay safe when a nonce repeats, the
  ChaCha20 stream cipher (RFC 8439, unauthenticated), and KangarooTwelve
  (RFC 9861), each in every binding and checked against its RFC.
- **Vector code chosen at run time**: on x86-64, AVX2 paths (ML-KEM and
  ML-DSA transforms, Keccak, SHA-256, FrodoKEM, the masking) and the SHA
  extensions are in every build and used when the processor has them;
  on arm64, the SHA-256 instructions. They give the same bytes as the
  portable C, which the tests check both ways; `NOQTIS_NOSIMD=1` turns
  them off.
- **Embedded**: `-DNQFREE=ON` builds the algorithms alone, for firmware and
  kernels: no operating system, randomness from the caller, and no
  allocator except for Argon2id, which takes one from the caller
  (`nqsetal`).

## Mail, key management and hardware tokens

The same keys also sign and encrypt for people, in the formats mail and
key tools already read:

- **Several recipients, and signed**: `noqtis box -p ann.pub -p bob.pub -s me`
  seals a file to several people at once, signed by its sender; any one
  of them opens it.
- **A key store**: `noqtis keys` keeps other people's public keys under
  their names, certifies them, and finds a key by its e-mail address.
- **S/MIME and CMS**: `noqtis cert` writes X.509 certificates for noqtis
  keys, and `noqtis smime` signs and encrypts mail with ML-DSA, SLH-DSA
  and ML-KEM.
- **OpenPGP**: `noqtis pgp` makes version 6 keys (RFC 9580) with the
  post-quantum algorithms of RFC 9980, and
  signs, verifies, encrypts and decrypts with them.
- **Signed repositories, commits and releases**: `noqtis gpg` and
  `noqtis gpgv` take the command lines git, apt and rpm give gpg, with
  those keys; `noqtis apt sign` and `noqtis rpm sign` sign a repository
  with two keys of different families (ML-DSA-87+Ed448 and SLH-DSA),
  and `noqtis apt hook install` makes apt check them
  ([guide](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Keys on a token**: `noqtis token` signs and decapsulates with keys
  that stay on a PKCS #11 token (a smart card or a hardware security
  module), and `noqtis seal --token` seals a folder with one.
- **Disks and vaults without a hardware counter to reset**:
  `noqtis vault` keeps folders in one encrypted file that every system
  opens without a driver, and `noqtis luks` unlocks LUKS2 volumes through
  a cryptsetup token plugin. Both open with a passphrase through Argon2id
  at 1 GiB and every factor enrolled (FIDO2 hmac-secret, a PKCS #11 key,
  a key file), never through a lockout counter alone, with a
  post-quantum recovery key (`noqtis recovery`); new passphrases are
  estimated and weak ones refused
  ([guide](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Passphrase-protected keys**: Argon2id by default, or
  PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) where rules require it;
  `noqtis passwd` changes the passphrase.
- **Text armor**: `sign -a` and `box -a` write a signature or a sealed
  file as text (RFC 7468), to paste into a message.

## Data provenance

A capsule can also say where its data came from and what shape it has,
in a data record (`noqtis.data.json`) that the seal covers like any
other file:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

The data layer (`nqd.h`, `-lnqd`) is a separate library on the public
API, outside the core; see `noqtis-data(1)` and
`noqtis-data(5)`.

`noqtis seal --env` also records the machine the results were made on
(OS release, packages, kernel settings, hashes of chosen files) as
`noqtis.env.json`, and `noqtis check --env-diff` lists how the checking
machine differs; see `noqtis-env(1)` and
[docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

The repository is also a GitHub Action (`action.yml`): it builds `noqtis`
from its own source (cached), puts it on `PATH`, and seals, checks or
reports on a capsule folder, or checks its data for drift and its sources
for changes, on Linux, macOS and Windows runners.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Every input and output (`ok`, `status`, `verified`, `changed`, `failed`,
`report`, `json`, ...) is in the [CI guide](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Install

From a package:

```sh
brew install rootcoder007/noqtis/noqtis          # macOS and Linux
scoop bucket add noqtis https://github.com/rootcoder007/scoop-noqtis
scoop install noqtis/noqtis                      # Windows
docker pull ghcr.io/rootcoder007/noqtis          # container
pip install noqtis                               # Python
npm install noqtis                               # Node, Deno, Bun, browsers
cargo add noqtis                                 # Rust
go get github.com/rootcoder007/noqtis/bindings/go@latest   # Go (cgo)
```

```r
install.packages("noqtis", repos = c("https://rootcoder007.r-universe.dev",
                                     "https://cloud.r-project.org"))
```

Java (JDK 22 or later) takes `io.github.rootcoder007:noqtis` from Maven
Central; the library is inside the jar. Each release also has archives for
Linux, macOS and Windows, with `install.sh` and `install.ps1` as separate
files beside them: the scripts download the right archive, check it and
install it. To install from an archive you already have, copy its `bin/`,
`include/`, `lib/` and `share/` into a prefix such as `/usr/local`. There
are RPMs and debs on Fedora COPR and the openSUSE Build Service.

To update the command later, run `noqtis update`: it upgrades a Homebrew
copy with brew, names the package manager that owns any other packaged copy,
and replaces a copy the install scripts made with the newest release, checked
against its signed `SHA256SUMS`. When GitHub cannot be reached, the release
files are also served at `https://noqtis.dev/rel` (a daily copy
of the latest release); `NOQTIS_BASE=https://noqtis.dev/rel`
points the install scripts there.

From this repository:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

The recipes for Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void and
Wolfi are in `packaging/`, and those for other collections (Nixpkgs,
conda-forge, Conan, vcpkg, winget and more) in `packaging/community/`.
The AUR has the package. The
[install page](https://noqtis.dev/start/install/) lists every channel
with its status.

## Build

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` skips the tests; `-DNQFREE=ON` builds the freestanding,
algorithms-only library (it needs at most `memcpy`, `memmove`, `memset`
and `strcmp`, at every optimization level, which CI checks with GCC and
clang on x86-64 and arm64; Apple's clang adds `bzero` for a macOS kext;
give it a random source with `nqsetrng` and, for Argon2id, an
allocator with `nqsetal`). The install gives the `noqtis` tool,
`libnoqtis`, `noqtis.h`, `noqtis.pc`, a CMake package and the manual pages
(`-DNQMAN=OFF` skips them), and the data layer `libnqd` and `nqd.h`
(`-DNQDATA=OFF` skips them). Other projects build against it with
`pkg-config --cflags --libs noqtis` or
`find_package(noqtis CONFIG)` and `target_link_libraries(... noqtis::noqtis)`.

The same seal and check from C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

```c
#include <noqtis.h>
static uint8_t pk[1952], sk[4032];   /* ML-DSA-65 key sizes, see nqssize() */
nqrep *rep = NULL;
int rc = nqskg(NQMLDSA65, pk, sizeof pk, sk, sizeof sk);
if (rc == NQOK)
  rc = nqseal3("results", NQMLDSA65, sk, sizeof sk, pk, sizeof pk, NULL,
               NULL, 0, NULL, 0);   /* format 3, as noqtis seal writes */
nqwipe(sk, sizeof sk);
if (rc == NQOK)
  rc = nqchk("results", pk, sizeof pk, &rep);   /* NQOK, or NQEVRFY + report */
nqrepfree(rep);
```

## Documentation

- The site: <https://noqtis.dev/>: getting started, guides, a tutorial for
  [C](https://noqtis.dev/guides/c/),
  [Python](https://noqtis.dev/guides/py/),
  [JavaScript](https://noqtis.dev/guides/js/),
  [R](https://noqtis.dev/guides/r/),
  [Rust](https://noqtis.dev/guides/rust/),
  [Go](https://noqtis.dev/guides/go/) and
  [Java](https://noqtis.dev/guides/java/), the capsule format,
  the C, Python, JavaScript, R, Rust, Go and Java API references, the
  command line, and
  [why post-quantum provenance now](https://noqtis.dev/explain/why/).
- Manual pages, installed with the library: `man noqtis`, `man noqtis-seal`,
  `man noqtis-inspect`, `man noqtis-timestamp`,
  `man nqsign`, `man noqtis-capsule` (sources in [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- The capsule format specification:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); the data record format:
  [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Which key encapsulation to choose (structured or unstructured lattices,
  codes, hybrids), and how to change it later:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Post-quantum signed apt and rpm repositories, for maintainers and
  users, with what each apt, rpm and dnf release does with them:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Disk and vault encryption, the threat model (evil maid, bootkits,
  rollback) and how it differs from a TPM-only BitLocker:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Runnable examples: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), compiled and run in CI.

## Contributing, security, citing

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): build, tests, commit style and the
  rules for the code. Everyone follows the
  [Code of Conduct](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): report a vulnerability privately.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): how to cite NOQTIS.

## Acknowledgements

NOQTIS implements published standards and is checked against other
people's work.

- The algorithms are those of NIST's FIPS 203 (ML-KEM), FIPS 204 (ML-DSA)
  and FIPS 205 (SLH-DSA), which standardise the designs of the
  CRYSTALS-Kyber, CRYSTALS-Dilithium and SPHINCS+ teams; HQC, by its
  submitters to the NIST process; FrodoKEM, by the FrodoKEM team, whose
  reference implementation's known answers noqtis matches; X-Wing, by
  Connolly, Schwabe and Westerbaan; SHA-2 and SHA-3 (FIPS 180-4, FIPS 202);
  and Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe and Yang).
- The test vectors are NIST's, from the Automated Cryptographic Validation
  Protocol, and those of Project Wycheproof.
- The checks run on CBMC (bounded proofs), Lean 4 and Mathlib (proofs of
  the arithmetic), dudect and Valgrind (timing), libFuzzer and
  ClusterFuzzLite (fuzzing) and OpenSSL 3.5 (agreement on the same
  inputs).
- Timestamps and evidence records follow RFC 3161 and RFC 4998.

Thanks, too, to the people who gave their time: Uwe Ligges and his
colleagues at CRAN; Jeroen Ooms, for R-universe; Mark Padgham and Mauro
Lepore, in rOpenSci's review, whose reviews and tools shaped the checks
here; the Fedora community, and especially its system administrators,
for their help with COPR; the maintainers of the CRAN Task Views and of
the distributions' package collections who answered and reviewed the
requests; and everyone
who reviewed this work.

## Licence

Licensed under either of

- the Apache License, Version 2.0, with the LLVM exception
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), or
- the MIT license ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>),

at your option (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

The MIT option makes noqtis usable where the Apache License alone is not:
the Linux kernel takes code under licences compatible with the GPL version
2, among them MIT, and not under Apache-2.0 alone. Closed products, other
kernels and drivers may use either licence. The kernel build
(`-DNQKERN=ON`) keeps every stack frame within 1 KiB and takes its working
memory from the caller's allocator; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) has a Linux module, a
library for Windows drivers and a macOS kext built on it. The Linux module
registers its signatures (ML-DSA, SLH-DSA, Ed25519) and X25519/X448 with
the kernel crypto API.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
