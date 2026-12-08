<!--
SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
Copyright 2026 Vansh Singh Ruhela (rootcoder007)
-->
# Performance

How fast noqtis is, beside the other open-source libraries that
implement its algorithms, and why. The protections that cost the time
are in [docs/protections.md](protections.md).

## Measuring on your machine

`noqtis speed` ([noqtis-speed(1)](../man/noqtis-speed.1)) times every
algorithm of the build you have, on one thread, with the protections on
as they are by default:

```sh
taskset -c 2 noqtis speed ML-KEM-768 ML-DSA-65 sha256
noqtis speed --seconds 0.5 --json > speed.json
```

`.github/workflows/speed.yml` runs `noqtis speed --json` every week on
an x86-64 Linux and an arm64 macOS runner and keeps the JSON as an
artifact.

## noqtis beside its peers

The table comes from `.github/workflows/peers.yml`, run weekly and on
demand:

```sh
gh workflow run peers.yml          # then, when it has finished:
gh run download --name peers-table # table/peers.md, results.json
```

Its `build` jobs install the peers with `dev/bench/peers.sh` (every
archive checked against a pinned SHA-256 and, where the project signs
its releases, a pinned OpenPGP key; every git checkout against a pinned
commit) and cache them. Its `bench` job restores them all on one runner
and runs `dev/bench/run.sh`: noqtis (Release) and one driver per peer
(`dev/bench/<peer>/`), each operation timed for one second after one
untimed call, three runs interleaved, pinned to one core, the median
kept. Signatures are over a 32-byte message, pure, with an empty
context, hedged where the library signs that way by default; hashes
digest 16 KiB per call (SHAKE128 to 32 bytes, SHAKE256 to 64). The
`table` job writes the Markdown tables: rows algorithm and operation,
columns libraries, the fastest of a row in bold, and noqtis's default
over the fastest.

**GitHub's runners are shared virtual machines.** Other tenants, the
hypervisor and frequency changes move the clock, and the CPU model
differs between runs; each table says which CPU it ran on. Compare
libraries within one table, not one week's table with another's. For
numbers you can rely on, run `dev/bench/run.sh` on a quiet machine of
your own (`PEERS=<dir> dev/bench/peers.sh`, then
`PEERS=<dir> dev/bench/run.sh`).

### Columns

- **noqtis**: the public API, defaults: ML-KEM and HQC decapsulation
  masked, ML-DSA and Ed25519 signing masked, every signature checked
  before it is returned.
- **noqtis-off**: the same code without the protections it can leave
  out, through internal functions of the static library (not API, not
  for programs): ML-KEM and HQC decapsulation unmasked (still constant
  time); ML-DSA signing unmasked and without the check after signing.
  noqtis offers no build option or API to turn its protections off, so
  this column exists only to show what they cost.
- **noqtis-nomask**: ML-DSA signing unmasked but still checked, which
  splits the cost of the masking from that of the check.
- X25519, X448 and Ed448 have no public function of their own in noqtis
  (they are parts of its hybrids); their rows use the internal ones.
  Ed448 signing is not masked and, called alone, not checked.

### Peers

C: OpenSSL (the runner's system copy, 3.0 on Ubuntu 24.04, and 4.1.1),
LibreSSL 4.4.1, BoringSSL 0.20261105.0, AWS-LC 5.15.0, wolfSSL 5.9.4,
liboqs 0.16.0, mlkem-native and mldsa-native 2.1.0, PQClean (commit
0586a82), SymCrypt 103.13.0, HACL* (hacl-packages commit 05c3d8f),
Botan 3.14.1, Crypto++ 8.9.0, Mbed TLS 4.3.0 (TF-PSA-Crypto 1.3.0),
libsodium 1.0.22, Monocypher 4.0.3, TweetNaCl 20140427, Nettle 4.0,
Libgcrypt 1.12.5, BearSSL 0.6, LibTomCrypt 1.18.2. Rust: RustCrypto
(ml-kem 0.3.4, ml-dsa 0.1.2, slh-dsa 0.2.0, ed25519-dalek 3.0.0,
x25519-dalek 3.0.0, ed448-goldilocks 0.14.0-pre.15, x448 0.6.0, sha2
0.11.3, sha3 0.12.0, shake 0.1.0), ring 0.17.14, aws-lc-rs 1.19.0,
libcrux 0.0.12, fips203/204/205 0.5.0. Go 1.27.4's standard library and
CIRCL 1.6.5. Java: Bouncy Castle 1.87 (its lightweight API) on Temurin
25.0.5.1, each operation run untimed for as long as it is then timed,
so that the JIT has compiled it. The exact configure flags are in
`dev/bench/peers.sh` and the compile lines in `dev/bench/run.sh`.

Each library runs what it has. Where a name means different things, the
row says the closest: liboqs's HQC-1/3/5 (the 2025 specification) fill
the HQC-128/192/256 rows, PQClean's HQC is the 2023 round-4 version,
HACL*'s FrodoKEM is the round-3 KEM; PQClean's SPHINCS+ (round 3, not
FIPS 205) is left out. Not covered: NSS (its build and PKCS #11
interface are not wired into the drivers yet), s2n-tls (its
cryptography is AWS-LC's), Python wrappers (they call libraries already
here), and macOS arm64 for the peers (the drivers use Linux's
`getrandom`).

<!-- The table of the first run of peers.yml goes here. -->
*The table will be filled in from the first run of `peers.yml`.*

## Reading the numbers

Measured on l14 (Intel Core i5-10310U, Linux 7.3.7, GCC 16.2.1, Release)
while the machine was heavily loaded, so the ratios, not the absolute
numbers, are what to take from these:

| Operation | noqtis (default) | without the protection | factor |
|---|---:|---:|---:|
| ML-KEM-768 decapsulation | 161 ops/s | 2978 ops/s unmasked | about 18 |
| ML-DSA-44 signing | 35 ops/s | 170 unmasked but checked, 369 neither | about 5 and 10 |
| HQC-128 decapsulation | 18 ops/s | 207 ops/s unmasked | about 11 |

Where noqtis is slower, and why:

- **Masking.** Masked ML-KEM decapsulation re-encrypts in two shares
  and needs a masked comparison and masked decoding; masked ML-DSA
  signing carries two shares of s1, s2 and y through the NTTs and
  rejection checks. This is most of the gap to the fastest libraries in
  decapsulation and signing, and it is the price of first-order
  resistance to power and electromagnetic analysis, which none of the
  peers offers by default.
- **The check after signing.** Every signature is verified, twice, and
  the public key is derived again from the secret key before release;
  for Ed25519 that is a second masked key derivation and a full
  verification (about 1.6 to 2 times the cost of signing,
  `docs/security.md`).
- **Portable C.** The current noqtis is portable C11 with no SIMD:
  its NTTs, Keccak and SHA-2 run without AVX2 or the SHA extensions,
  where most peers use vectorised or assembly code selected at run
  time. This is why key generation, encapsulation, verification and
  the hashes, which have no masking, are slower too.

Where noqtis is close: operations that are dominated by hashing in
portable code everywhere (SLH-DSA in several peers is portable C as
well), and the FrodoKEM and HQC rows, where few peers have optimised
code.

### Vectorised code (to be updated)

<!-- perf-simd: the SIMD work updates this section and the table. -->
Runtime-selected AVX2 (x86-64) and NEON (arm64) paths for Keccak, the
ML-KEM and ML-DSA NTTs and SHA-2 are in progress, with the portable C
kept and tested. This section will give the before and after numbers
from `peers.yml` when they land.
