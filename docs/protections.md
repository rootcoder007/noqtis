<!--
SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
Copyright 2026 Vansh Singh Ruhela (rootcoder007)
-->
# Protections

What noqtis does by default to protect secrets and to catch its own
mistakes, beside what OpenSSL, wolfSSL and liboqs do by default. Every
cell was checked against the source tree or the documentation of the
release named in its column (the notes under the table give the file
or page); none is from memory. "Default" means what a program gets from
the library as built with its own default options, without choosing a
mode or a configure flag.

The versions checked: noqtis at the commit this file is in; OpenSSL
4.1.1 (release tarball, SHA-256 `cb6a1080...fc62`, and the
`openssl-4.1.1` tag's `.github/workflows` on GitHub); wolfSSL 5.9.4
(`v5.9.4-stable`, signature by the wolfSSL key `A2A4 8E7B ... 9677`
checked); liboqs 0.16.0 (tag `0.16.0`, commit `5a1a854b`). The system
OpenSSL 3.5.9 that `docs/perf.md` also times was not reviewed row by
row; the OpenSSL column is 4.1.1's.

**Not reviewed externally.** These are the project's own readings of
four code bases. Nobody outside noqtis has checked this table, and
nobody outside the project has audited noqtis
([README](../README.md#what-is-claimed-tested-and-audited)). A "yes"
says a mechanism exists and is on; it does not say the mechanism is
sufficient, and a "no" does not say a library is unsafe: most of these
protections answer attacks (power analysis, fault injection) that need
physical access to the device.

| Protection | noqtis | OpenSSL 4.1.1 | wolfSSL 5.9.4 | liboqs 0.16.0 |
|---|---|---|---|---|
| First-order masking of ML-KEM decapsulation | yes [1] | no [12] | no [21] | no [31] |
| First-order masking of ML-DSA signing | yes [2] | no [12] | no [21] | no [31] |
| Masking of Ed25519 signing | yes [3] | no [12] | no [21] | n/a (no Ed25519) |
| Signature checked before it is returned (fault check) | yes, every signature algorithm [4] | no [13] | opt-in, partial [22] | no [31] |
| Hybrid KEMs and combiners | X-Wing, X25519/X448 + FrodoKEM, three-part profile KEMs [5] | X25519MLKEM768 and others, for TLS [14] | X25519MLKEM768 and others, for TLS [23] | no [32] |
| Three-part (or composite) signatures | profile signatures, composite ML-DSA [5] | no [14] | opt-in dual-algorithm certificates [23] | no [32] |
| Constant-time check under valgrind in CI | every push [6] | daily [15] | not found [24] | weekly [33] |
| dudect timing test in CI | every push, short; weekly, long [6] | not found [16] | not found [24] | not found [33] |
| Simulated TVLA of the masked code | every push [6] | n/a | n/a | n/a |
| Machine-checked proofs | CBMC (parsers), Lean (arithmetic) [7] | not found [16] | not found [24] | in the upstream ML-KEM and ML-DSA code it ships: CBMC (all C) and HOL Light (assembly) [34] |
| Fuzzing in CI | every push and pull request; not in OSS-Fuzz [8] | yes, and OSS-Fuzz [17] | OSS-Fuzz [25] | 30 s per push, and OSS-Fuzz [35] |
| NIST ACVP vectors / Wycheproof / KATs | all three [9] | ACVP and Wycheproof for ML-DSA, KATs [18] | KATs, an ACVP harness option [26] | KATs, ACVP and Wycheproof [36] |
| Refuses unknown critical X.509 extensions | yes [10] | yes [19] | yes [27] | n/a (no X.509) |
| Secrets wiped after use | yes [10] | yes [19] | yes [27] | yes [37] |
| Freestanding / kernel build | `NQFREE`, `NQKERN` [11] | no [20] | opt-in `--enable-linuxkm` [28] | no |
| No dependencies | yes [11] | yes (libc) | yes (libc) | uses OpenSSL for SHA-2 and AES by default [38] |

Where a peer does better: the ML-KEM and ML-DSA code in liboqs (and, by
the mlkem-native README, in AWS-LC) comes from mlkem-native and
mldsa-native, whose C is proved
memory- and type-safe with CBMC as a whole and whose x86-64 and AArch64
assembly is proved correct and constant-time in HOL Light [34]. noqtis's
CBMC proofs cover only its parsers of untrusted bytes, its Lean proofs
only the arithmetic the C relies on, and its constant-time evidence is
testing (valgrind, dudect), not proof. OpenSSL, wolfSSL and liboqs are
older, far more widely deployed and have been reviewed by many more
people. noqtis has no CAVP or CMVP certificate (`docs/security.md`,
"Test vectors").

What the protections cost in speed is in [docs/perf.md](perf.md), which
times noqtis with them (its default) and, through internal functions,
without the masking and the check after signing.

## Notes

noqtis (paths in this repository):

1. `include/noqtis.h`, the comment above `nqdec`: "ML-KEM and HQC
   decapsulation are masked with fresh randomness"; `src/mlkem/mlkem.h`,
   `nqmkdec` ("masked (the default)") against `nqmkdecp`; HQC the same
   in `src/hqc/hqc.h`. FrodoKEM decapsulation is constant time but not
   masked (the same comment).
2. `src/mldsa/mldsa.h`: "Signing is first-order masked (two shares)";
   `nqsign` calls the masked signer (`NQMDMASK`, `src/api/sig.c`).
3. `src/ed/ed.h`: Ed25519 signing "is first-order masked against power
   and electromagnetic analysis". Ed448 (used only inside the
   SLH-DSA-SHAKE-256s+ML-DSA-87+Ed448 profile and OpenPGP) is constant
   time but not masked (`src/ed/ed448.c`). `docs/security.md`, section
   "Constant time and masking", also lists SLH-DSA's secret-keyed hash.
4. `docs/security.md`, "Signatures are checked before release": ML-DSA
   (`src/mldsa/sign.c`, "The checks before release"), SLH-DSA
   (`src/slh/slh.c`), Ed25519 (`src/ed/ed.c`) and every part of a
   hybrid; a failed check zeroes the signature and returns `NQEFLT`.
   `tests/flt/tflt.c` injects the faults.
5. `include/noqtis.h`, `nqkalg` (X-Wing, X25519/X448 with FrodoKEM, the
   profile KEMs `NQKCSTD`, `NQKCMAX`, `NQKCMAXH`, whose secret is
   SHAKE256 of every part's secret) and `nqsalg` (the ML-DSA + Ed25519
   sets and the three-part profile signatures `NQPSTD`, `NQPMAX`, all of
   whose parts must verify); composite ML-DSA (RFC 10073) in
   `docs/security.md`, "Test vectors".
6. `.github/workflows/ct.yml`: jobs `ctgrind` (valgrind memcheck with
   secrets marked undefined, `tests/t*ct.c`), `dudect` (`ct/dd.c`) and
   `tvla` (`ct/tv.c`) on every push to main and every pull request,
   long runs weekly. The TVLA is a simulation over the values the code
   computes, not measured power; see `docs/security.md`. The runners
   have AVX2, so `ctgrind` checks the vector code, and runs each test a
   second time with `NOQTIS_NOSIMD=1` for the portable C. dudect times
   Ed25519 key generation and signing and the X25519 and X448 ladders
   and combs as well.
7. `proofs/cbmc/` (`.github/workflows/cbmc.yml`, every push) and
   `proofs/lean/`; their READMEs say where each proof stops.
8. `fuzz/`, `.github/workflows/fuzz.yml` (every push and pull request),
   including the differential targets `fsimd`, `fec` and `fe4`, which
   compare the vector code and the 64-bit fields with the portable C;
   `docs/security.md`, "Other testing": OSS-Fuzz declined the project
   for now.
9. `tests/vectors/` (ACVP, Wycheproof, the HQC and FrodoKEM reference
   answers); `docs/security.md`, "Test vectors".
10. `src/der/x509.c` returns `NQENOSUP` for "a critical extension not
    handled here"; `docs/security.md`, "Design choices that limit
    damage": fail closed, secrets wiped on every path (`nqwipe`).
11. `CMakeLists.txt`, options `NQFREE` and `NQKERN`
    (`.github/workflows/kern.yml`); "No third-party code at run time"
    (`docs/security.md`).

OpenSSL 4.1.1 (paths in the release tarball):

12. No masking code (secret shares, blinding) found in
    `crypto/ml_kem/ml_kem.c`, `crypto/ml_dsa/` or
    `crypto/ec/curve25519.c`. The ML-KEM and ML-DSA code is written to
    be constant time and marks its secrets (`CONSTTIME_SECRET`,
    `CONSTTIME_DECLASSIFY`) for the valgrind check of [15].
13. `crypto/ml_dsa/ml_dsa_sign.c`: signing returns the signature
    without verifying it.
14. `providers/implementations/kem/mlx_kem.c` (X25519MLKEM768 and the
    other ML-KEM hybrids, registered in `providers/defltprov.c`); no
    composite or multi-part signature in
    `providers/implementations/signature/`.
15. `.github/workflows/ct-validation-daily.yml` at tag `openssl-4.1.1`:
    a daily build with `enable-ct-validation` whose tests run under
    valgrind (`OSSL_VALGRIND_CT=yes`), with and without assembly.
16. No dudect, TVLA or proof tooling found in the tree or the
    workflows.
17. `fuzz/`, `.github/workflows/fuzz-checker.yml` and `oss-fuzz.yml`;
    the project is in OSS-Fuzz (`google/oss-fuzz`, `projects/openssl`).
18. `test/recipes/30-test_evp_data/evppkey_ml_dsa_keygen.txt` ("ACVP
    test data for ML-DSA keyGen"), `evppkey_ml_dsa_*_wycheproof_*.txt`.
19. `crypto/x509/x509_vfy.c`, `X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION`;
    `OPENSSL_cleanse` throughout `crypto/ml_kem/ml_kem.c` and
    `crypto/ml_dsa/ml_dsa_sign.c`.
20. `INSTALL.md` describes no freestanding or kernel build (its kernel
    entries are Kernel TLS offload).

wolfSSL 5.9.4 (paths in the `v5.9.4-stable` tree):

21. No masking code (secret shares, blinding) found in
    `wolfcrypt/src/wc_mlkem.c`, `wc_mldsa.c` or `ed25519.c`. `configure.ac` `--enable-harden` (default on) gives
    timing resistance and RSA blinding.
22. `configure.ac`, `--enable-faultharden` ("default: disabled") turns
    on `WOLFSSL_CHECK_SIG_FAULTS`, `WC_MLKEM_FAULT_HARDEN` and
    `WC_MLDSA_FAULT_HARDEN`; `src/tls13.c` documents
    `WOLFSSL_CHECK_SIG_FAULTS` as "Verify signature after ECC signing,
    default: off". The ML-DSA hardening in `wolfcrypt/src/wc_mldsa.c`
    checks internal pointers, not the signature.
    `wolfcrypt/src/ed25519.c`, `WOLFSSL_EDDSA_CHECK_PRIV_ON_SIGN`
    ("Default: OFF") compares the private key before and after signing;
    it does not verify the signature.
23. `wolfssl/ssl.h`, `WOLFSSL_X25519MLKEM768` and the other hybrid
    groups; dual-algorithm certificates behind `WOLFSSL_DUAL_ALG_CERTS`.
24. `configure.ac` `--enable-valgrind` runs the unit tests under valgrind
    for memory errors; no constant-time check, dudect or proof tooling
    found in `.github/workflows/`.
25. The project is in OSS-Fuzz (`google/oss-fuzz`, `projects/wolfssl`).
26. `wolfcrypt/test/test.c` and `tests/api/test_mlkem.c`,
    `test_mldsa.c`, `test_slhdsa.c`; the `ACVP_VECTOR_TESTING` build
    option.
27. `wolfcrypt/src/asn.c`, `ASN_CRIT_EXT_E` for an unknown critical
    extension; `ForceZero` throughout `wc_mlkem.c` and `wc_mldsa.c`.
28. `configure.ac`, `--enable-linuxkm` ("Enable Linux Kernel Module
    (default: disabled)").

liboqs 0.16.0 (paths in the `0.16.0` tree):

31. Its ML-KEM and ML-DSA are mlkem-native and mldsa-native
    (`src/kem/ml_kem/mlkem-native_*`, `src/sig/ml_dsa/mldsa-native_*`),
    whose READMEs say: "targets resistance against timing side-channels
    only. Other attack classes, such as power and electromagnetic
    side-channels ... or fault-injection attacks, are currently out of
    scope."
32. No hybrid KEM or composite signature in `src/`; the hybrids of the
    Open Quantum Safe project live in oqs-provider, a separate project.
33. `tests/test_constant_time.py` (valgrind) in
    `.github/workflows/extended.yml`, called by `weekly.yml` every week;
    no dudect.
34. mlkem-native and mldsa-native READMEs, "Formal Verification":
    https://github.com/pq-code-package/mlkem-native and
    https://github.com/pq-code-package/mldsa-native (v2.1.0 checked).
    The proofs are of the upstream code liboqs copies.
35. `.github/workflows/basic.yml`, job `fuzzbuildcheck` ("Short fuzz
    check (30s)"); the project is in OSS-Fuzz (`projects/liboqs`).
36. `tests/KATs/`, `tests/test_acvp_vectors.py`,
    `tests/test_wycheproof_vectors.py`.
37. `src/common/common.h`, `OQS_MEM_cleanse` and `OQS_MEM_secure_free`.
38. `CONFIGURE.md`, `OQS_USE_OPENSSL`: by default `OQS_USE_SHA2_OPENSSL`
    and (outside distribution builds on x86-64) `OQS_USE_AES_OPENSSL`
    are on.
