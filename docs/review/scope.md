<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright 2026 Vansh Singh Ruhela (rootcoder007) -->

# Independent review: a first scope

NOQTIS 0.3.0 is an alpha: its cryptography is written from scratch, it is
tested heavily, and no one outside the project has audited it. This page
is a bounded scope for a first independent review, written so that a
reviewer, or an organisation funding one (an application to OSTIF is in),
can quote it as it is. It follows a reviewer's suggestion: a scoped review
with a published method and reproducible findings is worth more than a
general endorsement, and key-file and sealed-record parsing, algorithm
identity and malformed input make a good starting scope.

The threat model, and what NOQTIS does and does not protect, are in
[docs/security.md](../security.md#threat-model).

## In scope

### 1. Key-file parsing

Every reader of key material an attacker might hand to NOQTIS.

| Format | Where | Entry points |
|---|---|---|
| NOQTIS key files, versions 1 and 2 ([spec](../spec/keyfile.md)) | `cli/key.c`; each binding's reader (Python `noqtis.keyfile`, and the others) | `noqtis keygen`, `sign`, `verify`, `seal`, `check`, `enc`, `dec` |
| Keys under a passphrase (Argon2id, AEAD) | `src/api/`, `src/hash/a2.c` | `nqpwdec`, `nqpwenc2` |
| OpenPGP keys and certificates, version 6 | `src/pgp/pgp.c` | `nqpgpinfo`, `nqpgpsign`, `nqpgpvrfy`, `nqpgpjoin`, `nqpgpstrip`, `nqpgpdearm` |
| X.509 certificates and keys | `src/der/` | `nqcprs`, `nqchain`, `nqxspki` |

### 2. Sealed-record parsing

Every reader of a signed or encrypted record from someone else.

| Record | Where | Entry points |
|---|---|---|
| Capsules: manifest, seal, proofs ([spec](../spec/capsule.md)) | `src/cap/` | `nqchk`, `nqchkx`, `nqchkp`, `nqinsp` |
| Sealed streams (`noqtis box`), one and several recipients | `src/box/kf.c`, `km.c` | `nqkfdini`, `nqkfdupd`, `nqkfdfin`, `nqkmd*` |
| Sealed messages ([spec](../spec/msg.md)) | `src/box/ks.c` | `nqkopen` |
| OpenPGP messages and signatures | `src/pgp/pgp.c` | `nqpgpvrfy`, `nqpgpdec` |
| CMS / S/MIME, timestamp tokens, evidence records | `src/cms/`, `src/der/` | `nqsmvrfy`, `nqtsput`, `nqersput` and their readers |
| Vaults and encrypted bundles | `cli/vlt.c`, `cli/pack.c` | `noqtis vault`, `noqtis pack check --key` |

### 3. Algorithm identity

That every name and identifier selects exactly the algorithm it names:
the `-a` names of the command line, `nqsalg` and `nqkalg`, the OpenPGP
algorithm IDs, X.509 OIDs (including composite ML-DSA, RFC 10073), TLS
signature schemes and the profile composites. The failure to look for is
a quiet substitution: a related scheme with the same key and signature
sizes, such as pre-standard SPHINCS+ in place of SLH-DSA, which every
size check passes and no other implementation verifies.

### 4. Malformed input

Wrong-length keys, signatures and ciphertexts; empty input; input cut
short or extended; trailing data; values out of range; nesting and
counts at their limits. Every reader in 1 and 2 must refuse these with
an error, never read outside its buffer, never accept, and never crash.

## Out of scope for this review

- The TLS client and HTTP (`src/tls/`, `src/web/`), which had their own
  review in 0.3.0.
- The data layer (`nqd/`), outside the core.
- Side channels beyond what [docs/security.md](../security.md#constant-time-and-masking)
  claims and measures.
- The bindings, except where they pass input to the library unchecked.
- Performance, and the command line's wording.

## What already exists to start from

| Evidence | Where |
|---|---|
| Known-answer tests per parameter set: NIST ACVP and Project Wycheproof, which check identity as well as correctness | `tests/vectors/`, [security.md](../security.md#test-vectors) |
| The algorithm-name table checked name by name | `tests/tapi.c` |
| RFC 9980 (post-quantum OpenPGP) and RFC 10073 (composite ML-DSA) samples and vectors | `tests/cli/gpg.sh`, `tests/tcomp.c` |
| Fuzz targets for every reader in 1 and 2: `fkey`, `fpw`, `fpgp`, `fpq87`, `fgpg`, `fx509`, `fder`, `fcap`, `fkf`, `fkm`, `fks`, `fcms`, `ftsp`, `fers`, `fproof`, `fvlt`, `fjson`, `fsig`, `fenc` and more | `fuzz/`, run in CI and ClusterFuzzLite |
| Bounded proofs that the parsers of untrusted bytes stay in bounds: DER, base64, JSON, headers | `proofs/cbmc/` |
| Every tamper the capsule format defines, and refusals of wrong sizes | `tests/tcap.c`, `tests/tcap2.c`, `tests/tapi.c` |
| AddressSanitizer, UBSan and Valgrind over every test, on many platforms | `.github/workflows/ci.yml` |

## Method

1. **One pinned version.** The review covers a tag, with its commit hash,
   and the report names it.
2. **The reviewer's own tests.** Fuzzing, differential tests against other
   implementations, reading the code against the standards; any tool.
3. **Every finding reproducible.** Each comes with a reproducer: a test,
   an input file or a script that fails before the fix and passes after.
   It is added to `tests/` (or `fuzz/` as a corpus entry) with the fix,
   so it guards against the bug coming back.
4. **Private until fixed.** Findings go through [SECURITY.md](../../SECURITY.md)
   until a fixed release is out; then the advisory, the reproducer and the
   fix are public.
5. **A published report.** The scope, the method, the version, every
   finding with its severity and status, and what was looked at and found
   sound. A review that finds nothing is published too.

## Contact

The maintainer, Vansh Singh Ruhela
([@rootcoder007](https://github.com/rootcoder007)). For a vulnerability,
use the private route in [SECURITY.md](../../SECURITY.md).
