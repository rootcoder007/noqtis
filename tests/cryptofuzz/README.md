<!-- SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception -->
<!-- Copyright 2026 Vansh Singh Ruhela (rootcoder007) -->

# Differential fuzzing with cryptofuzz

`tconf` in `tests/conformance` asks whether the library gives the answers
NIST wrote down. This asks a different question: whether it gives the same
answer as another implementation, on inputs nobody wrote down. A corpus of
known answers cannot cover the space between them; a disagreement with a
second implementation is a defect in one of the two, found without a
specification to consult.

`modules/noqtis` is the module: a C++ class implementing the operations
cryptofuzz offers, answered through `include/noqtis.h`. `run.sh` fetches
cryptofuzz, Boost's headers and an OpenSSL static library into the vector
store (pinned by commit and digest, never committed), applies
`cryptofuzz-entry.patch` — one include, one `LoadModule`, and the module's
name in the generated table, which is the whole of what registering a
module costs upstream — copies the module into `modules/noqtis`, and runs
the fuzzer for a given number of seconds.

    tests/cryptofuzz/run.sh -t 600          # ten minutes
    tests/cryptofuzz/run.sh -t 60 -j 2      # a smoke test

The store is `$NQVECTORS`, else `/run/media/rootcoder/WD_BLACK/noqtis-vectors`,
else `./noqtis-vectors`, as `tools/vectors.sh` has it. The corpus of
accepted inputs is kept under `<store>/corpus/cryptofuzz-noqtis` between
runs, so a nightly run starts where the last one finished.

## What is covered

| operation | noqtis | OpenSSL |
|---|---|---|
| `Digest` | `nqhash`, `nqhini`/`nqhupd`/`nqhfin`, `nqb2b` | `EVP_DigestInit_ex` |
| `HMAC` | `nqhmac` | `HMAC` |
| `KDF_PBKDF2` | `nqpbkdf2` | `EVP_KDF` PBKDF2 |

SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256, SHA3-224,
SHA3-256, SHA3-384, SHA3-512 and BLAKE2b-512. Messages arrive split into
pieces of the fuzzer's choosing, so the streaming interface is compared
with OpenSSL's, not only the one-shot one; HMAC is one-shot in noqtis, so
its pieces are put back together before the call.

## What is not covered, and why

cryptofuzz's operation set has no key encapsulation, no post-quantum key
generation and no post-quantum signature operation. Its list stops at
ECDSA, DSA, ECDH, the KDFs, the ciphers and the BLS12-381 operations. A
module is a class implementing operations that already exist; it cannot
add one. Expressing an ML-KEM comparison would mean changing
`include/cryptofuzz/operations.h`, `entry.cpp`, `executor.cpp` and the
generated repository — a fork of cryptofuzz, not a module in it, and a
second fuzzing stack to maintain beside the one this repository has.

So ML-KEM, ML-DSA and SLH-DSA — where a differential test has the most to
catch — are not reachable from here. They are compared byte for byte with
OpenSSL 3.5 by `tests/ossl/xossl.c` (keys from the same seed, ciphertexts
and secrets from the same encapsulation randomness, signatures from the
same `rnd`), and `fuzz/ossl/fdiff.c` fuzzes the same interface for 120
seconds on every push. What neither does is run a mutational fuzzer over
the digests and KDFs, which is what this module adds.

SHAKE is deliberately absent: OpenSSL's `EVP_DigestFinal_ex` on an
extendable-output function reports a length of zero, so the OpenSSL module
returns an empty digest and every comparison would fail on the length
rather than on the value. noqtis's SHAKE is compared with OpenSSL's
`EVP_DigestFinalXOF` in `tests/ossl/xossl.c` instead.

## When it finds something

cryptofuzz writes the failing input as `crash-<hash>` and stops. Rerunning
it with `--debug` prints every operation, its inputs and each module's
output, which is what a report needs:

    cryptofuzz --debug crash-<hash>

The disagreement is not necessarily a defect in noqtis; it is a defect in
one of the two, and the vector tests and the specification say which.

## The first run

Ten minutes on eight cores, 4 December 2026, a cold corpus: 1,101,904
executions at 1833 a second, 2904 inputs kept, and no disagreement over
the ten digests, HMAC on them, and PBKDF2. The comparison is live rather
than vacuous — the same run with one bit flipped in the module's SHA-256
output stops at the 88th execution — so a quiet run is a run that
compared, not a run that looked away.
