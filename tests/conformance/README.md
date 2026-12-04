# Conformance vectors

`tconf` is the library against vectors it did not produce: records
converted from NIST's ACVP vector sets by `tools/acvp2txt.py`, every one
of them answered through the public interface in `include/noqtis.h`, so
the sizes, the length checks and the algorithm lookup are the ones a
caller meets rather than the ones the modules below them make.

`mlkem-external.txt` is a slice of that corpus, kept in the tree so that
every build runs some of it without a network. The conformance job
(`.github/workflows/conformance.yml`) fetches the whole corpus from the
URLs `tools/vectors.manifest` pins, converts it again, and runs it
nightly.

## The format

One record per vector, one field per line, hex without spaces:

    record mlkem-encap
    alg ML-KEM-768
    tc 1
    ek 17E5...
    m 5A3B...
    c A1F0...
    k 9C2D...
    end

| kind | fields |
|---|---|
| `mlkem-keygen` | `alg tc d z ek dk` |
| `mlkem-encap` | `alg tc ek m c k` |
| `mlkem-decap` | `alg tc dk c k` |
| `mlkem-ekcheck` | `alg tc ek pass` |
| `mlkem-dkcheck` | `alg tc dk pass` |
| `mldsa-keygen` | `alg tc seed pk sk` |
| `slhdsa-keygen` | `alg tc seed pk sk` |
| `mldsa-sigver` | `alg tc pk msg ctx sig pass` |
| `slhdsa-sigver` | `alg tc pk msg ctx sig pass` |

`pass` is 1 when the vector set says the operation succeeds. The format
is deliberately the one thing the harness can read without a JSON
parser: the same corpus can drive a binding's tests, as
`tests/vectors/acvp/mu.txt` already does for the external-mu records.

## What a record checks

The vector itself, and beside it the numbers and the refusals a round
trip cannot make.

- The lengths the record states are the lengths the library gives, which
  are those of FIPS 203 table 3, FIPS 204 table 2 and FIPS 205 table 2: a
  ciphertext of an ML-KEM-1024 record is 1568 bytes and a signature of an
  ML-DSA-65 record 3309, or the record fails before any cryptography runs.
- An encapsulation key, decapsulation key or ciphertext one byte short or
  long is refused (`NQEDEC`); randomness of another length is refused
  (`NQEARG`).
- A key of one ML-KEM parameter set offered to another is refused. The
  lengths differ, so a resolver that trusted the caller's algorithm
  number would take a 768-bit key as a 512-bit one; it may not.
- A tampered ciphertext does not give the vector's secret. FIPS 203
  7.3 gives the implicit-rejection secret instead of an error, so the
  call succeeds with another value, and the test requires that value to
  differ.
- A signature one byte short, or with one byte changed, never verifies.
- `nqkseal`/`nqkopen`: a changed tag or ciphertext is `NQEVRFY`.

`tconf flip <file>` changes one expected byte before comparing. The run
must then fail; the `tconf-flip` test asserts exactly that, so a harness
that loaded its file and compared nothing could not pass.

## Running it

    cmake -S . -B build && cmake --build build --target tconf
    build/tconf tests/conformance/mlkem-external.txt
    build/tconf flip tests/conformance/mlkem-external.txt   # must fail
    ctest --test-dir build -R tconf

The whole corpus, fetched from upstream:

    tools/vectors.sh fetch
    tools/vectors.sh check
    tools/vectors.sh verify
    tools/vectors.sh export /tmp/all.txt \
      ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 \
      ML-DSA-keyGen-FIPS204 ML-DSA-sigVer-FIPS204 SLH-DSA-sigVer-FIPS205
    build/tconf /tmp/all.txt

`verify` fetches the pinned upstream files and compares them with
`tests/vectors`: 170 files of ACVP and Wycheproof vectors, byte for byte.
A vector file edited in a commit that also changed the library fails
there, whatever the tests then say.

The store is `$NQVECTORS`, else `/run/media/rootcoder/WD_BLACK/noqtis-vectors`
where that disk is mounted, else `./noqtis-vectors`. The corpus is not
committed; the manifest is.

## What was considered, and what fits

The library is dependency-free C with a bespoke interface, and it is
already tested more widely than a first look suggests. Each proposal,
against what is here:

- **ACVP and CAVP vectors** are the direct guard for the defect class
  that prompted this work: a key, ciphertext or signature of a length the
  standard does not give, accepted because nothing checked it. They are
  used twice over — `acvp/` answers the request files with the library's
  own ACVP response, and `tconf` reads the same answers as records. Both
  ran on the files this change fetched, not on the copies in the tree.
- **C2SP Wycheproof** is used already: `tests/taead.c` (AES-GCM,
  ChaCha20-Poly1305, tag truncation, every bit of every tag),
  `tests/thash.c` (HMAC), `tests/thkdf.c`, `tests/ted.c` (Ed25519, the
  small-order keys among the invalid ones), `tests/txdh.c` and
  `tests/tx448.c`, and the RSA and ECDSA sets in `tests/tcls.c`. Nothing
  was added; the sets are pinned by commit and digest in the manifest.
- **C2SP x509-limbo** applies: noqtis parses certificates (`src/der`) and
  validates a chain (`src/tls`, tested by `tests/tx509.c` and
  `tests/ttlscrt.c`). `tests/limbo` is that harness now:
  `tools/limbo2txt.py` turns the suite's JSON into records,
  `tests/limbo/tlimbo.c` answers them through `nqchain` and `nqtlname`,
  and `.github/workflows/limbo.yml` runs it nightly against the corpus
  `tests/limbo/limbo.pin` pins. Its README says which of the suite's
  groups the library can be held to, which it cannot and what feature
  each would need, and the 49 cases it disagrees with.
- **quarkslab/crypto-condor** drives OpenSSL-shaped modules through a
  fixed test interface. noqtis's interface is its own: `nqsign` is not
  `EVP_DigestSign`, and there is nothing to bind. It does not fit.
- **cryptofuzz** needs a per-library C++ module implementing its
  operation set, plus a corpus and deduplication. The repository already
  has ClusterFuzzLite targets (`fuzz/`, `.clusterfuzzlite/`) and a
  differential fuzzer against OpenSSL (`fuzz/ossl/fdiff.c`) that runs for
  120 seconds on every push; a cryptofuzz module would be a second
  fuzzing stack for the same code. Not adopted.
- **tlsfuzzer** drives a TLS *server* through handshakes. noqtis is a
  client (`src/tls`; the tests' server is OpenSSL). There is no server
  for it to drive. It does not fit.
- **mlkem-sct-toolkit** measures side channels in an ML-KEM
  implementation. The property is covered here by ctgrind, dudect and the
  simulated TVLA (`ct/`, `tests/tmlkemct.c`, `tests/tslhct.c`,
  `tests/thqcct.c`, `tests/taeadct.c`), which run on the library's own
  code rather than another implementation's. The tool itself does not
  fit; the check it makes does, and is made.

The second-implementation question is answered twice already:
`tests/ossl/xossl.c` compares keys, ciphertexts and signatures byte for
byte with OpenSSL 3.5 for ML-KEM, ML-DSA and all twelve SLH-DSA sets on
every push, and `tests/diff` does the same against rmoriebricklayer
through the public API. What none of them did was keep the *published*
answers away from the repository that has to match them: every vector was
committed, and a systematic error, or an answer adjusted to fit one,
would have passed. That is the gap this change closes.

## What it does not cover

- The pre-hash and internal-interface sigVer groups (471 tests) are left
  out: the public API verifies neither, and `acvp/acvmd` and `acvp/acvsl`
  cover them on the same files.
- `mlkem-external.txt` holds ML-KEM and the ML-DSA key generations only.
  A SLH-DSA "s" key generation takes seconds, so the twelve SLH-DSA sets
  are in the conformance job (one test each) rather than in every build.
- The records are NIST's sample sets (`gen-val`, `isSample` 1), not the
  full validation sets a CAVP lab would run. The harness a lab would use
  is `acvp/`, and its README says how.
