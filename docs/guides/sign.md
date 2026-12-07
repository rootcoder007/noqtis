# Sign and verify a file

For one file, a detached signature is simpler than a capsule.

```sh
$ noqtis keygen -a ML-DSA-65 -o me
ML-DSA-65 key pair: me (secret), me.pub (public)
$ noqtis sign -k me report.pdf          # writes report.pdf.sig
$ noqtis verify -p me.pub -s report.pdf.sig report.pdf
report.pdf: OK (ML-DSA-65)
```

These keys are for `noqtis sign`, `seal` and `check`. git, apt, rpm and
other OpenPGP programs need an OpenPGP key from `noqtis pgp keygen`
instead; see [pq-repo-signing.md](pq-repo-signing.md) and
`noqtis-gpg(1)`.

`verify` exits 0 when the signature is valid, 1 when it is not, 2 on a
usage or file error:

```sh
$ echo changed >> report.pdf
$ noqtis verify -p me.pub -s report.pdf.sig report.pdf; echo $?
noqtis verify: report.pdf: FAILED: the signature does not verify
1
```

The signature file is raw bytes in the standard's encoding (FIPS 204 or
205), so any conforming implementation can check it with the public key.

## Context strings

FIPS 204 and 205 sign a *context* string with the message, up to 255
bytes. A signature made for one context never verifies under another, so a
signature for "release notes" cannot be replayed as one for "invoice".

```sh
$ noqtis sign -k me -c release-2026 -o notes.sig notes.txt
$ noqtis verify -p me.pub -s notes.sig -c release-2026 notes.txt
notes.txt: OK (ML-DSA-65)
```

## Deterministic signatures

By default signing is *hedged*: fresh randomness goes into each signature,
so signing twice gives two different (both valid) signatures. For Ed25519
(alone or in a hybrid) the randomness goes into the nonce's hash, which
power analysis would otherwise attack; the signatures still verify as any
RFC 8032 ones. `-d` uses the standard's deterministic variant (all-zero
randomness for ML-DSA and SLH-DSA, RFC 8032's own nonce for Ed25519), so
the same key, file and options give the same bytes, which helps
reproducible builds:

```sh
$ noqtis sign -k me -d -o a.sig notes.txt
$ noqtis sign -k me -d -o b.sig notes.txt
$ cmp a.sig b.sig && echo same
same
```

Prefer hedged signing unless you need identical bytes.

Either way, every signature is checked under the public key before
`noqtis sign` writes it: one made in a disturbed computation (a glitch,
a flipped memory bit) or with a damaged key would fail, and can give the
key away, so it is refused (`the new signature does not verify with
me.pub, so it was not written`, exit 2) and nothing is written. The
check needs the public key beside the secret one (`me.pub` for `me`);
without it the signature is written unchecked. With a key file of
version 2 (`noqtis keygen` and `noqtis passwd` write it from 0.3.0), a
single fault in any stored byte of the key, or a single skipped check
while it signs, ends in `NQEFLT` and nothing is written. Outside this
check are two coordinated faults, keys on a token, and version 1 keys,
whose randomness-only fields can still give a valid signature.

## Pre-hash (HashML-DSA, HashSLH-DSA)

`--ph <hash>` signs a digest of the file, with the hash's identifier, as the
standards' pre-hash variants define. It must be given again to verify.

```sh
$ noqtis sign -k me --ph sha512 -o big.sig big.tar
$ noqtis verify -p me.pub -s big.sig --ph sha512 big.tar
big.tar: OK (ML-DSA-65)
```

The pure variant (no `--ph`) is the default and the one capsules use.

## Standard input

```sh
$ tar cf - results | noqtis sign -k me -o results.tar.sig -
```

## In C

```c
#include <noqtis.h>

static uint8_t pk[1952], sk[4032], sig[3309];
size_t n = 0;
int rc = nqskg(NQMLDSA65, pk, sizeof pk, sk, sizeof sk);
if (rc == NQOK)
  rc = nqsign(NQMLDSA65, sk, sizeof sk, msg, msglen, NULL, 0, 0,
              sig, sizeof sig, &n);
nqwipe(sk, sizeof sk);
if (rc == NQOK)
  rc = nqvrfy(NQMLDSA65, pk, sizeof pk, msg, msglen, NULL, 0, 0, sig, n);
/* rc == NQOK only for a valid signature */
```

See [nqsign(3)](https://noqtis.dev/reference/man/nqsign-3/) and the
[C API](https://noqtis.dev/reference/c-api/).
