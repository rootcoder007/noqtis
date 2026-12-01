# noqtis for Python <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex-512.png" align="right" height="139" alt="NOQTIS hex logo" />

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

Documentation and guides: <https://noqtis.dev/>.

Post-quantum signatures, key encapsulation, hashes and sealed file
capsules, from the [noqtis](https://github.com/rootcoder007/noqtis) C
library. The library is compiled into the package: no runtime
dependencies, and wheels for Linux (glibc and musl), macOS and Windows on
x86-64 and arm64, one abi3 wheel per platform for CPython 3.9 and later.

| Family | Algorithms | Standard |
|---|---|---|
| Signatures | ML-DSA-44/65/87 | FIPS 204 |
| | SLH-DSA-SHA2 and SLH-DSA-SHAKE, 128/192/256, s and f | FIPS 205 |
| | Ed25519; hybrids ML-DSA-44/65/87+Ed25519 (both parts must verify) | RFC 8032 |
| KEMs | ML-KEM-512/768/1024 | FIPS 203 |
| | HQC-128/192/256 | HQC specification 5.1 (keys made by 0.2.x are not read) |
| Hashes | SHA-224 ... SHA-512/256, SHA3-224 ... SHA3-512, SHAKE128/256, HMAC | FIPS 180-4, FIPS 202 |

```sh
pip install noqtis      # or: uv add noqtis
```

## Signatures

```python
from noqtis import sign

pk, sk = sign.keygen("ML-DSA-65")
sig = sign.sign("ML-DSA-65", sk, b"message", ctx=b"app-v1")
assert sign.verify("ML-DSA-65", pk, b"message", sig, ctx=b"app-v1")
```

- `keygen(alg, seed=None)` returns `(pk, sk)`; a seed gives the
  standard's deterministic key pair.
- `sign(alg, sk, msg, ctx=b"", deterministic=False, prehash=None)`:
  `prehash="SHA-512"` (or any name from `noqtis.hashes()`) selects
  HashML-DSA / HashSLH-DSA; `msg` is still the message.
- `verify(...)` returns `True` or `False`; it never raises for a bad or
  malformed signature.

## Key encapsulation

```python
from noqtis import kem

pk, sk = kem.keygen("ML-KEM-768")
ct, ss = kem.encap("ML-KEM-768", pk)
assert kem.decap("ML-KEM-768", sk, ct) == ss
```

A tampered ciphertext decapsulates to an unrelated secret rather than an
error (implicit rejection, as FIPS 203 requires).

## Hashes

```python
import noqtis

noqtis.hash("SHA3-256", b"abc")
noqtis.hash("SHAKE256", b"abc", 100)   # 100 bytes of output
noqtis.hmac("SHA-256", b"key", b"data")
```

## Capsules

A capsule is a folder sealed with a manifest of every file in it
(`noqtis.json`) and a post-quantum signature over it (`noqtis.sig`).

```python
import noqtis

pk, sk = noqtis.sign.keygen("ML-DSA-65")
noqtis.seal("results/", sk, pk, meta={"project": "survey-2026"})

report = noqtis.check("results/", pk)
print(report.ok)            # True only if every check passed
for row in report.rows:     # (check, ok, detail)
    print(row)
```

Without `pk`, `check` trusts the key inside the seal and its report says
so. `anchors=[der, ...]` requires an RFC 3161 timestamp under one of the
given TSA certificates.

### Format 3, proofs and lineage

`seal` writes format 3 by default: the manifest holds a Merkle tree
over the files, with a secret salt in each leaf, and the seal signs its
head. The salts are fresh, so two seals of the same files differ unless
`salt_key=` (32 secret bytes) makes them reproducible. `prove` then
shows some files to a reader without the names, sizes or digests of the
others, and nothing in the proof confirms a guess of them. `format=2` is
the same tree unsalted, for readers older than 0.3.0: its proofs let a
guess of another file be confirmed. `format=1` writes the flat manifest
of before 0.3.0.

```python
noqtis.seal("results/", sk, pk, format=3)
proof = noqtis.prove("results/", ["tables/t1.csv"])    # bytes (JSON)
noqtis.check(proof=proof, pk=pk).ok                    # the proof alone
noqtis.check("results/", pk, proof=proof).ok           # and the files
```

`seal(..., inputs=["raw/", ("cleaned", "clean/")])` records the capsules
this one was made from, by id (`noqtis.capid(dir)`, 32 bytes);
`check(dir, pk, lineage=["raw/", "clean/"])` finds each input among those
folders and checks it, to 64 levels. `check(dir, pk, only=["a.csv"])`
checks just those files: a "partial" row and `Report.partial` say so,
and `ok` is then about those files only. `noqtis.files(dir)` lists what
the manifest holds, `File(path, size, sha256)`, with nothing
checked.

### Key statements

```python
st = noqtis.rotate(old_sk, old_pk, new_sk, new_pk, reason="yearly")
noqtis.check("results/", old_pk, keys=[st]).ok   # sealed by the new key
rv = noqtis.revoke(old_sk, old_pk, at=1767225600)
```

A statement (bytes, or a file path) needs `pk`, the trusted key. With
it, `check` accepts a seal by a key the trusted key was rotated to, and
requires a verified timestamp from before a seal key was rotated away or
revoked. `noqtis.expire(sk, pk, at=...)` says until when a key seals;
from then on its seals need a verified timestamp from before that time.
Ed25519 alone cannot make statements.

### Identity cards

```python
card = noqtis.idcard(sk, pk, "Ada Lovelace", orcid="0000-0002-1825-0097",
                     url="https://example.org/ada")
c = noqtis.idcheck(card)          # a Card, or None when it does not verify
c.name, c.orcid, c.key_sha256     # compare the key with the one published
noqtis.idcheck(card, pk)          # None unless the card is for pk
```

A card (noqtis-idcard-1, JSON) binds a signing key to its holder's name
and, when given, ORCID iD (check digit verified), e-mail address,
https:// page and affiliation, signed by the key under its own context,
so it is never a seal or a key statement. It is self-signed: it shows
the key's holder wrote it, not that the name is true. A field out of its
limits raises `ArgError`; input that is not a card, `DecodeError`.

## DSSE envelopes

```python
from noqtis import dsse

env = dsse.sign("ML-DSA-65", sk, pk, "application/vnd.in-toto+json", stmt)
dsse.verify("ML-DSA-65", pk, env)   # Signed(type, payload), or None
```

The envelope (in-toto and SLSA's signing wrapper) is canonical JSON with
one signature over the pre-authentication encoding; its keyid is the hex
SHA-256 of `pk`. `verify` returns `None` when no signature verifies and
raises `DecodeError` for text that is not an envelope.

## Key files

`noqtis.keyfile` reads and writes the text key files `noqtis keygen`
makes (`noqtis-key-1 <alg> <pub|sec>`, then base64), as strictly as the
command-line tool reads them. A signature secret key is written as
`noqtis-key-2 <alg> sec`: the version 2 container of
`noqtis.sign.sxmake`, which holds the key with an integrity value.
Reading the file gives that container back. Every signing function takes
it in place of the key and checks it again after signing, so a key with
any stored byte changed raises `FaultError` and gives no signature. A
version 1 file still reads, as the key.

```python
from noqtis import keyfile

k = keyfile.read("me", "sec")      # Key(alg, kind, key); "me.pub" for pub
noqtis.sign.sign(k.alg, k.key, b"a message")

pk, sk = noqtis.sign.keygen("ML-DSA-65")
keyfile.write("you", "ML-DSA-65", "sec", sk)      # owner-only, no overwrite
keyfile.write("you.pub", "ML-DSA-65", "pub", pk)
text = keyfile.encode("ML-DSA-65", "pub", pk)     # the same text, as a str
assert keyfile.decode(text).key == pk
```

`write` never replaces a file unless `force=True`. Python's base64 is not
constant time: decode secret key files where timing is not observable.

## Passphrase keys, streams and sealed files

```python
from noqtis import keyfile, kem, sign
import shutil

keyfile.write("me", "ML-DSA-65", "sec", sk, passphrase="a passphrase")
sk = keyfile.read("me", "sec", passphrase="a passphrase").key

s = sign.Signer("ML-DSA-65", sk)              # a message of any size
with open("big.csv", "rb") as f:
    shutil.copyfileobj(f, s)
sig = s.finish()                              # sign.sign's bytes

pk, sk = kem.keygen("ML-KEM-768")
with open("big.csv", "rb") as src, open("big.csv.nqk", "wb") as dst:
    kem.box("ML-KEM-768", pk, src, dst)       # the noqtis box format
sealed = kem.seal("ML-KEM-768", pk, b"a hidden list")
```

`keyfile.pwenc2(keyfile.KDF_PBKDF2, passphrase, sk)` gives the protected
key (noqtis-pwkey-1, the body of such a key file) under
PBKDF2-HMAC-SHA-256 (600000 iterations) instead of Argon2id;
`keyfile.pwdec` reads both.

`sign.Verifier`, `noqtis.Hasher`, `kem.Boxer` and `kem.Unboxer` are the
other streams; each holds one piece at a time. `sign.mu`, `sign.signmu`
and `sign.verifymu` are ML-DSA with an external mu; `noqtis.blake2b`,
`noqtis.argon2id`, `noqtis.pbkdf2` and `noqtis.cteq` the primitives
under the key files.
`noqtis.inspect`, `sealwhy`, `tsreq`, `tsput`, `ersreq`, `ersput`,
`pack`, `unpack`, `checkpack` and `chain` reach the rest of the capsule
functions, and `noqtis.data` the rest of the data record: `parse`,
`checkschema`, `synth`, `calibrate`, `chunks`, `piece`, `commit`,
`reveal`, `commitment`, `cite`, `report` and `env`, which records the
environment with the Python runtime and its installed distributions.

`noqtis.kt128` and `kt256` are KangarooTwelve (RFC 9861), `noqtis.KT`
the same in pieces; `sivenc` / `sivdec` AES-SIV (RFC 5297) and
`gsivenc` / `gsivdec` AES-GCM-SIV (RFC 8452), authenticated
encryption; `chacha20` the ChaCha20 stream of RFC 8439, which is not
authenticated.

## Mail, OpenPGP, a key store and tokens

`noqtis.mail` writes text armor (RFC 7468), X.509 certificates for
noqtis keys, and CMS and S/MIME messages, signed or encrypted.
`noqtis.pgp` makes version 6 OpenPGP keys (RFC 9580) and signs,
verifies, encrypts and decrypts with them. `noqtis.store` keeps other
people's public keys in a folder, certifies them and carries them from
one store to another. `noqtis.token` signs, decapsulates and seals a
folder (`Token.seal`) with keys that stay on a PKCS #11 token.

```python
from noqtis import pgp

sec, cert = pgp.generate("Ada Example <ada@example.org>")
sig = pgp.sign(sec, b"a message", pgp.DETACHED)
pgp.verify(cert, sig, b"a message")   # VerifyError when it does not verify
```

## HTTPS

`noqtis.web` fetches with the library's own client (`nqhreq`), over
TLS 1.3, or TLS 1.2 (ECDHE with an AEAD only) for a server without
1.3. The server's certificate is checked against the system's trust
anchors or a given bundle; on macOS the Keychain's trust settings
give the system's roots. Redirects stay on the same server and never
go from https to http, and one deadline bounds the whole request.
`proxy=`, `no_proxy=` and `env=True` set an http:// proxy: CONNECT for
https, with the server's certificate checked as without a proxy, and
the environment read only when asked. There are no cookies and no
compression. See the guide `docs/guides/web.md` and `docs/security.md`
of the repository.

The raw TLS connection under `noqtis.web` (`nqtlnew(3)`) is not offered:
it needs two I/O callbacks per connection, and `noqtis.web` covers HTTPS.

```python
from noqtis import web
r = web.get("https://data.police.uk/api/forces")
r.status, r.header("content-type"), len(r.body)
```

## Hooks

`with noqtis.Hooks(progress=..., stop=..., tmp=..., rng=...):` sets
functions the library calls during a call, and sets the ones before back
when the block ends. `progress(stage, done, total)` is told how far a
seal, a check or an SLH-DSA signature has gone; `stop()` returning true
ends the call with `StopError`, and a seal then writes nothing;
`tmp(event, path)` is told of each temporary file; `rng(n)` returns `n`
bytes and replaces the random source, for tests and test vectors only.
An exception in a hook never crosses the library: the call is asked to
stop and the block raises it. A random source that fails makes the call
raise `RandError`. The allocation hook is not offered: Python manages its
own memory.

## Errors

Every failure raises a subclass of `noqtis.NoqtisError`, one per library
error code: `ArgError`, `BufError`, `VerifyError`, `DecodeError`,
`RandError`, `MemError`, `FileError`, `UnsupportedError`, `LimitError`,
`StateError`, `FaultError`, `SelfTestError`, `StopError`. Each has
`.code`, the library's `NQE*` value.

## Notes

- Inputs may be `bytes`, `bytearray` or `memoryview`; outputs are `bytes`.
  Python cannot wipe `bytes`, so secret keys and shared secrets you hold
  in Python live until the garbage collector frees them.
- Long operations release the GIL, so threads sign and verify in parallel.
- The package is typed (`py.typed`).

Licensed under the GNU General Public License, version 2 or (at your
option) any later version (GPL-2.0-or-later).

## Citation

> Ruhela, V. S. (2026). *NOQTIS: Notary of Quantum-Safe Traceable Inputs
> and Seals.* <https://github.com/rootcoder007/noqtis>

[CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff)
gives the same reference with the version number.
