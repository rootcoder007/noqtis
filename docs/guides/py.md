# Use from Python

The `noqtis` Python package has the C library compiled into it: no
runtime dependencies, one wheel per platform for CPython 3.9 and later.

```sh
pip install noqtis      # or: uv add noqtis
```

## Seal, check, sign

Save this as `prov.py` and run `python prov.py`:

```python
import pathlib
import tempfile

import noqtis
from noqtis import kem, sign

# a folder with some results
d = pathlib.Path(tempfile.mkdtemp()) / "results"
(d / "data").mkdir(parents=True)
(d / "data" / "in.csv").write_text("a,b\n1,2\n")
(d / "report.txt").write_text("r\n")

# seal it, then check it with the public key pinned
pk, sk = sign.keygen("ML-DSA-65")
noqtis.seal(d, sk, pk, meta={"project": "tutorial"})
report = noqtis.check(d, pk)
print("check:", report.ok, len(report), "checks")

# change a file: the check fails and says why
with open(d / "report.txt", "a") as f:
    f.write("edited\n")
report = noqtis.check(d, pk)
print("after edit:", report.ok)
for row in report.failed:
    print("FAIL", row.check, row.detail)

# a detached signature with a context string
sig = sign.sign("ML-DSA-65", sk, b"the results in table 2", ctx=b"app-v1")
print("verify:", sign.verify("ML-DSA-65", pk, b"the results in table 2",
                             sig, ctx=b"app-v1"))
print("other context:", sign.verify("ML-DSA-65", pk,
                                    b"the results in table 2", sig))

# key encapsulation and hashes
kpk, ksk = kem.keygen("ML-KEM-768")
ct, ss = kem.encap("ML-KEM-768", kpk)
print("decap matches:", kem.decap("ML-KEM-768", ksk, ct) == ss)
print("sha3-256:", noqtis.hash("SHA3-256", b"abc").hex())
```

It prints:

```text
check: True 23 checks
after edit: False
FAIL file report.txt: size differs
verify: True
other context: False
decap matches: True
sha3-256: 3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532
```

- `noqtis.seal(dir, sk, pk, meta=...)` writes `noqtis.json` and
  `noqtis.sig` into the folder; `meta` is any JSON-serialisable object,
  signed with the manifest and never interpreted.
- `noqtis.check(dir, pk)` returns a `Report`: `ok` is `True` only when
  every check passed, `rows` lists every `(check, ok, detail)`, and
  `failed` the rows that did not pass. Without `pk` it accepts the key in
  the seal, and its report says so.
- `sign.verify` returns `True` or `False` and never raises for a bad
  signature. A context string (`ctx`) binds a signature to one use.
- Every other failure raises a subclass of `noqtis.NoqtisError`
  (`ArgError`, `FileError`, `UnsupportedError`, ...) with the library's
  code in `.code`.

## Identity cards

An identity card ties your signing key to who you are, signed by the key
itself; `noqtis check --card` and `idcheck` read it. Save this as
`card.py`:

```python
import noqtis
from noqtis import sign

pk, sk = sign.keygen("ML-DSA-65")
card = noqtis.idcard(sk, pk, "Ada Lovelace",
                     orcid="https://orcid.org/0000-0002-1825-0097",
                     url="https://example.org/ada")

c = noqtis.idcheck(card, pk)  # None unless it verifies and is pk's
print("name:", c.name)
print("orcid:", c.orcid)
print("key:", c.key_sha256 == noqtis.hash("SHA-256", pk).hex())

# a changed card does not verify; a wrong check digit is refused
print("changed:", noqtis.idcheck(card.replace(b"Ada", b"Eve")))
try:
    noqtis.idcard(sk, pk, "Ada Lovelace", orcid="0000-0002-1825-0098")
except noqtis.ArgError:
    print("bad ORCID iD refused")
```

It prints:

```text
name: Ada Lovelace
orcid: 0000-0002-1825-0097
key: True
changed: None
bad ORCID iD refused
```

The card holds the bare ORCID iD. It is self-signed: it shows that the
holder of the key wrote it, not that the name is true, so give the key's
SHA-256 (`c.key_sha256`) where people already know you, or let readers
pin your public key.

## Large files, KangarooTwelve, hooks and tokens

Save this as `more.py`:

```python
import os
import tempfile

import noqtis
from noqtis import data, sign

# chunk digests of a large file, then the whole file checked against them
d = tempfile.mkdtemp()
with open(os.path.join(d, "big.bin"), "wb") as f:
    f.write(bytes(range(256)) * 4096)
data.chunks(d, "big.bin", 4096)
print("whole file:", data.piece(d, "big.bin").ok)

# KangarooTwelve of data given in pieces
h = noqtis.KT(128)
h.update(b"ab")
h.update(b"c")
print("kt128 in pieces:", h.digest() == noqtis.kt128(b"abc"))

# the progress of a seal, through the hooks
pk, sk = sign.keygen("ML-DSA-65")
seen = []
with noqtis.Hooks(progress=lambda stage, done, total: seen.append(stage)):
    noqtis.seal(d, sk, pk)
print("progress:", "hash" in seen)
```

It prints:

```text
whole file: True
kt128 in pieces: True
progress: True
```

- `data.chunks(dir, file, chunk)` records the SHA-256 of each `chunk`
  bytes of the file. `data.piece(dir, file)` checks the whole file in
  the capsule against them; with `piece=` and `off=` it checks a piece
  fetched alone, from byte `off` on.
- `noqtis.KT(128)` or `KT(256)` takes `update` any number of times and
  `digest` once, with the customization string and the output length.
- `noqtis.Hooks(progress=, stop=, tmp=, rng=)` sets the hooks for the
  `with` block and sets the earlier ones back when it ends. `stop()`
  returning true ends a seal or check with `StopError`, and a seal then
  writes nothing. `rng` replaces the random source, for tests only.
- `Token(module).seal(key, dir)` (`noqtis.token`) seals a folder with a
  signature key kept on a PKCS #11 token, as `noqtis seal --token` does.
  The key never leaves the token, and the signature is checked before
  anything is written.

## Notes

- `sign.Signer`, `kem.box` and `keyfile.read(..., passphrase=...)` stream
  signatures, seal files to an ML-KEM key and read protected keys; the
  package README lists the rest.
- Inputs may be `bytes`, `bytearray` or `memoryview`; outputs are `bytes`.
  Python cannot wipe `bytes`, so a secret key you hold in Python lives
  until the garbage collector frees it. Keep long-term keys in key files
  made by `noqtis keygen` and seal from a short-lived process;
  `noqtis.keyfile.read("me", "sec")` loads one.
- Long operations release the GIL, so threads sign and verify in
  parallel.
- The package is typed (`py.typed`).

The full API is in the package's
[README](https://github.com/rootcoder007/noqtis/tree/main/bindings/py#readme).
