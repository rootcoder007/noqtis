# Keys and key files

## Choosing an algorithm

```sh
$ noqtis algs
algorithm              type      pk      sk  sig/ct   ss
ML-DSA-44              sig     1312    2560    2420    -
ML-DSA-65              sig     1952    4032    3309    -
ML-DSA-87              sig     2592    4896    4627    -
SLH-DSA-SHA2-128s      sig       32      64    7856    -
...
```

- **ML-DSA-65** (FIPS 204, lattice-based): small, fast, the default choice.
  ML-DSA-44 and ML-DSA-87 trade size for security level (NIST categories
  2, 3, 5).
- **SLH-DSA** (FIPS 205, hash-based): its security rests only on the hash
  function, a conservative choice for records that must last decades. The
  `s` sets have smaller signatures and slow signing; the `f` sets sign
  faster with larger signatures. SHA2 and SHAKE variants differ only in the
  hash inside.
- **ML-DSA-65+Ed25519** (and the 44 and 87 hybrids): an ML-DSA signature
  and a classical Ed25519 signature at once, both required to verify. For
  places that must still show a classical signature during the move to
  post-quantum ones, or that want a second, independent assumption.
- **Ed25519** alone is classical (RFC 8032), for interoperating with tools
  that expect it; `noqtis seal` refuses it, since quantum computers will
  break it.
- **ML-KEM** (FIPS 203) and **HQC** (experimental: its NIST standard is
  not final, and the final encoding may differ) are key encapsulation mechanisms, for
  [enc](https://noqtis.dev/reference/man/noqtis-enc-1/) and
  [dec](https://noqtis.dev/reference/man/noqtis-dec-1/); they cannot sign or seal.

Names are case-insensitive on the command line.

## Making keys

```sh
$ noqtis keygen -a ML-DSA-65 -o me
ML-DSA-65 key pair: me (secret), me.pub (public)
```

The secret key file is created with mode 0600 (owner only) on POSIX
systems, exclusively and without following links; on Windows it takes the
folder's permissions, so keep it in a private folder. `keygen` never
overwrites a file unless given `--force`, and then the new files replace
the old ones only once both are written.

## The key file format

A key file is text: one header line, then the key bytes in the standard's
own encoding as padded base64 (RFC 4648) in lines of 64 characters.

```text
noqtis-key-1 ML-DSA-65 pub
aUkpZEKpknBmeJ3AZALNm/fBJWRLYPuawV199DHjRFfjbRKpKyfIa8RsONsUi9zm
...
```

The header is exactly three fields separated by single spaces: the magic
(`noqtis-key-1`, or `noqtis-key-2` for a signature secret key, below),
the algorithm name as `noqtis algs` prints it, and `pub` or `sec`. Readers accept `\n` or `\r\n` line ends and reject anything else:
another character, non-canonical padding, the wrong kind of key (`pub`
where a secret key is needed or the reverse), or a key whose length is not
the algorithm's. The base64 decoder runs in constant time, so reading a
secret key leaks nothing through timing.

A signature secret key (ML-DSA, SLH-DSA, Ed25519, the hybrids) is
written as `noqtis-key-2 <alg> sec`, and its body is the version 2
container of `docs/spec/keyfile.md`: the standard's key, for Ed25519 and
the hybrids its public key, then an integrity value (SHA3-256 of the
rest, under a domain string and the algorithm's name). Every signature
made with it computes that value again after signing, and for Ed25519
and the hybrids derives the public key again, and releases the signature
only when both match: a bit of the stored key changed, in any field,
ends in an error, never in a signature made with a damaged key. Reading
the file checks it too and refuses a damaged key ("restore the file
from a copy"). KEM secret keys and public keys stay `noqtis-key-1`.

A signature secret key file of version 1 (`noqtis-key-1 <alg> sec`,
written before 0.3.0) still works, without that check; the tool says so
in a `note:`, and `noqtis passwd -k <key>` (with `--no-pass` for a key
under no passphrase) writes it again as version 2. noqtis before 0.3.0
does not read a version 2 file.

Because the bytes are the standard's encoding, a public key (after
base64-decoding the body) and NOQTIS's raw signatures can be checked by any
conforming FIPS 204/205 implementation; the ML-DSA module is cross-checked
against OpenSSL 3.5.

## Key files from Python, JavaScript and R

The bindings read and write the same files, as strictly as the command
line does, so a key made with `noqtis keygen` works everywhere:

```python
from noqtis import keyfile
k = keyfile.read("me", "sec")         # Key(alg, kind, key)
keyfile.write("me2.pub", k.alg, "pub", public_key_bytes)
```

```js
import { keyfile } from 'noqtis';
const { alg, kind, key } = keyfile.decode(fs.readFileSync('me.pub', 'utf8'));
```

```r
k <- nqreadkey("me")                  # list(alg, kind, key)
nqwritekey("me2.pub", pk, k$alg, "pub")
```

Written secret key files are owner-only, and no binding replaces an
existing file unless asked to (`force=True`, `force = TRUE`). See the
[Python](https://noqtis.dev/reference/api/python/),
[JavaScript](https://noqtis.dev/reference/api/javascript/) and
[R](https://noqtis.dev/reference/api/r/) API references.

Every binding reads and writes a secret key kept under a passphrase too
(Python `passphrase=`, R `pass =`, JavaScript `{ passphrase }`, Rust
`readp` and `writep`, Go `ReadKeyPW` and `WriteKeyPW`, Java a `char[]`
argument), in the format `noqtis keygen --pass-fd` writes, and none
puts the passphrase in an error message.

## Deterministic keys

`--seed` derives the key pair from the standard's seed, the way the NIST
test vectors do: 32 bytes for ML-DSA, 3n bytes for SLH-DSA (48, 72 or 96),
64 for ML-KEM, 32 for HQC, 32 for Ed25519 and 64 for a hybrid (the
ML-DSA seed, then the Ed25519 one). Give hex digits, or the name of a
file holding the raw bytes.

```sh
$ noqtis keygen -a ml-dsa-44 -o det --seed \
    000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
ML-DSA-44 key pair: det (secret), det.pub (public)
```

The seed **is** the secret key: anyone who has it can derive the key.
A seed on the command line also lands in shell history and process
listings; prefer a seed file.

## Keys under a passphrase

`--pass-fd <n>` or `--pass-env <name>` keeps a secret key under a
passphrase:

```sh
$ noqtis keygen -a ML-DSA-65 -o me --pass-fd 3 3<pass.txt
ML-DSA-65 key pair: me (secret, under the passphrase), me.pub (public)
$ NQPASS=$(cat pass.txt) noqtis sign -k me --pass-env NQPASS report.pdf
```

The passphrase is read from the open descriptor `<n>` up to a newline,
or taken from the environment variable whose name the option gives; it
is never an argument (other users can read the process list), never
echoed, and at most 4096 bytes. keygen first estimates how long the
passphrase would take to guess at the KDF's cost and refuses one under
100 years on 100 GPUs (`--gpus <n>` changes the count), the check
`passwd` makes; `--weak` keeps it anyway. `noqtis sign`, `dec`, `unbox`,
`box --sign`, `seal`, `rotate`, `revoke`, `expire`, `idcard`,
`pack build`, `export --as dsse`, `cert`, `smime`, `keys certify` and
`pgp` take the same options (`rotate` also takes `--new-pass-fd` and
`--new-pass-env` for the new key).

`--kdf pbkdf2` writes the key under PBKDF2-HMAC-SHA-256 (600000
iterations) instead of Argon2id, for places whose rules ask for PBKDF2;
Argon2id stays the default, since its memory makes each guess costly on
guessing hardware as well. `noqtis passwd -k <key>` changes the
passphrase (`--new-pass-fd`, `--new-pass-env`, or `--no-pass` to remove
it); the file keeps the KDF it was under unless `--kdf` names one, and
the command says which KDF protects the new file.

The file keeps the first line of an unprotected secret key
(`noqtis-key-2 <alg> sec` for a signature key, `noqtis-key-1 <alg> sec`
for a KEM key), and for a version 2 key the integrity value is inside
the encryption with the rest; its base64 body is the format
noqtis-pwkey-1 (`nqpwenc(3)`): `NQPW`, the version, the KDF (1
Argon2id, 2 PBKDF2-HMAC-SHA-256) and the AEAD (ChaCha20-Poly1305) as
one byte each, the memory, passes (or iterations) and lanes, a random
16-byte salt, then the key under ChaCha20-Poly1305 and its tag.
Argon2id (64 MiB, 3 passes and 4 lanes when it is written), or
PBKDF2-HMAC-SHA-256 with 600000 iterations under `--kdf pbkdf2`, turns
the passphrase into the cipher's key and nonce; the header and the
first line are its associated data, so changing either fails like a
wrong passphrase. A reader refuses Argon2id parameters outside 8 MiB to
1 GiB of memory, 1 to 16 passes and 1 to 16 lanes, or memory times
passes over 4 GiB, and a PBKDF2 iteration count outside 100000 to
10000000, before it derives anything: a file cannot make it take more.

## Keeping the secret key safe

- Keep it off shared machines and out of repositories; in CI, store it as
  an encrypted secret (see [CI](https://noqtis.dev/guides/ci/)).
- Publish the `.pub` file widely and in more than one place, so others can
  pin it.
- If a secret key leaks, announce it where you published the public key,
  sign a revocation with it (`noqtis revoke`) or a rotation to a new key
  (`noqtis rotate`), and reseal what matters. `noqtis check --keys` then
  accepts a seal by that key only with a
  [timestamp](https://noqtis.dev/guides/timestamps/) that shows it
  predates the revocation.
