# noqtis for Go <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex-512.png" align="right" height="139" alt="NOQTIS hex logo" />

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
library. cgo compiles the library into the package from the copy in
`csrc/`: a C compiler is all it needs (gcc or clang; on Windows, a
MinGW-w64 gcc), no system `libnoqtis`.

| Family | Algorithms | Standard |
|---|---|---|
| Signatures | ML-DSA-44/65/87 | FIPS 204 |
| | SLH-DSA-SHA2 and SLH-DSA-SHAKE, 128/192/256, s and f | FIPS 205 |
| | Ed25519, and the hybrids ML-DSA-44/65/87+Ed25519 | RFC 8032 |
| KEMs | ML-KEM-512/768/1024 | FIPS 203 |
| | HQC-128/192/256 | HQC specification 5.1 (keys made by 0.2.x are not read) |
| Hashes | SHA-224 ... SHA-512/256, SHA3-224 ... SHA3-512, SHAKE128/256, HMAC | FIPS 180-4, FIPS 202 |

```sh
go get github.com/rootcoder007/noqtis/bindings/go
```

```go
import "github.com/rootcoder007/noqtis/bindings/go"   // package noqtis
```

## Signatures

From `example_test.go` (`go test -run Example`, which checks the output):

```go
pk, sk, err := noqtis.SignKeyGen("ML-DSA-65", nil)
if err != nil {
	panic(err)
}
o := &noqtis.SignOpts{Ctx: []byte("app-v1")}
msg := []byte("the results in table 2")
sig, err := noqtis.Sign("ML-DSA-65", sk, msg, o)
if err != nil {
	panic(err)
}
fmt.Println("signature:", len(sig), "bytes")
ok, _ := noqtis.Verify("ML-DSA-65", pk, msg, sig, o)
fmt.Println("verify:", ok)
ok, _ = noqtis.Verify("ML-DSA-65", pk, []byte("other"), sig, o)
fmt.Println("other message:", ok)
// Output:
// signature: 3309 bytes
// verify: true
// other message: false
```

- `SignKeyGen(alg, seed)` returns `pk, sk`; a non-nil seed gives the
  standard's deterministic key pair.
- `SignOpts` holds the context (`Ctx`, at most 255 bytes),
  `Deterministic` (all-zero per-signature randomness), `Rnd` (that
  randomness given explicitly) and `Prehash` (`"SHA-512"` or any name
  from `noqtis.Hashes()`: HashML-DSA / HashSLH-DSA / Ed25519ph; the
  message is still the message). A nil `*SignOpts` is all defaults.
- `Verify` returns `false, nil` for a bad or malformed signature; only a
  bad argument is an error.

## Key encapsulation

```go
pk, sk, _ := noqtis.KEMKeyGen("ML-KEM-768", nil)
ct, ss, _ := noqtis.Encap("ML-KEM-768", pk, nil)
ss2, _ := noqtis.Decap("ML-KEM-768", sk, ct) // equal to ss
```

A tampered ciphertext decapsulates to an unrelated secret rather than an
error (implicit rejection, as FIPS 203 requires).

## Hashes and random bytes

```go
noqtis.Hash("SHA3-256", []byte("abc"))
noqtis.HashN("SHAKE256", []byte("abc"), 100)   // 100 bytes of output
noqtis.HMAC("SHA-256", []byte("key"), []byte("data"))
noqtis.Random(32)                              // the OS CSPRNG
```

## Capsules

A capsule is a folder sealed with a manifest of every file in it
(`noqtis.json`) and a post-quantum signature over it (`noqtis.sig`), the
same files the `noqtis` command writes and checks. From
`example_test.go`:

```go
// a folder with some results
d, _ := os.MkdirTemp("", "noqtis-go-demo")
defer os.RemoveAll(d)
os.MkdirAll(filepath.Join(d, "data"), 0o755)
os.WriteFile(filepath.Join(d, "data", "in.csv"), []byte("a,b\n1,2\n"), 0o644)
os.WriteFile(filepath.Join(d, "report.txt"), []byte("r\n"), 0o644)

// seal it, then check it with the public key pinned
pk, sk, _ := noqtis.SignKeyGen("ML-DSA-65", nil)
if err := noqtis.Seal(d, "ML-DSA-65", sk, pk, `{"project":"tutorial"}`); err != nil {
	panic(err)
}
o := &noqtis.CheckOpts{Trust: pk}
r, err := noqtis.Check(d, o)
if err != nil {
	panic(err)
}
fmt.Printf("check: %v (%d checks)\n", r.OK(), len(r.Rows))

// change a file: the check fails and says why
os.WriteFile(filepath.Join(d, "report.txt"), []byte("r\nedited\n"), 0o644)
r, _ = noqtis.Check(d, o)
fmt.Println("after edit:", r.OK())
for _, row := range r.Failed() {
	fmt.Println("FAIL", row.Check, row.Detail)
}
// Output:
// check: true (23 checks)
// after edit: false
// FAIL file report.txt: size differs
```

- `Check` returns a `*Report` (`Code`, and `Rows` of `Row{Check, OK,
  Detail}`) also when the capsule fails; `Report.OK()` is true only when
  every check passed. A nil `*CheckOpts` (or a nil `Trust`) accepts the
  key in the seal, and the `key` row says so. `CheckOpts` also takes TSA
  `Anchors` (DER), `Only` (a partial check: `Partial()` then says only
  some files were checked), `Lineage` (folders to find a format 3 or 2
  capsule's inputs in) and key statements (`Stmts`).
- `Seal` seals in format 3 with fresh salts and no inputs; `Seal1`
  writes format 1, as `Seal` did before 0.3.0, for older readers.
- `Seal3(dir, alg, sk, pk, meta, inputs, saltKey)` seals in format 3 (a
  Merkle tree over the files, a secret salt in each leaf; `saltKey` nil
  for fresh salts, or 32 secret bytes for a reproducible capsule),
  recording the capsules it was made from (`noqtis.Input{ID, Name}`, the
  ID from `CapID`); `Seal2` seals in format 2, the same tree unsalted,
  for readers older than 0.3.0.
- `Prove(dir, []string{"data/in.csv"})` writes a proof that shows those
  files and none of the others' names, sizes or digests; of a format 3
  capsule (noqtis-proof-2) nothing in it confirms a guess of another
  file, of a format 2 one (noqtis-proof-1) its hashes do (see
  `noqtis-prove(1)`); `CheckProof(proof, opts, dir)` checks one.
- `Inspect(dir)` says what a capsule says without checking anything (the
  `info.*` rows, `Report.Get("info.alg")`); `Files(dir)` adds one
  `info.file` row per listed file.

## Identity cards

```go
f := noqtis.CardFields{Name: "Ada Lovelace", ORCID: "0000-0002-1825-0097"}
card, err := noqtis.MakeCard("ML-DSA-65", sk, pk, f, time.Time{})
c, err := noqtis.VerifyCard(card, pk) // *Card, or nil when it does not verify
```

A card (noqtis-idcard-1, JSON) binds the key to its holder's name and,
when given, ORCID iD (check digit verified), e-mail address, `https://`
page and affiliation, signed by the key under its own context, so it is
never a seal or a key statement. It is self-signed: compare `KeySHA256`
with the one its holder published, or pass the key.

## Key files

`ReadKey`, `WriteKey`, `EncodeKey` and `DecodeKey` read and write the
text key files `noqtis keygen` makes (`noqtis-key-1 <alg> <pub|sec>`,
then base64), as strictly as the command-line tool reads them. A
signature secret key is written as `noqtis-key-2 <alg> sec`: the
version 2 container of `SxMake`, which holds the key with an integrity
value. Reading the file gives that container back. Every signing
function takes it in place of the key and checks it again after
signing, so a key with any stored byte changed gives `ErrFault` and no
signature. A version 1 file still reads, as the key.

```go
k, err := noqtis.ReadKey("me", "sec")        // *Key{Alg, Kind, Key}
sig, err := noqtis.Sign(k.Alg, k.Key, []byte("a message"), nil)

pk, sk, _ := noqtis.SignKeyGen("ML-DSA-65", nil)
noqtis.WriteKey("you", "ML-DSA-65", "sec", sk, false)      // owner-only, no overwrite
noqtis.WriteKey("you.pub", "ML-DSA-65", "pub", pk, false)
```

## Data records

`DataAdd`, `DataPut`, `DataDel`, `DataKey`, `DataText`, `DataCanon` and
`DataCheck` read and write a capsule's data record (`noqtis.data.json`,
`noqtis-data(5)`): where each file came from, the schemas of its CSV
files and summaries for drift checks. Elements go in and come out as
JSON text, and the record is written in canonical form, the same bytes
the command line writes; seal the folder afterwards.

```go
err := noqtis.DataAdd("results", []string{"data/a.csv"},
	&noqtis.Src{URL: "https://example.org/a.csv"})
s, err := noqtis.Schema("results", "data/a.csv", nil)
err = noqtis.DataPut("results", "schemas", s)
err = noqtis.Pin("results", []string{"data/a.csv"}, nil)
r, err := noqtis.DataCheck("results") // r.OK()
// later: has new.csv drifted from the pinned summaries?
d, err := noqtis.Drift("results", []string{"data/a.csv"}, []string{"new.csv"}, nil, nil)
fmt.Println(d.Level()) // ok, warn or fail
c, err := noqtis.Diff("results-v1", "results") // c.Same(), c.Rows
```

`SchemaCheck` gives the schema and rule rows of `DataCheck`.

## Passphrase keys, streams and sealed files

```go
err := noqtis.WriteKeyPW("me", "ML-DSA-65", "sec", sk, false, []byte("a passphrase"))
s, err := noqtis.NewSigner("ML-DSA-65", sk, nil)
f, _ := os.Open("big.csv")
io.Copy(s, f)
sig, err := s.Sum(nil)                        // Sign's bytes
in, _ := os.Open("big.csv")
out, _ := os.Create("big.csv.nqk")
err = noqtis.Box("ML-KEM-768", kemPK, in, out, nil, 0)
```

`PWEnc2(KDFPBKDF2, pw, sk, ad, 0, 0, 0)` gives the protected key
(noqtis-pwkey-1, the body of such a key file) under PBKDF2-HMAC-SHA-256
(600000 iterations) instead of Argon2id; `PWDec` reads both.

`NewVerifier`, `NewHasher`, `NewBoxer` and `NewUnboxer` are the other
streams (`io.Writer`s where they take bytes); `KSeal` and `KOpen` a
message; `Mu`, `SignMu` and `VerifyMu` ML-DSA with an external mu;
`Blake2b`, `Argon2id`, `PBKDF2`, `CTEq` and `Wipe` the primitives.
`SealWhy`, `TSReq`, `TSPut`, `ERSReq`, `ERSPut`, `Rotate`, `Revoke`,
`Expire`, `DSSE` and `DSSEVerify` reach the rest of the capsule functions; `SchemaCheckElem`,
`Synth`, `Calibrate`, `Chunks`, `Piece`, `Whole`, `Commit`, `Reveal`,
`Commitment`, `Cite`, `DataReport`, `Pack`, `Unpack`, `CheckPack`,
`Chain` and `Env` the rest of the data layer (`Env` takes the modules
from the program's build information).

`KT128` and `KT256` are KangarooTwelve (RFC 9861), `NewKT` the same in
pieces; `SIVEncrypt` / `SIVDecrypt` AES-SIV (RFC 5297) and
`GCMSIVEncrypt` / `GCMSIVDecrypt` AES-GCM-SIV (RFC 8452),
authenticated encryption; `ChaCha20` the ChaCha20 stream of RFC 8439,
which is not authenticated.

## Mail, OpenPGP, a key store and tokens

`Armor`, `SelfCert`, `CMSSign`, `SMIMESign` and their counterparts write
text armor (RFC 7468), X.509 certificates for noqtis keys, and CMS and
S/MIME messages, signed or encrypted. The `PGP` functions make version 6
OpenPGP keys (RFC 9580) and sign, verify, encrypt and decrypt with them.
The `Store` functions keep other people's public keys in a folder,
certify them and carry them from one store to another. `OpenToken` signs,
decapsulates and seals a folder (`Token.Seal`) with keys that stay on a
PKCS #11 token.

```go
msg := []byte("a message")
sec, cert, err := noqtis.PGPGenerate(noqtis.PGPMLDSA65, noqtis.PGPMLKEM768,
	"Ada Example <ada@example.org>", time.Now(), nil)
sig, err := noqtis.PGPSign(sec, nil, msg, noqtis.PGPDetached, time.Now())
_, _, err = noqtis.PGPVerify(cert, sig, msg) // an error when it does not verify
```

## HTTPS

`Get` and `Request` fetch with the library's own client (`nqhreq`), over
TLS 1.3, or TLS 1.2 (ECDHE with an AEAD only) for a server without
1.3. The server's certificate is checked against the system's trust
anchors or a given bundle; on macOS the Keychain's trust settings
give the system's roots. Redirects stay on the same server and never
go from https to http, and one deadline bounds the whole request.
`RequestOpts.Proxy`, `NoProxy` and `Env` set an http:// proxy: CONNECT
for https, with the server's certificate checked as without a proxy,
and the environment read only when asked. There are no cookies and no
compression. See the guide `docs/guides/web.md` and `docs/security.md`
of the repository.

The raw TLS connection under `Request` (`nqtlnew(3)`) is not offered:
it needs two I/O callbacks per connection, and `Request` already
covers HTTPS.

```go
r, err := noqtis.Request("https://data.police.uk/api/forces",
	&noqtis.RequestOpts{Timeout: 60})
```

## Hooks

`WithHooks(Hooks{Progress, Stop, Tmp, Rand}, f)` sets functions the
library calls during a call, and sets the ones before back when `f`
returns. `Progress` is told how far a seal, a check or an SLH-DSA
signature has gone; `Stop` returning true ends the call with
`ErrStopped`, and a seal then writes nothing; `Tmp` is told of each
temporary file; `Rand` fills a slice and replaces the random source, for
tests and test vectors only. A panic in a hook is recovered before it
reaches the library: the call is asked to stop and `WithHooks` panics
with it again. An error from `Rand` makes the call fail with `ErrRand`,
joined to the hook's error. The allocation hook is not offered: Go
manages its own memory.

## Errors

Every failure is an `*noqtis.Error`: `Code` is the library's `NQE*`
value (-1 for NQEARG, ...), `Msg` the library's message (`nqerr`) and
`Why` what was wrong. `errors.Is(err, noqtis.ErrVerify)` (and `ErrArg`,
`ErrBuf`, `ErrDecode`, `ErrRand`, `ErrMem`, `ErrIO`, `ErrUnsupported`,
`ErrLimit`, `ErrState`, `ErrFault`, `ErrSelfTest`, `ErrStopped`) matches
by code.

## Notes

- `csrc/` is a copy of the library's `src/` and `include/`, and the
  `nq_*.c` files include it, one per source file; `sh tools/vendor.sh`
  makes them again after a change to the library, and CI fails when they
  are out of date.
- Secret keys and shared secrets are plain `[]byte`: clear them with
  `Wipe` when that matters.

Licensed under the GNU General Public License, version 2 or (at your
option) any later version (GPL-2.0-or-later).

## Citation

> Ruhela, V. S. (2026). *NOQTIS: Notary of Quantum-Safe Traceable Inputs
> and Seals.* <https://github.com/rootcoder007/noqtis>

[CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff)
gives the same reference with the version number.
