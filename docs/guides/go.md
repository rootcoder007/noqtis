# Use from Go

The Go package compiles the C library into itself with cgo, from a copy
of the sources in the module: it needs a C compiler (gcc or clang; on
Windows, MinGW-w64 gcc) and nothing else. It builds on Linux, macOS and
Windows.

```sh
go get github.com/rootcoder007/noqtis/bindings/go
```

```go
import "github.com/rootcoder007/noqtis/bindings/go"   // package noqtis
```

## Seal and check a folder

This is `Example_seal` in the package's `example_test.go`; `go test`
runs it and checks what it prints:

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
```

It prints:

```text
check: true (23 checks)
after edit: false
FAIL file report.txt: size differs
```

- `Seal` writes `noqtis.json` and `noqtis.sig` into the folder in
  format 3, with fresh salts; `meta` is JSON text (an object), signed
  with the manifest and never interpreted. Format 3 is a Merkle tree
  with a secret salt in each leaf, for proofs that confirm no guess of
  other files. `Seal3` also records the capsules the folder was made
  from, and takes a salt key; `Seal2` writes format 2, unsalted, for
  readers older than 0.3.0, and `Seal1` format 1.
- `Check` returns a `*Report` also when the capsule fails: `OK()` is
  true only when every check passed, and `Rows` lists every check.
  Without `Trust` it accepts the key in the seal, and the `key` row says
  so.
- `Inspect`, `CapID`, `Prove` and `CheckProof` do what `noqtis inspect`,
  the capsule id, `noqtis prove` and `noqtis check --proof` do.

## Sign and verify

`Example_sign`:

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
```

```text
signature: 3309 bytes
verify: true
other message: false
```

`Verify` returns `false, nil` for a bad signature; only a bad argument is
an error. Every error is an `*noqtis.Error` with the library's code
(`Code`) and message (`Msg`, from `nqerr`); `errors.Is(err,
noqtis.ErrVerify)` and its siblings match by code.

## Identity cards

An identity card ties your signing key to who you are, signed by the
key itself; `noqtis check --card` reads it too. `Example_card`:

```go
pk, sk, err := noqtis.SignKeyGen("ML-DSA-65", nil)
if err != nil {
	panic(err)
}
f := noqtis.CardFields{Name: "Ada Lovelace",
	ORCID: "https://orcid.org/0000-0002-1825-0097",
	URL:   "https://example.org/ada"}
card, err := noqtis.MakeCard("ML-DSA-65", sk, pk, f, time.Time{})
if err != nil {
	panic(err)
}
c, _ := noqtis.VerifyCard(card, pk) // nil unless it verifies and is pk's
fmt.Println("name:", c.Name)
fmt.Println("orcid:", c.ORCID)

// a changed card does not verify; a wrong check digit is refused
bad := bytes.Replace(card, []byte("Ada"), []byte("Eve"), 1)
c, _ = noqtis.VerifyCard(bad, nil)
fmt.Println("changed:", c == nil)
f.ORCID = "0000-0002-1825-0098"
_, err = noqtis.MakeCard("ML-DSA-65", sk, pk, f, time.Time{})
fmt.Println("refused:", errors.Is(err, noqtis.ErrArg))
```

```text
name: Ada Lovelace
orcid: 0000-0002-1825-0097
changed: true
refused: true
```

The card holds the bare ORCID iD. It is self-signed: it shows that the
holder of the key wrote it, not that the name is true, so give the key's
SHA-256 (`KeySHA256`) where people already know you, or let readers pin
your public key. `VerifyCard` returns `nil, nil` for a card that does
not verify or is for another key, and `ErrDecode` for input that is not
a card.

## Notes

- `NewSigner`, `Box` and `ReadKeyPW` stream signatures, seal files to an
  ML-KEM key and read protected keys; the module README lists the rest.
- `KEMKeyGen`, `Encap` and `Decap` do key encapsulation; `Hash`,
  `HashN`, `HMAC` and `Random` the rest; `ReadKey` and `WriteKey` read
  and write the CLI's key files.
- Secret keys are plain `[]byte`: overwrite them yourself when that
  matters.

The full API is in the package's
[README](https://github.com/rootcoder007/noqtis/tree/main/bindings/go#readme).
