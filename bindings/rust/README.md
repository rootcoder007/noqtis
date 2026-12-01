# noqtis for Rust <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex-512.png" align="right" height="139" alt="NOQTIS hex logo" />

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
library. The build script compiles the library into the crate with the
`cc` crate (a C11 compiler is all it needs); there are no other
dependencies and no bindgen.

| Family | Algorithms | Standard |
|---|---|---|
| Signatures | ML-DSA-44/65/87 | FIPS 204 |
| | SLH-DSA-SHA2 and SLH-DSA-SHAKE, 128/192/256, s and f | FIPS 205 |
| | Ed25519, and the hybrids ML-DSA-44/65/87+Ed25519 | RFC 8032 |
| KEMs | ML-KEM-512/768/1024 | FIPS 203 |
| | HQC-128/192/256 | HQC specification 5.1 (keys made by 0.2.x are not read) |
| Hashes | SHA-224 ... SHA-512/256, SHA3-224 ... SHA3-512, SHAKE128/256, HMAC | FIPS 180-4, FIPS 202 |

```sh
cargo add noqtis
cargo add noqtis --git https://github.com/rootcoder007/noqtis    # the development version
```

## Signatures

`examples/sign.rs` (`cargo run --example sign`):

```rust
use noqtis::sign::{self, Opts};

fn main() -> noqtis::Result<()> {
    let (pk, sk) = sign::keygen("ML-DSA-65", None)?;
    let o = Opts {
        ctx: b"app-v1",
        ..Opts::default()
    };
    let sig = sign::sign("ML-DSA-65", &sk, b"the results in table 2", &o)?;
    println!("signature: {} bytes", sig.len());
    println!(
        "verify: {}",
        sign::verify("ML-DSA-65", &pk, b"the results in table 2", &sig, &o)?
    );
    println!(
        "other message: {}",
        sign::verify("ML-DSA-65", &pk, b"other", &sig, &o)?
    );
    Ok(())
}
```

```text
signature: 3309 bytes
verify: true
other message: false
```

- `keygen(alg, seed)` returns `(pk, sk)`; `Some(seed)` gives the
  standard's deterministic key pair.
- `Opts` holds the context (`ctx`, at most 255 bytes), `deterministic`
  (all-zero per-signature randomness), `rnd` (that randomness given
  explicitly) and `prehash` (`Some("SHA-512")` or any name from
  `noqtis::hashes()`: HashML-DSA / HashSLH-DSA / Ed25519ph; the message
  is still the message).
- `verify` returns `Ok(false)` for a bad or malformed signature; only a
  bad argument is an `Err`.

## Key encapsulation

```rust
let (pk, sk) = noqtis::kem::keygen("ML-KEM-768", None)?;
let (ct, ss) = noqtis::kem::encap("ML-KEM-768", &pk, None)?;
assert_eq!(noqtis::kem::decap("ML-KEM-768", &sk, &ct)?, ss);
```

A tampered ciphertext decapsulates to an unrelated secret rather than an
error (implicit rejection, as FIPS 203 requires).

## Hashes and random bytes

```rust
noqtis::hash("SHA3-256", b"abc", None)?;
noqtis::hash("SHAKE256", b"abc", Some(100))?;   // 100 bytes of output
noqtis::hmac("SHA-256", b"key", b"data")?;
noqtis::random(32)?;                           // the OS CSPRNG
```

## Capsules

A capsule is a folder sealed with a manifest of every file in it
(`noqtis.json`) and a post-quantum signature over it (`noqtis.sig`), the
same files the `noqtis` command writes and checks. `examples/seal.rs`
(`cargo run --example seal`):

```rust
use noqtis::{cap, sign};
use std::fs;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // a folder with some results
    let d = std::env::temp_dir().join("noqtis-rust-demo");
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("data"))?;
    fs::write(d.join("data").join("in.csv"), "a,b\n1,2\n")?;
    fs::write(d.join("report.txt"), "r\n")?;

    // seal it, then check it with the public key pinned
    let (pk, sk) = sign::keygen("ML-DSA-65", None)?;
    cap::seal(&d, "ML-DSA-65", &sk, &pk, Some(r#"{"project":"tutorial"}"#))?;
    let o = cap::Opts {
        trust: Some(pk),
        ..cap::Opts::default()
    };
    let r = cap::check(&d, &o)?;
    println!("check: {} ({} checks)", r.ok(), r.rows.len());

    // change a file: the check fails and says why
    fs::write(d.join("report.txt"), "r\nedited\n")?;
    let r = cap::check(&d, &o)?;
    println!("after edit: {}", r.ok());
    for row in r.failed() {
        println!("FAIL {} {}", row.check, row.detail);
    }
    fs::remove_dir_all(&d)?;
    Ok(())
}
```

```text
check: true (23 checks)
after edit: false
FAIL file report.txt: size differs
```

- `check` returns a `Report` (`code`, and `rows` of `Row { check, ok,
  detail }`) also when the capsule fails; `Report::ok()` is true only
  when every check passed. Without `trust`, the key in the seal is
  accepted and the `key` row says so. `cap::Opts` also takes TSA
  `anchors` (DER), `only` (a partial check: `partial()` then says only
  some files were checked), `lineage` (folders to find a format 3 or 2
  capsule's inputs in) and key statements (`stmts`).
- `seal` seals in format 3 with fresh salts and no inputs; `seal1`
  writes format 1, as `seal` did before 0.3.0, for older readers.
- `seal3(dir, alg, sk, pk, meta, inputs, salt_key)` seals in format 3
  (a Merkle tree over the files, a secret salt in each leaf; `salt_key`
  `None` for fresh salts, or 32 secret bytes for a reproducible
  capsule), recording the capsules it was made from (`cap::Input { id,
  name }`, the id from `capid`); `seal2` seals in format 2, the same
  tree unsalted, for readers older than 0.3.0.
- `prove(dir, &["data/in.csv"])` writes a proof that shows those files
  and none of the others' names, sizes or digests; of a format 3
  capsule (noqtis-proof-2) nothing in it confirms a guess of another
  file, of a format 2 one (noqtis-proof-1) its hashes do (see
  `noqtis-prove(1)`); `checkp(proof, &opts, dir)` checks one.
- `inspect(dir)` says what a capsule says without checking anything (the
  `info.*` rows, `Report::get("info.alg")`); `files(dir)` adds one
  `info.file` row per listed file.

## Identity cards

```rust
use noqtis::card;

let f = card::Fields {
    orcid: Some("0000-0002-1825-0097"),
    ..card::Fields::new("Ada Lovelace")
};
let c = card::make("ML-DSA-65", &sk, &pk, &f, None)?;
let v = card::verify(&c, Some(&pk))?; // Some(Card) or None
```

A card (noqtis-idcard-1, JSON) binds the key to its holder's name and,
when given, ORCID iD (check digit verified), e-mail address, `https://`
page and affiliation, signed by the key under its own context, so it is
never a seal or a key statement. It is self-signed: compare
`key_sha256` with the one its holder published, or pass the key.

## Key files

`noqtis::keyfile` reads and writes the text key files `noqtis keygen`
makes (`noqtis-key-1 <alg> <pub|sec>`, then base64), as strictly as the
command-line tool reads them. A signature secret key is written as
`noqtis-key-2 <alg> sec`: the version 2 container of `sign::sxmake`,
which holds the key with an integrity value. Reading the file gives
that container back. Every signing function takes it in place of the
key and checks it again after signing, so a key with any stored byte
changed gives `Code::Fault` and no signature. A version 1 file still
reads, as the key.

```rust
use noqtis::keyfile;

let k = keyfile::read("me", Some("sec"))?;        // Key { alg, kind, key }
let sig = noqtis::sign::sign(&k.alg, &k.key, b"a message", &Default::default())?;

let (pk, sk) = noqtis::sign::keygen("ML-DSA-65", None)?;
keyfile::write("you", "ML-DSA-65", "sec", &sk, false)?;    // owner-only, no overwrite
keyfile::write("you.pub", "ML-DSA-65", "pub", &pk, false)?;
```

## Data records

`noqtis::data` reads and writes a capsule's data record
(`noqtis.data.json`, `noqtis-data(5)`): where each file came from, the
schemas of its CSV files and summaries for drift checks. Elements go in
and come out as JSON text, and the record is written in canonical form,
the same bytes the command line writes; seal the folder afterwards.

```rust
use noqtis::data;

let s = data::Src { url: Some("https://example.org/a.csv".into()), ..Default::default() };
data::add("results", &["data/a.csv"], &s)?;
let sch = data::schema("results", "data/a.csv", &data::Csv::default())?;
data::put("results", "schemas", &sch)?;
data::pin("results", &["data/a.csv"], &data::Csv::default())?;
assert!(data::check("results")?.ok());
// later: has new.csv drifted from the pinned summaries?
let cur = vec![std::path::PathBuf::from("new.csv")];
let r = data::drift("results", &["data/a.csv"], &cur, &data::Csv::default(), &data::Drift::default())?;
println!("{}", r.level()); // ok, warn or fail
let d = data::diff("results-v1", "results")?; // d.same(), d.rows
```

Also `data::text`, `data::canon`, `data::key`, `data::del` and
`data::schemacheck`. The crate compiles the data layer (`nqd/`) in with
the library.

## Passphrase keys, streams and sealed files

```rust
use noqtis::{kem, keyfile, sign};
use std::fs::File;

let (pk, sk) = sign::keygen("ML-DSA-65", None)?;
keyfile::writep("me", "ML-DSA-65", "sec", &sk, false, Some(b"a passphrase"))?;
let o = sign::Opts::default();
let mut s = sign::Signer::new("ML-DSA-65", &sk, &o)?;
std::io::copy(&mut File::open("big.csv").unwrap(), &mut s).unwrap();
let sig = s.finish(&o)?;                      // sign::sign's bytes
let (kp, _ks) = kem::keygen("ML-KEM-768", None)?;
kem::enbox("ML-KEM-768", &kp, &mut File::open("big.csv").unwrap(),
           &mut File::create("big.csv.nqk").unwrap(), b"", 0)?;
```

`keyfile::pwenc2(keyfile::KDF_PBKDF2, pw, &sk, b"", 0, 0, 0)` gives the
protected key (noqtis-pwkey-1, the body of such a key file) under
PBKDF2-HMAC-SHA-256 (600000 iterations) instead of Argon2id;
`keyfile::pwdec` reads both.

`sign::Verifier`, `Hasher`, `kem::Boxer` and `kem::Unboxer` are the
other streams (`io::Write` where they take bytes); `kem::seal` and
`kem::open` a message; `sign::mu`, `signmu` and `verifymu` ML-DSA with
an external mu; `blake2b`, `argon2id`, `pbkdf2`, `cteq` and `wipe` the
primitives. `cap::sealwhy`, `tsreq`, `tsput`, `ersreq`, `ersput`,
`rotate`, `revoke`, `expire` and the `dsse` module reach the rest of the
capsule functions; `data::checkschema`, `synth`, `calibrate`, `chunks`,
`piece`, `whole`, `commit`, `reveal`, `commitment`, `cite`, `report`,
`pack`, `unpack`, `checkpack`, `chain` and `env` the rest of the data layer
(`env` reads the packages from the folder's `Cargo.lock`).

`kt128` and `kt256` are KangarooTwelve (RFC 9861), `Kt` the same in
pieces; `sivenc` / `sivdec` AES-SIV (RFC 5297) and `gsivenc` /
`gsivdec` AES-GCM-SIV (RFC 8452), authenticated encryption; `chacha20`
the ChaCha20 stream of RFC 8439, which is not authenticated.

## Mail, OpenPGP, a key store and tokens

`noqtis::mail` writes text armor (RFC 7468), X.509 certificates for
noqtis keys, and CMS and S/MIME messages, signed or encrypted.
`noqtis::pgp` makes version 6 OpenPGP keys (RFC 9580) and signs,
verifies, encrypts and decrypts with them. `noqtis::store` keeps other
people's public keys in a folder, certifies them and carries them from
one store to another. `noqtis::token` signs, decapsulates and seals a
folder (`Token::seal`) with keys that stay on a PKCS #11 token.

```rust
use noqtis::pgp;

let msg: &[u8] = b"a message";
let (sec, cert) = pgp::generate(
    pgp::MLDSA65, pgp::MLKEM768, "Ada Example <ada@example.org>", None, None)?;
let sig = pgp::sign(&sec, None, msg, pgp::Mode::Detached, None)?;
pgp::verify(&cert, &sig, Some(msg))?;   // Err when it does not verify
```

## HTTPS

The module `web` (default feature `tls`) fetches with the library's own
client (`nqhreq`), over TLS 1.3, or TLS 1.2 (ECDHE with an AEAD only) for a server without
1.3. The server's certificate is checked against the system's trust
anchors or a given bundle; on macOS the Keychain's trust settings
give the system's roots. Redirects stay on the same server and never
go from https to http, and one deadline bounds the whole request.
`Req::proxy`, `no_proxy` and `env` set an http:// proxy: CONNECT for
https, with the server's certificate checked as without a proxy, and
the environment read only when asked. There are no cookies and no
compression. See the guide `docs/guides/web.md` and `docs/security.md`
of the repository.

The raw TLS connection under `web` (`nqtlnew(3)`) is not offered: it
needs two I/O callbacks per connection, and `web` already covers
HTTPS.

```rust
let r = noqtis::web::get("https://data.police.uk/api/forces")?;
```

## Hooks

`hooks::with(Hooks { progress, stop, tmp, rng }, || ...)` sets functions
the library calls during a call, and sets the ones before back when the
closure returns. `progress` is told how far a seal, a check or an
SLH-DSA signature has gone; `stop` returning `true` ends the call with
`Code::Stopped`, and a seal then writes nothing; `tmp` is told of each
temporary file; `rng` fills a buffer and replaces the random source, for
tests and test vectors only. A panic in a hook never unwinds through the
library: the call is asked to stop and `with` resumes the panic. A random
source that fails makes the call fail with `Code::Rand`. The allocation
hook is not offered: Rust owns its memory.

## Errors

Every failure is a `noqtis::Error`: `code()` is the library's `NQE*`
value (-1 for NQEARG, ...), `kind()` the same as a `noqtis::Code`
(`Arg`, `Buf`, `Verify`, `Decode`, `Rand`, `Mem`, `Io`, `Unsupported`,
`Limit`, `State`, `Fault`, `SelfTest`, `Stopped`), `message()` the
library's message (`nqerr`), and its `Display` adds what was wrong.

## Notes

- Secret keys and shared secrets are plain `Vec<u8>`: clear them with
  `noqtis::wipe` when that matters.
- Algorithms are named as `noqtis algs` lists them, in any case;
  `noqtis::algs()` has every name and size.
- `cargo package` needs the library inside the crate: run
  `sh tools/vendor.sh` first (it copies `../../src` to `vendor/`).

Licensed under the GNU General Public License, version 2 or (at your
option) any later version (GPL-2.0-or-later).

## Citation

> Ruhela, V. S. (2026). *NOQTIS: Notary of Quantum-Safe Traceable Inputs
> and Seals.* <https://github.com/rootcoder007/noqtis>

[CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff)
gives the same reference with the version number.
