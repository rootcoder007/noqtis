# noqtis <img src="man/figures/logo.png" align="right" height="139" alt="NOQTIS hex logo" />

[![Website](https://img.shields.io/badge/website-noqtis.dev-12706b)](https://rootcoder007.github.io/noqtis/)
[![ci](https://github.com/rootcoder007/noqtis/actions/workflows/ci.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/ci.yml)
[![coverage](https://github.com/rootcoder007/noqtis/actions/workflows/cov.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/cov.yml)
[![R-CMD-check](https://github.com/rootcoder007/noqtis/actions/workflows/r.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/r.yml)
[![fuzz](https://github.com/rootcoder007/noqtis/actions/workflows/fuzz.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/fuzz.yml)
[![docs](https://github.com/rootcoder007/noqtis/actions/workflows/docs.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/docs.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16049/badge)](https://www.bestpractices.dev/projects/16049)
[![Release](https://img.shields.io/github/v/release/rootcoder007/noqtis?label=release&color=2ea44f)](https://github.com/rootcoder007/noqtis/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/noqtis?label=PyPI&color=3775a9)](https://pypi.org/project/noqtis/)
[![npm](https://img.shields.io/npm/v/noqtis?label=npm&color=cb3837)](https://www.npmjs.com/package/noqtis)
[![crates.io](https://img.shields.io/crates/v/noqtis?label=crates.io&color=f0b400)](https://docs.rs/noqtis)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.rootcoder007/noqtis?label=Maven%20Central&color=6f42c1)](https://central.sonatype.com/artifact/io.github.rootcoder007/noqtis)
[![Go Reference](https://pkg.go.dev/badge/github.com/rootcoder007/noqtis/bindings/go.svg)](https://pkg.go.dev/github.com/rootcoder007/noqtis/bindings/go)
[![r-universe](https://rootcoder007.r-universe.dev/badges/noqtis)](https://rootcoder007.r-universe.dev/noqtis)
[![COPR](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fcopr.fedorainfracloud.org%2Fapi_3%2Fpackage%2F%3Fownername%3Drootcoder007%26projectname%3Dnoqtis%26packagename%3Dnoqtis%26with_latest_build%3Dtrue&query=%24.builds.latest.state&label=COPR%20build&color=2ea44f)](https://copr.fedorainfracloud.org/coprs/rootcoder007/noqtis/)
[![OBS](https://build.opensuse.org/projects/home:rootcoder007/packages/noqtis/badge.svg?type=default)](https://build.opensuse.org/package/show/home:rootcoder007/noqtis)

Seal the exact files behind a result with a post-quantum signature, so
anyone can check later, offline, that nothing changed. The `noqtis` R
package bundles the NOQTIS C library: ML-DSA (FIPS 204) and SLH-DSA
(FIPS 205) signatures, ML-KEM (FIPS 203), SHA-2 and SHA-3, and sealed
folders (capsules). Nothing else to install.

## Install

```r
install.packages("noqtis", repos = c("https://rootcoder007.r-universe.dev",
                                     "https://cloud.r-project.org"))
```

## Seal a folder, check it

```r
library(noqtis)
d <- file.path(tempdir(), "results")
dir.create(file.path(d, "data"), recursive = TRUE)
writeLines(c("a,b", "1,2"), file.path(d, "data", "in.csv"))

k <- nqkeygen("ML-DSA-65")
nqseal(d, k$sk, k$pk, "ML-DSA-65")
attr(nqcheck(d, k$pk), "ok")
```

`nqseal()` writes capsule format 3: a Merkle tree over the files with a
secret salt in each leaf, so that `nqprove()` can show some files and a
proof confirms no guess of the others. `format = 1` and `format = 2`
write the older formats for readers before 0.3.0.

The guide, with signatures, KEMs and partial checks:
`www.noqtis.dev/guides/r/`

## Passphrase keys, streams and sealed files

```r
nqwritekey("me", k$sk, "ML-DSA-65", "sec", pass = "a passphrase")
sk <- nqreadkey("me", pass = "a passphrase")$key
sig <- nqsignfile("big.csv", sk, "ML-DSA-65")   # 64 KiB at a time
nqbox("big.csv", "big.csv.nqk", kem$pk, "ML-KEM-768")
```

`nqwritekey()` writes a signature secret key as `noqtis-key-2`: the
version 2 container of `nqsxmk()`, which holds the key with an
integrity value that every signature checks again. `nqreadkey()`
returns that container, and the signing functions take it in place of
the key. A version 1 file still reads, as the key.

`nqpwenc2(sk, pass, kdf = "pbkdf2")` gives the protected key
(noqtis-pwkey-1, the body of such a key file) under PBKDF2-HMAC-SHA-256
(600000 iterations) instead of Argon2id; `nqpwdec()` reads both.

`nqsigner()`, `nqverifier()`, `nqupdate()` and `nqfinish()` stream a
message given in pieces; `nqkseal()` and `nqkopen()` seal a message to
an ML-KEM key, `nqunbox()` opens a file; `nqboxto()` and
`nqunboxfrom()` seal a file to several keys, signed by its sender;
`nqmu()`, `nqsignmu()` and `nqverifymu()` are ML-DSA with an external
mu; `nqblake2b()`, `nqargon2id()`, `nqpbkdf2()`, `nqcteq()`, `nqpwenc()`
and `nqpwdec()` the primitives.
`nqinspect()`, `nqsealwhy()`, `nqtsreq()`, `nqtsput()`, `nqersreq()`,
`nqersput()`, `nqpack()`, `nqunpack()`, `nqcheckpack()` and `nqchain()`
reach the rest of the capsule functions; `nqdparse()`, `nqdschk()`,
`nqdsyn()`, `nqdcal()`, `nqdchunk()`, `nqdpiece()`, `nqdcommit()`,
`nqdreveal()`, `nqdcite()`, `nqdreport()` and `nqdenv()` the rest of
the data record (`nqdenv()` records R and its loaded packages).

`nqkt()` is KangarooTwelve (RFC 9861), of a file read in pieces with
`file = TRUE`; `nqsivenc()` / `nqsivdec()` AES-SIV (RFC 5297) and
`nqgsivenc()` / `nqgsivdec()` AES-GCM-SIV (RFC 8452), authenticated
encryption; `nqchacha20()` the ChaCha20 stream of RFC 8439, which is
not authenticated.

## Mail, OpenPGP, a key store and tokens

`nqarmor()`, `nqcert()`, `nqcmssign()`, `nqsmimesign()` and their
counterparts write text armor (RFC 7468), X.509 certificates for noqtis
keys, and CMS and S/MIME messages, signed or encrypted. The `nqpgp`
functions make version 6 OpenPGP keys (RFC 9580) and sign, verify,
encrypt and decrypt with them. The `nqks` functions keep other people's
public keys in a folder, certify them and carry them from one store to
another. The `nqtoken` functions sign, decapsulate and seal a folder
(`nqtokenseal()`) with keys that stay on a PKCS #11 token.

```r
k <- nqpgpkeygen("Ada Example <ada@example.org>")
sig <- nqpgpsign(k$sec, charToRaw("a message"), "detached")
nqpgpverify(k$pub, sig, charToRaw("a message"))
```

## HTTPS

`nqhreq()` fetches with the library's own client, over TLS 1.3, or
TLS 1.2 (ECDHE with an AEAD only) for a server without 1.3. The
server's certificate is checked against the system's trust anchors or
a given bundle; on macOS the Keychain's trust settings give the
system's roots. Redirects stay on the same server and never
go from https to http, and one deadline bounds the whole request.
`proxy`, `noproxy` and `env = TRUE` set an http:// proxy: CONNECT for
https, with the server's certificate checked as without a proxy, and
the environment read only when asked. There are no cookies and no
compression. See the guide `docs/guides/web.md` and `docs/security.md`
of the repository.

The raw TLS connection under `nqhreq()` (`nqtlnew(3)`) is not offered:
it needs two I/O callbacks per connection, and `nqhreq()` covers HTTPS.

```r
r <- nqhreq("https://data.police.uk/api/forces")
r$code
nqhreq("https://example.org/big.zip", file = "big.zip")
```

## Hooks

`nqhooks(expr, progress, stop, tmp, rng)` evaluates `expr` with
functions the library calls during a call, and sets the ones before back
when it ends. `progress` is told how far a seal, a check or an SLH-DSA
signature has gone; `stop` returning `TRUE` ends the call, and a seal
then writes nothing; `tmp` is told of each temporary file; `rng` returns
`n` raw bytes and replaces the random source, for tests and test vectors
only. An error or an interrupt in a hook never unwinds through the
library: the call is asked to stop and `nqhooks()` raises the error. The
allocation hooks are not offered: R manages its own memory.

## Citation

> Ruhela, V. S. (2026). *NOQTIS: Notary of Quantum-Safe Traceable Inputs
> and Seals.* <https://github.com/rootcoder007/noqtis>

[CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff)
gives the same reference with the version number.
