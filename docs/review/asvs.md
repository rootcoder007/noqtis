<!-- SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception -->
<!-- Copyright 2026 Vansh Singh Ruhela (rootcoder007) -->

# Self-review against OWASP ASVS 5.0.0

The OWASP Application Security Verification Standard (ASVS) is a list of
security requirements, each with a level: L1 the minimum, L2 for most
software that handles sensitive data, L3 for the most critical. This page
checks NOQTIS against version 5.0.0 (May 2025), chapters V11
(Cryptography), V12 (Secure Communication), part of V13 (Configuration:
13.1.4, 13.3.x, 13.4.1) and V15 (Secure Coding and Architecture).

This is a self-assessment by the maintainer, dated 2026-12-08, of the
`main` branch at commit 14ed94e6. It is not an audit, and no one outside
the project has checked it. ASVS is written for web applications; NOQTIS
is a library and a command-line tool, so some requirements do not apply
and are marked so with the reason. Each status rests on the files named
beside it, which were read for this review. "Appendix C" is ASVS's
appendix of approved (A), legacy (L) and disallowed (D) algorithms.

Statuses: **Met**, **Partly met**, **Not met**, **Not applicable**.

## V11 Cryptography

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| 11.1.1 | 2 | A documented key management policy and key lifecycle that follows a standard such as NIST SP 800-57; keys not shared more widely than needed. | Partly met | `docs/guides/keys.md` covers making keys (owner-only files, no overwrite), passphrase protection, revocation and rotation. `docs/spec/msg.md` section 6 gives the lifetimes of messaging keys. `SECURITY.md` names the release signing keys and says a new key is announced signed by the old one. Missing: one lifecycle policy mapped to SP 800-57 (cryptoperiods, archive, destruction); `msg.md` section 6 says identity keys have no rotation specified. |
| 11.1.2 | 2 | A maintained cryptographic inventory of keys, algorithms and certificates, with where each key may and may not be used. | Partly met | Algorithms: the table in `docs/security.md` ("Test vectors"), `noqtis algs` (`docs/guides/keys.md`) and the families `nqselftest` covers (`include/noqtis.h`). Keys: release keys in `SECURITY.md`; the CI secrets they live in, in `.github/workflows/release.yml`. Missing: one inventory that says which key protects what and where each may be used. |
| 11.1.3 | 3 | Discovery tools find every use of cryptography in the system. | Not met | CodeQL, Semgrep, cppcheck and scan-build run (`.github/workflows/codeql.yml`, `sast.yml`), but none is set up to find and list cryptography, and no CBOM is produced. The primitives are kept apart by directory (`src/aead`, `src/hash`, `src/mlkem`, ...), which helps a reader but is not a discovery mechanism. |
| 11.1.4 | 3 | The inventory comes with a plan for moving to new standards such as post-quantum cryptography. | Partly met | The library is post-quantum first: ML-KEM, ML-DSA, SLH-DSA and hybrids (`docs/guides/keys.md`, `docs/guides/kem-choice.md`, section "Changing the choice later"). `SECURITY.md` says which release signatures are still classical (SSH, Sigstore) and that `noqtis update` requires the post-quantum ones. Missing: a written plan for the classical parts that remain: RSA and ECDSA verification for TLS and timestamps, Ed25519-only keys, the classical release signatures. |
| 11.2.1 | 2 | Cryptography comes from industry-validated implementations. | Not met | Every primitive is written from scratch (`docs/review/scope.md`). `docs/security.md` says there is no CAVP or CMVP certificate and no published independent audit. What stands in for validation: ACVP and Wycheproof vectors and the ACVP harnesses (`acvp/`, `docs/security.md` "Test vectors"), byte-for-byte comparison with OpenSSL 3.5 (`tests/ossl/xossl.c`, `.github/workflows/ossl.yml`) and with a second implementation (`tests/diff/`, `diff.yml`). |
| 11.2.2 | 2 | Crypto agility: algorithms, key sizes and modes can be swapped, and keys and passwords replaced and data re-encrypted. | Partly met | Algorithms are chosen by name and the name travels with the data: key files, sealed-message and stream headers (`docs/guides/kem-choice.md`; `nqkseal`, `nqkfeini` in `include/noqtis.h`); passphrase files carry a KDF byte (`NQPWA2`, `NQPWPB`). Keys and passphrases are replaced with `noqtis rotate` and `noqtis passwd` (`docs/guides/keys.md`). Fixed per format version, so a change needs a new version: the AEAD and HKDF of `noqtis-kseal-1` and `noqtis-kstream-1`, and the capsule digests SHA-256 and SHA3-256 (`docs/security.md`, "What a check verifies"). |
| 11.2.3 | 2 | Every primitive gives at least 128 bits of security. | Partly met | Post-quantum sets start at NIST category 1 (ML-KEM-512, `NQMLKEM512` in `include/noqtis.h`); NOQTIS's own formats use 256-bit keys (ChaCha20-Poly1305, AES-256-OCB in `src/pgp/pgp.c`, AES-256-GCM in `src/cms/cms.c`). Below 128 bits: RSA verification accepts 2048-bit moduli (`NQRMIN` in `src/cls/cls.h`, about 112 bits) for TLS and timestamp certificates. Appendix C rates AES-128 legacy; it is offered in TLS (`suites[]` in `src/tls/hs.c`) and accepted by AES-GCM-SIV, AES-SIV and OpenPGP reading. |
| 11.2.4 | 3 | All cryptographic operations are constant time. | Partly met | The claim and its tests are in `docs/security.md` ("Constant time and masking"). ctgrind tests (`tests/t*ct.c`) run under valgrind on every push, with a canary proving valgrind catches a secret branch (`.github/workflows/ct.yml`, job `ctgrind`); dudect (`ct/dd.c`) and a simulated TVLA (`ct/tv.c`) run in the same workflow. AES is bitsliced and tags are compared with `nqcteq` (`src/aead/sym.c`). Not constant time, by design: Argon2id's second half reads memory at password-dependent places (`nqa2id` in `include/noqtis.h`); HQC key generation's rejection step; verification of public signatures and certificates (`docs/security.md`, TLS section). `ct.yml` notes that dudect on shared runners is weak evidence. |
| 11.2.5 | 3 | Cryptographic modules fail securely; no error oracle such as a padding oracle. | Met | No CBC or padding is implemented (`src/tls/t12.c`: "no CBC"). Decryption gives plaintext only after the tag verifies and zeroes the output otherwise (`include/noqtis.h`: SIV modes, `nqkopen`, `nqkfdupd`). RSA PKCS #1 v1.5 verification builds the one valid encoding and compares it whole (`src/cls/rsa.c`). ML-KEM uses implicit rejection. Signatures are verified before release and a faulted one gives `NQEFLT` with zeroed output (`docs/security.md`, `tests/flt/tflt.c`). |
| 11.3.1 | 1 | No insecure block modes such as ECB, no weak padding such as PKCS #1 v1.5. | Partly met | No ECB mode is offered: the single-block AES calls are internal (`src/aead/aead.h`). There is no RSA encryption: `src/cls/rsa.c` verifies only, and TLS 1.2 has no RSA key transport (`src/tls/t12.c`). OpenPGP CFB and SEIPD version 1 are refused (`src/pgp/pgp.c`). PKCS #1 v1.5 *signatures* are still verified: TLS schemes 0x0401, 0x0501, 0x0601 (`sigs[]` in `src/tls/hs.c`, `src/tls/t12.c`) and certificate and timestamp signatures (`src/cap/xop.c`). Appendix C lists RSASSA-PKCS1-v1_5 as disallowed; it is kept because public PKI and TSAs still use it. |
| 11.3.2 | 1 | Only approved ciphers and modes, such as AES-GCM. | Partly met | TLS, sealed messages and streams, passphrase files and CMS use AES-GCM or ChaCha20-Poly1305 (`src/tls/rec.c`, `src/box/`, `src/cms/cms.c`); AES key wrap is KW. Outside appendix C's list: AES-OCB and EAX (OpenPGP, `src/pgp/pgp.c`), AES-SIV and AES-GCM-SIV (public API; the chat state in `cli/chat.c`), and the raw ChaCha20 stream `nqcha20`, which `include/noqtis.h` marks "NOT AUTHENTICATED". |
| 11.3.3 | 2 | Encrypted data is protected against change, by AEAD or encrypt-then-MAC. | Met | Every format that encrypts uses an AEAD: TLS records (`src/tls/rec.c`), `src/box/ks.c`, `kf.c`, `km.c`, `pw.c`, OpenPGP SEIPD version 2 (`src/pgp/pgp.c`), CMS (`src/cms/cms.c`), MLS (`src/mls/cs.c`), the unlock module (`src/unlk/unlk.c`). The unauthenticated `nqcha20` is called by no format; its only caller in `src/` and `cli/` is the self-test (`src/api/self.c`). |
| 11.3.4 | 3 | A nonce or IV is never used twice with one key; it is made the way its algorithm needs. | Met | TLS: from the sequence number, and the connection stops before it wraps (`src/tls/rec.c`, `seq == UINT64_MAX`). Streams: a new key per stream from a fresh KEM secret, a random 7-byte prefix and a 32-bit chunk counter, refused past 2^32 chunks (`nqkfeini` in `include/noqtis.h`, `src/box/kf.c`). Sealed messages and passphrase files: key and nonce derived together from a fresh secret or a random salt (`src/box/ks.c`, `pw.c`). Several recipients: a zero nonce with a key used once (`src/box/km.c`). OpenPGP: random 32-byte salt into HKDF, then the chunk index (`seipd` in `src/pgp/pgp.c`). CMS: random key and nonce per message (`src/cms/cms.c`). Chat state: random 96-bit nonce under AES-GCM-SIV (`cli/chat.c`). Public primitives leave the nonce to the caller, as documented. MLS follows RFC 9420 and was not re-checked here. |
| 11.3.5 | 3 | Any cipher plus MAC combination is encrypt-then-MAC. | Met | No separate cipher and MAC are combined; every construction is an AEAD (see 11.3.3), and TLS 1.2 is kept to AEAD suites (`src/tls/t12.c`). |
| 11.4.1 | 1 | Only approved hashes for general use; MD5 and similar never used for cryptography. | Partly met | No MD5 code exists; `src/pgp/pgp.c` refuses MD5, SHA-1 and RIPEMD-160 S2K. SHA-1 exists (`src/hash/sha1.c`), verify-only and not offered by `nqhash` or `nqhmac` (`src/hash/h.h`). It recomputes legacy identifiers: OCSP CertIDs and responder key hashes (`src/der/rev.c`, `nqxhalg` with `sha1ok` 1), and ESS signingCertificate v1 and key identifiers in timestamp tokens (`src/der/tsp.c`, `src/cap/xop.c`). TSA replies signed with SHA-1 are refused (`src/cap/ts.c`); TLS offers no SHA-1 scheme (`src/tls/hs.c`). The public `nqhmac` and `nqpbkdf2` accept SHA-224, SHA-512/224 and SHA3-224 (`src/hash/hmac.c`), which appendix C rates unsuitable for HMAC and KDFs. |
| 11.4.2 | 2 | Stored passwords use an approved, slow password hash. | Not applicable | NOQTIS keeps no user accounts and stores no passwords. Passphrases only derive keys; see 11.4.4. |
| 11.4.3 | 2 | Hashes for signatures and integrity are collision resistant, at least 256 bits. | Partly met | Capsules use SHA-256 and SHA3-256 together (`docs/security.md`); digests in timestamps, CMS and certificates must be SHA-256, -384 or -512 (`nqxhalg` with `sha1ok` 0 in `src/der/tsp.c`, `src/cap/ers.c`). Exception: SHA-1 still binds the signer certificate in ESS signingCertificate v1 and in key-identifier matching (`src/der/tsp.c`); the signature over the token itself uses SHA-2. |
| 11.4.4 | 2 | Keys derived from passwords use an approved KDF with key stretching. | Partly met | Defaults meet appendix C: Argon2id with 64 MiB, 3 passes, 4 lanes (`NQPWM`, `NQPWT`, `NQPWP` in `include/noqtis.h`; also OpenPGP secret keys in `src/pgp/pgp.c` and the chat key in `cli/chat.c`), or PBKDF2-HMAC-SHA-256 with 600000 iterations (`NQPWI`). Readers also accept weaker files: Argon2id down to 8 MiB and 1 pass (`NQPWMMIN`, `docs/guides/keys.md`) and PBKDF2 down to 100000 iterations (`NQPWIMIN`), below appendix C. The low-level `nqpbkdf2` takes 1 iteration and up (`src/hash/hmac.c`). |
| 11.5.1 | 2 | Non-guessable values come from a CSPRNG with at least 128 bits of entropy. | Met | `src/core/rand.c`: `getrandom`, `BCryptGenRandom`, `arc4random_buf` or `getentropy`, never a fallback (`NQERNG` on failure). No `rand`, `random` or `drand48` call in `src/`, `cli/` or `nqd/` (searched). Salts are 16 bytes or more (`noqtis-pwkey-1`, OpenPGP 32). A caller may install its own source with `nqsetrng` and then answers for it. |
| 11.5.2 | 3 | Random generation stays secure under heavy demand. | Met | The default path keeps no state in user space: each call goes to the kernel, which blocks until seeded, and retries on `EINTR` (`src/core/rand.c`). The hook is read under a lock (`src/core/lock.h`). `tests/tthr.c` runs `nqselftest`, which draws randomness, from several threads under ThreadSanitizer (`.github/workflows/ci.yml`, job `tsan`). |
| 11.6.1 | 2 | Approved algorithms for key generation, seeding and signatures; no weak keys. | Partly met | Key generation: ML-DSA, SLH-DSA, Ed25519, Ed448 (in a hybrid), ML-KEM, X25519, seeded from the OS CSPRNG; no RSA or ECDSA key generation (`src/cls/cls.h`: "No signing"). HQC is marked experimental (`docs/guides/keys.md`); FrodoKEM and HQC are not in appendix C. Verification accepts RSA PKCS #1 v1.5, disallowed by appendix C (see 11.3.1). |
| 11.6.2 | 3 | Approved key exchange with secure parameters. | Met | TLS groups: X25519MLKEM768, X25519, P-256, P-384 (`groups[]` in `src/tls/hs.c`); no finite-field, static or RSA key exchange (`src/tls/t12.c`). Peer points must be uncompressed and on the curve (`src/cls/ec.c`); an all-zero X25519 result is refused (`src/xdh/x25519.c`); ML-KEM keys pass the checks of FIPS 203 section 7 (`src/mlkem/kem.c`); the hybrid share length is checked (`src/tls/hs.c`). |
| 11.7.1 | 3 | Full memory encryption protects data in use. | Not applicable | A property of the hardware and OS the library runs on; a library cannot turn it on. |
| 11.7.2 | 3 | As little sensitive data as possible is exposed while in use. | Partly met | Secrets are wiped on every path with `memset_explicit` or a volatile loop (`nqwipe` in `src/core/core.c`; `docs/security.md`, "Design choices"); signing and decapsulation keys are masked into shares. The `gpg` command turns off core dumps and `PR_SET_DUMPABLE` (`cli/gpg.c`). Other commands do not, and no memory is locked (`mlock`) outside `cli/gpg.c`. |

## V12 Secure Communication

NOQTIS has a TLS 1.3 and 1.2 client and an HTTP/1.1 client (`src/tls/`,
`src/web/`), and the command line has a local relay for `noqtis chat`.
It runs no public server.

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| 12.1.1 | 1 | Only current TLS versions (1.2, 1.3), with 1.3 preferred. | Met | `supported_versions` lists 0x0304 before 0x0303 and nothing older (`src/tls/hs.c`); `NQTLV13` and `NQHV13` refuse 1.2. The RFC 8446 downgrade sentinel is checked (`src/tls/t12.c`, tested in `tests/ttls12.c`). |
| 12.1.2 | 2 | Only recommended cipher suites, strongest preferred; forward secrecy only at L3. | Partly met | TLS 1.3: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305; TLS 1.2: ECDHE with AES-GCM or ChaCha20-Poly1305 only, so every suite has forward secrecy (`suites[]`, `suites2[]` in `src/tls/hs.c`; `src/tls/t12.c`). AES-128-GCM is listed first, not the strongest. TLS 1.2 uses its PRF, which appendix C rates legacy. |
| 12.1.3 | 2 | mTLS client certificates are validated before use. | Not applicable | A server-side check. The client never sends a certificate: it answers a CertificateRequest with an empty one (`src/tls/t12.c`). |
| 12.1.4 | 3 | Certificate revocation is checked, for example by OCSP stapling. | Partly met | A stapled OCSP response for the leaf is checked, and must-staple (RFC 7633) is enforced (`src/tls/crt.c`, `tests/ttlscrt.c`). No CRL, no OCSP query, intermediates not checked; a revoked certificate without a staple is accepted until it expires (`docs/security.md`, TLS section). |
| 12.1.5 | 3 | Encrypted Client Hello hides the SNI. | Not met | No ECH in `src/tls/`; `docs/security.md` says the host name goes in the clear. |
| 12.2.1 | 1 | TLS for all connections to external HTTP services, with no fallback to plaintext. | Partly met | `nqhreq` takes only https:// unless the caller sets `NQHPLAIN`, and never follows a redirect from https to http (`include/noqtis.h`, `src/web/http.c`); `noqtis get` needs a flag for http. But `noqtis seal --tsa` and the remote fetches of `check` and `keys` accept http:// URLs as given (`cli/net.c`); what they fetch is signed, the transport is not encrypted. |
| 12.2.2 | 1 | External services use publicly trusted certificates. | Not applicable | About the certificates of a service one runs; NOQTIS runs no external-facing service. |
| 12.3.1 | 2 | Every inbound and outbound connection is encrypted, with no plaintext fallback. | Partly met | As 12.2.1. Also: the `noqtis chat` relay speaks plain TCP and has no authentication (`cli/chat.c`, `docs/spec/msg.md` section 5.10); messages are MLS ciphertext, but names, group ids and traffic are visible. The hop to an HTTP proxy is plain, with Basic credentials in the clear (`docs/security.md`, "Proxies"). |
| 12.3.2 | 2 | TLS clients validate the server certificate before communicating. | Met | Path, validity, basicConstraints, keyUsage, serverAuth, name constraints and host name (subjectAltName only), with no switch to turn checks off (`src/tls/crt.c`, `docs/security.md`). Tested offline (`tests/ttlscrt.c`), against C2SP x509-limbo (`tests/limbo/`, `.github/workflows/limbo.yml`) and fuzzed (`fuzz/ftls.c`, `ftls12.c`, `ftlsc.c`, `fx509.c`). |
| 12.3.3 | 2 | Internal HTTP services talk over TLS. | Not applicable | NOQTIS has no internal services. |
| 12.3.4 | 2 | Internal TLS trusts only the specific internal CAs or certificates. | Met | A caller-supplied CA bundle replaces the system store (`ca` in `nqhreq`, `include/noqtis.h`; "A private CA is trusted only by giving it as the anchors", `docs/security.md`). |
| 12.3.5 | 3 | Services inside a system authenticate each other strongly, e.g. mutual TLS. | Not applicable | No intra-service channels. The TLS client cannot present a client certificate, so mutual TLS is not available to callers who need it. |

## V13 Configuration (selected)

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| 13.1.4 | 3 | The secrets critical to security are documented, with a rotation schedule. | Partly met | `SECURITY.md` lists the release signing keys and their fingerprints; `.github/workflows/release.yml` names their CI secrets (`NQ_SSH_SIGNING_KEY`, `NQ_PGP_RELEASE_*`). No rotation schedule, and the other CI tokens (used in `cflite.yml`, `copr.yml`, `coverity.yml`, `docs.yml`, `mvstat.yml`, `npm.yml`, `publish.yml`, `r.yml`) are not listed. |
| 13.3.1 | 2 | Secrets are held in a secrets manager, never in source or build artifacts; L3 hardware-backed. | Partly met | Release keys are GitHub Actions secrets, written to an owner-only file for the signing step and shredded after (`release.yml`). A search for committed secret keys found only test fixtures and documentation samples (for example `bindings/r/tests/testthat/fixtures/keys/`). Not hardware-backed. |
| 13.3.2 | 2 | Access to secrets follows least privilege. | Met | Every workflow defaults to `contents: read` or no permissions (`permissions:` at the top of each file in `.github/workflows/`; `scorecard.yml` is `read-all`); the signing secrets are read only in the signing steps of `release.yml`. zizmor audits the workflows (`sast.yml`). |
| 13.3.3 | 3 | Cryptographic operations run in an isolated security module (vault, HSM). | Partly met | Callers can keep keys on a PKCS #11 token, which signs and decapsulates without the key leaving it (`src/p11/p11.c`). By default keys are files and operations run in process; release signing runs in CI memory, not in an HSM. |
| 13.3.4 | 3 | Secrets expire and are rotated as documented. | Not met | No expiry or rotation schedule is documented for the release keys or the CI tokens. |
| 13.4.1 | 1 | Deployments carry no source control metadata such as `.git`. | Met | The release tarball excludes `.git` (`packaging/tarball.sh`); the Docker context excludes it (`.dockerignore`) and the final image copies only `/usr` from the build stage (`Dockerfile`). |

## V15 Secure Coding and Architecture

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| 15.1.1 | 1 | Documented, risk-based time frames for fixing vulnerable third-party components and updating libraries. | Partly met | `SECURITY.md`: reply within 7 days, fix and advisory within 90, for NOQTIS's own code. Dependabot proposes CI updates weekly (`.github/dependabot.yml`). No written time frame for third-party components. |
| 15.1.2 | 2 | An SBOM of all third-party libraries, from trusted sources. | Partly met | Each release ships an SPDX 2.3 SBOM (`packaging/sbom.py`, called in `release.yml`); it lists no third-party packages because the library has no run-time dependencies beyond the C library and bcrypt on Windows. Not in it: the optional libfido2 and cryptsetup, linked when found at build time (`NQFIDO`, `NQLUKS` in `CMakeLists.txt`), and the bindings' build tools (`cc` in `bindings/rust/Cargo.toml`, the npm lock file). |
| 15.1.3 | 2 | Slow or resource-heavy functions are documented, with how availability is protected. | Met | Argon2id and PBKDF2 limits and why a file cannot raise them (`docs/guides/keys.md`, `include/noqtis.h`); TLS and HTTP deadlines (`docs/security.md`, "Time"); slow SLH-DSA "s" signing (`docs/guides/keys.md`); allocation and stack bounds (`docs/security.md`, "Design choices"); relay limits (`docs/spec/msg.md` 5.10). |
| 15.1.4 | 3 | Risky third-party libraries are highlighted. | Partly met | No third-party code at run time (`docs/security.md`, `packaging/sbom.py`), except what a build or caller adds: libfido2 and cryptsetup when found (`CMakeLists.txt`) and PKCS #11 modules the caller names (`src/p11/p11.c`). These are not marked as risky in the docs. |
| 15.1.5 | 3 | Dangerous functionality is highlighted. | Partly met | Flagged one by one: `nqcha20` "NOT AUTHENTICATED", `NQHPLAIN`, `NQHENV`, `nqsetrng` (`include/noqtis.h`), deterministic keys (`docs/guides/keys.md`), "What NOQTIS does not protect" (`docs/security.md`). No single list. |
| 15.2.1 | 1 | Components stay within the documented update time frames. | Partly met | No run-time dependencies; Actions are pinned by SHA and updated weekly. Without a documented time frame (15.1.1) this cannot be measured. |
| 15.2.2 | 2 | Defenses against loss of availability from expensive functions. | Met | Limits are checked before work: passphrase-file parameters before any derivation (`NQPW*` in `include/noqtis.h`), `nqa2id` bounds, OpenPGP input at most 1 GiB (`PGPMAX` in `src/pgp/pgp.c`), CA bundles at most 16 MiB and 4096 certificates (`src/tls/crt.c`), HTTP head and body limits and deadlines (`nqhreq`), relay size and time limits (`cli/chat.c`). |
| 15.2.3 | 2 | Production builds hold only what is needed: no test code or samples. | Met | Test hooks (`NQTVLA`, `NQCT`, `-DNQCTGRIND`) are off by default (`CMakeLists.txt`), and release objects are byte-identical with and without the TVLA hooks (`docs/security.md`); tests, `ct/` and `acvp/` build only as tests. |
| 15.2.4 | 3 | Dependencies come from the expected repository; no dependency confusion. | Partly met | Every external `uses:` in `.github/workflows/` is pinned to a commit SHA; pip tools are pinned with hashes (`.github/pkgs/*.txt`); the Docker base by digest (`Dockerfile`); npm has a lock file (`bindings/npm/package-lock.json`). No `Cargo.lock` is committed, so the Rust build dependency `cc = "1.2"` floats. |
| 15.2.5 | 3 | Extra isolation (sandbox, containers) around dangerous or risky parts. | Partly met | No sandbox (no seccomp, pledge, Capsicum or Landlock in `src/` or `cli/`). Containment is by design instead: bounded parsers without recursion, file access through `openat` with `O_NOFOLLOW` (`src/cap/walk.c`, `cli/io.c`), fuzzing (`fuzz/`) and CBMC proofs (`proofs/cbmc/`). |
| 15.3.1 | 1 | Only the needed fields of a data object are returned. | Not applicable | About web API responses. Nearest analogue: the CLI is tested to print no secret key bytes (`tests/cli/tcli.c`). |
| 15.3.2 | 2 | Backend calls to external URLs do not follow redirects unless intended. | Met | `nqhreq` follows redirects only to the same host and port (http 80 to https 443 allowed), never https to http, others only with `NQHANY` and then without the caller's headers (`include/noqtis.h`, `src/web/http.c`); the CLI's fetcher has the same rule (`samehost` in `cli/net.c`). |
| 15.3.3 | 2 | Mass assignment is prevented. | Not applicable | A web framework issue; NOQTIS binds no request fields to objects. |
| 15.3.4 | 2 | The client's original IP is passed and used correctly. | Not applicable | NOQTIS runs no web service behind proxies. |
| 15.3.5 | 2 | Correct types and strict comparisons; no type juggling. | Met | C11 built with `-Wall -Wextra -Wpedantic -Wconversion -Wshadow` and `-Werror` by default (`NQWARN`, `NQWERROR` in `CMakeLists.txt`); algorithms are enum types (`nqhalg`, `nqsalg`, `nqkalg` in `include/noqtis.h`); DER must be strict and JSON canonical (`docs/security.md`). The bindings were not reviewed for this. |
| 15.3.6 | 2 | JavaScript avoids prototype pollution. | Not applicable | A web JavaScript issue; the core is C. The npm wrapper copies options with object spread and does no deep merge (`bindings/npm/lib/main.js`, `node.js`); it was not reviewed in full. |
| 15.3.7 | 2 | Defenses against HTTP parameter pollution. | Not applicable | NOQTIS parses no HTTP request parameters; it is a client. |
| 15.4.1 | 3 | Shared objects in multi-threaded code are accessed safely. | Met | The global hooks are set and read under a lock, as pairs; per-call state is thread-local (`src/core/lock.h`, `src/core/rand.c`); handles are for one thread at a time (`include/noqtis.h`). `tests/tthr.c` runs under ThreadSanitizer (`ci.yml`, job `tsan`), on Linux with Clang only. |
| 15.4.2 | 3 | Check and use are one atomic step (no TOCTOU). | Met | Paths are opened one component at a time with `openat` and `O_NOFOLLOW`, then checked with `fstat` on the open descriptor (`openat1` in `src/cap/walk.c`); outputs go to a new `O_EXCL` file and are renamed once whole (`cli/io.c`). |
| 15.4.3 | 3 | Locks are used consistently and stay inside the code that owns the resource. | Met | Each lock is static in its file and held for a few instructions, never across a hook call (`src/core/lock.h`). The self-test lock is the one held longer; `src/api/self.c` notes that a hook calling `nqselftest` would deadlock, and the header forbids hooks calling back into the library. |
| 15.4.4 | 3 | Threads are not starved; access to resources is fair. | Partly met | The locks are spin locks with no fairness (`src/core/lock.h`); a thread waiting for `nqselftest` spins for up to about a tenth of a second. There is no thread pool: work runs in the caller's thread, Argon2id lanes one after another (`include/noqtis.h`). |

## Gaps

- No industry-validated implementation: no CAVP or CMVP certificate and
  no published independent audit (11.2.1).
- RSA PKCS #1 v1.5 signatures, disallowed in appendix C, are verified for
  TLS, certificates and timestamps; RSA keys of 2048 bits (about 112-bit
  security) are accepted (11.2.3, 11.3.1, 11.6.1).
- SHA-1 remains for OCSP CertIDs and the ESS signingCertificate v1 and
  key-identifier matches in timestamp tokens (11.4.1, 11.4.3).
- The public HMAC and PBKDF2 accept 224-bit hashes; readers accept
  Argon2id from 8 MiB and 1 pass and PBKDF2 from 100000 iterations, below
  appendix C (11.4.1, 11.4.4).
- AES-128-GCM is the first TLS suite offered; AES-128 is legacy in
  appendix C (11.2.3, 12.1.2).
- Constant time has documented exceptions (Argon2id, HQC key
  generation) (11.2.4).
- No ECH; revocation is stapled OCSP for the leaf only (12.1.4, 12.1.5).
- Plaintext transports remain: http:// URLs for TSAs and remote fetches
  in the CLI, the chat relay over plain unauthenticated TCP, and the hop
  to an HTTP proxy (12.2.1, 12.3.1).
- No key-management policy mapped to SP 800-57, no single cryptographic
  inventory, no crypto discovery or CBOM, and no migration plan for the
  remaining classical parts (11.1.1 to 11.1.4).
- No rotation or expiry schedule for the release keys and CI tokens;
  release signing is not hardware-backed (13.1.4, 13.3.1, 13.3.3,
  13.3.4).
- No written time frame for third-party updates; the SBOM leaves out the
  optional libfido2 and cryptsetup links; no `Cargo.lock` (15.1.1,
  15.1.2, 15.2.1, 15.2.4).
- No single list of dangerous functions or risky components, and no
  process sandbox (15.1.4, 15.1.5, 15.2.5).
- Spin locks without fairness; ThreadSanitizer runs on Linux only
  (15.4.1, 15.4.4).
- Memory: secrets are wiped, but only `noqtis gpg` disables core dumps
  and nothing locks memory (11.7.2).
