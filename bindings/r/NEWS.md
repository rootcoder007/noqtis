# noqtis 0.3.1

- Fix: Coverity static-analysis fixes in the native library (bounds checks and
  closed descriptors); the R interface and file formats are unchanged.

# noqtis 0.3.0

- New: environment snapshots. `nqenvsnap()` records the machine R runs on (OS release, packages, kernel settings, hashes of chosen files, chosen environment variables, mounts; the host name, systemd units and listening sockets only when asked for), `nqenvput()` writes one into a capsule folder as `noqtis.env.json`, `nqseal(env = TRUE)` does so before sealing, `nqenvlike()` takes one as a recorded one was, `nqenvdiff()` lists the differences as a data frame and `nqenvcfg()` checks a config.
- The package is now licensed GPL (>= 2) (earlier releases: Apache 2.0 with the LLVM exception).
- New key encapsulation algorithms for `nqkeygen()`, `nqencap()`, `nqdecap()`, `nqkseal()` and the sealed streams: FrodoKEM, on plain (unstructured) lattices, in its twelve sets (FrodoKEM-640, -976 and -1344 with AES or SHAKE, and the ephemeral eFrodoKEM, which the sealing functions refuse); X-Wing (X25519 with ML-KEM-768); and X25519 or X448 with FrodoKEM. `?nqencap` gives their sizes and seeds.
- New: `nqboxto()` and `nqunboxfrom()` seal a file to several ML-KEM keys at once, optionally signed by its sender; the secret key of any one recipient opens it.
- New: text armor (RFC 7468), `nqarmor()` and `nqdearmor()`.
- New: certificates, CMS and S/MIME. `nqcert()` writes a self-signed X.509 certificate for a signature key and `nqkemcert()` one for an ML-KEM key; `nqcertinfo()` reads one. `nqcmssign()`, `nqcmsverify()`, `nqcmsencrypt()` and `nqcmsdecrypt()` write and read CMS messages, and `nqsmimesign()`, `nqsmimeverify()`, `nqsmimeencrypt()` and `nqsmimedecrypt()` the same as S/MIME mail.
- New: OpenPGP version 6 (RFC 9580). `nqpgpkeygen()` makes a key (ML-DSA-65 with Ed25519 and an ML-KEM-768 with X25519 subkey by default); `nqpgpsign()`, `nqpgpverify()`, `nqpgpencrypt()` and `nqpgpdecrypt()` use it; `nqpgpinfo()`, `nqpgparmor()` and `nqpgpdearmor()` read and armor keys and messages.
- New: a key store in a folder. `nqksadd()`, `nqkslist()`, `nqksget()` and `nqksdel()` keep other people's public keys; `nqkscertify()`, `nqksaddcert()` and `nqkstrust()` say which are known to be theirs; `nqksexport()` and `nqksimport()` carry a key with its identity card to another store, and `nqksurl()` gives the address a key is published at.
- `nqselftest()` runs 27 known-answer tests, eighteen of them on a published test vector, and so covers every algorithm family of the bundled library (SLH-DSA by its key generation only); it may be called from several threads at once.
- New: keys on a PKCS #11 token. `nqtoken()` opens a module; `nqtokens()`, `nqtokenlogin()`, `nqtokenkeys()`, `nqtokenkeygen()`, `nqtokenpub()`, `nqtokensign()` and `nqtokendecap()` work with keys that stay on the token, `nqtokenseal()` seals a folder with such a key (format 1, 2 or 3, the public key in the seal the token's), and `nqtokenclose()` ends the session and unloads the module.
- New: `nqexpire()`, a key statement that a seal key seals until a given time. `nqcheck()` with it in `keys` accepts the key's seals as before until then, and afterwards only with a verified timestamp from before that time.
- New: `nqkt()`, KangarooTwelve (RFC 9861, KT128 and KT256), the tree hash and extendable-output function, with an optional customization string; with `file = TRUE` it hashes a file read in pieces.
- New: `nqsivenc()` and `nqsivdec()`, AES-SIV (RFC 5297), deterministic authenticated encryption; `nqgsivenc()` and `nqgsivdec()`, AES-GCM-SIV (RFC 8452), authenticated encryption that resists a nonce used twice.
- New: `nqchacha20()`, the ChaCha20 stream cipher of RFC 8439 on its own. It is not authenticated; its help page says what that means.
- New: `nqhreq()`, one HTTPS request with the bundled library's own TLS 1.3 and 1.2 client and HTTP/1.1 code, with no other library: the server checked against the system's trust anchors (on macOS the roots the Keychain's trust settings make trusted) or `ca`, redirects on the same host, one deadline, a large body to `file`. An `http://` proxy with `proxy` and `noproxy` (https through CONNECT, the credentials to the proxy only); the environment variables `https_proxy`, `http_proxy` and `no_proxy` are read only with `env = TRUE`.
- Fixed: AES-GCM and AES-CTR gave wrong output when the package was built by Apple clang 21 on arm64 at `-O2`. That compiler's loop vectorizer miscompiles one loop of the two-block AES function (bytes 4 to 7 of the second block), in this release and in the source of 0.2.2; the loop is written another way, and the tests check both blocks against FIPS 197. Builds by gcc and by other clang versions were not affected.
- Attaching the package in an interactive session says in one line when a newer release exists: the page of the latest release is asked for at most once a day, with a limit of two seconds, and nothing is sent but that request; a session that is not interactive never asks, and `options(noqtis.update = FALSE)` or `NOQTIS_NO_UPDATE_CHECK=1` turns it off (see `?noqtis`).
- New: `nqpbkdf2()`, PBKDF2 (RFC 8018) on any HMAC of the library, and `nqpwenc2()`, which protects a key under PBKDF2-HMAC-SHA-256 (600000 iterations) instead of Argon2id for places whose rules ask for it; `nqpwdec()` reads both.
- New: signature secret keys that carry an integrity value. `nqsxmk()` makes the version 2 container of a key, `nqsxchk()` checks one and `nqsxsz()` gives its size. `nqwritekey()` writes signature secret keys as `noqtis-key-2` and `nqreadkey()` returns the container, which every signing function takes in place of the key and checks again after signing; a version 1 file still reads, as the key.
- `nqseal()` writes capsule format 3 by default: a Merkle tree over the files with a secret salt in each leaf, so that a proof of some files confirms no guess of the others. `format = 1L` writes the flat manifest of 0.2.x for older readers, `format = 2L` the unsalted tree, and `salt_key` makes the salts reproducible.
- New: `nqhooks()` evaluates an expression with hooks the library calls: `progress` (how far a seal, a check or an SLH-DSA signature has gone), `stop` (a request to stop, the error "stopped" of the library), `tmp` (the temporary files a seal or a record is written through) and `rng` (a random source of the caller's, for tests and test vectors only). An error or an interrupt in a hook never unwinds through the library: the call is asked to stop and `nqhooks()` raises the error.
- The README shows the project's badges.
- The example of `nqhreq()` runs in `R CMD check --as-cran` (`\donttest`) with a timeout of a few seconds; offline it prints the error.

# noqtis 0.2.2

- No change to the R package: the version follows the library.

# noqtis 0.2.1

- No change to the R package: the version follows the library, whose Java package now carries the data layer.

# noqtis 0.2.0

* `nqdrift()` reads each summarised file inside `dir` and refuses one
  reached through a symbolic link (a failed row), as `nqdpin()` does;
  it followed the link before. A file given in `current` is still read
  by its path. `nqdenv()` likewise refuses a lock file reached through
  a link, where it recorded the digest of the file behind it.
* `nqdrift()` refuses a `psiwarn`, `psifail`, `alpha` or `minn` that is not one number, zero or more: an `NA` or a text value was taken with a warning and every column then read as not drifted.

* Secret keys under a passphrase: `nqpwenc()`, `nqpwdec()` and `pass =`
  for `nqreadkey()` and `nqwritekey()`, in the format `noqtis keygen
  --pass-fd` writes.
* Signatures over a message given in pieces: `nqsigner()`,
  `nqverifier()`, `nqupdate()`, `nqfinish()`, and `nqsignfile()` and
  `nqverifyfile()` for a file, 64 KiB at a time; each signature is the
  one `nqsign()` gives.
* A message or a file sealed to an ML-KEM key: `nqkseal()`, `nqkopen()`,
  `nqbox()` and `nqunbox()` (the format of `noqtis box`, one chunk in
  memory).
* ML-DSA with an external mu (`nqmu()`, `nqsignmu()`, `nqverifymu()`),
  BLAKE2b (`nqblake2b()`), Argon2id (`nqargon2id()`) and `nqcteq()`.
* The rest of the capsule functions: `nqinspect()`, `nqsealwhy()`,
  `nqtsreq()`, `nqtsput()`, `nqersreq()`, `nqersput()`, `nqpack()`,
  `nqunpack()`, `nqcheckpack()` and `nqchain()`.
* The rest of the data record: `nqdparse()`, `nqdschk()`, `nqdsyn()`,
  `nqdcal()`, `nqdchunk()`, `nqdpiece()`, `nqdcommit()`, `nqdreveal()`,
  `nqdcite()`, `nqdreport()`, and `nqdenv()` with `nqdpkgs()`, which
  record the environment with R and its loaded packages.
* The data record's functions give an error when memory runs out, never
  a report or a record missing a part (the data layer's allocator hook,
  `nqdsetal()` in C); the tests make each allocation of the bundled
  library fail in turn to show it.

# noqtis 0.1.4

* Built with libnoqtis 0.1.4: Ed25519 signing, SLH-DSA's PRF and HQC
  decapsulation are masked against power analysis; every signature is
  checked under the public key before `nqsign()` returns it, and one that
  fails (a fault while signing) is an error, never returned.
* `nqselftest()` runs the library's known-answer self-test (every
  family, about a tenth of a second).
* Builds on R 4.1 for Windows (Rtools40), whose headers hid two Windows
  Vista functions the package uses.
* The title is the full name, as in the citation: Notary of Quantum-Safe
  Traceable Inputs and Seals (also in `citation("noqtis")` and
  `?noqtis`).
* The manual is complete: every page says how the function behaves, the
  errors it signals and the standards it implements (with their DOIs),
  links its related functions, and has examples of every option.

# noqtis 0.1.3

* Built with libnoqtis 0.1.3, which builds on glibc older than 2.25; no change to the R API.

# noqtis 0.1.2

* Built with libnoqtis 0.1.2.
* Identity cards: `nqidcard()` makes a `noqtis-idcard-1` card (a signing
  key with its holder's name and, when given, ORCID iD with its check
  digit verified, e-mail address, `https://` page and affiliation,
  signed by the key) and `nqidcheck()` checks one, from a raw vector or
  a file, giving its fields and the key's SHA-256, or `NULL` when it does
  not verify or is for another key than `pk`.

# noqtis 0.1.1

* First release: R bindings to the bundled noqtis C library.
* Signatures: `nqkeygen()`, `nqsign()` and `nqverify()` for ML-DSA-44/65/87
  (FIPS 204) and all twelve SLH-DSA parameter sets (FIPS 205), pure,
  with a context string, deterministic, and pre-hash (HashML-DSA,
  HashSLH-DSA).
* Key encapsulation: `nqkeygen()`, `nqencap()` and `nqdecap()` for
  ML-KEM-512/768/1024 (FIPS 203) and HQC-128/192/256, with implicit
  rejection.
* Hashes: `nqhash()` (SHA-2, SHA-3, SHAKE; raw vectors, strings and
  files) and `nqhmac()`.
* Key files: `nqreadkey()` and `nqwritekey()` read and write the
  command-line tool's `noqtis-key-1` files, as strictly as it reads
  them; secret key files are owner-only and never overwritten unless
  `force = TRUE`.
* Capsules: `nqseal()` and `nqcheck()`, compatible with the `noqtis`
  command-line tool.
* Capsule format 2: `nqseal(format = 2)` adds a Merkle tree over the
  files, and `inputs` records the capsules one was made from, by
  `nqcapid()`. `nqprove()` writes a proof that some files are in such a
  capsule, and `nqcheck(proof = )` checks it. `nqcheck()` also takes
  `only` (a partial check), `lineage` (capsule folders the inputs are
  found in) and `keys` (key statements). `nqfiles()` lists a manifest.
* Key statements: `nqrotate()` and `nqrevoke()`.
* DSSE envelopes: `nqdsse()` and `nqdsseverify()`.
* Ed25519 and the hybrids ML-DSA-44/65/87+Ed25519 in `nqkeygen()`,
  `nqsign()` and `nqverify()`; a hybrid key can seal a capsule.
* `nqalgs()`, `nqrand()` and `nqver()`.
