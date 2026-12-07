# Security

An independent audit has been applied for through OSTIF.

## Reporting a vulnerability

Report privately through GitHub's **Report a vulnerability** button on the
[repository's Security tab](https://github.com/rootcoder007/noqtis/security),
not in a public issue. We aim to reply within 7 days and to publish a fix
and advisory within 90 days. See `SECURITY.md`.

## Threat model

**What NOQTIS protects.** The integrity and origin of a set of files: that
a folder holds exactly the files a key holder sealed, byte for byte (to
change a file without changing both digests would need a collision in
SHA-256 and in SHA3-256), and nothing else; and, with a timestamp, that the seal existed no later than
the time the TSA signed. The record is signed with a signature (ML-DSA,
SLH-DSA, or a hybrid of ML-DSA with Ed25519) designed to resist attacks
by quantum computers, which would break RSA and elliptic-curve
signatures.

**Against whom.**

- Anyone who changes, adds, removes or renames a file in a capsule, edits
  the manifest or seal, or reseals with another key: a check with the
  pinned key fails.
- A hostile capsule built to attack the checker: every parser is strict and
  bounded (sizes, counts, depth), uses no recursion, never follows links,
  and fails closed; a check that cannot be made is a failed check.
- An attacker who measures time, cache or branch behaviour while NOQTIS
  handles secret keys, seeds or shared secrets (see below).
- A future attacker with a quantum computer, against the signatures.

**What NOQTIS does not protect.**

- **Who the key holder is.** The seal carries a public key; without
  `-p` (or `trust` in C) a check accepts it. Getting the right public key
  is your job.
- **When**, without a timestamp: `created` is the sealer's own clock.
- **Correctness or completeness of a result.** A capsule records what was in
  the folder, not how it was produced or whether other inputs were used.
- **A stolen secret key.** Whoever holds it can seal anything. A
  revocation or rotation statement (`noqtis revoke`, `noqtis rotate`)
  limits that only for a checker given it with `check --keys`, and then
  only through a verified timestamp: a seal passes when its timestamp
  predates the statement's time.
- **The machine you run on.** Malware on the sealing or checking machine,
  or a compromised compiler or package, defeats any tool.
- **Confidentiality.** A capsule is not encrypted: its manifest lists every
  path, and anyone with the folder reads the files. To ship one that only
  chosen people can read, encrypt the bundle to them
  (`noqtis pack build --to`, or `noqtis box`). The KEM commands alone give
  a shared secret, not an encrypted channel.
- **Physical side channels beyond first order.** Masking is first-order
  only (see below); power or electromagnetic attacks with many traces and
  higher-order analysis are out of scope.
- **Metadata** the format does not record: empty folders, permissions,
  owners, file times.

## The TLS and HTTPS client

`nqtlnew` and `nqhreq` (in every build unless `NQTLS=OFF`; also
`noqtis get`, Python `noqtis.web`, Go `Request`, Java `Web`, R
`nqhreq()`, Rust `web`) fetch public data over HTTPS with no other
library. Its code had a security review in 0.3.0 (TLS 1.2 and 1.3 state
machines, record layer, certificate path and name checks, trust store
loading, HTTP parsing, sockets and deadlines, bindings): no critical or
high finding; every finding of medium or low severity is fixed, with a
test for each.

**What it protects.** That the bytes came from a server holding a key a
trusted CA certified for that host name, unchanged and in order, and that
no one on the path read them: TLS 1.3 (RFC 8446), or TLS 1.2 (RFC 5246)
with a server that has no 1.3. The certificate path, validity, serverAuth,
keyUsage, name constraints and the host name (subjectAltName only) are
checked on every connection; there is no switch that turns a check off.
A private CA is trusted only by giving it as the anchors.

**Post-quantum certificates.** The client offers ML-DSA-44, -65 and -87
(draft-ietf-tls-mldsa-06) as well as the classical signature schemes, so
a server with an ML-DSA certificate can sign the handshake with it. The
signature is pure ML-DSA with an empty context, over the same bytes TLS
1.3 always signs. The certificates of the path may be signed with ML-DSA,
SLH-DSA or composite ML-DSA (RFC 10073), in which ML-DSA is paired with
RSA, ECDSA on P-256 or P-384, Ed25519 or Ed448 and both signatures must
verify. The brainpool and P-521 composites are not supported, so a path
through one fails. TLS 1.2 has no ML-DSA, and the client refuses an
ML-DSA key there. A server that signs its handshake with a composite key
is not supported: the composite forms apply to the signatures on
certificates.

**TLS 1.2, and the extended master secret.** TLS 1.2 is offered as a
fallback (the caller can refuse it: `NQTLV13`, `NQHV13`) and kept to
ECDHE (X25519, P-256, P-384) with AES-GCM or ChaCha20-Poly1305: no CBC,
no RSA key transport, no static or finite-field DH, no compression. A
TLS 1.3 server pushed down to 1.2 by an attacker is caught by the
downgrade sentinel of RFC 8446 section 4.1.3. The extended master secret
(RFC 7627) is offered always and used whenever the server agrees. Some
public servers (the Socrata open-data portals, among others) do not
support it, and the client then goes on without it. That is safe for
this client because the attack the extension prevents, the triple
handshake (Bhargavan et al. 2014; RFC 7627 section 1), needs one of four
things this client never does: resume a session (it keeps no session
cache, never offers session tickets, and refuses a ServerHello that
echoes its session id), renegotiate (it sends an empty
renegotiation_info and ends the connection with an alert on a
HelloRequest), authenticate with a client certificate (it never sends
one), or bind something to the channel (it exposes no tls-unique value
and no exporter). A caller can require the extension anyway
(`NQTLEMS`, `NQHEMS`); `nqtlinf` and `nqhres` say whether it was used.

**HTTP.** A reply is read strictly (RFC 9112): any framing two readers
could take differently (Transfer-Encoding with Content-Length, two
lengths, a coding other than chunked, a bad chunk), a malformed header
line, a head over 32 KiB, a body over the caller's limit or a body cut
short is an error. Redirects stay on the same host and port unless the
caller allows others, never go from https to http, and do not carry the
caller's header lines to another host. A host in brackets must be an
IPv6 address, and a host whose last label is numeric must be a dotted
IPv4 address, so that the resolver's shorthand (`0x7f.1`, `2130706433`)
cannot slip a request past a caller's host allow-list. Every TLS
connection offers ALPN `http/1.1` and refuses any other answer. No
cookies are kept, and noqtis does no authentication of its own to the
server.

**Proxies.** Only when the caller names one (`proxy`), or sets
`NQHENV`: the library reads no environment variable otherwise, and a
set-user-ID or set-group-ID program never does; `HTTP_PROXY` is never
read (a CGI request can set it). https goes through a CONNECT tunnel
with the TLS handshake to the origin inside it: the proxy sees the host
name and port and the encrypted bytes, and cannot pass for the origin,
whose certificate and host name are checked as without a proxy. The
reply to CONNECT is read under the head limits; only a 2xx opens the
tunnel, and bytes after it are refused, so nothing the proxy sends can
be taken for the origin's TLS. Plain http through a proxy (with
`NQHPLAIN`) is wholly the proxy's to read and change. Basic credentials
go to the proxy only, in the clear on the way to it (no TLS to the
proxy): in the CONNECT or the proxied request, never inside the tunnel,
never in an error message; the memory that held them is wiped. The
proxy is chosen again on each redirect, and the deadline covers the
proxy's connection, the CONNECT and the handshake. Not supported: SOCKS,
TLS to the proxy, authentication schemes other than Basic.

**Time.** One deadline bounds the whole request (`secs`, 300 s by
default) on a monotonic clock; each connect waits at most `csecs` and
each read or write `rsecs`. Sockets are non-blocking from start to end,
so a server that stops reading or writing cannot hold the request past
its deadline, and the name lookup runs on a helper thread the request
waits for only until the deadline (where no thread can be started, the
lookup is bounded by the system's resolver alone).

**What it does not protect.**

- Revocation: only an OCSP response the server staples is checked, and
  only for its own certificate. No CRL, no OCSP query: a revoked
  certificate whose server does not staple is accepted until it expires.
- Trust anchors: the system's are taken as they are (`SSL_CERT_FILE`,
  not read by a set-user-ID program; else on macOS the roots the
  Keychain's trust settings make trusted for TLS servers, judged by the
  most specific domain (user, admin, system) that has a setting: "Never
  Trust" leaves a root out, a root an administrator or user added and
  trusted comes in, a setting for one application or host name is left
  aside; at most 4096 certificates and 16 MiB; an error of the API fails
  closed, and `/etc/ssl/cert.pem` is read only when the settings give no
  root; else the first of the Unix bundle paths; else the Windows ROOT
  store less what its Disallowed store holds and less roots whose stored
  key usage leaves out server authentication). Whoever can change those
  settings or files (the administrator; on macOS the user for their own
  domain) decides what is trusted. A bundle that exists but cannot be
  read is an error, never a reason to read the next path. `nqtlsrc`
  names the source used. Not seen: intermediate certificates or
  constraints in the trust settings, roots Windows fetches on demand;
  Android and iOS need a bundle from the caller.
- TLS 1.2 warning alerts other than user_canceled end the connection
  (stricter than RFC 5246, and never weaker).
- Over `http://` (allowed only with `NQHPLAIN`) nothing is protected, and
  a body framed by the end of the connection can be cut short unseen.
- Certificate Transparency is checked only when the caller gives a log
  list (`nqtlct`).
- The name lookup is the system's (`getaddrinfo`, unauthenticated DNS);
  TLS makes a wrong answer a failed connection, not a wrong server.
- Traffic analysis: the host name is sent in the clear (SNI), and record
  lengths are not padded.
- Timing of the public-key operations: certificate and handshake
  signatures are public data and verified in variable time; the key
  exchange (X25519, ECDH, ML-KEM) and the record keys are constant time
  as elsewhere in the library.

## What a check verifies

| Verified | How |
|---|---|
| every listed file is present, regular, same size | the folder walked without following links |
| its content | SHA-256 **and** SHA3-256 recomputed from the bytes |
| no other file, link or special file is present | every entry under the root compared with the manifest |
| the manifest is what was signed | its SHA-256 against the seal, and the signature over its exact bytes |
| the key | byte-equal to the pinned key, when one is given |
| both files are well formed | canonical JSON, exact fields, limits |
| the timestamp | RFC 3161 token, imprint, signer certificate path to an anchor at genTime (with anchors: `check --anchor`, `nqchkt`) |

| Not verified | |
|---|---|
| who owns the key | your trust in the `.pub` you pin |
| the `created` time | not evidence |
| `meta` | stored and signed, never interpreted |
| a timestamp, when no anchors are given | it fails the check instead of passing |

## Constant time and masking

**Claim.** In key generation, signing, encapsulation and decapsulation
there is no secret-dependent branch or table index, except the one the
HQC specification accepts (whether a key-generation draw is kept), and
no variable-time instruction (division, variable shifts) on a secret
key, seed, signing randomness or shared secret; the values the
standards themselves make public (for example ML-DSA's rejection
decisions and hint, SLH-DSA's published tree roots) are not secrets.
ML-DSA signing, ML-KEM and HQC decapsulation, SLH-DSA's secret-keyed
hash and Ed25519 signing are also first-order masked: secrets are split
into two random shares (for ML-KEM drawn fresh from the random source
on every call), first order in the value model, from the point the
stored key is split (see the TVLA results below). The evidence for the
masking is a simulated TVLA over the values the code computes, not
power or EM traces from real hardware: it shows the shares are used as
intended, not that a given chip leaks nothing, and compilers and
processors can recombine shares in ways a simulation does not see. The
base64 coder that reads key files is constant time too.

**How it is tested.**

- **ctgrind** (valgrind memcheck with secrets marked undefined): each
  secret-handling module has a test (`tests/tmldsact.c`,
  `tests/tslhct.c`, `tests/tmlkemct.c`, `tests/thqcct.c`,
  `tests/tdrbgct.c`, `tests/tclsct.c`, `tests/tecdhct.c`). Built with `-DNQCTGRIND` and run
  under valgrind, memcheck reports any branch or address that depends on a
  secret. The places a standard publishes a value are declassified
  explicitly in the source, and only there. Built normally, the same files
  run as ordinary tests. CI runs the check on every push (`ct.yml`, job
  `ctgrind`) on gcc and clang Release builds, the way users build the
  library, after checking that valgrind does catch a deliberately
  secret-dependent branch.
- **Masked against unmasked**: the masked and unmasked ML-DSA signers,
  ML-KEM and HQC decapsulations are run on the same inputs and must give
  the same bytes, including on tampered ciphertexts (for HQC also on
  random bytes and on whole Reed-Muller blocks inverted, up to past the
  Reed-Solomon capacity: `tests/thqc.c`); the masked SLH-DSA signatures
  are byte-identical to the unmasked code's for all twelve sets, and the
  masked Ed25519 signer gives RFC 8032's signatures through `nqsignd`.
- **dudect** (`ct/dd.c`): timing, measured. See below.
- **Simulated TVLA** (`ct/tv.c`): first-order leakage of the masked code,
  simulated. See below.

ctgrind finds secret-dependent control flow and memory access in the
compiled code under test; it does not see variable-time CPU instructions
(such as division on some processors) or what another compiler might
generate. dudect sees those on the machine it runs on, and only there.

### Timing: dudect

**Method.** The fixed-against-random test of Reparaz, Balasch and
Verbauwhede (*Dude, is my code constant time?*, DATE 2017, pp.
1697-1702, doi:10.23919/DATE.2017.7927267), written in
C11 with no dependencies. Each measurement times one call (or a fixed
batch of calls) with ISO C `timespec_get` on an input of class 0 or
class 1, the class drawn at random per measurement. Inputs for a chunk
of measurements are made before any of them is timed and reach their
slot by the same copy in both classes. Welch's t compares the classes on
the raw times and under 100 upper crops; a target **passes when every
|t| < 4.5** after its N measurements. Inputs and classes come from a
seeded generator (`-s`), so a run repeats. A control, an early-exit
compare, runs first and must be detected (|t| > 10), or the run stops:
otherwise the clock could not have seen a leak.

What differs between the classes is the secret. Where an operation's
time depends on a public value by design, that value is the same in both
classes or random in both:

- ML-DSA signing: every input signs in one attempt (the number of
  attempts is public: a signature's time shows it), all keys of a test
  share rho (ExpandA rejects on rho), and both classes draw a fresh rnd
  (so c~, and SampleInBall's rejections, vary in both).
- ML-KEM decapsulation, key test: all keys share rho (SampleNTT rejects
  on rho during re-encryption); validity test: one key, valid against
  random (implicitly rejected) ciphertexts.
- HQC decapsulation, key test: keys whose key-generation sampler (re-run
  for y and x from the 32-byte key in every decapsulation, since the key
  of specification 5.1 is that seed alone) drew no rejected and no
  repeated position, as most keys do. The sampler's rejections and
  repeats are declared public in the code, as the specification allows;
  they are fixed per key, so they are the one place HQC decapsulation
  time may depend on the key.

**Results**, on an Intel Core i5-10310U (Linux 7.2.11, GCC 16.2.1,
`-O3` Release build, `taskset` to one core, other jobs running on the
other cores), `nqdd -n 40000 -s 1`, measured for the tree of the commit
that added `ct/`. Every release also measures its own tagged commit, on
the release runner, and ships the results as
`noqtis-<version>-sidechannel.tar.gz` (dudect and TVLA, text and JSON):

| Operation | Classes | N | max \|t\| | |
|---|---|---|---|---|
| control: early-exit compare | equal vs random | 40,000 | 39,927 | detected |
| `nqcteq` (64 bytes) | equal vs random | 40,000 | 1.67 | pass |
| `nqcmov` (32 bytes) | no copy vs random condition and source | 40,000 | 1.42 | pass |
| `nqctmask` / `nqctsel` | zero vs random words | 40,000 | 1.74 | pass |
| key-file base64 encode / decode | fixed vs random | 40,000 | 1.31 / 1.51 | pass |
| seed hex decode | fixed vs random | 40,000 | 1.90 | pass |
| HMAC-SHA-256 / -512 | fixed vs random key | 40,000 | 1.36 / 1.19 | pass |
| HMAC_DRBG SHA-256 / -512 | fixed vs random entropy | 40,000 | 2.19 / 1.68 | pass |
| ML-KEM-512 / 768 / 1024 masked decaps | one key vs others | 5,000 | 2.67 / 1.72 / 3.08 | pass |
| ML-KEM-512 / 768 / 1024 masked decaps | valid vs random ciphertexts | 5,000 | 3.61 / 2.19 / 1.62 | pass |
| ML-KEM-512 / 768 / 1024 unmasked decaps | one key vs others | 40,000 | 1.82 / 1.59 / 1.61 | pass |
| ML-KEM-512 / 768 / 1024 unmasked decaps | valid vs random ciphertexts | 40,000 | 1.25 / 1.28 / 2.14 | pass |
| ML-DSA-44 / 65 / 87 masked sign | one key vs others | 2,500 | 2.07 / 1.38 / 1.80 | pass |
| ML-DSA-44 / 65 unmasked sign | one key vs others | 20,000 | 1.99 / 1.83 | pass |
| ML-DSA-87 unmasked sign | one key vs others | 20,000 | 4.55 | fail, see below |
| SLH-DSA-SHA2-128f sign | one key and opt_rand vs others | 1,250 | 5.72 | fail, see below |
| SLH-DSA-SHAKE-128f sign | one key and opt_rand vs others | 625 | 4.83 | fail, see below |
| HQC-128 / 192 / 256 decaps (HQC 5.0, before 0.3.0) | one key vs others | 10,000 / 5,000 / 2,500 | 1.57 / 2.73 / 1.51 | pass |
| HQC-128 / 192 / 256 decaps (HQC 5.0, before 0.3.0) | valid vs random ciphertexts | 10,000 / 5,000 / 2,500 | 0.43 / 1.69 / 2.08 | pass |

The three failures are in crops (keeping the fastest 24 to 56% of the
measurements) of the slowest targets, 0.8 ms per ML-DSA-87 signature and
63 ms and 160 ms per SLH-DSA signature, with raw |t| of 1.41, 0.22 and
0.66. Measured again with
another seed and more measurements (`nqdd -n 128000 -s 3`), ML-DSA-87
unmasked signing gave max |t| 1.41 over 64,000 measurements and
SLH-DSA-SHA2-128f 3.59 over 4,000 and SLH-DSA-SHAKE-128f 2.24 over 2,000:
all pass. Nothing in SLH-DSA signing branches on or indexes by a secret
(ctgrind), so we read the first run as noise; they are reported as failures above because that is what the first run
gave; nothing in the code under test was changed between the runs.

**Public values, measured on purpose** (`nqdd -n 20000 -s 2 -t kg,raw`).
These show what the designs above exclude, and they fail:

| Target | max \|t\| | Why |
|---|---|---|
| ML-KEM-512 / 768 / 1024 keygen, fixed vs random seed | 27.4 / 127.0 / 110.6 | rho comes from the secret seed; SampleNTT rejects on it |
| SampleNTT alone on the same rho (768) | 185.5 | 3.37 us mean difference, more than keygen's 2.76 us |
| ML-KEM-768 unmasked decaps, keys from keygen | 135.9 | each key has its own rho |
| ML-DSA-44 unmasked sign, keys from keygen, one rnd | 21.0 | rho and c~ differ by class |
| HQC-128 decaps, keys from keygen (HQC 5.0, before 0.3.0) | 2.70 | the sampler's counts differ by key; not resolved at 5,000 (an earlier run at 2,000 gave 6.17) |

So ML-KEM key generation does not pass a fixed-vs-random-seed test, and
cannot: its time depends on rho, which FIPS 203 makes public. Its
secret-dependent part is covered by ctgrind, not by dudect.

**What this shows and does not show.** A pass means this machine, with
this compiler and these flags, did not resolve a timing difference
between the classes in N measurements. It does not show the absence of a
smaller difference, a difference on another CPU (for example one with
variable-time multiplication), another compiler or other flags, cache or
branch-predictor effects across processes, or anything about power or
electromagnetic emanation. CI (`.github/workflows/ct.yml`) runs the same
harness on shared GitHub runners, short on every push and long weekly;
there the noise is larger and a pass is weaker evidence still.

### Simulated power: TVLA

**Method.** The library built with `-DNQTVLA` (a test build only)
compiles hooks in the masked ML-KEM decapsulation (`src/mlkem/mdec.c`),
ML-DSA signer (`src/mldsa/msk.c`), HQC decapsulation
(`src/hqc/mdec.c`), Ed25519 signer (`src/ed/ed.c`) and SLH-DSA PRF
(`src/msk/msk.c`): every share word passed through
the gadgets' opaque copies, every 64-bit lane of the masked Keccak, the
share polynomials after each linear step, the stored key as it is loaded
and split, and the unmasked output. In every other build the hooks are
`((void)0)`: the release objects are byte-identical with and without
them (all objects of `libnoqtis.a`, GCC 16.2.1 and Clang 22.1.8,
Release, compared with `cmp`). A trace is one call; each recorded value
gives one sample under two models: its Hamming weight (the value model)
and its Hamming distance from the value recorded before it (the
transition model). The test is TVLA (Goodwill et al. 2011; ISO/IEC
17825): one secret against random secrets, Welch's t at every sample in
two independent sets of traces; a point leaks when **|t| > 4.5 in both
sets with the same sign**. Samples that fewer than 30 traces of a class
reach are not assessed (none were, in the run below). Controls run the
same code with every mask forced to zero and must be flagged.

- ML-KEM: one ciphertext for both classes, valid under the fixed key and
  so rejected under every random key.
- ML-DSA, key test: one mu, every input signing in one attempt, a fresh
  rnd in both classes. Nonce test (`mldsa44y`): one key, one rnd against
  random rnd, which asks whether y, w and z leak. There w1 differs by
  class; it is public (the signer reveals it), so share words ANDed with
  constants made from it leak only those constants and are reported
  apart, not judged.

**Results** (`nqtv -n 10000 -s 1`, same machine):

| Operation | Traces | Samples | Masked, value model: max \|t\|, points | Masked, transition model: points | Key load and split | Output |
|---|---|---|---|---|---|---|
| ML-KEM-512 decaps | 10,000 | 123,360 | 4.19, 0: pass | 13,150 | leaks (985 points) | leaks |
| ML-KEM-768 decaps | 10,000 | 155,184 | 4.67, 0: pass | 16,004 | leaks (1,451) | leaks |
| ML-KEM-1024 decaps | 10,000 | 195,984 | 4.87, 0: pass | 20,250 | leaks (1,917) | leaks |
| ML-DSA-44 sign, key test | 2,500 | 672,528 | 5.57, 0: pass | 0 | leaks (6,155) | no points |
| ML-DSA-65 sign, key test | 1,250 | 939,728 | 5.60, 0: pass | 4 | leaks (8,399) | no points |
| ML-DSA-87 sign, key test | 1,250 | 1,271,728 | 5.20, 0: pass | 0 | leaks (11,680) | no points |
| ML-DSA-44 sign, nonce test | 2,500 | 672,528 | 5.14, 0: pass | 104,959 | none | leaks (z is public) |
| HQC-128 decaps (HQC 5.0, before 0.3.0) | 2,000 | 6,008,081 | 5.44, 0: pass | 745,969 | leaks (288) | leaks |
| Ed25519 sign | 10,000 | 49,376 | 4.71, 0: pass | 0 | leaks (20) | no points |
| SLH-DSA-SHA2-128 PRF, 64 lanes | 500 | 379,024 | 4.86, 0: pass | 1 | leaks (13) | |
| SLH-DSA-SHAKE-128 PRF | 4,000 | 4,200 | 3.64, 0: pass | 0 | leaks (10) | |
| control: ML-KEM-768, masks zero | 2,500 | 155,184 | 87,511 points: flagged | | | |
| control: HQC-128, masks zero (HQC 5.0, before 0.3.0) | 1,000 | 6,008,081 | 2,237,509 points: flagged | | | |
| control: Ed25519, masks zero | 10,000 | 49,376 | 13,208 points: flagged | | | |
| control: SLH-DSA-SHA2-128 PRF, masks zero | 500 | 379,024 | 2,784 points: flagged | | | |
| control: SLH-DSA-SHAKE-128 PRF, masks zero | 4,000 | 4,200 | 26 points: flagged | | | |
| control: ML-DSA-44 key test, masks zero | 1,250 | 672,528 | 47 points: flagged | | | |
| control: ML-DSA-44 nonce test, masks zero | 1,250 | 672,528 | 366,321 points: flagged | | | |

"max |t|" is the largest in either set; a point needs both. In the value
model no masked sample leaks in any operation, and every control does.

Three findings, none of them tuned away:

- **The key is loaded unmasked.** Secret keys are stored as the
  standards encode them, so their coefficients pass through the code
  unmasked before they are split; those samples leak, as they must.
  Splitting also leaks one more first-order bit per coefficient: the
  share is formed as (v - r) mod q with a conditional addition of q,
  and the mask that selects it is the sign of v - r, whose probability
  depends on v (ML-KEM 664 points, ML-DSA-44 3,072 at step 1). Masking
  protects everything after the split, not the key at rest or its
  loading.
- **The transition model fails.** Shares of one value are written one
  after the other, so the Hamming distance between consecutive recorded
  values is often the distance between the two shares, which is the
  secret. The reference implementations avoid this with assembly and
  register scrubbing, which ISO C cannot express; noqtis does not claim
  security in the transition model, nor against glitches.
- **ML-DSA's key test is weaker than the others.** With a fresh rnd in
  both classes most values are already random whatever the key, so even
  the unmasked control is flagged only at the key's split and the masked
  hashing of K (47 points). The nonce test, whose control is flagged
  everywhere, covers y, w, z and the checks.

**What this shows and does not show.** It shows that the values the C
code computes in the masked parts are, one at a time, independent of the
secret to the resolution of these traces. It is a model, not a power
measurement: it does not see what a CPU does with the values (registers
the compiler reuses, a value and its complement on one bus, glitches,
the transitions inside a gadget), nor any leakage of the order of two or
more. It does not cover the unmasked signer and decapsulations
(`nqmdspl`, `nqmkdecp`, `nqhqdecp`), SLH-DSA beyond its PRF (the chain
and tree values PRF outputs are used unmasked, each with its own
address), or key generation of ML-DSA, ML-KEM and HQC, which is not
masked. HQC decapsulation runs HQC key generation again from its 32-byte
key (specification 5.1) before the masked part: that step, which computes
y, x and s = x + h y, is constant time but not masked, and only y and
sigma are then split into shares. Masking costs time: HQC decapsulation about 20 times (HQC-128
22 ms instead of 1.1 ms, measured on HQC 5.0 before 0.3.0), SLH-DSA signing about 2.5 times for the SHAKE
sets and about 6 times for the SHA-2 sets. No physical power or electromagnetic traces have been taken.

## Test vectors

Every algorithm is checked against the standards' own test vectors, in the
JSON files NIST's ACVP server publishes and in Google's/C2SP's Wycheproof:

| Algorithm | Vectors |
|---|---|
| ML-DSA (FIPS 204) | ACVP keyGen, sigGen, sigVer; Wycheproof `mldsa_*` sign and verify |
| SLH-DSA (FIPS 205) | ACVP keyGen, sigGen, sigVer for all twelve sets |
| ML-KEM (FIPS 203) | ACVP keyGen and encapDecap (including both key checks); Wycheproof `mlkem_*` |
| Composite ML-DSA (RFC 10073), ML-DSA in X.509 (RFC 9881) | RFC 10073 appendix E: 15 composite and 3 ML-DSA self-signed certificates and their sample signatures |
| HQC (specification 5.1) | the reference implementation v5.1.0's 300 known answers (digests) and 2,400 Reed-Solomon vectors |
| SHA-2, SHA-3, SHAKE | ACVP AFT and MCT (LDT on request) |
| HMAC | ACVP HMAC-SHA2 and HMAC-SHA3 |
| HMAC_DRBG | ACVP hmacDRBG |
| RSA, ECDSA (verification, for timestamps) | Wycheproof RSA PKCS#1 v1.5, RSA-PSS, ECDSA P-256 and P-384 |
| Ed25519 (RFC 8032) | RFC 8032 section 7.1; Wycheproof `ed25519_test.json` |
| X25519 (RFC 7748) | Wycheproof `x25519_test.json`; RFC 7748 section 5.2 |
| AES-GCM | Wycheproof `aes_gcm_test.json` |
| ChaCha20, ChaCha20-Poly1305 (RFC 8439) | every vector of appendix A.2; section 2.8.2; Wycheproof `chacha20_poly1305_test.json` |
| AES-SIV (RFC 5297), AES-GCM-SIV (RFC 8452) | every vector of appendix A and of appendix C |
| KangarooTwelve (RFC 9861) | every vector of section 5 |
| BLAKE2b (RFC 7693) | appendix A and appendix E; the BLAKE2 reference's keyed answers |
| Argon2id (RFC 9106) | section 5.3; OpenSSL 3.5's answers |
| PBKDF2 (RFC 8018) | RFC 7914 section 11 |
| HKDF (RFC 5869) | Wycheproof `hkdf_sha256/384/512_test.json` |
| SHA-1 (verification only) | NIST CAVP byte-oriented vectors |
| AES key wrap, OCB, EAX | RFC 3394 section 4, RFC 7253 appendix A, the EAX paper's appendix G |
| TLS 1.3 client | RFC 8448 traces |
| TLS 1.2 PRF (RFC 5246) | the published P_SHA256 and P_SHA384 vectors (also OpenSSL's TLS1-PRF answers) |
| TLS 1.2 client | sessions recorded against OpenSSL 3.5, replayed with every bit of every fifth handshake byte flipped |
| RFC 3161 tokens | real tokens from five public TSAs, a local OpenSSL TSA and rmoriebricklayer's, plus a mutation test of every byte |

Each test prints how many vectors of each set ran, passed and were
skipped; the CI logs of every push and the release notes carry those
counts. Every vector file's source URL and SHA-256 are in
`tests/vectors/SOURCES.md`. Each algorithm also has an ACVP harness that
writes responses in the format a CAVP lab accepts; [Validation](https://noqtis.dev/validation/)
says how a lab would run them. There is no CAVP or CMVP certificate.

To run the vectors yourself, build from source and run
`ctest --test-dir build --output-on-failure`; each test prints its
counts. Passing them shows the arithmetic matches the standard on those
inputs. It is not conformance by itself: FIPS 204 and 205 also fix the
parameter sets, the context string (at most 255 bytes, `noqtis sign -c`)
and the choice between hedged signing, which NOQTIS does by default, and
deterministic signing, which it does when asked (`noqtis-sign(1)`). Each
command's manual page says which of these it uses.

## Other testing

- Every test runs under AddressSanitizer and UBSan, and under valgrind, in
  CI; with GCC and Clang, on Linux distributions, macOS, Windows, FreeBSD,
  32-bit and big-endian Linux.
- Capsules: round trips, a tamper test of every byte, path containment
  (links, `..`, case collisions, special files), allocation failures, and
  a golden sample capsule.
- Fuzzing: libFuzzer targets for every parser of untrusted bytes (DER,
  X.509, OCSP, timestamp tokens, JSON, capsules, key files, base64,
  OpenPGP, CMS, armor, sealed streams and sealed messages, passphrase
  files, proofs, evidence records, key statements, identity cards, the
  symmetric ciphers, TLS and the data layer) and for the command line's
  arguments, 90 seconds each on every push and pull request, and an hour
  each when started by hand (`fuzz/`). OSS-Fuzz declined the project for now as too new
  ([oss-fuzz#16392](https://github.com/google/oss-fuzz/pull/16392)), so
  the fuzzers run in this repository's CI only.
- Bounded proofs with CBMC (`proofs/cbmc/`, on every push): for every
  input up to a size, no access out of bounds, no arithmetic overflow and
  no undefined shift in the DER reader (one header of any length, whole
  trees up to 6 bytes), the base64 decoder (up to 32 characters) and the
  JSON reader (its lexers up to 4 bytes, the whole parser on 1 byte). A
  bounded proof says nothing about longer inputs; those are left to the
  fuzzers and the tests.
- Proofs of the arithmetic in Lean 4 with Mathlib (`proofs/lean/`, built
  in CI when they or the C they model change): the Montgomery and Barrett reductions, the
  compression and rounding steps and their error bounds, Power2Round,
  Decompose and the hint lemma of FIPS 204, the roots of unity and the
  factorisations of X^256 + 1 behind both number-theoretic transforms,
  ByteEncode and ByteDecode as inverses, the constant-time selection and
  comparison tricks for every 32-bit word, the SLH-DSA sizes and HQC's
  GF(2^8) arithmetic (specification 5.1: the product modulo
  x^8 + x^4 + x^3 + x + 1, the inverse, and the table of powers of
  alpha = x + 1, which has order 255). They prove the mathematics of a model written to
  mirror the C expression by expression. They do not prove that the C
  code computes that model, that the transform networks compute the
  transforms, or anything about timing or power; the link from model to
  code is by inspection and by the tests. `proofs/lean/README.md` lists
  each theorem, the C function it is about, the C behaviour it assumes
  and the axioms it uses. There is no `sorry`. Nothing about the formats
  (the Merkle tree, capsules, key files) is proved in this repository:
  the CBMC proofs cover the readers' memory safety and the Lean proofs
  only arithmetic.
- OpenSSL 3.5 or later: `tests/ossl/xossl.c` checks that ML-DSA, all
  twelve SLH-DSA sets and ML-KEM give the same keys, signatures,
  ciphertexts and secrets as OpenSSL from the same seeds, that the
  digests and HMACs agree, and that noqtis accepts the RSA and ECDSA
  signatures OpenSSL makes and refuses changed ones; `fuzz/ossl/fdiff.c`
  fuzzes the same comparisons, and noqtis must never accept an RSA or
  ECDSA signature that OpenSSL refuses.
- A second independent implementation: `tests/diff/` (CTest `tdiff`, in
  CI whenever the library or the test changes) compares noqtis byte for
  byte with rmoriebricklayer, an R
  package with its own C++ code for the same standards, on every
  algorithm both have: keys from seeds, encapsulations and signatures
  with given randomness, decapsulation of tampered ciphertexts,
  verification of tampered signatures, messages, contexts and keys,
  malformed keys and wrong lengths, and every SHA-2, SHA-3, SHAKE and
  HMAC digest. One side refusing what the other accepts is a failure.
  The NIST and Wycheproof vectors and OpenSSL are the outside
  references.
- The command-line tool is tested as a user runs it, including exit codes,
  owner-only files and that no secret reaches standard output.

## Design choices that limit damage

- No third-party code at run time; one allocator hook; the algorithm code
  allocates nothing, except Argon2id's memory, the multi-recipient
  stream and the working areas of HQC, ML-DSA signing and SLH-DSA
  signing and key generation (kept off the stack so that every public
  operation fits a 128 KiB thread), all through `nqsetal`; no recursion
  in parsers.
- Secrets are wiped on every path, including freed capsule memory.
- Randomness from the operating system, or from the source set with
  `nqsetrng`; there is no fallback.
- Fail closed everywhere: verification returns `NQOK` only for a valid
  signature, and unknown fields, non-canonical JSON or an uncheckable
  timestamp are failures.
- Signatures are checked before release. A signature made while the
  computation was disturbed (a voltage or clock glitch, a flipped memory
  bit) can give the key away (Bruinderink and Pessl 2018 and Ravi et al.
  2019 for ML-DSA, Castelnovi et al. 2018 and Genêt et al. 2018 for
  SLH-DSA, Romailler and Pelissier 2017 for Ed25519; Bindel et al. 2016
  for lattice signatures in general).

  **The fault model**: one fault, either during signing (an instruction
  skipped, a value changed) or in the stored secret key (a bit of it
  changed). Under it, `nqsign`, `nqsignd` and `nqsignmu` release a
  signature, and each half of a hybrid, only if all of these hold:
  - it verifies under the public key, computed twice, independently,
    the second time through a call the compiler cannot merge with the
    first (checked in the Release object code with GCC and Clang on
    x86-64);
  - that public key is checked against the secret key: for ML-DSA, the
    public key computed again from s1 and s2 must hash to the tr the key
    holds, and the t0 it gives must be the stored t0; for SLH-DSA the
    verification is under the PK.seed and PK.root the key holds; for
    Ed25519 the public key is derived a second time from the seed, with
    fresh shares, and the two must be equal.

  Each check leaves a verdict word that holds a fixed tag only if the
  check held (a skipped check, or a word stuck at all zeros or all
  ones, reads as failed), and the signature leaves only through a mask
  made from the verdicts, applied twice, each pass reading them again:
  there is no branch between the checks and the release. A signature
  that fails is zeroed and the call returns `NQEFLT`. `tests/flt/tflt.c`
  injects, for every signing algorithm but the slow SLH-DSA "s" sets, a
  flipped bit in the signature, each verdict skipped in turn, and a
  change to each field of the stored secret key, and checks each case.
  Cost per signature, Release on one x86-64 machine under load: within
  the noise for ML-DSA (one more verification and one SHAKE256 of the
  public key), up to about a tenth more for SLH-DSA (one more
  verification), and about 1.6 to 2 times for Ed25519 alone (a second
  masked key derivation and a full verification).

  With the version 2 secret-key container (`docs/spec/keyfile.md`,
  `nqsxmk(3)`), which `noqtis keygen` writes from 0.3.0, the key carries
  an integrity value T, SHA3-256 of a domain string, the algorithm's name,
  the key and (for Ed25519 and the hybrids) its public key. After the
  signature is made the signer computes T again from the key in memory,
  and for Ed25519 and the hybrids derives the public key from the seed
  again; each comparison leaves a verdict, and the signature leaves only
  through the mask of those verdicts with the others. A change to any
  stored byte of such a key, the fields listed below among them, then
  ends in `NQEFLT` with the output zero. `tests/flt/tflt.c` flips the
  first and last byte of every field of the container (each field of the
  key, P and T) for every signing algorithm, the SLH-DSA "s" sets in the
  separate test `tflts`, and skips each of the two container verdicts in
  turn; each ends in `NQEFLT` with the output zero. T is a hash, not a
  MAC: it detects faults, not an attacker who can write the key file.

  Outside the model: two coordinated faults (in both verdicts, or in a
  verdict and a masking pass); a change to the caller's buffer after the
  call returns; keys on a token (the token signs, and noqtis sees only
  the signature); KEM keys (decapsulation gives a shared secret, not a
  signature, and its fault behaviour is implicit rejection); and, for a
  key given without its container (version 1,
  or a raw key passed to the C API), the parts of a key that are not tied
  to its public key, where a change gives a valid signature instead:
  - ML-DSA's K, and the per-signature randomness: they only change y
    (rho' = H(K || rnd || mu)), so the result is a signature as hedged
    signing makes; a fault in the computation of c or of the
    commitment hash makes the signature fail the check. A fault in mu
    gives a valid signature of another message representative, whose y
    is also new, since rho' depends on mu.
  - SLH-DSA's SK.prf and opt_rand: they only change the randomizer R, as
    FIPS 205's hedged variant does; the signature spends one more
    pseudorandom FORS and hypertree path, as any further signature does.
  - Ed25519's 32-byte seed: the key holds no public half to compare
    with, so a change to the stored seed gives a valid signature under
    another key, which the true public key refuses and which, SHA-512
    taken as a random oracle, says nothing of the true scalar. A change
    to the nonce's inputs gives a signature with another nonce, as
    hedged signing does; the dangerous case, the same nonce with another
    challenge (Romailler and Pelissier), fails the second verification,
    which computes the challenge again from the second public key.
  For faults that only change the randomness of hedged Fiat-Shamir
  signatures see Aranha et al. (EUROCRYPT 2020); none of the arguments
  above is a proof in this repository.
- A known-answer self-test, `nqselftest()` (`noqtis selftest`, and in
  every binding): fixed inputs through every algorithm family (SHA-1,
  SHA-2, SHA-3, SHAKE, KangarooTwelve and BLAKE2b, HMAC, HKDF, PBKDF2,
  Argon2id, HMAC_DRBG, ML-KEM, HQC, ML-DSA, SLH-DSA key generation but
  not its signing, Ed25519 and a hybrid, X25519 and ECDH, RSA and ECDSA
  verification, AES-GCM, ChaCha20-Poly1305, ChaCha20, AES-SIV,
  AES-GCM-SIV, AES key wrap, OCB and EAX), all outputs hashed and
  compared with stored answers, in about a tenth of a second, as a
  FIPS 140-3 module tests itself before use. Eighteen of its 25 tests
  run the inputs of a published vector (`nqselftest(3)` names each). A
  mismatch (`NQEKAT`) means the build or the machine is broken. SLH-DSA
  signing is left out because one signature takes longer than the whole
  self-test.
- Time that lasts: an RFC 3161 timestamp proves when a seal existed only
  while its TSA's certificate and hash hold. An RFC 4998 evidence record
  (`noqtis ers`) is renewed before either fails, by a timestamp over the
  last one or a new hash chain over the seal and the record, and
  `noqtis check --anchor` checks every link and every TSA certificate at
  its own time.
