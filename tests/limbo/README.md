<!-- SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception -->
<!-- Copyright 2026 Vansh Singh Ruhela (rootcoder007) -->

# x509-limbo

[C2SP x509-limbo](https://github.com/C2SP/x509-limbo) publishes X.509 path
validation cases: a leaf certificate, a pool of intermediates, a set of
trust anchors, a time, a purpose, an expected peer name, and the result
path validation must give. `tlimbo` reads them through the same entry
point the TLS client uses and checks that result. The corpus is fetched
at run time at the commit and digest `limbo.pin` names; no case is
committed. The pin is 41 MB of JSON, converted by `tools/limbo2txt.py`
to the line-based records `tests/conformance/README.md` describes, so
the C harness needs no JSON reader and a diff of two suite revisions
shows the case that changed.

The library is not changed by this harness. What it finds is in
"Results" below.

## What is checked, and through what

`nqchain` in `src/der/x509.h` builds a path from the leaf to one of the
caller's anchors and checks it. That is the function `nqtlpath`
(`src/tls/crt.c`) calls for the server's certificate in a TLS handshake,
with the leaf, the chain the server sent as the pool, the caller's trust
anchors, the handshake time and `NQXEKUSRV` as the leaf's purpose. The
harness makes the same call with the case's leaf, `untrusted_intermediates`,
`trusted_certs`, `validation_time` (or the current time when limbo gives
none) and `serverAuth`; anchors are parsed with `nqcprsa` (a root may have
serial 0 or negative), leaves and intermediates with `nqcprs`; signatures
verify through `nqcxops()` (`src/cap/xop.c`, the RSA, PSS, ECDSA, Ed25519,
ML-DSA and SLH-DSA callbacks `src/tls` uses). No API was added: the
harness links `nqint`, the test library of the same objects the library is
built from.

A case whose expected result is SUCCESS must also match its
`expected_peer_name`: `nqtlname` checks a DNS name in the subjectAltName
(RFC 6125, a wildcard only as the whole leftmost label) or an address
against `iPAddress`. A chain that validates for a different host is a
failure for a client, and limbo has cases that are valid chains and the
wrong name.

A certificate in the pool or the anchor set that `nqcprs` refuses is left
out with a line on stderr, as `nqtlca` leaves out a PEM block that is not
a certificate: an unrelated malformed certificate in the input must not
decide a case. The run reports how many were left out. This was a harness
defect in the first version (it failed the whole case on any unparsable
certificate, including one not on the path); the two cases it wrongly
failed are noted below.

## The records

One record per case, one field per line, hex without spaces:

    record x509-limbo
    id crl::structure::crl-invalid-signature
    group crl
    kind SERVER
    features has-crl
    sigalgs -
    keyusage -
    eku -
    maxdepth -
    crls 1
    time 1768513550
    want 0
    peer DNS example.com
    anchor 308201...
    inter 308201...
    leaf 308201...
    end

`features`, `sigalgs`, `keyusage` and `eku` are the comma-separated tags
and constraints limbo states, `-` when empty; `maxdepth` is
`max_chain_depth`; `crls` is the number of CRLs the case carries. The
harness keeps them so it can say why a case is not one this validator
can answer instead of dropping it. `want` is 1 for SUCCESS, 0 for
FAILURE. `time` is seconds since the epoch, or `now`.

## Scope

noqtis implements RFC 5280 certificate and path processing for the
purposes `src/tls` has: certificate parsing, signatures, names, validity,
basicConstraints, keyUsage, path length, name constraints (dNSName,
rfc822Name, iPAddress, directoryName), key identifiers and the leaf's
EKU. It does not implement certificate policies, CRLs in path validation,
the CA/Browser Forum WebPKI profile, or the server side of client
certificate validation, and its path builder does not backtrack. A case
that needs one of those is **not applicable**, named with the feature it
would need, not silently skipped:

| group | cases | run | pass | fail | n/a | held to |
|---|---:|---:|---:|---:|---:|---|
| bettertls | 9572 | 9572 | 9546 | 26 | 0 | yes: name constraints and path building |
| rfc5280 | 109 | 98 | 82 | 16 | 11 | yes, except client-side and policy cases |
| pathlen | 13 | 8 | 8 | 0 | 5 | yes, except caller depth limits |
| pathological | 11 | 10 | 8 | 2 | 1 | yes, except caller depth limits |
| rfc9881 | 6 | 6 | 4 | 2 | 0 | yes: ML-DSA certificate key usage |
| cve | 3 | 3 | 3 | 0 | 0 | yes |
| invalid | 1 | 1 | 1 | 0 | 0 | yes |
| online | 14 | 14 | 14 | 0 | 0 | yes |
| crl | 22 | 0 | 0 | 0 | 22 | **no**: CRL revocation |
| webpki | 56 | 0 | 0 | 0 | 56 | **no**: the WebPKI profile |
| **total** | **9807** | **9712** | **9666** | **46** | **95** | |

The not-applicable reasons, each a feature the library does not have:

- **crl, 22 cases: CRL revocation.** `nqchain` checks no CRL. `src/der`
  parses CRLS and `nqocsp` checks a stapled OCSP response (which
  `nqtlpath` uses), but a CRL the caller passes is not part of path
  validation.
- **webpki, 56 cases: the CA/Browser Forum WebPKI profile.** noqtis
  implements RFC 5280, not the Baseline Requirements. Run with
  `tlimbo --webpki` and 43 of the 56 are runnable: 27 pass, 16 differ,
  and all 16 are CABF rules outside RFC 5280: the subject CN must be a
  character-for-character SAN entry (9, BR 7.1.4.3), a root's
  authorityKeyIdentifier fields (3, BR 7.1.2.1.3), critical SAN with a
  non-empty subject (1, BR 7.1.2.7.12), a leaf asserting CA:TRUE (2, BR
  7.1.2.7.8), and an RSA modulus not divisible by 8 (1, BR 6.1.5). The other 13 need a
  caller key-usage constraint, the public suffix list, or the WebPKI
  EKU/subscriber-key profile (a root's extKeyUsage and anyExtendedKeyUsage
  among them).
- **rfc5280, 10 cases: client-certificate validation.** `validation_kind`
  is CLIENT, whose input is a list of names a *server* accepts from a
  client certificate; `nqtlname` is the client-side direction and there
  is no server API.
- **rfc5280, 1 case: certificate policy processing.** The chain carries
  policy constraints; `src/der` treats an unrecognised critical policy
  extension as making the certificate unusable, which is a refusal, not
  policy processing (RFC 5280 6.1.1 (g), 6.1.3, 6.1.4).
- **pathlen 5, pathological 1: a caller chain-depth limit.** The case
  gives `max_chain_depth` as an input; `nqchain` has its own
  `NQXMAXPATH` and no per-call limit.

Two input fields are recorded but do not exclude a case on their own:
`signature_algorithms` is empty in all 9807 cases, so no signature
algorithm constraint is missed; `extended_key_usage` is `serverAuth` or
empty except in the 10 CLIENT cases already out of scope. `key_usage` is
set in 2 webpki cases, already out of scope as a group.

## Results

9,807 cases; 9,712 run; 9,666 agree with limbo; 46 do not; 95 are not
applicable for the reasons above. The 46 are all library behaviour:
none is a harness defect. They fall into three classes.

### Fixed since the first run

- **A leaf with no extKeyUsage was refused (3 cases).**
  `rfc5280::eku::ee-without-eku`, `rfc5280::ca-as-leaf` and
  `pathlen::validation-ignores-pathlen-in-leaf` have valid chains and a
  leaf without EKU. `nqchain` required the extension whenever `k->eku`
  was non-zero, and `nqtlpath` always passes `NQXEKUSRV`, so the TLS
  client rejected a server certificate without EKU. RFC 5280 4.2.1.12
  says such a certificate "may be used for any purpose": the check in
  `src/der/chain.c` now holds a leaf to `k->eku` only when it carries an
  extKeyUsage that is present, and `src/tls/crt.c` reads a failed path
  the same way. An extension that is present and empty still holds for
  no purpose (4.2.1.12 forbids it, and `nqcprs` refuses one).
  `tests/tx509.c` covers both behaviours. The three cases agree now.

### Valid chains rejected

- **27 cases: the path builder does not backtrack.** BetterTLS
  `pathbuilding` (25 cases; all its `nameconstraints` cases pass) and
  `rfc5280::nc::nc-forbids-{alternate,same}-chain-ica` (2) offer two
  certificates with the same subject and key, one of which leads to an
  anchor. `nqchain` takes the first candidate whose signature verifies
  and never tries the other, so it reports `NQEVRFY` for a path that
  exists. `src/der/chain.c` says so ("No recursion: ... never
  backtracks"). This is a functional limitation, not a security one.
- **1 case: `NQXMAXPATH` is 8.** `bettertls::pathbuilding::tc61` needs a
  path longer than the eight certificates `nqchain` will follow; the call
  returns `NQELIM`. The limit is documented, but it rejects real chains
  (cross-signed hierarchies with more than seven links).

### Invalid chains accepted

16 cases that limbo says must fail, and noqtis accepts:

| rule | cases | what noqtis does not do |
|---|---:|---|
| RFC 5280 4.2.1.1 | 3 | require an authorityKeyIdentifier on leaves and intermediates (`aki::*`) |
| RFC 5280 4.2.1.2 | 2 | require a subjectKeyIdentifier on CA certificates (`ski::*`); one is an anchor |
| RFC 5280 4.2.1.9 | 3 | require a critical basicConstraints on an anchor (2), and reject keyCertSign on a CA:FALSE leaf (1) |
| RFC 5280 4.2.1.10 | 4 | require nameConstraints to be critical, reject it in an EE, reject a leading period in a constraint |
| RFC 5280 4.2.1.6 | 2 | reject a non-critical SAN with an empty subject; reject a malformed dNSName in a SAN |
| RFC 9881 5 | 2 | reject keyEncipherment/keyAgreement on an ML-DSA key |

These are all "too permissive": a certificate RFC 5280 forbids is
accepted. None turns a failing signature into a passing one, and the
constraint in a non-critical nameConstraints extension is still applied
(noqtis does not read the critical bit); the defect is accepting the
malformed certificate, not ignoring its constraint. The three anchor
cases (root SKI, root basicConstraints twice) are a deliberate leniency:
`nqchain` does not validate its trust anchor's extensions, which RFC 5280
6.1.1 leaves outside path validation. limbo expects failure because the
certificate as published is malformed.

### Pathological input

2 cases: `pathological::nc-dos-{1,2}` carry 2048 permitted and excluded
subtrees against 2048 names. The suite marks them `denial-of-service`
and says they are "technically valid" but that implementations should
refuse the quadratic work; noqtis does the work and accepts. This is an
optional feature the library does not implement, not a correctness
defect, and it is the one class in the 46 that could also be reported as
not applicable.

### Harness defects found and fixed

The first full run, with the WebPKI group in scope, reported 71
failures. Two were the harness's: it parsed every certificate in the
input and failed the case when an unrelated root or intermediate did
not parse
(`rfc5280::unknown-critical-extension-unrelated-{root,intermediate}`,
both expected SUCCESS). `nqtlca` skips a PEM block that is not a
certificate, so the harness now leaves such a certificate out and says
so. With the profile group scoped out as above and those two fixed, 49
remained, all the library's; the extKeyUsage check above has since
fixed three, leaving 46. The run currently leaves 12
certificates out across the corpus; each is named on stderr, and ten are
in cases limbo expects to fail (the malformed certificate is the reason)
while two are the unrelated certificates above.

## Known failures and the nightly job

`known-failures.txt` lists the 46 ids with the class they belong to.
`tlimbo --baseline known-failures.txt` exits 0 only when the failures are
exactly that list: an unlisted failure fails, and a listed case that now
passes (a fix, or a case that became not applicable) fails until the
baseline is updated. So the nightly `.github/workflows/limbo.yml` is
green on a known state and red on any change in either direction, and
the list can only shrink by fixing the library and editing the file.

## Running it

    tests/limbo/fetch.sh                 # the pinned limbo.json
    python3 tools/limbo2txt.py \
      "${NQVECTORS:-/run/media/rootcoder/WD_BLACK/noqtis-vectors}/limbo/limbo.json" \
      -o /tmp/limbo.txt
    cmake -S . -B build && cmake --build build --target nqint
    cc -std=gnu11 -O2 -Iinclude -Isrc -DNQTEST tests/limbo/tlimbo.c \
       build/libnqint.a -lpthread -ldl -o build/tlimbo
    build/tlimbo /tmp/limbo.txt --baseline tests/limbo/known-failures.txt
    build/tlimbo /tmp/limbo.txt --webpki        # the WebPKI group too

The store is `$NQVECTORS`, else the vectors disk when mounted, else
`./noqtis-vectors`, as `tools/vectors.sh` has it. A full run takes about
six minutes on one core.

## What this does not test

- The TLS handshake itself, host name policy beyond `nqtlname`, OCSP
  stapling, Certificate Transparency and the CMS/S-MIME path
  (`nqcmsopen` uses the same `nqchain`); `tests/ttlscrt.c`, `tests/tx509.c`
  and the OpenSSL differential cover those.
- Revocation: CRLs entirely, and OCSP only through the stapled-response
  path of `nqtlpath`.
- The WebPKI profile, certificate policies, and server-side client
  certificate validation, as above.
