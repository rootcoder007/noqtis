# Security policy

Please report a vulnerability
privately through GitHub's "Report a vulnerability" button on this
repository (Security tab,
<https://github.com/rootcoder007/noqtis/security/advisories/new>), not in
a public issue. We aim to reply within 7 days and to publish a fix and
advisory within 90 days. Fixed vulnerabilities are listed at
<https://github.com/rootcoder007/noqtis/security/advisories>.
How a report is triaged, fixed and published is set out in
[docs/security-response.md](docs/security-response.md).
A self-review against OWASP ASVS 5.0, with the gaps it found, is in
[docs/review/asvs.md](docs/review/asvs.md).
The CI guards against filesystem races, hostile paths and gpgv drift
are listed in [docs/guards.md](docs/guards.md).

A first scope for an independent review, and how its findings are
reproduced and published, is in [docs/review/scope.md](docs/review/scope.md).

The maintainer, Vansh Singh Ruhela
([@rootcoder007](https://github.com/rootcoder007)), reads every report
and is the upstream contact for distributions that package NOQTIS.

The data layer, nqd (`nqd/`, `include/nqd.h`: data records, CSV
schemas, drift statistics), is a separate library on the public API,
outside the core (`src/`) an audit of noqtis covers. Report its bugs
the same way.

The library's security notes are in [docs/security.md](docs/security.md);
those for the Python package are in its manual,
[bindings/py/docs/security.rst](bindings/py/docs/security.rst).

## Release signing keys

Each release's `SHA256SUMS` is signed three ways:

- `SHA256SUMS.asc`: two post-quantum OpenPGP signatures, by an
  ML-DSA-87+Ed448 key and an SLH-DSA-SHAKE-256s key, both required. Their
  certificates are in [packaging/release-keys.asc](packaging/release-keys.asc):

  ```
  ML-DSA-87+Ed448     05e9f26246ae5c78ff0f0ab9989606a10b5d6ae47864fce2b4f38843470c5162
  SLH-DSA-SHAKE-256s  93babbc55b83f82a1d4a985149b95aff226009636387576aaedfa1375e31a3ab
  ```

  `noqtis update` has them built in and requires both signatures.
  `install.sh` and `install.ps1` require them too when a noqtis of 0.3.0
  or later (or, for `install.sh`, Sequoia's sqv 1.5 or later) is
  installed to check them.
- `SHA256SUMS.sig`: an SSH signature by the classical key below.
- `SHA256SUMS.sigstore.json`: a keyless Sigstore signature, made by the
  release workflow.

A first install on a machine with neither noqtis nor sqv can check only
the SSH and Sigstore signatures. Both are classical, and a large enough
quantum computer could one day forge them. Every later `noqtis update`
checks the post-quantum ones. To check a release by hand:

```sh
noqtis gpgv --signatures 2 --keyring release-keys.asc SHA256SUMS.asc SHA256SUMS
sqv --signatures 2 --keyring release-keys.asc SHA256SUMS.asc SHA256SUMS
```

The SSH key (namespace `file`):

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIITExiNM+YezpSqyif5ZOhFb+abk4iy7CadyZnUMLRMj
```

Fingerprint `SHA256:Vl6mPTcRqQIOHJtPzEQWa8rbHJ+oRkxWmCfcHPrvjHA`. To check
a release, put it in an allowed-signers file:

```sh
echo "noqtis ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIITExiNM+YezpSqyif5ZOhFb+abk4iy7CadyZnUMLRMj" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I noqtis -n file \
  -s SHA256SUMS.sig < SHA256SUMS
```

A new key is announced here, signed by the old one, before it is used.

