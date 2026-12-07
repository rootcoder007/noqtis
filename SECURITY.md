# Security policy

Please report a vulnerability
privately through GitHub's "Report a vulnerability" button on this
repository (Security tab,
<https://github.com/rootcoder007/noqtis/security/advisories/new>), not in
a public issue. We aim to reply within 7 days and to publish a fix and
advisory within 90 days. Fixed vulnerabilities are listed at
<https://github.com/rootcoder007/noqtis/security/advisories>.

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

## Release signing key

Each release's `SHA256SUMS` is signed with this SSH key (namespace
`file`), alongside its keyless Sigstore signature:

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

