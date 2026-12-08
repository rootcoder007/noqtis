.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

Security notes
==============

.. currentmodule:: noqtis

Report a vulnerability privately, as the repository's ``SECURITY.md``
says: through GitHub's "Report a vulnerability" button
(https://github.com/rootcoder007/noqtis/security/advisories/new), not in a
public issue. The library's own security notes, its test vectors,
constant-time measurements and the limits of what it protects against, are
in ``docs/security.md``. What follows is what matters for Python.

- Randomness comes from the operating system (``getrandom``,
  ``arc4random_buf`` or ``BCryptGenRandom``), or in a test from the
  ``rng`` of :class:`noqtis.Hooks`, never from Python's :mod:`random`;
  :func:`random.seed` changes no key.
- Python cannot wipe a secret. A secret key returned as :class:`bytes` is
  immutable and may be copied by the interpreter; the C library wipes its
  own copies, but those Python holds stay in memory until it reuses it. Keep
  long-lived keys in key files under a passphrase (:doc:`keys`) or on a
  token (:doc:`tokens`).
- Compare MACs, tags and digests with :func:`cteq`, not ``==``.
- :func:`noqtis.sign.verify` and ``check(...).ok`` say False for a forgery;
  only wrong arguments raise. A :class:`Report` passed as a whole only when
  ``ok and not partial``.
- ``check`` without ``pk`` trusts the key inside the seal: any key's seal
  passes. Pass the key the seal must carry.
- Signing verifies its signature twice before releasing it, and with a
  version 2 key container checks the key's integrity value too; a fault
  raises :class:`FaultError` and no signature leaves (:doc:`signing`).
  Two coordinated faults, keys on a token, KEM keys and version 1 keys are
  outside that check.
- :func:`noqtis.kem.decap` of a changed ciphertext returns an unrelated
  secret, not an error, as ML-KEM specifies.
- :func:`chacha20` is not authenticated; use :func:`sivenc` or
  :func:`gsivenc` to encrypt.
- HQC follows a specification NIST selected but has not yet published as a
  standard; prefer ML-KEM where a standard is required.
- In an interactive session the package asks the release page, at most
  once a day, whether a newer release exists, and says so in one line;
  nothing is sent but that request. A script never asks, and
  ``NOQTIS_NO_UPDATE_CHECK=1`` turns it off. :mod:`noqtis.web` connects
  only to the URL it is given (:doc:`web`).
