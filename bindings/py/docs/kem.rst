.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

Key encapsulation
=================

.. currentmodule:: noqtis.kem

:mod:`noqtis.kem` establishes a shared secret with ML-KEM (FIPS 203),
HQC (the specification NIST selected for standardization, version 5.1),
FrodoKEM (ISO/IEC 18033-2 Amd 2, on plain lattices), X-Wing, or X25519
or X448 with FrodoKEM, and seals messages and files to an ML-KEM,
FrodoKEM, X-Wing or hybrid public key. ``noqtis.algs("kem")`` lists the
names and sizes; the shared secret is 32 bytes, or 16 and 24 for
FrodoKEM-640 and -976 and their hybrids. The repository's
``docs/guides/kem-choice.md`` says which to pick.

.. doctest::

   >>> pk, sk = kem.keygen("ML-KEM-768")
   >>> ct, ss = kem.encap("ML-KEM-768", pk)
   >>> len(ct), len(ss)
   (1088, 32)
   >>> kem.decap("ML-KEM-768", sk, ct) == ss
   True

A changed ciphertext does not raise: :func:`decap` then returns an
unrelated pseudorandom secret (implicit rejection), so the two sides
disagree. Only a ciphertext or key of the wrong size raises.

Sealing a message or a file
---------------------------

:func:`seal` and :func:`open` seal a message to an ML-KEM key
(``noqtis-kseal-1``): only the holder of the secret key opens it, with the
same context string (at most 255 bytes).

.. doctest::

   >>> box = kem.seal("ML-KEM-768", pk, b"for the reviewer only")
   >>> kem.open("ML-KEM-768", sk, box)
   b'for the reviewer only'

:func:`box` and :func:`unbox` do the same for a file of any size, in the
format of ``noqtis box`` (``noqtis-kstream-1``): chunks of :data:`CHUNK`
bytes, each with a 16-byte tag, so one chunk is in memory at a time.
:class:`Boxer` and :class:`Unboxer` give the chunks one by one. A chunk is
returned only when its tag verifies; a changed, moved, dropped or cut chunk
raises :class:`noqtis.VerifyError`, and what was already written must then
be discarded. :func:`box_to` and :func:`unbox_from` seal one stream to
several recipients at once, optionally signed by the sender.
