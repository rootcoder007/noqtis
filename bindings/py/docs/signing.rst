.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

Signatures
==========

.. currentmodule:: noqtis.sign

:mod:`noqtis.sign` signs with ML-DSA (FIPS 204), SLH-DSA (FIPS 205),
Ed25519 (RFC 8032) and the hybrids ML-DSA with Ed25519, which verify only
when both halves do.

.. doctest::

   >>> pk, sk = sign.keygen("ML-DSA-65")
   >>> sig = sign.sign("ML-DSA-65", sk, b"the results in table 2")
   >>> len(sig)
   3309
   >>> sign.verify("ML-DSA-65", pk, b"the results in table 2", sig)
   True
   >>> sign.verify("ML-DSA-65", pk, b"the results in table 3", sig)
   False

:func:`verify` returns False for a signature that does not verify or is
malformed, and raises only for a wrong argument. A context string ``ctx``
(at most 255 bytes) binds a signature to its use: the same ``ctx`` must be
given to verify.

Randomness and determinism
--------------------------

ML-DSA and SLH-DSA signatures take :func:`rndlen` bytes of fresh randomness
each (hedged signing). ``deterministic=True`` uses all-zero randomness, the
standards' deterministic variant, and ``rnd=`` gives the bytes explicitly.

Pre-hashing, external mu and streams
------------------------------------

``prehash=`` names a hash (``'SHA-512'``, ``'SHAKE256'``, ...) for
HashML-DSA and HashSLH-DSA; the message is still passed whole and hashed
inside. :func:`mu` gives the 64-byte message representative
:math:`\mu` of FIPS 204, and :func:`signmu` and :func:`verifymu` sign and
verify by it, so that a message can be hashed where it lies.
:class:`Signer` and :class:`Verifier` take a message in pieces (``update``,
or ``write`` for :func:`shutil.copyfileobj`) and give the same signature as
the one-call functions; only the piece at hand is held.

Faults
------

A signature is verified twice before it is returned, under a public key
checked against the secret key; with a version 2 container
(:doc:`keys`) the key's integrity value is checked as well. A fault found
that way raises :class:`noqtis.FaultError` and no signature is released.
