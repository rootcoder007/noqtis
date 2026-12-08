.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

Keys and key files
==================

.. currentmodule:: noqtis

Every algorithm has fixed sizes, in bytes, which :func:`algs` lists; this
table is that list, read from the installed module:

.. include:: _gen/sizes.rst

Key pairs
---------

:func:`noqtis.sign.keygen` and :func:`noqtis.kem.keygen` return
``(public key, secret key)`` as bytes. Without a seed the key comes from the
operating system's random generator (``getrandom``, ``arc4random_buf`` or
``BCryptGenRandom``) or, in a test, the ``rng`` of :class:`Hooks`, never from
Python's :mod:`random`; with a seed the pair
is the standard's deterministic one (FIPS 203, 204 and 205, RFC 8032).

.. doctest::

   >>> pk, sk = sign.keygen("ML-DSA-65")
   >>> len(pk), len(sk)
   (1952, 4032)

The secret-key container
------------------------

A signature secret key :math:`S` can carry an integrity value, the version 2
container of ``docs/spec/keyfile.md``. For Ed25519 and the hybrids it also
holds the Ed25519 public key :math:`P` (empty for the other algorithms), and

.. math::

   T = \mathrm{SHA3\text{-}256}(d \parallel n \parallel S \parallel P),
   \qquad |X| = |S| + |P| + 32,

with :math:`d` a domain string and :math:`n` the algorithm's name.
:func:`noqtis.sign.sxmake` writes it and :func:`noqtis.sign.sxsize` gives
:math:`|X|`. Every signing function takes the container in place of the key
and checks :math:`T` (and the public key) again after signing: a change to
any stored byte of the key raises :class:`FaultError` before a signature
leaves.

.. doctest::

   >>> x = sign.sxmake("ML-DSA-65", sk)
   >>> len(x) == sign.sxsize("ML-DSA-65") == len(sk) + 32
   True
   >>> sign.sxcheck("ML-DSA-65", x)
   True

Key files
---------

:mod:`noqtis.keyfile` reads and writes the key files of the ``noqtis``
command (``noqtis-key-1`` and ``noqtis-key-2``): a line naming the
algorithm and the kind (``pub`` or ``sec``), then the key in base64. A
signature secret key is written as the version 2 container. A secret key
file is created readable by its owner only, never through a link.

.. doctest::

   >>> keyfile.encode("ML-DSA-65", "sec", sk).splitlines()[0]
   'noqtis-key-2 ML-DSA-65 sec'

A secret key can be kept under a passphrase (``noqtis-pwkey-1``):
Argon2id with :math:`m` KiB of memory, :math:`t` passes and :math:`p`
lanes (by default :math:`m = 65536`, :math:`t = 3`, :math:`p = 4`) derives
the key of ChaCha20-Poly1305. :func:`noqtis.keyfile.pwenc2` can use PBKDF2
with HMAC-SHA-256 instead, for places whose rules ask for it, with
:math:`10^5 \le c \le 10^7` iterations (600000 by default);
:func:`noqtis.keyfile.pwdec` reads both. ``write(..., passphrase=...)``
and ``read(..., passphrase=...)`` do this for a key file.

Python keeps bytes objects immutable and may copy them, so a secret key
held in Python cannot be wiped from memory; see :doc:`security`.
