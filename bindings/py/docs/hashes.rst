.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

Hashes, keys from passwords and ciphers
=======================================

.. currentmodule:: noqtis

Hashes and MACs
---------------

:func:`hash` gives the SHA-2 and SHA-3 digests and the SHAKE output of
FIPS 180-4 and FIPS 202 (the names :func:`hashes` lists; hashlib spellings
such as ``'sha3_256'`` work too), and :class:`Hasher` the same over data
given in pieces. :func:`hmac` is HMAC with any of the fixed-length ones.

.. doctest::

   >>> noqtis.hash("SHA-256", b"abc").hex()
   'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
   >>> h = noqtis.Hasher("SHA-256")
   >>> h.update(b"a"); h.update(b"bc")
   >>> h.digest() == noqtis.hash("SHA-256", b"abc")
   True

:func:`blake2b` is BLAKE2b (RFC 7693), an :math:`n`-byte digest with
:math:`1 \le n \le 64`, keyed with up to 64 bytes. :func:`kt128` and
:func:`kt256` are KangarooTwelve (RFC 9861), the tree hash on Keccak with 12
rounds: any number of output bytes, with an optional customization string
(a secret key there makes it a MAC); an input over 8192 bytes is hashed as
a tree of chunks. :class:`KT` takes the input in pieces, for one that is
not in memory at once. :func:`cteq` compares two byte strings in time that
depends only on their length: compare MACs and tags with it.

Keys from passwords
-------------------

:func:`argon2id` is Argon2id (RFC 9106, version 0x13), memory-hard: it
reads :math:`m` KiB in :math:`t` passes over :math:`p` lanes and gives
:math:`4 \le n \le 1024` bytes from a salt of 8 bytes or more.
:func:`pbkdf2` is PBKDF2 (RFC 8018) on an HMAC, with :math:`1 \le c \le
10^8` iterations; it costs an attacker no memory, so where the choice is
free Argon2id is the one to use.

Ciphers
-------

:func:`sivenc` and :func:`sivdec` are AES-SIV (RFC 5297), deterministic
authenticated encryption with keys of 32, 48 or 64 bytes and up to 126
associated strings; :func:`gsivenc` and :func:`gsivdec` are AES-GCM-SIV
(RFC 8452), which resists a nonce used twice, with keys of 16 or 32 bytes
and a 12-byte nonce. Decryption that does not verify raises
:class:`VerifyError` and returns nothing.

.. doctest::

   >>> key = bytes(32)
   >>> c = noqtis.sivenc(key, b"plain", [b"header"])
   >>> len(c)
   21
   >>> noqtis.sivdec(key, c, [b"header"])
   b'plain'

:func:`chacha20` is the ChaCha20 stream cipher of RFC 8439 on its own. It
is not authenticated: a changed ciphertext decrypts to a changed plaintext
with no error, and a key and nonce used for two messages give away their
XOR. It is for protocols that add their own authentication.

Randomness and the self-test
----------------------------

:func:`rand` gives bytes from the operating system's random generator,
or from the ``rng`` of :class:`Hooks` while one is set.
:func:`selftest` runs the library's known answers for every algorithm
family (SLH-DSA by its key generation only) and raises
:class:`SelfTestError` when one differs.
