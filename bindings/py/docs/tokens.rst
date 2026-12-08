.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

Keys on a token
===============

.. currentmodule:: noqtis.token

:mod:`noqtis.token` works with private keys that stay on a PKCS #11 token:
a smart card, a hardware security module or a software token such as
SoftHSM. :class:`Token` loads the module from a path with a folder in it
(a bare name, which the system would search for, is refused) and lists the
tokens present (:class:`Info`); after ``login`` it lists the keys noqtis
can use (:class:`Key`), makes ML-DSA, SLH-DSA, Ed25519 and ML-KEM keys on
the token (``generate``), signs and decapsulates with them (``sign``,
``decap``), and seals a folder with a signature key (``seal``, the public
key in the seal the token's); ``publickey`` reads a key's public half.
The post-quantum key types are those of PKCS #11 version 3.2. A
signature made there is one :func:`noqtis.sign.verify` checks.

A :class:`Token` is for one thread at a time; close it, or use it in a
``with`` block.

.. code-block:: python

   from noqtis.token import Token

   with Token("/usr/lib/softhsm/libsofthsm2.so") as t:
       t.login(t.tokens()[0].slot, "1234")
       k = t.generate("ML-DSA-65", "release")
       sig = t.sign(k, b"a release")
