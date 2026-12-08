.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

The key store
=============

.. currentmodule:: noqtis.store

:mod:`noqtis.store` keeps other people's public keys in a folder, as
``noqtis keys`` does: under names and e-mail addresses or with their
identity cards (:func:`add`), with certifications that a key belongs to its
name (:func:`certify`, :func:`addcert`) and how far each key's owner is
trusted to certify others (:func:`trust`). :func:`keys` lists the keys with
their trust and validity, :func:`get` returns one by its fingerprint and
:func:`delete` removes it; :func:`export`, :func:`imports` and :func:`url`
move a key with its card between stores.

Validity follows from trust and certifications, followed up to five levels
from the owner's own keys (:data:`TRUST_ULTIMATE`). With :math:`f` the
number of fully valid keys of trust :data:`TRUST_FULL` or more and
:math:`m` that of trust :data:`TRUST_MARGINAL` that certified a key, it is

.. math::

   \text{fully valid} \iff f \ge 1 \ \lor\ m \ge 3, \qquad
   \text{marginally valid} \iff f = 0 \ \land\ 1 \le m \le 2,

and the owner's own keys are fully valid. Only signature keys certify, and
not themselves. The folder is the owner's own state and is not signed.

.. doctest::

   >>> from noqtis import store
   >>> store.url("ada@example.org")[:39]
   'https://example.org/.well-known/noqtis/'
