.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

Mail, CMS, OpenPGP and DSSE
===========================

Armor, certificates, CMS and S/MIME
-----------------------------------

.. currentmodule:: noqtis.mail

:mod:`noqtis.mail` writes text armor (RFC 7468) with :func:`armor` and
reads it with :func:`dearmor`; makes X.509 certificates (RFC 5280) for
noqtis keys: a self-signed one for a signature key (:func:`selfcert`) and
one for an ML-KEM key issued under it (:func:`kemcert`), read back with
:func:`readcert`; and signs, verifies, encrypts and decrypts with them in
the Cryptographic Message Syntax (RFC 5652: :func:`cmssign`,
:func:`cmsverify`, :func:`cmsencrypt`, :func:`cmsdecrypt`) and as S/MIME
mail (RFC 8551: :func:`smimesign`, :func:`smimeverify`,
:func:`smimeencrypt`, :func:`smimedecrypt`). A signer is checked against
the certificates given as anchors.

.. doctest::

   >>> from noqtis import mail
   >>> t = mail.armor("NOQTIS SIGNATURE", b"\x00\x01")
   >>> t.splitlines()[0]
   '-----BEGIN NOQTIS SIGNATURE-----'
   >>> mail.dearmor(t)
   ('NOQTIS SIGNATURE', b'\x00\x01')

OpenPGP
-------

.. currentmodule:: noqtis.pgp

:mod:`noqtis.pgp` makes version 6 OpenPGP keys (RFC 9580) with
:func:`generate`: ML-DSA-65 with Ed25519, SLH-DSA-SHAKE and Ed25519 for
signing, ML-KEM-768 with X25519 and X25519 for encryption (RFC 9980 for the
post-quantum ones). :func:`sign`, :func:`verify`, :func:`encrypt` and
:func:`decrypt` work with signed messages, detached and cleartext
signatures, and messages to keys and to passphrases; :func:`armor` and
:func:`dearmor` convert packets to ASCII armor and back. Whether a key has
expired is judged by the system clock.

DSSE envelopes
--------------

.. currentmodule:: noqtis.dsse

:mod:`noqtis.dsse` signs a payload in a Dead Simple Signing Envelope, the
wrapper of in-toto and SLSA, with any noqtis signature algorithm
(:func:`sign`), and :func:`verify` gives back its type and payload. It reads
payloads and signatures in either base64 alphabet, as the DSSE
specification asks of a verifier.
