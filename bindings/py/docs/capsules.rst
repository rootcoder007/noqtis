.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

Capsules
========

.. currentmodule:: noqtis

A capsule is a folder sealed under one signature: :func:`seal` writes
``noqtis.json`` (the manifest: every regular file with its size and
SHA-256) and ``noqtis.sig`` (the seal) into it, and :func:`check` verifies
the folder against them offline, as ``noqtis seal`` and ``noqtis check`` do.
The format is specified in ``docs/spec/capsule.md``.

.. doctest::

   >>> d = tempfile.mkdtemp()
   >>> with open(os.path.join(d, "report.txt"), "w") as f:
   ...     _ = f.write("r\n")
   >>> pk, sk = sign.keygen("ML-DSA-65")
   >>> noqtis.seal(d, sk, pk)
   >>> r = noqtis.check(d, pk)
   >>> r.ok, r.partial
   (True, False)
   >>> with open(os.path.join(d, "report.txt"), "w") as f:
   ...     _ = f.write("changed\n")
   >>> noqtis.check(d, pk).ok
   False

:func:`check` returns a :class:`Report`: one :class:`Row` per check, with
its name, whether it passed and why. Without ``pk`` the key inside the seal
is trusted, and a row says so; pass the key the seal must carry.
:func:`inspect` shows what a capsule says without checking it, and
:func:`sealwhy` says why :func:`seal` refused a folder.

Formats and proofs
------------------

Format 3, the default, puts a Merkle tree over the file entries with a
secret 256-bit salt in every leaf. :func:`prove` then writes a proof that
some files belong to the capsule, and ``check(proof=...)`` verifies it,
without the other files' names, sizes or digests and without letting a
guess of them be confirmed. For :math:`n` files the audit path of one file
(RFC 9162, section 2.1.3.1) holds at most :math:`\lceil \log_2 n \rceil`
hashes. The salts are fresh at each seal; ``salt_key=`` (32 secret bytes)
derives them instead, so that the same files and ``SOURCE_DATE_EPOCH``
give the same capsule. ``format=2``
writes the tree without salts and ``format=1`` a flat manifest, both for
readers older than 0.3.0.

Inputs, chains and bundles
--------------------------

``seal(inputs=...)`` records the capsules a capsule was made from, by
their ids (:func:`capid`), and ``check(lineage=...)`` follows them back.
:func:`chain` checks an append-only chain of capsules, each sealed with the
one before as its only input. :func:`pack` writes a capsule as one file,
:func:`unpack` reads it back and :func:`checkpack` checks it in place.

Keys over time and identity
---------------------------

Key statements, signed JSON given to ``check(keys=...)``, say that a key was
replaced (:func:`rotate`), must no longer be trusted (:func:`revoke`) or
seals only until a time (:func:`expire`). An identity card
(:func:`idcard`, :func:`idcheck`) binds a signing key to a name, an ORCID
iD, an address or a web page.

Timestamps and evidence records
-------------------------------

:func:`tsreq` writes the RFC 3161 request for a seal and :func:`tsput`
stores the authority's reply once it verifies; the library makes no network
request. ``check(anchors=...)`` then requires a timestamp from an authority
under one of the given certificates. :func:`ersreq` and :func:`ersput` start
and renew an evidence record (RFC 4998), which keeps a capsule verifiable
after its algorithms age.

Progress, stopping, temporary files and the random source
---------------------------------------------------------

``with Hooks(progress=..., stop=..., tmp=..., rng=...):`` sets functions
the library calls during a call, and sets the ones before back when the
block ends (:class:`Hooks`). ``progress(stage, done, total)`` is told how
far a seal or a check has hashed the files (stage ``"hash"``) and how far
an SLH-DSA signature has gone (``"sign"``). ``stop()`` is asked as the
files are hashed: a true value ends the call with :class:`StopError`, and
a seal then writes nothing. ``tmp(event, path)`` is told of each
temporary file a file is written through, so that one left behind can be
removed. ``rng(n)`` returns ``n`` bytes and replaces the random source;
it is for tests and test vectors only. An exception in a hook never
crosses the library: the call is asked to stop, and the block raises it.
