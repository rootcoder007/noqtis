.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

noqtis for Python
=================

``noqtis`` is the Python package of NOQTIS, a C11 library of post-quantum
signatures (ML-DSA, SLH-DSA, and Ed25519 with hybrids of the two), key
encapsulation (ML-KEM, HQC) and sealed records: a folder signed as a
capsule, checked offline, with proofs of chosen files, timestamps and
data records. The package carries its own copy of the library; it needs no
other dependency.

.. code-block:: sh

   pip install noqtis

The topic pages follow the C manual pages and the R package's articles;
every public function and class has a page of its own under :doc:`api`,
generated from the installed module, and each module's page lists its
constants.

.. toctree::
   :maxdepth: 1
   :caption: Topics

   keys
   signing
   kem
   capsules
   hashes
   mail
   store
   tokens
   data
   env
   web

.. toctree::
   :maxdepth: 1
   :caption: Reference

   api
   cmap
   security
   changelog
   licence
