.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

API reference
=============

Every module of the package, each with one page for each public
function, class, exception and constant, generated from their docstrings. ``noqtis.data``,
the data layer, is imported on its own (``from noqtis import data``), as
``nqd.h`` is a library of its own in C.

.. autosummary::
   :toctree: _api
   :recursive:

   noqtis
   noqtis.sign
   noqtis.kem
   noqtis.keyfile
   noqtis.store
   noqtis.token
   noqtis.mail
   noqtis.pgp
   noqtis.dsse
   noqtis.web
   noqtis.data
   noqtis.env

The package's version:

.. autodata:: noqtis.__version__
   :no-value:
