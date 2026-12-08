.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

C functions in every binding
============================

Each function of ``noqtis.h`` and ``nqd.h`` and the public calls of each
binding that reach it, read from the sources when this manual is built
(``bindings/py/docs/cmap.py``). A call counts when its own body, or a
private helper it uses, calls the C function; a call that only goes
through another public call is not listed again. ``--`` means the
binding does not reach the function: the allocation hooks (``nqsetal``,
``nqdsetal``), the TLS client ``nqtl*`` (the bindings reach TLS through
the HTTPS client ``nqhreq``) and the name lookups ``nqsfind`` and
``nqkfind`` are left to C on purpose; any other gap is a function the
binding does not offer (the JavaScript build has no tokens, HTTPS or
progress, stop and temporary-file hooks), or one it reaches only through
a call the table cannot follow (such as a destructor). The C functions are
described in their manual pages, ``man 3 noqtis``.

.. include:: _gen/cmap.rst
