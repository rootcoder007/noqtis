.. SPDX-License-Identifier: MIT OR Apache-2.0

API reference
=============

One page for each public function, class, exception and constant of the
package and its modules, generated from their docstrings. ``noqtis.data``,
the data layer, is imported on its own (``from noqtis import data``), as
``nqd.h`` is a library of its own in C.

.. autosummary::
   :toctree: _api
   :recursive:

   noqtis
   noqtis.data
   noqtis.env

The package's version:

.. autodata:: noqtis.__version__
   :no-value:
