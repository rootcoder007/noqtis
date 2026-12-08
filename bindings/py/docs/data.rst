.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

Data records
============

.. currentmodule:: noqtis.data

:mod:`noqtis.data` reads and writes a capsule's data record
(``noqtis.data.json``, format ``noqtis-data-1``, specified in
``docs/spec/data.md``): where each data file came from, the schema of its
CSV files, summaries that show drift later, and the steps and checks made
with it. The record is a file of the capsule like any other: seal the folder
after changing it, and the seal covers it. The library writes it in
canonical form, the same bytes the ``noqtis`` command and every binding
write.

Sources and checks
------------------

:func:`add` records files as sources with their SHA-256 and size, and
:func:`check` checks the record and every file it lists. :func:`addrs` gives
the addresses a source can be fetched from, :func:`verify` checks fetched
bytes against the record, and :func:`request`, :func:`reply` and
:func:`wayback` resolve portals and archived copies; the library itself
makes no network request.

Schemas and drift
-----------------

:func:`schema` pins the columns and narrowest types of CSV files and
:func:`checkschema` checks a file against them. :func:`pin` records
summaries of each column and :func:`drift` compares a later file with them
by the population stability index

.. math::

   \mathrm{PSI} = \sum_{i} (p_i - q_i) \ln \frac{p_i}{q_i},

with :math:`p_i` and :math:`q_i` the shares of bin :math:`i` in the pinned
and the current file (an empty bin counted as :math:`10^{-6}`), among the
other tests ``noqtis-drift(1)`` lists. By default a column warns above 0.1
and fails above 0.25 when both samples are large enough.
:func:`calibrate` widens the warnings to what files known not to have
drifted showed.

Large files, commitments and the rest
-------------------------------------

:func:`chunks` records the SHA-256 of each chunk of a large file (chunks of
:math:`2^{10}` to :math:`2^{30}` bytes), so that :func:`piece` checks one
piece alone, or with no piece the whole file in the capsule.
:func:`commit` commits to a file now (a randomisation list, an analysis
plan) with a 32-byte secret salt, and :func:`reveal` checks it
later. :func:`env` records the environment, :func:`cite` prints how to cite
the data, :func:`synth` writes a synthetic stand-in from a schema,
:func:`diff` says what changed between two capsules and :func:`report`
writes a report of the capsule.
