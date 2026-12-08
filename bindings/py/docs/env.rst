.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

Environment snapshots
=====================

.. currentmodule:: noqtis.env

:mod:`noqtis.env` records the machine results were made on, in the format
``noqtis-env-1`` (the manual page ``noqtis-env(5)``): on Linux the host and
its OS release, the installed packages (dpkg, pacman, rpm), the kernel
settings under ``/proc/sys``, the SHA-256 and size of ``/etc/os-release``
and of files a config names, environment variables a config names, and the
mounts. On macOS and Windows it records the system, its version and the
machine, and its ``notes`` say what was not read.

The host name, systemd units and listening sockets are left out unless
``include`` names them, no environment variable is recorded unless the
config names it, and files are only hashed. A config that names a path or
a variable that may hold a secret is refused.

.. code-block:: python

   import noqtis
   from noqtis import env

   s = env.snapshot({"env_keys": ["LANG"]}, include=["units"])
   noqtis.seal("results", sk, pk, env=True,
               env_config={"config_paths": ["/etc/R/Renviron.site"]})
   rec = open("results/noqtis.env.json").read()
   for row in env.diff(rec, env.like(rec)):
       print(row["section"], row["key"], row["was"], "->", row["now"])

:func:`snapshot` (or :func:`text`, the canonical JSON) takes a snapshot,
:func:`put` writes one into a capsule folder as ``noqtis.env.json`` so that
the seal made next covers it, :func:`like` takes one as a recorded one was
taken (the same parts, files and variables), :func:`diff` lists what
differs between two, and :func:`check_config` checks a config and returns
its warnings.
