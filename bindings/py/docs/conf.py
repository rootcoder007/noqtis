# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The Sphinx manual of the noqtis Python package. Build it with the package
# installed (pip install ./bindings/py[docs]):
#   sphinx-build -W -b html bindings/py/docs bindings/py/docs/_build/html
# The API pages, the table of sizes and the table of C functions are
# generated from the installed module and the sources at each build.
import os
import subprocess
import sys

import noqtis

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.abspath(os.path.join(here, "..", "..", ".."))

project = "noqtis for Python"
author = "Vansh Singh Ruhela"
copyright = "2026, Vansh Singh Ruhela"
version = release = noqtis.__version__

extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.autosummary",
    "sphinx.ext.doctest",
    "sphinx.ext.mathjax",
    "sphinx-mathjax-offline",  # MathJax copied into the output, no CDN
    "myst_parser",  # NEWS.md, included as the changelog
]
templates_path = ["_templates"]
exclude_patterns = ["_build", "_gen"]
source_suffix = {".rst": "restructuredtext"}

autosummary_generate = True
autosummary_ignore_module_all = False
autodoc_member_order = "bysource"
autodoc_typehints = "signature"
autodoc_default_options = {"show-inheritance": True}

html_theme = "alabaster"
html_title = f"noqtis {release} for Python"
html_static_path = []
html_show_sourcelink = False

doctest_global_setup = """
import os, tempfile
import noqtis
from noqtis import sign, kem, keyfile
"""

linkcheck_anchors = False
linkcheck_timeout = 20
# a release that is not published yet has no page of its own, and the
# advisory form answers only a signed-in user
linkcheck_ignore = [
    r"https://github\.com/rootcoder007/noqtis/releases/.*",
    r"https://github\.com/rootcoder007/noqtis/security/advisories/new",
]


def _sizes():
    """The table of algorithms and sizes, from the installed module."""
    rows = [
        ".. list-table::",
        "   :header-rows: 1",
        "",
        "   * - Algorithm",
        "     - Kind",
        "     - Public key",
        "     - Secret key",
        "     - Signature or ciphertext",
        "     - Shared secret",
    ]
    for a in noqtis.algs():
        rows += [
            f"   * - {a.name}",
            f"     - {a.kind}",
            f"     - {a.pk}",
            f"     - {a.sk}",
            f"     - {a.sig if a.kind == 'sign' else a.ct}",
            f"     - {a.ss if a.ss is not None else '--'}",
        ]
    return "\n".join(rows) + "\n"


def _generate(app):
    gen = os.path.join(here, "_gen")
    os.makedirs(gen, exist_ok=True)
    with open(os.path.join(gen, "sizes.rst"), "w", encoding="utf-8") as f:
        f.write(_sizes())
    subprocess.run(
        [
            sys.executable,
            os.path.join(here, "cmap.py"),
            root,
            os.path.join(gen, "cmap.rst"),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def setup(app):
    app.connect("builder-inited", _generate)
