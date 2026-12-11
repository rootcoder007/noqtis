# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
"""dnf plug-in: check a repository with noqtis, for systems whose rpm cannot
read post-quantum signatures (rpm 4.14 and 4.16: RHEL, Rocky and Alma Linux 8
and 9).

For each repository named in /etc/dnf/plugins/noqtis.conf:

1. repodata/repomd.xml, as dnf loaded it, must carry a good signature of every
   key in the keyring (repodata/repomd.xml.asc, checked by `noqtis gpgv`);
2. every package taken from it must have the hash that index lists for it.

Only then does this check stand in for rpm's own. The repository keeps
gpgcheck=1, so without the plug-in dnf refuses its packages, and any failure
here refuses them too.
"""

import configparser
import hashlib
import os
import subprocess
import tempfile
import urllib.request

import dnf
import dnf.exceptions
import hawkey

CONF = "noqtis.conf"
PROGRAM = "/usr/bin/noqtis"
LIMIT = 1 << 20  # a signature file is a few tens of kilobytes


class Noqtis(dnf.Plugin):
    name = "noqtis"

    def __init__(self, base, cli):
        super().__init__(base, cli)
        self.wanted = {}  # repository id -> (keyring, number of signatures)
        self.checked = set()

    def config(self):
        parser = configparser.ConfigParser(interpolation=None)
        for folder in self.base.conf.pluginconfpath:
            parser.read(os.path.join(folder, CONF))
        self.program = parser.get("main", "program", fallback=PROGRAM)
        self.wanted = {}
        for repo in parser.sections():
            if repo == "main":
                continue
            self.wanted[repo] = (
                parser.get(repo, "keyring", fallback=""),
                max(1, parser.getint(repo, "signatures", fallback=2)),
            )

    def sack(self):
        self.checked = set()
        for repo in self.base.repos.iter_enabled():
            if repo.id not in self.wanted:
                continue
            keyring, count = self.wanted[repo.id]
            try:
                self._verify(repo, keyring, count)
            except Exception as err:  # whatever goes wrong, the answer is no
                repo.gpgcheck = True
                print("noqtis: %s: not verified, its packages will be refused: %s" % (repo.id, err))
                continue
            repo.gpgcheck = False  # rpm cannot read the signature; this has checked it
            self.checked.add(repo.id)

    def pre_transaction(self):
        if self.base.transaction is None:
            return
        for pkg in self.base.transaction.install_set:
            if pkg.reponame not in self.wanted:
                continue
            if pkg.reponame not in self.checked:
                raise dnf.exceptions.Error(
                    "noqtis: %s: repository %s is not verified" % (pkg, pkg.reponame))
            try:
                good = _hash_matches(pkg)
            except Exception as err:
                raise dnf.exceptions.Error("noqtis: %s: cannot check the file: %s" % (pkg, err))
            if not good:
                raise dnf.exceptions.Error(
                    "noqtis: %s: the file is not the one the signed index lists" % pkg)

    def _verify(self, repo, keyring, count):
        if not os.path.isfile(keyring):
            raise ValueError("no keyring at %r (set keyring= in %s)" % (keyring, CONF))
        with open(os.path.join(repo._repo.getCachedir(), "repodata", "repomd.xml"), "rb") as f:
            index = f.read()
        signature = _fetch(repo.baseurl, "repodata/repomd.xml.asc")
        with tempfile.TemporaryDirectory() as folder:
            data = os.path.join(folder, "repomd.xml")
            sig = data + ".asc"
            with open(data, "wb") as f:
                f.write(index)
            with open(sig, "wb") as f:
                f.write(signature)
            run = subprocess.run(
                [self.program, "gpgv", "--signatures", str(count), "--keyring", keyring, sig, data],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if run.returncode != 0:
            said = run.stderr.decode("utf-8", "replace").strip().splitlines()
            raise ValueError("noqtis gpgv refused the signature (%s); `dnf clean metadata` if the "
                             "repository has just changed" % (said[-1] if said else run.returncode))


def _fetch(baseurls, path):
    if not baseurls:
        raise ValueError("the repository needs a baseurl")
    last = None
    for base in baseurls:
        if not base.startswith(("https://", "http://", "file://")):
            last = "unsupported address %s" % base
            continue
        try:
            # a name of our own: some content networks refuse Python's
            ask = urllib.request.Request(base.rstrip("/") + "/" + path,
                                         headers={"User-Agent": "noqtis-dnf"})
            with urllib.request.urlopen(ask, timeout=30) as answer:
                got = answer.read(LIMIT + 1)
            if len(got) > LIMIT:
                raise ValueError("the signature file is too large")
            return got
        except Exception as err:
            last = err
    raise ValueError("cannot fetch %s: %s" % (path, last))


def _hash_matches(pkg):
    kind, want = pkg.chksum
    name = hawkey.chksum_name(kind)
    if name not in ("sha256", "sha384", "sha512"):
        raise ValueError("the index uses %s, which is too weak" % name)
    digest = hashlib.new(name)
    with open(pkg.localPkg(), "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.digest() == want
