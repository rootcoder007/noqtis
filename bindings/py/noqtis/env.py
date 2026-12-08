# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
"""Environment snapshots (noqtis-env-1): what machine results were made
on. ``snapshot`` takes one, ``put`` writes one into a capsule folder as
noqtis.env.json for a seal to cover (``noqtis.seal(..., env=True)`` does
both), ``like`` takes one the way a recorded one was taken, and ``diff``
lists what differs between two.

The host name, systemd units and listening sockets are left out unless
``include`` names them (``"hostname"``, ``"units"``, ``"listeners"``);
no environment variable is recorded unless the config's ``env_keys``
names it, and files are only hashed. The format is noqtis-env(5)."""
import json
import os
from collections.abc import Iterable, Mapping
from typing import Any, Optional, Union

from . import _noqtis as _c
from ._alg import path

PathLike = Union[str, bytes, "os.PathLike[str]", "os.PathLike[bytes]"]

__all__ = ["FILE", "check_config", "diff", "like", "put", "snapshot",
           "text"]

#: The snapshot's file name in a capsule folder.
FILE = "noqtis.env.json"

_WITH = {"hostname": 1, "units": 2, "listeners": 4}
_SKIP = {"packages": 0x100, "sysctls": 0x200, "configs": 0x400,
         "env": 0x800, "units": 0x1000, "listeners": 0x2000,
         "mounts": 0x4000}

Config = Union[None, str, bytes, Mapping[str, Any]]


def _flags(include: Iterable[str], skip: Iterable[str]) -> int:
    f = 0
    for k, t, what in ((include, _WITH, "include"), (skip, _SKIP, "skip")):
        if isinstance(k, str):
            k = (k,)
        for n in k:
            if n not in t:
                raise ValueError(
                    f"{what}: {n!r} is not one of {', '.join(t)}")
            f |= t[n]
    return f


def _cfg(config: Config) -> Optional[bytes]:
    if config is None:
        return None
    if isinstance(config, bytes):
        return config
    if isinstance(config, str):
        return config.encode("utf-8")
    return json.dumps(dict(config)).encode("utf-8")


def _root(root: Optional[PathLike]) -> Optional[bytes]:
    return None if root is None else path(root)


def _txt(s: Union[str, Mapping[str, Any]]) -> str:
    return s if isinstance(s, str) else json.dumps(dict(s))


def check_config(config: Config) -> list[str]:
    """Checks a config (a dict, or its JSON text) as ``snapshot`` reads
    it, and returns its warnings (an unknown key); raises DecodeError for
    one that is refused: a wrong type, a value twice, a path or a
    variable name that may hold a secret."""
    w = _c.envcfg(_cfg(config) or b"")
    return w.split("; ") if w else []


def text(config: Config = None, include: Iterable[str] = (),
         skip: Iterable[str] = (), root: Optional[PathLike] = None) -> str:
    """The snapshot of this machine as canonical JSON text. ``config`` is
    a dict (or its JSON text) with ``config_paths`` (absolute paths of
    files to hash), ``env_keys`` (variables to record) and ``skip``;
    ``include`` adds parts that are off by default, ``skip`` leaves parts
    out (packages, sysctls, configs, env, units, listeners, mounts);
    ``root`` reads every file under that folder instead of /."""
    return _c.env(_root(root), _cfg(config), _flags(include, skip))


def snapshot(config: Config = None, include: Iterable[str] = (),
             skip: Iterable[str] = (),
             root: Optional[PathLike] = None) -> dict:
    """``text`` as a dict."""
    return json.loads(text(config, include, skip, root))


def put(dir: PathLike, config: Config = None, include: Iterable[str] = (),
        skip: Iterable[str] = (), root: Optional[PathLike] = None) -> None:
    """Writes the snapshot into the folder ``dir`` as noqtis.env.json, so
    that a seal made next covers it."""
    _c.envput(path(dir), _root(root), _cfg(config), _flags(include, skip))


def like(recorded: Union[str, Mapping[str, Any]],
         root: Optional[PathLike] = None) -> dict:
    """A snapshot of this machine taken as ``recorded`` was: the same
    parts, files and variables."""
    return json.loads(_c.envlike(_txt(recorded), _root(root)))


def diff(a: Union[str, Mapping[str, Any]],
         b: Union[str, Mapping[str, Any]]) -> list[dict]:
    """What differs between snapshots ``a`` and ``b``: a list of
    ``{"section", "key", "was", "now"}``, ``was`` and ``now`` None where
    one side has nothing; [] when nothing differs."""
    return json.loads(_c.envdiff(_txt(a), _txt(b)))
