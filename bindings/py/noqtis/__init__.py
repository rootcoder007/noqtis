# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
"""noqtis: post-quantum signatures, KEMs, hashes and sealed capsules.

Python binding of the noqtis C library (FIPS 203, 204, 205, 202, 180-4
and HQC), compiled into the package; no runtime dependencies.

>>> import noqtis
>>> pk, sk = noqtis.sign.keygen("ML-DSA-44")
>>> noqtis.seal("results", sk, pk, meta={"project": "x"})  # doctest: +SKIP
>>> noqtis.check("results", pk).ok  # doctest: +SKIP
True
"""
import datetime
import json
import os
import threading
import time
from collections.abc import Iterable, Iterator, Mapping
from types import TracebackType
from typing import (
    TYPE_CHECKING,
    Any,
    NamedTuple,
    Optional,
    Union,
)

from . import _noqtis as _c
from . import _upd, dsse, kem, keyfile, mail, pgp, sign, store, token, web
from ._alg import HASHES, KEMS, SIGS, Alg, AlgLike, Bytes, buf, find, hid, isshake, path
from ._err import (
    ArgError,
    BufError,
    DecodeError,
    FaultError,
    FileError,
    LimitError,
    MemError,
    NoqtisError,
    RandError,
    SelfTestError,
    StateError,
    StopError,
    UnsupportedError,
    VerifyError,
)

# typing.Self is new in Python 3.11; older ones need typing_extensions,
# and only to type-check: noqtis needs nothing beyond the standard library
if TYPE_CHECKING:
    from typing_extensions import Self

#: the version of the bundled library, which is the package's version
__version__: str = _c.version()

# a newer release, said in an interactive session (see _upd)
_upd.notify(__version__)

__all__ = [
    "KT",
    "Alg",
    "ArgError",
    "BufError",
    "Card",
    "DecodeError",
    "FaultError",
    "File",
    "FileError",
    "Hasher",
    "Hooks",
    "LimitError",
    "MemError",
    "NoqtisError",
    "RandError",
    "Report",
    "Row",
    "SelfTestError",
    "StateError",
    "StopError",
    "UnsupportedError",
    "VerifyError",
    "__version__",
    "algs",
    "argon2id",
    "blake2b",
    "capid",
    "chacha20",
    "chain",
    "check",
    "checkpack",
    "cteq",
    "dsse",
    "ersput",
    "ersreq",
    "expire",
    "files",
    "gsivdec",
    "gsivenc",
    "hash",
    "hashes",
    "hmac",
    "idcard",
    "idcheck",
    "inspect",
    "kem",
    "keyfile",
    "kt128",
    "kt256",
    "mail",
    "pack",
    "pbkdf2",
    "pgp",
    "prove",
    "rand",
    "revoke",
    "rotate",
    "seal",
    "sealwhy",
    "selftest",
    "sign",
    "sivdec",
    "sivenc",
    "store",
    "token",
    "tsput",
    "tsreq",
    "unpack",
    "web",
]


def selftest() -> None:
    """Runs the library's known-answer self-test (every algorithm family,
    SLH-DSA by its key generation only; about a tenth of a second);
    raises SelfTestError when an answer differs."""
    _c.selftest()


def algs(kind: Optional[str] = None) -> list[Alg]:
    """Every algorithm with its sizes; ``kind`` 'sign' or 'kem' filters."""
    if kind not in (None, "sign", "kem"):
        raise ArgError(-1, "kind: None, 'sign' or 'kem'")
    out = SIGS + KEMS
    return [a for a in out if kind is None or a.kind == kind]


def hashes() -> list[str]:
    """The hash names ``hash``, ``hmac`` and ``prehash=`` take."""
    return list(HASHES)


def hash(alg: str, data: Bytes, n: Optional[int] = None) -> bytes:
    """The digest of ``data``. ``alg`` is 'SHA-256', 'SHA3-512',
    'SHAKE128', ... (hashlib spellings such as 'sha3_256' work too). ``n``
    is the output length for SHAKE (default 32 for SHAKE128, 64 for
    SHAKE256); other hashes have a fixed length and take no ``n``."""
    i = hid(alg)
    d = _c.hlen(i)
    if n is not None:
        if not isshake(i):
            raise ArgError(-1, f"{alg} has a fixed length; n is for SHAKE")
        if not isinstance(n, int) or n < 0:
            raise ArgError(-1, "n: a length in bytes")
        d = n
    return _c.hash(i, buf(data, "data"), d)


def hmac(alg: str, key: Bytes, data: Bytes) -> bytes:
    """HMAC of ``data`` under ``key`` with a SHA-2 or SHA-3 hash."""
    i = hid(alg)
    return _c.hmac(i, buf(key, "key"), buf(data, "data"), _c.hlen(i))


class Row(NamedTuple):
    """One check of a capsule: its name, whether it passed, and why."""

    check: str
    ok: bool
    detail: str


class Report:
    """What ``check`` found: ``rows`` lists every check; ``ok`` is True
    when every check made passed, and ``partial`` is True when those
    checks left files out (``only=``, a proof), so that ``ok`` then says
    nothing of the other files: the capsule passed as a whole only when
    ``ok and not partial``."""

    __slots__ = ("code", "rows")

    def __init__(self, code: int, rows: Iterable[Row]) -> None:
        self.code = code
        self.rows: list[Row] = list(rows)

    @property
    def ok(self) -> bool:
        """True when the call succeeded and every check passed."""
        return self.code == 0 and all(r.ok for r in self.rows)

    @property
    def partial(self) -> bool:
        """True when only some files were checked (a "partial" row)."""
        return any(r.check == "partial" for r in self.rows)

    @property
    def failed(self) -> list[Row]:
        """The rows that did not pass."""
        return [r for r in self.rows if not r.ok]

    def __bool__(self) -> bool:
        return self.ok

    def __iter__(self) -> Iterator[Row]:
        return iter(self.rows)

    def __len__(self) -> int:
        return len(self.rows)

    def __repr__(self) -> str:
        return (f"<noqtis.Report ok={self.ok} partial={self.partial} "
                f"rows={len(self.rows)} failed={len(self.failed)}>")

    def __str__(self) -> str:
        return "\n".join(f"{'ok' if r.ok else 'FAIL':<4} {r.check}: {r.detail}"
                         for r in self.rows)


PathLike = Any  # str, bytes or os.PathLike


def _salg(sk: bytes, pk: bytes) -> Alg:
    """The signature algorithm a key pair belongs to. SLH-DSA with SHA-2
    and with SHAKE have the same sizes: the pair decides, as the one whose
    key generation from sk's seeds gives pk."""
    # sk is the key S or its version 2 container
    c = [a for a in SIGS
         if a.pk == len(pk) and len(sk) in (a.sk, _c.sxsz(a.id))]
    if len(c) == 1:
        return c[0]
    # (an SLH-DSA-128 container and an Ed25519 one are both 96 bytes,
    # with 32-byte public keys)
    for a in c:
        seed = sk[:32] if a.name == "Ed25519" else sk[:3 * (a.pk // 2)]
        try:
            if _c.skg(a.id, seed)[0] == pk:
                return a
        except NoqtisError:
            pass
    raise ArgError(-1, "sk and pk are not a key pair noqtis knows; "
                   "pass alg=")


def _cstr(s: Union[str, bytes], what: str) -> bytes:
    """A path or name as the NUL-terminated UTF-8 the library takes."""
    b = s.encode("utf-8") if isinstance(s, str) else buf(s, what)
    if b"\0" in b:
        raise ArgError(-1, f"{what}: no NUL character")
    return b


def _strs(x: Union[str, bytes, Iterable[Union[str, bytes]], None],
          what: str) -> tuple[bytes, ...]:
    if x is None:
        return ()
    if isinstance(x, (str, bytes)):
        x = [x]
    return tuple(_cstr(s, what) for s in x)


def _dirs(x: Union[PathLike, Iterable[PathLike], None],
          what: str) -> tuple[bytes, ...]:
    if x is None:
        return ()
    if isinstance(x, (str, bytes, os.PathLike)):
        x = [x]
    out = tuple(path(d) for d in x)
    if any(b"\0" in d for d in out):
        raise ArgError(-1, f"{what}: no NUL character")
    return out


_FMAX = 1 << 30  # the CLI's limit on a file read whole (NCRDMAX): 1 GiB


def _blob(x: Union[Bytes, PathLike], what: str) -> bytes:
    """Bytes as given, or the contents of the file a path names: at most
    1 GiB, as the CLI reads; a larger regular file is refused before a
    byte is read, a device or pipe once it gives more (LimitError)."""
    if isinstance(x, (bytes, bytearray, memoryview)):
        return buf(x, what)
    with open(x, "rb") as f:
        st = os.fstat(f.fileno())
        if st.st_size > _FMAX:
            raise LimitError(-9, f"{what}: {x!r} is over 1 GiB")
        b = f.read(_FMAX + 1)
    if len(b) > _FMAX:
        raise LimitError(-9, f"{what}: {x!r} gives over 1 GiB")
    return b


def _inputs(inputs: Iterable[Any]) -> tuple[tuple[bytes, bytes], ...]:
    out = []
    for x in inputs:
        if isinstance(x, tuple):
            if len(x) != 2:
                raise ArgError(-1, "inputs: a folder or a (name, folder) pair")
            name, src = x
        else:
            name, src = None, x
        if isinstance(src, (bytes, bytearray, memoryview)):
            # an id: a folder is a str or a path object
            i = bytes(src)
            if len(i) != 32 or name is None:
                raise ArgError(-1, "inputs: an id is 32 bytes, with a name")
        else:
            i = capid(src)
        if name is None:
            name = os.path.basename(os.path.normpath(os.fspath(src)))
            if isinstance(name, bytes):
                name = os.fsdecode(name)
        out.append((i, _cstr(name, "input name")))
    return tuple(out)


def _meta(meta: Union[str, Mapping[str, Any], None]) -> Optional[str]:
    # the meta of a seal as JSON text, or None
    if meta is None or isinstance(meta, str):
        return meta
    if isinstance(meta, Mapping):
        return json.dumps(dict(meta), allow_nan=False, separators=(",", ":"))
    raise TypeError("meta: a dict, a JSON string or None")


def _fmt(format: Optional[int], inputs: Optional[Iterable[Any]]) -> int:
    # the capsule format of a seal, 3 by default
    f = 3 if format is None else format
    if f not in (1, 2, 3):
        raise ArgError(-1, "format: 1, 2 or 3")
    if f == 1 and inputs is not None:
        raise ArgError(-1, "inputs need format 3 or 2")
    return f


def seal(dir: PathLike, sk: Bytes, pk: Bytes,
         meta: Union[str, Mapping[str, Any], None] = None,
         alg: Optional[AlgLike] = None, format: Optional[int] = None,
         inputs: Optional[Iterable[Any]] = None,
         salt_key: Optional[Bytes] = None, env: bool = False,
         env_config: Any = None, env_include: Iterable[str] = ()) -> None:
    """Writes noqtis.json and noqtis.sig into ``dir``, covering every
    regular file in it. ``meta`` is a JSON object (a dict, or its text).
    ``alg`` defaults to the algorithm of the key pair. The creation time
    is SOURCE_DATE_EPOCH when set, else the clock.

    ``format`` is 3 by default: the manifest carries a Merkle tree over
    its files with a secret salt in each leaf, so that ``prove`` can show
    some files and a proof confirms no guess of the others. The salts are
    fresh, so two seals of the same files differ; ``salt_key`` (32 secret
    bytes) derives them instead, for a reproducible capsule.
    ``format=2`` writes the same tree without salts (a proof lets a guess
    of another file be confirmed), and ``format=1`` a flat manifest with
    no tree, both for readers older than 0.3.0.
    ``inputs`` (formats 3 and 2) records the capsules this one was made
    from: each a capsule folder (named by its last component) or a
    ``(name, folder)`` pair, or ``(name, id)`` with the 32-byte id from
    ``capid``. Check the inputs before you name them;
    ``check(lineage=...)`` follows them back.

    ``env=True`` first writes a snapshot of this machine into ``dir`` as
    noqtis.env.json (``noqtis.env.put``), so the seal covers it;
    ``env_config`` and ``env_include`` are ``env.put``'s ``config`` and
    ``include``."""
    s, p = buf(sk, "sk"), buf(pk, "pk")
    a = _salg(s, p) if alg is None else find(alg, "sign")
    m = _meta(meta)
    f = _fmt(format, inputs)
    if salt_key is not None and f != 3:
        raise ArgError(-1, "salt_key: format 3 only")
    k = None if salt_key is None else buf(salt_key, "salt_key")
    if k is not None and len(k) != 32:
        raise ArgError(-1, "salt_key: 32 bytes")
    ins = None if inputs is None else _inputs(inputs)
    if env:
        from . import env as _env
        _env.put(dir, config=env_config, include=env_include)
    if f == 1:
        _c.seal(path(dir), a.id, s, p, m)
    elif f == 2:
        _c.seal2(path(dir), a.id, s, p, m, ins or ())
    else:
        _c.seal3(path(dir), a.id, s, p, m, ins or (), k)


def capid(dir: PathLike) -> bytes:
    """The capsule's id (32 bytes): the SHA-256 of what its seal signs,
    as ``seal(inputs=...)`` records it. Nothing is checked: ``check``
    the capsule first."""
    return _c.capid(path(dir))


def check(dir: Optional[PathLike] = None, pk: Optional[Bytes] = None,
          anchors: Optional[Iterable[Bytes]] = None,
          only: Union[str, Iterable[str], None] = None,
          lineage: Union[PathLike, Iterable[PathLike], None] = None,
          keys: Optional[Iterable[Union[Bytes, PathLike]]] = None,
          proof: Union[Bytes, PathLike, None] = None) -> Report:
    """Checks ``dir`` against its seal. With ``pk`` the seal must be by
    that key; without, the key in the seal is trusted (a row says so).
    ``anchors`` are DER TSA certificates (at most 32): the seal must then
    carry an RFC 3161 timestamp that verifies under one of them.

    ``only`` checks just these files (paths as the manifest lists them,
    '/' between folders); "partial" rows say what was left out.
    ``lineage`` are capsule folders in which the inputs of a format 3 or 2
    capsule are found by id and checked, to 64 levels ("lineage" rows).
    ``keys`` are key statements (from ``rotate`` or ``revoke``, as bytes
    or a file path; at most 32) and need ``pk``: the seal may then be by
    a key ``pk`` was rotated to, and must carry a timestamp from before
    its key was rotated away or revoked.

    ``proof`` (bytes, or a file path) checks a proof from ``prove``
    instead of a folder: its seal, its signature and each proven entry;
    with ``dir`` too, the proven files there. ``only``, ``lineage`` and
    ``keys`` do not apply to a proof."""
    anc = tuple(buf(x, "anchor") for x in (anchors or ()))
    k = None if pk is None else buf(pk, "pk")
    pf = None if proof is None else _blob(proof, "proof")
    if pf is not None and (only is not None or lineage is not None or
                           keys is not None):
        raise ArgError(-1, "only, lineage and keys do not apply to a proof")
    if pf is None and dir is None:
        raise ArgError(-1, "dir: the capsule folder (or give proof=)")
    st = tuple(_blob(x, "key statement") for x in (keys or ()))
    if st and k is None:
        raise ArgError(-1, "keys need pk, the trusted key")
    code, rows = _c.chk(None if dir is None else path(dir), k, anc,
                        _strs(only, "only"), _dirs(lineage, "lineage"), st,
                        pf)
    return Report(code, (Row(*r) for r in rows))


def prove(dir: PathLike, paths: Union[str, Iterable[str]]) -> bytes:
    """A proof (JSON) that ``paths`` are files of the format 3
    (noqtis-proof-2) or format 2 (noqtis-proof-1) capsule in ``dir``: the
    seal, the manifest's head and each file's entry and Merkle audit path,
    and none of the other files' names, sizes or digests. Of a format 2
    capsule its hashes let a guess of another file be confirmed; of a
    format 3 one they do not.
    ``check(proof=...)`` checks it. Check the capsule first."""
    p = _strs(paths, "paths")
    if not p:
        raise ArgError(-1, "paths: at least one file")
    return _c.prove(path(dir), p)


class File(NamedTuple):
    """One file a manifest lists: its path, size in bytes and SHA-256
    (64 hex digits)."""

    path: str
    size: int
    sha256: str


def files(dir: PathLike) -> list[File]:
    """The files the capsule's manifest lists, in manifest order, read
    without checking anything (``check`` does that)."""
    code, rows = _c.files(path(dir))
    bad = [r for r in rows if not r[1]]
    if code != 0 or bad:
        why = bad[0][2] if bad else "the manifest does not parse"
        raise DecodeError(code if code < 0 else -4, why)
    out = []
    for c, _, d in rows:
        if c == "info.file":
            n, h, p = d.split(" ", 2)
            out.append(File(p, int(n), h))
    return out


def _at(at: Union[float, datetime.datetime, None]) -> int:
    if at is None:
        return int(time.time())
    if isinstance(at, datetime.datetime):
        if at.tzinfo is None:
            raise ArgError(-1, "at: a datetime with a time zone")
        return int(at.timestamp())
    if isinstance(at, bool) or not isinstance(at, (int, float)):
        raise TypeError("at: seconds since 1970, a datetime or None")
    return int(at)


def _reason(reason: Optional[str]) -> Optional[str]:
    if reason is not None and not isinstance(reason, str):
        raise TypeError("reason: a str or None")
    return reason


def rotate(sk: Bytes, pk: Bytes, nsk: Bytes, npk: Bytes,
           at: Union[float, datetime.datetime, None] = None,
           reason: Optional[str] = None, alg: Optional[AlgLike] = None,
           nalg: Optional[AlgLike] = None) -> bytes:
    """A key statement (noqtis-keys-1, JSON) that the key pair (sk, pk)
    is replaced by (nsk, npk) from ``at`` (seconds since 1970 or an aware
    datetime; default now), signed by both keys. ``reason`` is up to 255
    bytes of text. ``alg`` and ``nalg`` default to the pairs' algorithms;
    both must be post-quantum (Ed25519 alone is refused). Give it to
    ``check(keys=...)``."""
    s, p = buf(sk, "sk"), buf(pk, "pk")
    ns, np = buf(nsk, "nsk"), buf(npk, "npk")
    a = _salg(s, p) if alg is None else find(alg, "sign")
    na = _salg(ns, np) if nalg is None else find(nalg, "sign")
    return _c.kstmt(a.id, s, p, na.id, ns, np, _at(at), _reason(reason))


def revoke(sk: Bytes, pk: Bytes,
           at: Union[float, datetime.datetime, None] = None,
           reason: Optional[str] = None,
           alg: Optional[AlgLike] = None) -> bytes:
    """A key statement (noqtis-keys-1, JSON) that the key pair (sk, pk)
    is revoked from ``at`` (default now), signed by it; as ``rotate``."""
    s, p = buf(sk, "sk"), buf(pk, "pk")
    a = _salg(s, p) if alg is None else find(alg, "sign")
    return _c.kstmt(a.id, s, p, a.id, None, None, _at(at), _reason(reason))


def expire(sk: Bytes, pk: Bytes,
           at: Union[float, datetime.datetime],
           reason: Optional[str] = None,
           alg: Optional[AlgLike] = None) -> bytes:
    """A key statement (noqtis-keys-1, JSON) that the key pair (sk, pk)
    seals until ``at`` and not after, signed by it; as ``rotate``.
    ``check(keys=...)`` accepts its seals as before until that time has
    come, and from then on only with a verified timestamp from before
    it."""
    if at is None:
        raise TypeError("at: when the key expires")
    s, p = buf(sk, "sk"), buf(pk, "pk")
    a = _salg(s, p) if alg is None else find(alg, "sign")
    return _c.kstmt(a.id, s, p, -1, None, None, _at(at), _reason(reason))


class Card(NamedTuple):
    """An identity card that verified: who it names (None for a field it
    has not), when it was made, and its key: the algorithm, the public key
    and its SHA-256 in hex, as ``noqtis inspect`` shows a seal's."""

    name: str
    orcid: Optional[str]
    email: Optional[str]
    url: Optional[str]
    affil: Optional[str]
    created: str
    alg: str
    pk: bytes
    key_sha256: str


def _field(v: Optional[str], what: str) -> Optional[str]:
    if v is not None and not isinstance(v, str):
        raise TypeError(what + ": a str or None")
    if v is not None and "\0" in v:
        raise ArgError(-1, what + ": no NUL character")
    return v


def idcard(sk: Bytes, pk: Bytes, name: str, orcid: Optional[str] = None,
           email: Optional[str] = None, url: Optional[str] = None,
           affil: Optional[str] = None,
           at: Union[float, datetime.datetime, None] = None,
           alg: Optional[AlgLike] = None) -> bytes:
    """An identity card (noqtis-idcard-1, JSON): the public key ``pk``
    with ``name`` and, when given, an ORCID iD (its check digit verified;
    its https://orcid.org/ address is stored bare), an e-mail address, an
    ``https://`` web page and an affiliation, made at ``at`` (default now) and
    signed by ``sk`` under the card's own context. A field out of its
    limits (see noqtis-idcard(1)) raises ArgError; Ed25519 alone raises
    UnsupportedError."""
    if not isinstance(name, str):
        raise TypeError("name: a str")
    s, p = buf(sk, "sk"), buf(pk, "pk")
    a = _salg(s, p) if alg is None else find(alg, "sign")
    return _c.card(a.id, s, p, _field(name, "name"), _field(orcid, "orcid"),
                   _field(email, "email"), _field(url, "url"),
                   _field(affil, "affil"), _at(at))


def idcheck(card: Union[Bytes, str, "os.PathLike[str]"],
            pk: Optional[Bytes] = None) -> Optional[Card]:
    """The card's fields when it verifies (and, with ``pk``, is for that
    key); None when its signature does not verify or it is for another
    key. ``card`` is the card's bytes or the path of a card file. Input
    that is not a card raises DecodeError. A card is self-signed: compare
    ``key_sha256`` with the one its holder published, or pass ``pk``."""
    if isinstance(card, (str, os.PathLike)):
        with open(card, "rb") as f:
            b = f.read((256 << 10) + 1)
    else:
        b = buf(card, "card")
    rc, f = _c.cardvrfy(b, None if pk is None else buf(pk, "pk"))
    if rc == _c.EDEC:
        raise DecodeError(rc, "not a noqtis-idcard-1 card")
    if rc != 0 or f is None:
        return None
    aid, kp, fp, _, utc, nm, orc, em, u, af = f
    return Card(nm, orc or None, em or None, u or None, af or None, utc,
                next(x.name for x in SIGS if x.id == aid), kp, fp.hex())


# ---- utilities, BLAKE2b, Argon2id, streaming hashes ----

def rand(n: int) -> bytes:
    """``n`` bytes from the library's random source (nqrand): the operating
    system's CSPRNG, or the ``rng`` of :class:`Hooks` while one is set."""
    return _c.rand(int(n))


def cteq(a: Bytes, b: Bytes) -> bool:
    """True when ``a`` and ``b`` are equal, in time that depends only on
    their length (compare MACs and tags with it)."""
    return _c.cteq(buf(a, "a"), buf(b, "b"))


def blake2b(data: Bytes, key: Bytes = b"", n: int = 64) -> bytes:
    """BLAKE2b (RFC 7693): an ``n``-byte digest (1 to 64) of ``data``,
    keyed (a MAC) with up to 64 bytes of ``key``."""
    return _c.b2b(buf(key, "key"), buf(data, "data"), int(n))


def kt128(data: Bytes, n: int = 32, custom: Bytes = b"") -> bytes:
    """KangarooTwelve KT128 (RFC 9861): ``n`` bytes of the tree hash and
    extendable-output function, with an optional customization string
    (a secret key there makes it a MAC). 32 bytes give its full strength
    against collisions."""
    return _c.kt(128, buf(data, "data"), buf(custom, "custom"), int(n))


def kt256(data: Bytes, n: int = 64, custom: Bytes = b"") -> bytes:
    """KangarooTwelve KT256 (RFC 9861): as ``kt128``, at 256 bits; 64
    bytes give its full strength against collisions."""
    return _c.kt(256, buf(data, "data"), buf(custom, "custom"), int(n))


def chacha20(key: Bytes, nonce: Bytes, data: Bytes, counter: int = 0) -> bytes:
    """The ChaCha20 stream cipher (RFC 8439): ``data`` XORed with the key
    stream of the 32-byte ``key`` and the 12-byte ``nonce``, from block
    ``counter``. The same call decrypts.

    NOT AUTHENTICATED: a changed ciphertext decrypts to a changed
    plaintext with no error, and a key and nonce used for two messages
    give away their XOR. To encrypt, use ``sivenc`` or ``gsivenc``."""
    return _c.cha20(buf(key, "key"), buf(nonce, "nonce"), int(counter),
                    buf(data, "data"))


def _ads(ad: Iterable[Bytes]) -> tuple:
    if isinstance(ad, (bytes, bytearray, memoryview)):
        raise TypeError("ad must be a sequence of byte strings, not one byte string")
    return tuple(bytes(buf(a, "ad")) for a in ad)


def sivenc(key: Bytes, data: Bytes, ad: Iterable[Bytes] = ()) -> bytes:
    """AES-SIV (RFC 5297), deterministic authenticated encryption: the
    16-byte synthetic IV, then the ciphertext. ``key`` is 32, 48 or 64
    bytes; ``ad`` is up to 126 associated strings, authenticated and not
    encrypted (a nonce, where there is one, is by convention the last).
    The same input always gives the same output."""
    return _c.siv(False, buf(key, "key"), _ads(ad), buf(data, "data"))


def sivdec(key: Bytes, data: Bytes, ad: Iterable[Bytes] = ()) -> bytes:
    """The plaintext of ``sivenc``; VerifyError when the key,
    the associated strings or the data are not the ones encrypted."""
    return _c.siv(True, buf(key, "key"), _ads(ad), buf(data, "data"))


def gsivenc(key: Bytes, nonce: Bytes, data: Bytes, ad: Bytes = b"") -> bytes:
    """AES-GCM-SIV (RFC 8452), authenticated encryption that resists a
    nonce used twice: the ciphertext, then the 16-byte tag. ``key`` is 16
    or 32 bytes and ``nonce`` 12."""
    return _c.gsiv(False, buf(key, "key"), buf(nonce, "nonce"), buf(ad, "ad"),
                   buf(data, "data"))


def gsivdec(key: Bytes, nonce: Bytes, data: Bytes, ad: Bytes = b"") -> bytes:
    """The plaintext of ``gsivenc``; VerifyError when the key,
    the nonce, the associated data or the data are not the ones
    encrypted."""
    return _c.gsiv(True, buf(key, "key"), buf(nonce, "nonce"), buf(ad, "ad"),
                   buf(data, "data"))


def argon2id(pw: Bytes, salt: Bytes, t: int = 3, m: int = 65536, p: int = 4,
             n: int = 32, key: Bytes = b"", ad: Bytes = b"") -> bytes:
    """Argon2id (RFC 9106, version 0x13): ``n`` bytes (4 to 1024) from the
    password and the salt (8 bytes or more), ``t`` passes over ``m`` KiB
    in ``p`` lanes, with an optional secret ``key`` and associated data
    ``ad``."""
    return _c.a2id(buf(pw, "pw"), buf(salt, "salt"), buf(key, "key"),
                   buf(ad, "ad"), int(t), int(m), int(p), int(n))


def pbkdf2(alg: str, pw: Bytes, salt: Bytes, iters: int,
           n: int = 32) -> bytes:
    """PBKDF2 (RFC 8018): ``n`` bytes (1 to 1024) of the password and the
    salt after ``iters`` iterations (1 to 100000000) of the HMAC of
    ``alg`` ('SHA-256', 'SHA3-512', ...; not SHAKE). It costs an attacker
    no memory: where the choice is free, ``argon2id`` is the one to
    use."""
    return _c.pbkdf2(hid(alg), buf(pw, "pw"), buf(salt, "salt"), int(iters),
                     int(n))


class Hasher:
    """A digest of data given in pieces, as ``hash`` gives it for the
    whole: ``update`` (or ``write``) any number of times, then
    ``digest``; for SHAKE ``digest(n)`` may be called again to squeeze
    more output.
    Safe to share between threads: a lock serializes the calls."""

    __slots__ = ("_lk", "_c", "_n", "_shake")

    def __init__(self, alg: str) -> None:
        self._lk = threading.Lock()
        i = hid(alg)
        self._shake = isshake(i)
        self._n = _c.hlen(i)
        self._c = _c.hini(i)

    def update(self, data: Bytes) -> None:
        """Add ``data`` to the digest."""
        with self._lk:
            _c.hupd(self._c, buf(data, "data"))

    def write(self, data: Bytes) -> int:
        """``update``, as a file object's ``write``: returns ``len(data)``."""
        self.update(data)
        return len(data)

    def digest(self, n: Optional[int] = None) -> bytes:
        """The digest; for SHAKE, ``n`` more bytes of output."""
        if n is not None and not self._shake:
            raise ArgError(-1, "n is for SHAKE")
        with self._lk:
            return _c.hfin(self._c, self._n if n is None else int(n))


class KT:
    """KangarooTwelve of data given in pieces, as ``kt128`` and
    ``kt256`` give it for the whole: ``update`` (or ``write``) any number
    of times, then ``digest`` once, with the customization string and
    the output length.
    Safe to share between threads: a lock serializes the calls.

    >>> from noqtis import KT, kt128
    >>> h = KT(128)
    >>> h.update(b"ab")
    >>> h.update(b"c")
    >>> h.digest() == kt128(b"abc")
    True
    """

    __slots__ = ("_lk", "_c", "_n")

    def __init__(self, bits: int = 128) -> None:
        self._lk = threading.Lock()
        if bits not in (128, 256):
            raise ArgError(-1, "bits: 128 or 256")
        self._n = bits // 4
        self._c = _c.ktini(bits)

    def update(self, data: Bytes) -> None:
        """Add ``data``."""
        with self._lk:
            _c.ktupd(self._c, buf(data, "data"))

    def write(self, data: Bytes) -> int:
        """``update``, as a file object's ``write``: returns ``len(data)``."""
        self.update(data)
        return len(data)

    def digest(self, n: Optional[int] = None, custom: Bytes = b"") -> bytes:
        """``n`` bytes of output (32 for KT128, 64 for KT256 by default)
        under the customization string ``custom``. It ends the hash: a
        second call raises StateError."""
        with self._lk:
            return _c.ktfin(self._c, buf(custom, "custom"),
                            self._n if n is None else int(n))


_STAGE = {"hash": 1, "sign": 2, "kdf": 3, "data": 4}


class _NotebookBar:
    """The progress bar in a notebook, where standard error is not a
    terminal and the library draws nothing: nqprogline's line on
    ``sys.stderr``, redrawn in place at most ten times a second once a
    stage has run a third of a second, and its done line at the end."""

    def __init__(self) -> None:
        self._st = ""
        self._t0 = 0.0
        self._last = 0.0
        self._drawn = False

    def __call__(self, stage: str, done: int, total: int) -> None:
        import sys
        import time
        now = time.monotonic()
        if stage != self._st or done == 0:
            self._st, self._t0, self._last, self._drawn = stage, now, 0.0, False
        ms = int((now - self._t0) * 1000)
        if total and done >= total:
            if self._drawn:
                sys.stderr.write("\r" + _c.progline(_STAGE.get(stage, 0), done,
                                 total, ms, True, None) + "\n")
                sys.stderr.flush()
            self._st, self._drawn = "", False
            return
        if ms < 300 or (self._last and now - self._last < 0.1):
            return
        self._last = now
        sys.stderr.write("\r" + _c.progline(_STAGE.get(stage, 0), done, total,
                                           ms, True, None))
        sys.stderr.flush()
        self._drawn = True


def _default_progress() -> Optional[Any]:
    """The bar for a notebook (ipykernel), unless NOQTIS_PROGRESS is 0;
    None elsewhere: in a terminal the library draws it itself."""
    import os
    import sys
    if os.environ.get("NOQTIS_PROGRESS") == "0":
        return None
    try:
        tty = sys.stderr.isatty()
    except (AttributeError, ValueError):
        tty = False
    if not tty and "ipykernel" in sys.modules:
        return _NotebookBar()
    return None


_DEFAULT_PROGRESS = _default_progress()
if _DEFAULT_PROGRESS is not None:
    _c.hooks((_DEFAULT_PROGRESS, None, None, None))


class Hooks:
    """Hooks set in the library for the ``with`` block, and set back to
    the ones before when it ends.

    Without a ``progress`` hook a bar is drawn: by the library on
    standard error when that is a terminal, and by this package in a
    notebook; ``NOQTIS_PROGRESS=0`` turns it off.

    ``progress(stage, done, total)`` is told how far a long call has
    gone: the bytes of the files ``seal`` and ``check`` hash (stage
    ``"hash"``), the trees of an SLH-DSA signature (``"sign"``), the
    slices of an Argon2id derivation (``"kdf"``) and bytes encrypted or
    decrypted (``"data"``).
    ``stop()`` is asked, as the files are hashed, whether to stop: a true
    value ends the call with StopError, and a seal writes nothing. It
    must be quick and must not call noqtis. ``tmp(event, path)`` is told
    of each temporary file a seal, a timestamp or a data record is
    written through: ``"pre"`` before it is made, then ``"new"`` or
    ``"not"``, and ``"end"`` once it is renamed into place or removed.
    ``rng(n)`` replaces the library's random source and must return
    ``n`` bytes.

    The library calls a hook from the thread doing the work, with the
    GIL taken for it. An exception never crosses the library: the first
    one is kept, the library is asked to stop at its next check, and the
    block raises it when it ends (as the cause of the error the call
    raised, when it raised one). A random source that fails makes the
    call raise RandError; the library never falls back to another
    source.

    ``rng`` is for tests and deterministic test vectors only: every key,
    signature, salt and nonce made in the block comes from it. The hooks
    are those of the whole process, every thread included. The
    allocation hooks (nqsetal) are not offered: Python manages its own
    memory, and the library's allocator is the one it wipes.

    >>> from noqtis import Hooks, rand
    >>> with Hooks(rng=lambda n: bytes(range(n))):
    ...     list(rand(4))
    [0, 1, 2, 3]
    """

    __slots__ = ("_fns", "_old")

    def __init__(self, progress: Optional[Any] = None,
                 stop: Optional[Any] = None, tmp: Optional[Any] = None,
                 rng: Optional[Any] = None) -> None:
        if progress is None:
            progress = _DEFAULT_PROGRESS
        self._fns = (progress, stop, tmp, rng)
        for f in self._fns:
            if f is not None and not callable(f):
                raise TypeError("a hook must be callable or None")
        self._old = (None, None, None, None)

    def __enter__(self) -> "Self":
        self._old = _c.hooks(self._fns)
        return self

    def __exit__(self, t: Optional[type[BaseException]],
                 v: Optional[BaseException],
                 tb: Optional[TracebackType]) -> bool:
        e = _c.hkexc()
        _c.hooks(self._old)
        if e is not None:
            if v is None:
                raise e
            if v.__cause__ is None:
                v.__cause__ = e
        return False


# ---- what a capsule says, why a seal is refused, timestamps ----

def inspect(dir: PathLike) -> Report:
    """What the capsule in ``dir`` says (format, algorithm, key, time,
    files, bytes, timestamp, meta: "info.*" rows), with nothing checked."""
    code, rows = _c.insp(path(dir))
    return Report(code, (Row(*r) for r in rows))


#: what ``sealwhy`` names (nqsealwhy(3))
WHY = {1: "link", 2: "odd", 3: "name", 4: "case", 5: "key"}


def sealwhy(dir: PathLike) -> Optional[tuple[str, str]]:
    """Why ``seal`` refused ``dir`` (ArgError): the first thing in it a
    capsule cannot hold, as (what, path): "link", "odd" (not a file or
    folder), "name", "case" (a path equal to another but for case) or
    "key" (a noqtis secret key file); None when nothing in it stops a
    seal (the keys given were then not one pair)."""
    w, p = _c.sealwhy(path(dir))
    return (WHY.get(w, str(w)), p) if w else None


def _nonce(nonce: Optional[Bytes]) -> Optional[bytes]:
    return None if nonce is None else buf(nonce, "nonce")


def tsreq(dir: PathLike, nonce: Optional[Bytes] = None) -> bytes:
    """The RFC 3161 TimeStampReq for the seal in ``dir``: send it to a
    TSA (the library makes no network request) and give its reply to
    ``tsput``."""
    return _c.tsreq(path(dir), _nonce(nonce), False, 0)


def tsput(dir: PathLike, reply: Bytes, nonce: Optional[Bytes] = None,
          anchors: Optional[Iterable[Bytes]] = None) -> int:
    """Stores the TSA's reply as the seal's timestamp once it checks
    (with ``anchors``, DER certificates, its TSA must chain to one); the
    time it gives, in seconds since 1970. VerifyError, with what failed,
    when it does not check."""
    anc = tuple(buf(x, "anchor") for x in (anchors or ()))
    return _c.tsput(path(dir), buf(reply, "reply"), _nonce(nonce), anc,
                    False, 0)[0]


def ersreq(dir: PathLike, hash: Optional[str] = None,
           nonce: Optional[Bytes] = None) -> bytes:
    """The TimeStampReq of the next archive timestamp of the capsule's
    evidence record (RFC 4998): ``hash`` 'SHA-256', 'SHA-384' or
    'SHA-512' for a hash-tree renewal; None keeps the record's."""
    return _c.tsreq(path(dir), _nonce(nonce), True,
                    0 if hash is None else hid(hash))


def ersput(dir: PathLike, reply: Bytes, hash: Optional[str] = None,
           nonce: Optional[Bytes] = None,
           anchors: Optional[Iterable[Bytes]] = None) -> tuple[int, str]:
    """Adds the reply to ``ersreq`` to the evidence record (noqtis.ers),
    once it and the record check: (its time, "new", "timestamp" or
    "hash-tree", the kind of renewal)."""
    anc = tuple(buf(x, "anchor") for x in (anchors or ()))
    gt, how = _c.tsput(path(dir), buf(reply, "reply"), _nonce(nonce), anc,
                       True, 0 if hash is None else hid(hash))
    return gt, ("new", "timestamp", "hash-tree")[how]


# ---- bundles and chains ----

def pack(dir: PathLike, file: PathLike, files: bool = True) -> None:
    """The capsule in ``dir`` as one file (noqtis-bundle-1), as ``noqtis
    pack`` writes it: its seal, manifest, evidence record and every
    listed file (``files=False``: only its data record). ``file`` must
    not exist. Check the capsule first."""
    _c.dpack(path(dir), bool(files), path(file))


def unpack(file: PathLike, dir: PathLike) -> None:
    """Reads a bundle into the new folder ``dir``, refusing it whole
    (DecodeError with what is wrong) when any path or size is not one a
    capsule holds. Check ``dir`` after."""
    _c.dunpack(path(file), path(dir), False)


def checkpack(file: PathLike, pk: Optional[Bytes] = None,
              anchors: Optional[Iterable[Bytes]] = None) -> Report:
    """``check`` of the capsule in the bundle ``file``, read in place:
    it is unpacked to a new temporary folder, checked and removed."""
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        d = os.path.join(t, "c")
        unpack(file, d)
        try:
            return check(d, pk, anchors=anchors)
        finally:
            _c.dunpack(path(file), path(d), True)


def chain(dirs: Iterable[PathLike], pk: Optional[Bytes] = None,
          anchors: Optional[Iterable[Bytes]] = None
          ) -> tuple[Report, Optional[bytes]]:
    """Checks an append-only chain of capsules, oldest first (each sealed
    in format 3 or 2 with the one before as its only input, all by the
    first one's key): the report ("link", "key" and "head" rows) and the
    last capsule's id when every row passed, else None."""
    anc = tuple(buf(x, "anchor") for x in (anchors or ()))
    (code, rows), head = _c.dchain(_dirs(list(dirs), "dirs"),
                                   None if pk is None else buf(pk, "pk"),
                                   anc)
    r = Report(code, (Row(c, ok, d) for c, ok, d, _ in rows))
    return r, (head if r.ok else None)
