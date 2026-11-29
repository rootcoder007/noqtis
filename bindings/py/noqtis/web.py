# SPDX-License-Identifier: MIT OR Apache-2.0
"""HTTPS requests with the library's own client (nqhreq(3)): TLS 1.3, or
TLS 1.2 with ECDHE and AES-GCM or ChaCha20-Poly1305 for a server that
has no TLS 1.3, the server's certificate checked against the system's
trust anchors or the caller's, one HTTP/1.1 request, redirects followed
on the same server and never from https to http. No proxy, cookie or
compression. Nothing here touches the network until it is called.

>>> from noqtis import web
>>> r = web.get("https://data.ontario.ca/")      # doctest: +SKIP
>>> r.status, r.tls[0]                             # doctest: +SKIP
(200, 772)
"""
from typing import Iterable, List, NamedTuple, Optional, Tuple, Union

from . import _noqtis as _c
from ._alg import Bytes, buf

__all__ = ["Response", "get", "request"]

PLAIN, ANY, V13, EMS = 1, 2, 4, 8  # NQHPLAIN NQHANY NQHV13 NQHEMS


class Response(NamedTuple):
    """The final reply: ``status`` (the HTTP status code; the caller
    judges it), ``head`` (the status line and header lines as bytes),
    ``body`` (bytes), ``url`` (of the final request), and ``tls``: the
    version, cipher suite and group (TLS code points; 0 for http://) and
    whether the extended master secret was used."""

    status: int
    head: bytes
    body: bytes
    url: str
    tls: Tuple[int, int, int, bool]

    def header(self, name: str) -> Optional[str]:
        """The first value of the header ``name`` (any case), or None."""
        want = name.lower().encode("ascii")
        for line in self.head.split(b"\r\n")[1:]:
            k, sep, v = line.partition(b":")
            if sep and k.lower() == want:
                return v.strip(b" \t").decode("latin-1")
        return None

    @property
    def ok(self) -> bool:
        """True for a 2xx status."""
        return 200 <= self.status < 300


Headers = Union[None, Iterable[Tuple[str, str]], "dict[str, str]"]


def _hdr(headers: Headers) -> Optional[bytes]:
    if headers is None:
        return None
    items = headers.items() if isinstance(headers, dict) else headers
    out: List[bytes] = []
    for k, v in items:
        line = "%s: %s\r\n" % (k, v)
        out.append(line.encode("latin-1"))
    return b"".join(out) or None


def request(method: str, url: str, *, headers: Headers = None,
            body: Optional[Bytes] = None, ca: Optional[Bytes] = None,
            timeout: int = 0, read_timeout: int = 0, max: int = 0,
            redirects: Optional[int] = None, plain: bool = False,
            any_host: bool = False, tls13: bool = False,
            ems: bool = False) -> Response:
    """One request: ``method`` (GET, HEAD, POST, PUT, PATCH, DELETE or
    OPTIONS) of ``url`` with header lines ``headers`` (a dict or pairs;
    not Host or the framing headers) and ``body``. ``ca`` trusts that PEM
    bundle (or one DER certificate) instead of the system's anchors.
    ``timeout`` is seconds for the whole request (0: 300),
    ``read_timeout`` per read or write (0: 30); ``max`` the largest body
    (0: 64 MiB); ``redirects`` how many to follow (None: 5, 0: none).
    ``plain`` allows http://, ``any_host`` redirects to other hosts (the
    header lines then stay behind), ``tls13`` refuses TLS 1.2, ``ems``
    TLS 1.2 without the extended master secret. Raises a NoqtisError
    subclass whose message says why (FileError for the name, connection
    or a timeout; VerifyError for the certificate; ...)."""
    fl = ((PLAIN if plain else 0) | (ANY if any_host else 0) |
          (V13 if tls13 else 0) | (EMS if ems else 0))
    hops = 0 if redirects is None else (-1 if redirects == 0 else redirects)
    code, head, data, final, v, s, g, e = _c.request(
        url.encode("utf-8"), method, None if headers is None else
        (_hdr(headers) or b"").decode("latin-1") or None,
        None if body is None else buf(body, "body"),
        None if ca is None else buf(ca, "ca"), int(timeout),
        int(read_timeout), int(max), int(hops), fl)
    return Response(code, head, data, final, (v, s, g, bool(e)))


def get(url: str, **kw) -> Response:  # type: ignore[no-untyped-def]
    """``request("GET", url, ...)``."""
    return request("GET", url, **kw)
