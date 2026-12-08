# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
"""HTTPS requests with the library's own client (nqhreq(3)): TLS 1.3, or
TLS 1.2 with ECDHE and AES-GCM or ChaCha20-Poly1305 for a server that
has no TLS 1.3, the server's certificate checked against the system's
trust anchors or the caller's, one HTTP/1.1 request, redirects followed
on the same server and never from https to http; an http:// proxy when
asked for (CONNECT for https). No cookie or compression. Nothing here
touches the network until it is called, and nothing reads the
environment unless ``env=True``. The raw TLS connection under it
(nqtlnew(3)) is not offered: it needs two I/O callbacks per connection,
and ``request`` covers HTTPS.

>>> from noqtis import web
>>> r = web.get("https://data.ontario.ca/")      # doctest: +SKIP
>>> r.status, r.tls[0]                             # doctest: +SKIP
(200, 772)
"""
from collections.abc import Iterable
from typing import NamedTuple, Optional, Union

from . import _noqtis as _c
from ._alg import Bytes, buf

__all__ = ["Response", "get", "request"]

# NQHPLAIN NQHANY NQHV13 NQHEMS NQHENV
PLAIN, ANY, V13, EMS, ENV = 1, 2, 4, 8, 16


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
    tls: tuple[int, int, int, bool]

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


Headers = Union[None, Iterable[tuple[str, str]], "dict[str, str]"]


def _hdr(headers: Headers) -> Optional[bytes]:
    if headers is None:
        return None
    items = headers.items() if isinstance(headers, dict) else headers
    out: list[bytes] = []
    for k, v in items:
        line = f"{k}: {v}\r\n"
        out.append(line.encode("latin-1"))
    return b"".join(out) or None


def request(method: str, url: str, *, headers: Headers = None,
            body: Optional[Bytes] = None, ca: Optional[Bytes] = None,
            timeout: int = 0, read_timeout: int = 0, max: int = 0,
            redirects: Optional[int] = None, plain: bool = False,
            any_host: bool = False, tls13: bool = False,
            ems: bool = False, proxy: Optional[str] = None,
            no_proxy: Optional[str] = None, env: bool = False) -> Response:
    """One request: ``method`` (GET, HEAD, POST, PUT, PATCH, DELETE or
    OPTIONS) of ``url`` with header lines ``headers`` (a dict or pairs;
    not Host or the framing headers) and ``body``. ``ca`` trusts that PEM
    bundle (or one DER certificate) instead of the system's anchors.
    ``timeout`` is seconds for the whole request (0: 300),
    ``read_timeout`` per read or write (0: 30); ``max`` the largest body
    (0: 64 MiB); ``redirects`` how many to follow (None: 5, 0: none).
    ``plain`` allows http://, ``any_host`` redirects to other hosts (the
    header lines then stay behind), ``tls13`` refuses TLS 1.2, ``ems``
    refuses TLS 1.2 without the extended master secret. ``proxy`` is an http://
    proxy, ``http://[user:password@]host[:port]`` (port 1080 when none;
    "" for none): https goes through CONNECT, the origin's certificate
    checked as without it; the user name and password go to the proxy
    only. ``no_proxy`` lists the hosts reached directly (names, which
    cover their subdomains, addresses, CIDR blocks, comma-separated, or
    "*"). ``env`` takes a ``proxy`` or ``no_proxy`` left None from
    https_proxy / HTTPS_PROXY (https), http_proxy (http) and no_proxy /
    NO_PROXY; without it no variable is read. Raises a NoqtisError
    subclass whose message says why (FileError for the name, connection
    or a timeout; VerifyError for the certificate; ...)."""
    fl = ((PLAIN if plain else 0) | (ANY if any_host else 0) |
          (V13 if tls13 else 0) | (EMS if ems else 0) | (ENV if env else 0))
    hops = 0 if redirects is None else (-1 if redirects == 0 else redirects)
    code, head, data, final, v, s, g, e = _c.request(
        url.encode("utf-8"), method, None if headers is None else
        (_hdr(headers) or b"").decode("latin-1") or None,
        None if body is None else buf(body, "body"),
        None if ca is None else buf(ca, "ca"), int(timeout),
        int(read_timeout), int(max), int(hops), fl, proxy, no_proxy)
    return Response(code, head, data, final, (v, s, g, bool(e)))


def get(url: str, **kw) -> Response:  # type: ignore[no-untyped-def]
    """``request("GET", url, ...)``."""
    return request("GET", url, **kw)
