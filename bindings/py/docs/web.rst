.. SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
.. Copyright 2026 Vansh Singh Ruhela (rootcoder007)

HTTPS client
============

.. currentmodule:: noqtis.web

:mod:`noqtis.web` fetches over HTTPS with the library's own client
(``nqhreq(3)``): no other library, and no network access until it is
called. :func:`get` and :func:`request` make one HTTP/1.1 request and
return a :class:`Response` with the status, the head, the body, the final
URL and the TLS that was used; the caller judges the status
(:attr:`Response.ok` for 2xx). The request runs with the GIL released.

What it checks, on every connection, with no switch to turn a check off:

- TLS 1.3 (RFC 8446), or TLS 1.2 (RFC 5246) for a server that has no 1.3,
  with ECDHE (X25519MLKEM768, X25519, P-256, P-384) and AES-GCM or
  ChaCha20-Poly1305 only; the TLS 1.3 downgrade sentinel; ALPN
  ``http/1.1``. ``tls13=True`` refuses TLS 1.2, ``ems=True`` TLS 1.2
  without the extended master secret.
- The server's certificate path to the system's trust anchors (or those
  given as ``ca``), its validity, key usage, server authentication and
  name constraints, and the host name against the subjectAltName only.
- The reply, read strictly: framing two readers could take differently,
  a malformed header line, a head over 32 KiB or a body over ``max`` is
  an error. Redirects stay on the same server unless ``any_host=True``,
  never go from https to http, and do not carry ``headers`` to another
  host.
- One deadline over the whole request (``timeout``, 300 s by default),
  the name lookup included, and at most ``read_timeout`` per read or
  write.

- An ``http://`` proxy when ``proxy`` names one (``http://user:password@
  host:port``; port 1080 when none): https through a CONNECT tunnel, the
  server's certificate checked as without a proxy; the user name and
  password go to the proxy only, never into an error. ``no_proxy`` lists
  the hosts reached directly (names with their subdomains, addresses,
  CIDR blocks, or ``*``). The environment (``https_proxy``,
  ``HTTPS_PROXY``, ``http_proxy``, ``no_proxy``, ``NO_PROXY``) is read
  only with ``env=True``.
- On macOS the system's trust anchors are the roots the Keychain's trust
  settings make trusted for TLS servers.

Not done: SOCKS or TLS to a proxy, cookies, compression, HTTP/2,
connection reuse, client certificates, names outside ASCII (give the
``xn--`` form). The raw TLS connection under the client (``nqtlnew(3)``)
is not offered: it needs two I/O callbacks per connection, and
:func:`request` covers HTTPS.

.. code-block:: python

   from noqtis import web

   r = web.get("https://data.police.uk/api/forces",
               headers={"Accept": "application/json"})
   if r.ok:
       print(r.header("content-type"), len(r.body), hex(r.tls[0]))

A failure raises the :class:`~noqtis.NoqtisError` of its code with the
client's reason as the message: :class:`~noqtis.FileError` for the name,
the connection or a timeout, :class:`~noqtis.VerifyError` for the
certificate or its host name, :class:`~noqtis.ArgError` for a URL, header
or option the client refuses, :class:`~noqtis.UnsupportedError` for a
server that speaks nothing the client offers.

.. doctest::

   >>> from noqtis import web
   >>> try:
   ...     web.get("http://example.org/")
   ... except Exception as e:
   ...     print(type(e).__name__)
   ArgError

See also ``docs/guides/web.md`` and ``docs/security.md`` of the
repository, and :func:`get`, :func:`request`, :class:`Response` under
:doc:`api`.
