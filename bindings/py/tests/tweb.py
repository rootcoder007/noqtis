# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
"""noqtis.web over a TLS server of Python's own (ssl, http.server) on the
loopback, with the repository's test PKI (tests/vectors/tls/pki): no
network. A server on the internet only with NQNET=1."""
import os
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from noqtis import web
from noqtis._err import ArgError, FileError, VerifyError

from conftest import REPO

PKI = REPO / "tests" / "vectors" / "tls" / "pki"


class _H(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        SEEN.append(str(self.headers))
        if self.path == "/moved":
            self.send_response(302)
            self.send_header("Location", "/hello")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        b = b"hello " + self.headers.get("X-Test", "").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Echo", "yes")
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", "0"))
        b = self.rfile.read(n)
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):  # quiet
        pass


@pytest.fixture(scope="module")
def srv(tmp_path_factory):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # the leaf and its intermediate, as a server sends them
    ch = tmp_path_factory.mktemp("tweb") / "chain.pem"
    ch.write_bytes((PKI / "rsa.pem").read_bytes() +
                   (PKI / "inter.pem").read_bytes())
    ctx.load_cert_chain(str(ch), str(PKI / "rsa.key"))
    s = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    yield "https://localhost:%d" % s.server_address[1]
    s.shutdown()
    s.server_close()


def ca():
    return (PKI / "root.pem").read_bytes()


def test_get(srv):
    r = web.get(srv + "/hello", ca=ca(), headers={"X-Test": "there"})
    assert r.ok and r.status == 200
    assert r.body == b"hello there"
    assert r.header("x-echo") == "yes"
    assert r.header("nope") is None
    assert r.tls[0] in (0x0304, 0x0303)
    assert r.url == srv + "/hello"


def test_redirect_and_post(srv):
    r = web.get(srv + "/moved", ca=ca())
    assert r.status == 200 and r.url == srv + "/hello"
    r = web.request("POST", srv + "/echo", body=b"abc", ca=ca())
    assert r.body == b"abc"
    r = web.get(srv + "/moved", ca=ca(), redirects=0)
    assert r.status == 302


def test_refusals(srv):
    # the system anchors do not know the test root
    with pytest.raises(VerifyError):
        web.get(srv + "/", timeout=30)
    with pytest.raises(ArgError):
        web.get("http://localhost:1/")
    with pytest.raises(ArgError):
        web.get(srv + "/", headers={"Host": "x"}, ca=ca())


def test_deadline():
    # a peer that accepts and never answers: the read times out
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    try:
        with pytest.raises(FileError):
            web.get("http://127.0.0.1:%d/" % s.getsockname()[1], plain=True,
                    read_timeout=1)
    finally:
        s.close()


SEEN = []  # the origin's request headers, for the proxy test


class _P(threading.Thread):
    """A CONNECT proxy on the loopback: each request head kept in heads;
    the tunnel goes to 127.0.0.1 at the port asked for."""

    def __init__(self):
        super().__init__(daemon=True)
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(4)
        self.heads = []
        self.url = "127.0.0.1:%d" % self.s.getsockname()[1]

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        h = b""
        while b"\r\n\r\n" not in h:
            d = c.recv(1)
            if not d:
                c.close()
                return
            h += d
        self.heads.append(h)
        port = int(h.split(b" ")[1].rsplit(b":", 1)[1])
        o = socket.create_connection(("127.0.0.1", port))
        c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")

        def pipe(a, b):
            try:
                while True:
                    d = a.recv(16384)
                    if not d:
                        break
                    b.sendall(d)
            except OSError:
                pass
            for x in (a, b):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        threading.Thread(target=pipe, args=(o, c), daemon=True).start()
        pipe(c, o)


def test_proxy(srv, monkeypatch):
    p = _P()
    p.start()
    try:
        del SEEN[:]
        r = web.get(srv + "/hello", ca=ca(),
                    proxy="http://u:secret@" + p.url)
        assert r.status == 200 and r.body == b"hello "
        port = srv.rsplit(":", 1)[1]
        assert p.heads[0].startswith(
            ("CONNECT localhost:%s HTTP/1.1\r\n" % port).encode())
        assert b"\r\nProxy-Authorization: Basic dTpzZWNyZXQ=\r\n" in \
            p.heads[0]
        # the credentials stay with the proxy
        assert SEEN and all("Proxy-Authorization" not in h for h in SEEN)
        # the environment only with env=True
        monkeypatch.setenv("https_proxy", "http://127.0.0.1:1")
        assert web.get(srv + "/hello", ca=ca()).status == 200
        with pytest.raises(FileError):
            web.get(srv + "/hello", ca=ca(), env=True)
        assert web.get(srv + "/hello", ca=ca(), env=True,
                       no_proxy="localhost").status == 200
        monkeypatch.setenv("https_proxy", "http://" + p.url)
        n = len(p.heads)
        assert web.get(srv + "/hello", ca=ca(), env=True).status == 200
        assert len(p.heads) == n + 1
        with pytest.raises(ArgError):
            web.get(srv + "/", ca=ca(), proxy="http://u:secret@h/p")
    finally:
        p.s.close()


@pytest.mark.skipif(os.environ.get("NQNET") != "1", reason="NQNET=1 only")
def test_internet():
    r = web.get("https://data.ontario.ca/")
    assert r.status == 200
