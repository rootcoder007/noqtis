# HTTPS with noqtis alone

noqtis has a TLS client (TLS 1.3, and TLS 1.2 for servers without 1.3)
and an HTTP/1.1 client on it, so a program can fetch public data over
HTTPS with no other library: no OpenSSL, no libcurl. It is in every
build; `-DNQTLS=OFF` leaves it out (then `nqhreq` returns `NQENOSUP` and
no socket or thread library is linked), and the freestanding build never
has it. [Security](../security.md#the-tls-and-https-client) says what it
checks and what it does not.

What it does: TLS 1.3 (X25519MLKEM768, X25519, P-256, P-384; AES-GCM,
ChaCha20-Poly1305; server certificates signed with RSA, ECDSA, ML-DSA,
SLH-DSA or composite ML-DSA), TLS 1.2 with ECDHE and those AEADs only, SNI for
host names, ALPN `http/1.1`, IPv4 and IPv6, the system's trust anchors
or a bundle, stapled OCSP, optional Certificate Transparency, one
HTTP/1.1 request per connection, redirects on the same server, one
deadline over the whole request, an `http://` proxy (CONNECT for https)
when asked for. What it does not: HTTP/2, SOCKS or TLS to a proxy,
cookies, compression, connection reuse, client certificates, session
resumption, CRL or OCSP queries, internationalised names (give the
`xn--` form).

## The tool

```sh
noqtis get -o forces.json https://data.police.uk/api/forces
noqtis get -i -I https://www150.statcan.gc.ca/    # the head and the TLS used
noqtis get --proxy http://proxy.example:3128 https://data.ontario.ca/
```

The tool follows `https_proxy`, `HTTPS_PROXY`, `http_proxy` and
`no_proxy` (or `NO_PROXY`) unless `--proxy` or `--noproxy` is given;
`--proxy ""` goes direct.

See `noqtis-get(1)`.

## C

```c
#include <stdio.h>
#include <noqtis.h>

int main(void) {
  nqhopt o = {0};
  nqhres r;
  o.hdr = "Accept: text/csv\r\n";
  o.max = 100u << 20;           /* refuse a body over 100 MiB */
  if (nqhreq("https://data.ontario.ca/", &o, &r) != NQOK) {
    fprintf(stderr, "%s\n", r.why);
  } else if (r.code != 200) {
    fprintf(stderr, "HTTP %d\n", r.code);
  } else {
    fwrite(r.b, 1, r.n, stdout);
  }
  nqhfree(&r);
  return 0;
}
```

A large file goes to a sink as it arrives instead of into memory:

```c
static int put(void *user, const uint8_t *b, size_t n) {
  return fwrite(b, 1, n, (FILE *)user) == n ? 0 : 1;
}
/* ... */
o.sink = put;
o.user = fopen("big.zip", "wb");
```

The options (`nqhreq(3)`): the method, header lines, a body, trust
anchors, a body limit, three timeouts (connect, each read or write, the
whole request), the number of redirects, and flags: `NQHPLAIN` allows
`http://`, `NQHANY` redirects to other hosts (the caller's header lines
stay behind), `NQHV13` TLS 1.3 only, `NQHEMS` TLS 1.2 only with the
extended master secret, `NQHENV` takes the proxy from the environment.
The result says which TLS version, suite and group the last connection
used.

## Proxies

`o.proxy = "http://user:password@proxy.example:3128"` sends the request
through an HTTP proxy: https in a CONNECT tunnel, with the TLS handshake
to the server inside it, so the server's certificate and host name are
checked exactly as without a proxy; plain http (with `NQHPLAIN`) in
absolute form. The user name and password, if any, go to the proxy only
(Basic), never to the server, and never appear in `why`. `o.noproxy`
lists the hosts reached directly: names (`example.org` also covers
`a.example.org`), addresses and CIDR blocks, comma-separated, or `*`.
The library reads no environment variable unless the flag `NQHENV` is
set: then a `NULL` proxy comes from `https_proxy` or `HTTPS_PROXY` (for
https) or `http_proxy` (for http; `HTTP_PROXY` is never read, since a
CGI request can set it), and a `NULL` noproxy from `no_proxy` or
`NO_PROXY`. The proxy is chosen again on each redirect; one deadline
covers the proxy, the CONNECT and the handshake. A proxy reached over
TLS, and SOCKS, are not supported.

## Trust anchors

With no anchors of its own the client takes the system's: the PEM file
`SSL_CERT_FILE` names; else on macOS the roots the Keychain's trust
settings (user, admin and system) make trusted for TLS servers, with a
root marked "Never Trust" left out and one an administrator added and
trusted taken in (`/etc/ssl/cert.pem` only when they give none); else
the first bundle found at the paths Linux and the BSDs keep theirs
(`/etc/ssl/certs/ca-certificates.crt`,
`/etc/pki/tls/certs/ca-bundle.crt`, ...); else on Windows the ROOT
certificate store. `nqtlsrc` names the source a TLS context used. On Android and iOS, and to trust a
private CA, give a bundle (`ca`, `can`). There is no switch that turns
the certificate or host name check off.

## The bindings

The client is in the Python, Go, Java, R and Rust bindings. The
JavaScript package is WebAssembly without sockets and has no client:
use `fetch()` there.

```python
from noqtis import web
r = web.get("https://data.police.uk/api/forces")
r.status, r.header("content-type"), len(r.body), r.tls
web.get(url, proxy="http://proxy.example:3128")   # or env=True
```

```go
r, err := noqtis.Get("https://data.police.uk/api/forces")
// noqtis.Request(url, &noqtis.RequestOpts{Timeout: 60, CA: pem})
// noqtis.Request(url, &noqtis.RequestOpts{Proxy: "http://proxy:3128"})
```

```java
Web.Response r = Web.get("https://data.police.uk/api/forces");
```

Rust has it under the default feature `tls`
(`default-features = false` leaves it out):

```rust
let r = noqtis::web::get("https://data.police.uk/api/forces")?;
println!("{} {} bytes, TLS {:04x}", r.code, r.body.len(), r.tls);
```

```r
r <- noqtis::nqhreq("https://data.police.uk/api/forces")
r$code
jsonlite::fromJSON(rawToChar(r$body))
nqhreq("https://example.org/big.zip", file = "big.zip")
```

## Tested

The unit tests run the HTTP layer on scripted replies (framing,
refusals, redirects, limits, sinks), the TLS 1.2 PRF on its published
vectors, and recorded TLS 1.2 sessions with every bit of every fifth
handshake byte flipped. `tnet` shows that a peer that never answers, a
peer that never reads and a name lookup that does not answer each end
the request at its deadline. `tstk` runs the client on a 128 KiB thread
stack. `tests/tls/srv.sh` runs the client and `noqtis get` against
OpenSSL's `s_server` on the loopback, and the proxy cases through a
small CONNECT proxy (`tests/tls/pxy.c`), with an origin that shows the
proxy's credentials never reach it. Each binding's tests run against a
TLS server (and most against a proxy) of its own language on the
loopback. `fuzz/fpxy` fuzzes the replies to CONNECT, proxy URLs and
no-proxy lists. Nothing in the default tests uses the internet. With `NQNET=1` in the environment
`tests/tls/net.sh` fetches from public servers; the table of the hosts it
reached, with the version, suite, group and key each used, is in
`tests/tls/hosts.md`.
