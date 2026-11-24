# HTTPS with noqtis alone

noqtis built with the CMake option `NQTLS` has a TLS client (TLS 1.3,
and TLS 1.2 for servers without 1.3) and an HTTP/1.1 client on it, so a
program can fetch public data over HTTPS with no other library: no
OpenSSL, no libcurl. `NQTLS` is off by default and the client is not yet
reviewed; [Security](../security.md#the-tls-and-https-client) says what
it checks and what it does not.

```sh
cmake -S . -B build -DNQTLS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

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
extended master secret. The result says which TLS version, suite and
group the last connection used.

## Trust anchors

With no anchors of its own the client takes the system's: the PEM file
`SSL_CERT_FILE` names, else the first bundle found at the paths Linux,
the BSDs and macOS keep theirs (`/etc/ssl/certs/ca-certificates.crt`,
`/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/cert.pem`, ...), else on
Windows the ROOT certificate store. On Android and iOS, and to trust a
private CA, give a bundle (`ca`, `can`). There is no switch that turns
the certificate or host name check off.

## Rust and R

```toml
noqtis = { version = "0.3", features = ["tls"] }
```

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
vectors, recorded TLS 1.2 sessions with every bit of every fifth
handshake byte flipped, and `tests/tls/srv.sh` runs the client against
OpenSSL's `s_server` on the loopback. With `NQNET=1` in the environment
`tests/tls/net.sh` fetches from public servers; the table of the hosts it
reached, with the version, suite, group and key each used, is in
`tests/tls/hosts.md`.
