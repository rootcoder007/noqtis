#' HTTPS requests with noqtis's own TLS and HTTP code
#'
#' `nqhreq()` makes one HTTP/1.1 request with the TLS client and HTTP
#' code of the noqtis C library (`nqhreq(3)`), with no other library:
#' the name is looked up, the server's certificate is checked against the
#' system's trust anchors (or `ca`), its host name and validity, and the
#' reply is read whole (Content-Length, chunked, or to the end; never
#' decompressed). Redirects are followed only on the same host and port
#' (or from http on 80 to https on 443 of that host) unless `anyhost` is
#' `TRUE`, and never from https to http; `headers` are not sent to
#' another host. No cookies. An `http://` proxy when `proxy` names one
#' (or `env = TRUE` and the environment does): https goes through a
#' CONNECT tunnel, the origin's certificate checked as without it; plain
#' http in absolute form. SOCKS and TLS to the proxy are not supported.
#' The raw TLS connection under it (`nqtlnew(3)`) is not offered: it
#' needs two I/O callbacks per connection, and `nqhreq()` covers HTTPS.
#'
#' The trust anchors of the system are the PEM bundle the environment
#' variable `SSL_CERT_FILE` names, else the first of the bundles Linux
#' and the BSDs keep (`/etc/ssl/certs/ca-certificates.crt`,
#' `/etc/pki/tls/certs/ca-bundle.crt`, ...); on macOS the roots the
#' Keychain's trust settings make trusted for TLS servers (a root marked
#' "Never Trust" left out, `/etc/ssl/cert.pem` only when they give none);
#' on Windows the ROOT certificate store.
#'
#' @param url An `https://` URL (or `http://` with `plain = TRUE`).
#' @param method `"GET"`, `"HEAD"`, `"POST"`, `"PUT"`, `"PATCH"`,
#'   `"DELETE"` or `"OPTIONS"`.
#' @param headers `NULL`, or a named character vector of header lines
#'   (`c(Accept = "text/csv")`); not Host, Content-Length,
#'   Transfer-Encoding, Connection or Accept-Encoding.
#' @param body `NULL`, a raw vector or one string: the request body.
#' @param ca `NULL` for the system's trust anchors, or a raw vector or
#'   one string: a PEM bundle or one DER certificate.
#' @param file `NULL`, or a path: a 2xx reply's body is written there as
#'   it arrives instead of being returned.
#' @param max The largest body taken in bytes; 0 for 64 MiB (no limit
#'   with `file`).
#' @param timeout Seconds: to connect to one address, per read or write,
#'   and for the whole request; 0 for the defaults (30, 30, 300).
#' @param hops Redirects followed; 0 for 5, -1 for none.
#' @param plain Allow `http://` (no TLS).
#' @param anyhost Follow redirects to other hosts.
#' @param tls13 TLS 1.3 only.
#' @param ems TLS 1.2 only with the extended master secret (RFC 7627);
#'   by default it is used whenever the server offers it.
#' @param proxy `NULL`, or an `http://` proxy:
#'   `"http://user:password@host:port"` (user, password and port
#'   optional; port 1080 when none); `""` for none. The user name and
#'   password go to the proxy only, never to the server, never into an
#'   error message.
#' @param noproxy `NULL`, or the hosts reached directly: names (each also
#'   covers its subdomains), IP addresses or CIDR blocks, comma-separated,
#'   or `"*"`.
#' @param env Take a `NULL` `proxy` from the environment variables
#'   `https_proxy` or `HTTPS_PROXY` (https) or `http_proxy` (http), and a
#'   `NULL` `noproxy` from `no_proxy` or `NO_PROXY`. Without it no
#'   variable is read.
#'
#' @return A list: `code` (the HTTP status of the final reply, any
#'   status), `body` (a raw vector; empty when it went to `file`),
#'   `head` (the status line and header lines), `url` (the final URL),
#'   `tls` (the TLS version, suite and group as TLS code points, and 1
#'   when the extended master secret was used; zeros for http),
#'   and `headers`, a named character vector of the header lines. An
#'   error when no complete reply came: the message says why (the name,
#'   the connection, the certificate, a malformed or ambiguous reply).
#' @export
#' @examples
#' \donttest{
#' # needs the internet; offline it reports the error
#' tryCatch({
#'   r <- nqhreq("https://www.example.com/", timeout = c(5, 5, 10))
#'   print(r$code)
#'   cat(rawToChar(r$body))
#' }, error = function(e) message(conditionMessage(e)))
#' }
nqhreq <- function(url, method = "GET", headers = NULL, body = NULL,
                   ca = NULL, file = NULL, max = 0, timeout = c(0, 0, 0),
                   hops = 0, plain = FALSE, anyhost = FALSE,
                   tls13 = FALSE, ems = FALSE, proxy = NULL,
                   noproxy = NULL, env = FALSE) {
  stopifnot(is.character(url), length(url) == 1L,
            is.character(method), length(method) == 1L,
            is.numeric(timeout), length(timeout) == 3L,
            is.numeric(max), length(max) == 1L,
            is.numeric(hops), length(hops) == 1L)
  h <- NULL
  if (!is.null(headers)) {
    stopifnot(is.character(headers), !is.null(names(headers)))
    h <- paste0(names(headers), ": ", headers, "\r\n", collapse = "")
  }
  if (is.character(body)) body <- charToRaw(enc2utf8(body))
  if (is.character(ca)) ca <- charToRaw(ca)
  if (!is.null(file)) file <- path.expand(file)
  fl <- as.integer(isTRUE(plain)) + 2L * isTRUE(anyhost) +
    4L * isTRUE(tls13) + 8L * isTRUE(ems) + 16L * isTRUE(env)
  r <- .hreq(url, method, h, body, ca, as.double(max), as.integer(timeout),
             as.integer(hops), as.integer(fl), file, proxy, noproxy)
  ln <- strsplit(r$head, "\r\n", fixed = TRUE)[[1L]][-1L]
  ln <- ln[nzchar(ln)]
  i <- regexpr(":", ln, fixed = TRUE)
  v <- trimws(substring(ln, i + 1L))
  names(v) <- tolower(substring(ln, 1L, i - 1L))
  r$headers <- v
  r
}

# the C call, apart so that the tests can stand in for it
.hreq <- function(url, meth, hdr, body, ca, max, tm, hops, fl, file, px,
                  npx) {
  .Call(Chreq, url, meth, hdr, body, ca, max, tm, hops, fl, file, px, npx)
}
