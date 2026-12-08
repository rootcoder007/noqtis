// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
//! HTTPS requests with noqtis's own TLS client and HTTP/1.1 code
//! (`nqhreq`): no other library. The server is checked against the
//! system's trust anchors (or the ones given); redirects stay on the same
//! host unless asked; https only unless asked. Needs the crate feature
//! `tls`; without it every call fails with [`Code::Unsupported`].
//!
//! ```no_run
//! let r = noqtis::web::get("https://example.org/")?;
//! assert_eq!(r.code, 200);
//! # Ok::<(), noqtis::Error>(())
//! ```
//!
//! [`Code::Unsupported`]: crate::Code::Unsupported

use std::ffi::CString;
use std::os::raw::{c_char, c_int, c_void};

use crate::ffi;
use crate::{Error, Result};

/// The options of a request; [`Default`] is a GET with the library's
/// defaults (64 MiB body, 30 s to connect and per read, 300 s in all, 5
/// redirects on the same host, https only).
#[derive(Debug, Clone, Default)]
pub struct Req<'a> {
    /// The method: "" for GET, or "GET", "HEAD", "POST", "PUT", "PATCH",
    /// "DELETE", "OPTIONS".
    pub meth: &'a str,
    /// Extra header lines as (name, value); not Host, Content-Length,
    /// Transfer-Encoding, Connection or Accept-Encoding.
    pub headers: &'a [(&'a str, &'a str)],
    /// The request body (POST, PUT, PATCH).
    pub body: Option<&'a [u8]>,
    /// Trust anchors (a PEM bundle or one DER certificate) instead of
    /// the system's.
    pub ca: Option<&'a [u8]>,
    /// The largest body taken, 0 for the default.
    pub max: u64,
    /// Seconds to connect to one address (0: 30).
    pub connect: u32,
    /// Seconds per read or write (0: 30).
    pub read: u32,
    /// Seconds for the whole request with redirects (0: 300).
    pub total: u32,
    /// Redirects followed: 0 for 5, -1 for none.
    pub hops: i32,
    /// Allow http:// (no TLS).
    pub plain: bool,
    /// Follow redirects to other hosts (the extra headers are not sent
    /// there).
    pub any_host: bool,
    /// TLS 1.3 only.
    pub tls13: bool,
    /// TLS 1.2 only with the extended master secret.
    pub ems: bool,
    /// An http:// proxy, `http://[user:password@]host[:port]` (1080 when
    /// no port): https goes through CONNECT, the origin's certificate
    /// checked as without it; the user name and password go to the proxy
    /// only. `Some("")` for none; `None` for none, or with `env` the
    /// environment's.
    pub proxy: Option<&'a str>,
    /// The hosts reached directly: names (each also covers its
    /// subdomains), addresses or CIDR blocks, comma-separated, or "*".
    pub no_proxy: Option<&'a str>,
    /// Take a `None` proxy from https_proxy / HTTPS_PROXY (https) or
    /// http_proxy (http), and a `None` no_proxy from no_proxy /
    /// NO_PROXY; without it no variable is read.
    pub env: bool,
}

/// The final reply.
#[derive(Debug, Clone, Default)]
pub struct Resp {
    /// The HTTP status code.
    pub code: i32,
    /// The body (empty when it went to a sink).
    pub body: Vec<u8>,
    /// The status line and header lines, CRLF ended.
    pub head: String,
    /// The URL of the final request, after redirects.
    pub url: String,
    /// Body bytes received (those of a sink too).
    pub got: u64,
    /// The TLS version of the last connection (0x0304, 0x0303; 0 for http).
    pub tls: u32,
    /// Its cipher suite and named group (TLS code points).
    pub suite: u32,
    /// See [`Resp::suite`].
    pub group: u32,
    /// Whether TLS 1.2 used the extended master secret (true for 1.3).
    pub ems: bool,
}

impl Resp {
    /// The value of the first header `name` (any case), trimmed.
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut lines = self.head.split("\r\n");
        lines.next();
        for l in lines {
            if let Some(i) = l.find(':') {
                if l[..i].eq_ignore_ascii_case(name) {
                    return Some(l[i + 1..].trim_matches(|c| c == ' ' || c == '\t'));
                }
            }
        }
        None
    }
}

type Sink<'s> = &'s mut dyn FnMut(&[u8]) -> bool;

extern "C" fn sinkc(u: *mut c_void, b: *const u8, n: usize) -> c_int {
    // SAFETY: u is the &mut Sink request() passed, alive for the call;
    // b holds n bytes
    let f = unsafe { &mut *(u as *mut Sink) };
    let s = unsafe { std::slice::from_raw_parts(b, n) };
    // a panic in the sink must not unwind into C: it stops the request
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(s))) {
        Ok(true) => 0,
        _ => 1,
    }
}

fn run(url: &str, q: &Req, sink: Option<Sink>) -> Result<Resp> {
    let curl = CString::new(url).map_err(|_| Error::why(-1, "a NUL in the URL"))?;
    let meth = if q.meth.is_empty() {
        None
    } else {
        Some(CString::new(q.meth).map_err(|_| Error::why(-1, "a NUL in the method"))?)
    };
    let mut h = String::new();
    for (k, v) in q.headers {
        h.push_str(k);
        h.push_str(": ");
        h.push_str(v);
        h.push_str("\r\n");
    }
    let hc = if h.is_empty() {
        None
    } else {
        Some(CString::new(h).map_err(|_| Error::why(-1, "a NUL in a header"))?)
    };
    // the proxy URL is not repeated in an error: it may hold a password
    let px = match q.proxy {
        None => None,
        Some(p) => Some(CString::new(p).map_err(|_| Error::why(-1, "a NUL in the proxy"))?),
    };
    let npx = match q.no_proxy {
        None => None,
        Some(p) => Some(CString::new(p).map_err(|_| Error::why(-1, "a NUL in no_proxy"))?),
    };
    let mut sk = sink;
    let mut o = ffi::Hopt {
        meth: meth.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
        hdr: hc.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
        body: q.body.map_or(std::ptr::null(), |b| b.as_ptr()),
        bodyn: q.body.map_or(0, |b| b.len()),
        ca: q.ca.map_or(std::ptr::null(), |b| b.as_ptr()),
        can: q.ca.map_or(0, |b| b.len()),
        max: q.max,
        csecs: q.connect.min(i32::MAX as u32) as c_int,
        rsecs: q.read.min(i32::MAX as u32) as c_int,
        secs: q.total.min(i32::MAX as u32) as c_int,
        hops: q.hops,
        fl: (if q.plain { 1 } else { 0 })
            | (if q.any_host { 2 } else { 0 })
            | (if q.tls13 { 4 } else { 0 })
            | (if q.ems { 8 } else { 0 })
            | (if q.env { 16 } else { 0 }),
        sink: None,
        user: std::ptr::null_mut(),
        proxy: px.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
        noproxy: npx.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
    };
    if let Some(f) = sk.as_mut() {
        o.sink = Some(sinkc);
        o.user = f as *mut Sink as *mut c_void;
    }
    // SAFETY: Hres is plain data, zero is its empty state
    let mut r: ffi::Hres = unsafe { std::mem::zeroed() };
    // SAFETY: every pointer in o is alive until nqhreq returns
    let rc = unsafe { ffi::nqhreq(curl.as_ptr(), &o, &mut r) };
    let why = cbuf(&r.why);
    let out = if rc == ffi::NQOK {
        Ok(Resp {
            code: r.code,
            body: if r.b.is_null() {
                Vec::new()
            } else {
                // SAFETY: r.b holds r.n bytes
                unsafe { std::slice::from_raw_parts(r.b, r.n) }.to_vec()
            },
            head: if r.h.is_null() {
                String::new()
            } else {
                // SAFETY: r.h holds r.hn bytes
                String::from_utf8_lossy(unsafe {
                    std::slice::from_raw_parts(r.h as *const u8, r.hn)
                })
                .into_owned()
            },
            url: cbuf(&r.url),
            got: r.got,
            tls: r.tlsv,
            suite: r.suite,
            group: r.grp,
            ems: r.ems != 0,
        })
    } else {
        Err(Error::why(rc, why))
    };
    // SAFETY: r came from nqhreq
    unsafe { ffi::nqhfree(&mut r) };
    out
}

fn cbuf(b: &[c_char]) -> String {
    let v: Vec<u8> = b
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&v).into_owned()
}

/// A GET with the defaults.
pub fn get(url: &str) -> Result<Resp> {
    run(url, &Req::default(), None)
}

/// A request with options `q`; the body is kept in [`Resp::body`].
pub fn request(url: &str, q: &Req) -> Result<Resp> {
    run(url, q, None)
}

/// A request whose 2xx body goes to `f` as it arrives (return false to
/// stop: the call then fails with [`Code::Stopped`]); any other reply's
/// body is kept, up to 64 KiB. `q.max` 0 is no limit here.
///
/// [`Code::Stopped`]: crate::Code::Stopped
pub fn stream(url: &str, q: &Req, f: &mut dyn FnMut(&[u8]) -> bool) -> Result<Resp> {
    run(url, q, Some(f))
}
