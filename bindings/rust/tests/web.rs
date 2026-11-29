// SPDX-License-Identifier: MIT OR Apache-2.0
//! The HTTPS client: refusals without a network, and with NQNET=1 in
//! the environment (and the feature `tls`) GETs of a public server.
use noqtis::web;
use noqtis::Code;

#[test]
fn refusals() {
    let e = web::get("ftp://example.org/").unwrap_err();
    assert!(matches!(e.kind(), Code::Arg | Code::Unsupported));
    let e = web::get("http://example.org/").unwrap_err();
    assert!(matches!(e.kind(), Code::Arg | Code::Unsupported));
    let q = web::Req {
        headers: &[("Host", "other.example")],
        ..Default::default()
    };
    let e = web::request("https://example.org/", &q).unwrap_err();
    assert!(matches!(e.kind(), Code::Arg | Code::Unsupported));
    if cfg!(feature = "tls") {
        assert_eq!(
            web::get("http://example.org/").unwrap_err().kind(),
            Code::Arg
        );
    } else {
        assert_eq!(
            web::get("https://example.org/").unwrap_err().kind(),
            Code::Unsupported
        );
    }
}

#[test]
fn live() {
    if std::env::var("NQNET").as_deref() != Ok("1") || !cfg!(feature = "tls") {
        return;
    }
    let r = web::get("https://www.example.com/").unwrap();
    assert_eq!(r.code, 200);
    assert!(r.header("content-type").is_some());
    let mut n = 0usize;
    let r = web::stream("https://www.example.com/", &web::Req::default(), &mut |b| {
        n += b.len();
        true
    })
    .unwrap();
    assert_eq!(r.code, 200);
    assert!(n > 0 && r.body.is_empty() && r.got as usize == n);
}
