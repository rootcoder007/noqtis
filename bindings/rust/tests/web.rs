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

/// a one-shot HTTP server on the loopback: each connection gets the
/// next reply, after the request head was read
fn plain(replies: Vec<&'static str>) -> String {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for rep in replies {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 4096];
            let mut got = Vec::new();
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut b).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&b[..n]);
            }
            let _ = s.write_all(rep.as_bytes());
        }
    });
    format!("http://{}", a)
}

#[test]
fn loopback() {
    if !cfg!(feature = "tls") {
        return;
    }
    let u = plain(vec![
        "HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX-A: yes\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
    ]);
    let q = web::Req {
        plain: true,
        ..Default::default()
    };
    let r = web::request(&(u.clone() + "/a"), &q).unwrap();
    assert_eq!(r.code, 200);
    assert_eq!(r.body, b"hello");
    assert_eq!(r.header("x-a"), Some("yes"));
    assert_eq!(r.url, u.clone() + "/b");
    let mut n = 0usize;
    let r = web::stream(&(u.clone() + "/c"), &q, &mut |b| {
        n += b.len();
        true
    })
    .unwrap();
    assert!(n == 3 && r.body.is_empty());
    // a peer that never answers: the read times out
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let q = web::Req {
        plain: true,
        read: 1,
        ..Default::default()
    };
    let t = std::time::Instant::now();
    let e = web::request(&format!("http://{}/", l.local_addr().unwrap()), &q).unwrap_err();
    assert_eq!(e.kind(), Code::Io);
    assert!(t.elapsed().as_secs() < 5);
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
