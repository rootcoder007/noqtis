// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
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

/// a proxy on the loopback that answers each connection with the next
/// reply and sends back the request heads it got
fn proxy(replies: Vec<&'static str>) -> (String, std::sync::mpsc::Receiver<String>) {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for rep in replies {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 1];
            let mut got = Vec::new();
            while !got.ends_with(b"\r\n\r\n") {
                if s.read(&mut b).unwrap() == 0 {
                    break;
                }
                got.push(b[0]);
            }
            let _ = tx.send(String::from_utf8_lossy(&got).into_owned());
            let _ = s.write_all(rep.as_bytes());
        }
    });
    (format!("127.0.0.1:{}", a.port()), rx)
}

#[test]
fn proxies() {
    if !cfg!(feature = "tls") {
        return;
    }
    let (p, rx) = proxy(vec![
        "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nproxied",
        "HTTP/1.1 407 Auth\r\nContent-Length: 0\r\n\r\n",
    ]);
    let pu = format!("http://u:secret@{}", p);
    // plain http in absolute form, the credentials to the proxy
    let q = web::Req {
        plain: true,
        proxy: Some(&pu),
        ..Default::default()
    };
    let r = web::request("http://a.example/x", &q).unwrap();
    assert_eq!(r.body, b"proxied");
    let h = rx.recv().unwrap();
    assert!(h.starts_with("GET http://a.example/x HTTP/1.1\r\nHost: a.example\r\n"));
    assert!(h.contains("\r\nProxy-Authorization: Basic dTpzZWNyZXQ=\r\n"));
    // CONNECT refused: a clear error, no password in it
    let q = web::Req {
        proxy: Some(&pu),
        ..Default::default()
    };
    let e = web::request("https://a.example/", &q).unwrap_err();
    assert_eq!(e.kind(), Code::Io);
    let m = e.to_string();
    assert!(m.contains("407") && !m.contains("secret"), "{}", m);
    assert!(rx
        .recv()
        .unwrap()
        .starts_with("CONNECT a.example:443 HTTP/1.1\r\n"));
    // a bad proxy URL, no password in the error
    let q = web::Req {
        proxy: Some("http://u:secret@h/p"),
        ..Default::default()
    };
    let e = web::request("https://a.example/", &q).unwrap_err();
    assert!(e.kind() == Code::Arg && !e.to_string().contains("secret"));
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
