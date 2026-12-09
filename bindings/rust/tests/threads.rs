// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
//! The rules the other bindings enforce with a lock, here by the type
//! system: a stream object is changed only through `&mut`, so sharing
//! one between threads takes a `Mutex`, and the result is then the one
//! over every byte written. Also: an empty signature is `Ok(false)`, and
//! hash names are taken in every spelling.

use noqtis::sign::{self, Opts, Signer, Verifier};
use noqtis::{Hasher, Kt};
use std::sync::{Arc, Mutex};
use std::thread;

const N: usize = 2000;
const T: usize = 8;

fn hammer<F: Fn() + Send + Sync + 'static>(f: F) {
    let f = Arc::new(f);
    let hs: Vec<_> = (0..T)
        .map(|_| {
            let f = Arc::clone(&f);
            thread::spawn(move || (0..N).for_each(|_| f()))
        })
        .collect();
    hs.into_iter().for_each(|h| h.join().unwrap());
}

#[test]
fn shared_streams() {
    let (pk, sk) = sign::keygen("ML-DSA-44", None).unwrap();
    let sk: &'static [u8] = Box::leak(sk.into_boxed_slice());
    let pk: &'static [u8] = Box::leak(pk.into_boxed_slice());
    let all = vec![b'x'; N * T];
    let s = Arc::new(Mutex::new(Some(
        Signer::new("ML-DSA-44", sk, &Opts::default()).unwrap(),
    )));
    let s2 = Arc::clone(&s);
    hammer(move || s2.lock().unwrap().as_mut().unwrap().update(b"x").unwrap());
    let sig = s
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .finish(&Opts::default())
        .unwrap();
    assert!(sign::verify("ML-DSA-44", pk, &all, &sig, &Opts::default()).unwrap());
    let v = Arc::new(Mutex::new(Some(
        Verifier::new("ML-DSA-44", pk, &Opts::default()).unwrap(),
    )));
    let v2 = Arc::clone(&v);
    hammer(move || v2.lock().unwrap().as_mut().unwrap().update(b"x").unwrap());
    assert!(v.lock().unwrap().take().unwrap().finish(&sig).unwrap());
    let h = Arc::new(Mutex::new(Hasher::new("SHA3-256").unwrap()));
    let h2 = Arc::clone(&h);
    hammer(move || h2.lock().unwrap().update(b"x").unwrap());
    assert_eq!(
        h.lock().unwrap().finish(None).unwrap(),
        noqtis::hash("SHA3-256", &all, None).unwrap()
    );
    let k = Arc::new(Mutex::new(Kt::new(128).unwrap()));
    let k2 = Arc::clone(&k);
    hammer(move || k2.lock().unwrap().update(b"x").unwrap());
    assert_eq!(
        k.lock().unwrap().finish(b"", 32).unwrap(),
        noqtis::kt128(&all, b"", 32).unwrap()
    );
}

#[test]
fn empty_signature_is_false() {
    let (pk, _) = sign::keygen("ML-DSA-44", None).unwrap();
    let o = Opts::default();
    assert!(!sign::verify("ML-DSA-44", &pk, b"m", &[], &o).unwrap());
    assert!(!sign::verify("ML-DSA-44", &pk, b"m", &[1], &o).unwrap());
    let mut v = Verifier::new("ML-DSA-44", &pk, &o).unwrap();
    v.update(b"m").unwrap();
    assert!(!v.finish(&[]).unwrap());
}

#[test]
fn hash_names() {
    for n in [
        "SHA-512",
        "sha512",
        "Sha_512",
        "SHA-512/224",
        "sha512-224",
        "sha3_256",
    ] {
        assert!(noqtis::hash(n, b"abc", None).is_ok(), "{n}");
    }
}
