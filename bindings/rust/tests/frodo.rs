// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
//! FrodoKEM, eFrodoKEM, X-Wing and the FrodoKEM hybrids: names and sizes,
//! the first X-Wing vector of draft-connolly-cfrg-xwing-kem-11, round
//! trips, sealing, and the refusal to seal to an eFrodoKEM key.

use noqtis::kem;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn sizes() {
    for (n, pk, sk, ct, ss) in [
        ("FrodoKEM-640-AES", 9616, 19888, 9752, 16),
        ("FrodoKEM-976-SHAKE", 15632, 31296, 15792, 24),
        ("FrodoKEM-1344-AES", 21520, 43088, 21696, 32),
        ("eFrodoKEM-640-SHAKE", 9616, 19888, 9720, 16),
        ("X-Wing", 1216, 32, 1120, 32),
        ("X25519-FrodoKEM-640-SHAKE", 9648, 64, 9784, 16),
        ("X448-FrodoKEM-976-SHAKE", 15688, 96, 15848, 24),
        ("X448-FrodoKEM-1344-SHAKE", 21576, 112, 21752, 32),
    ] {
        let a = noqtis::alg(n).unwrap();
        assert_eq!((a.pk, a.sk, a.ct, a.ss), (pk, sk, ct, ss), "{n}");
    }
}

#[test]
fn xwing_vector() {
    let sk0 = unhex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    let es = unhex(concat!(
        "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2",
        "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2"
    ));
    let ss0 = unhex("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384");
    let (pk, sk) = kem::keygen("X-Wing", Some(&sk0)).unwrap();
    assert_eq!(sk, sk0);
    let (ct, ss) = kem::encap("X-Wing", &pk, Some(&es)).unwrap();
    assert_eq!(ss, ss0);
    assert_eq!(kem::decap("X-Wing", &sk, &ct).unwrap(), ss0);
}

#[test]
fn round_trips_and_seal() {
    let msg = b"lattice ".repeat(300);
    for n in [
        "FrodoKEM-640-SHAKE",
        "eFrodoKEM-640-AES",
        "X25519-FrodoKEM-640-SHAKE",
    ] {
        let (pk, sk) = kem::keygen(n, None).unwrap();
        let (ct, ss) = kem::encap(n, &pk, None).unwrap();
        assert_eq!(kem::decap(n, &sk, &ct).unwrap(), ss, "{n}");
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_ne!(kem::decap(n, &sk, &bad).unwrap(), ss, "{n}");
        if n.starts_with('e') {
            assert!(kem::seal(n, &pk, &msg, b"").is_err());
            continue;
        }
        let s = kem::seal(n, &pk, &msg, b"c").unwrap();
        assert_eq!(kem::open(n, &sk, &s, b"c").unwrap(), msg);
        let mut out = Vec::new();
        kem::enbox(n, &pk, &mut &msg[..], &mut out, b"", 1024).unwrap();
        let mut back = Vec::new();
        kem::unbox(n, &sk, &mut &out[..], &mut back, b"").unwrap();
        assert_eq!(back, msg);
    }
}
