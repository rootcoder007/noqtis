// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
//! The Rust peers of dev/bench/run.sh: RustCrypto, ring, aws-lc-rs,
//! libcrux and the fips203/204/205 crates. Each operation runs for
//! BENCH_SECS seconds (at least once) and prints the line of JSON
//! dev/bench/bench.h prints; the crate versions come from Cargo.toml.

use std::hint::black_box;
use std::time::Instant;

const MSG: [u8; 32] = [0x5a; 32];
const BUF: [u8; 16384] = [0xa5; 16384];

struct B {
    secs: f64,
    algs: Vec<String>,
    lock: &'static str,
}

impl B {
    // the version Cargo.toml pins (`krate = "=x"` or `version = "=x"`)
    fn ver(&self, krate: &str) -> String {
        for l in self.lock.lines() {
            if l.starts_with(&format!("{} = ", krate)) {
                if let Some(i) = l.find("\"=") {
                    let r = &l[i + 2..];
                    return r[..r.find('"').unwrap_or(0)].to_string();
                }
            }
        }
        "?".to_string()
    }

    fn want(&self, alg: &str) -> bool {
        self.algs.is_empty() || self.algs.iter().any(|a| a == alg)
    }

    fn t(&self, lib: &str, krate: &str, alg: &str, op: &str, mut f: impl FnMut() -> bool) {
        // one call untimed: first-use set-up (CPU detection, tables)
        if !f() {
            eprintln!("{}: {} {} failed", lib, alg, op);
            return;
        }
        let t0 = Instant::now();
        let mut n = 0u64;
        let mut t;
        loop {
            if !f() {
                eprintln!("{}: {} {} failed", lib, alg, op);
                return;
            }
            n += 1;
            t = t0.elapsed().as_secs_f64();
            if t >= self.secs {
                break;
            }
        }
        println!(
            "{{\"lib\":\"{}\",\"version\":\"{}\",\"alg\":\"{}\",\"op\":\"{}\",\"ops_per_s\":{:.2}}}",
            lib,
            self.ver(krate),
            alg,
            op,
            n as f64 / t
        );
    }
}

fn rnd<const N: usize>() -> [u8; N] {
    let mut a = [0u8; N];
    rand::fill(&mut a[..]);
    a
}

// ---- RustCrypto ----

macro_rules! rc_kem {
    ($b:expr, $alg:expr, $k:ty) => {
        if $b.want($alg) {
            use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
            let l = "RustCrypto";
            $b.t(l, "ml-kem", $alg, "keygen", || {
                let _ = <$k>::generate_keypair();
                true
            });
            let (dk, ek) = <$k>::generate_keypair();
            let (ct, k1) = ek.encapsulate();
            $b.t(l, "ml-kem", $alg, "encaps", || {
                let _ = ek.encapsulate();
                true
            });
            $b.t(l, "ml-kem", $alg, "decaps", || dk.decapsulate(&ct) == k1);
        }
    };
}

fn rc_mldsa<P: ml_dsa::MlDsaParams>(b: &B, alg: &str) {
    use ml_dsa::{Generate, Keypair, Signer, SigningKey, Verifier};
    if !b.want(alg) {
        return;
    }
    let l = "RustCrypto";
    b.t(l, "ml-dsa", alg, "keygen", || {
        let _ = SigningKey::<P>::generate();
        true
    });
    let sk = SigningKey::<P>::generate();
    let vk = sk.verifying_key();
    let sig = sk.sign(&MSG);
    b.t(l, "ml-dsa", alg, "sign", || {
        let _ = sk.sign(&MSG);
        true
    });
    b.t(l, "ml-dsa", alg, "verify", || vk.verify(&MSG, &sig).is_ok());
}

fn rc_slh<P: slh_dsa::ParameterSet>(b: &B, alg: &str) {
    use slh_dsa::signature::{Keypair, RandomizedSigner, Verifier};
    use slh_dsa::SigningKey;
    if !b.want(alg) {
        return;
    }
    let l = "RustCrypto";
    let mut r = rand::rng();
    b.t(l, "slh-dsa", alg, "keygen", || {
        let _ = SigningKey::<P>::new(&mut r);
        true
    });
    let sk = SigningKey::<P>::new(&mut r);
    let vk = sk.verifying_key();
    let sig = sk.sign_with_rng(&mut r, &MSG);
    b.t(l, "slh-dsa", alg, "sign", || {
        let _ = sk.sign_with_rng(&mut r, &MSG);
        true
    });
    b.t(l, "slh-dsa", alg, "verify", || vk.verify(&MSG, &sig).is_ok());
}

fn rustcrypto(b: &B) {
    use sha2::Digest;
    rc_kem!(b, "ML-KEM-512", ml_kem::MlKem512);
    rc_kem!(b, "ML-KEM-768", ml_kem::MlKem768);
    rc_kem!(b, "ML-KEM-1024", ml_kem::MlKem1024);
    rc_mldsa::<ml_dsa::MlDsa44>(b, "ML-DSA-44");
    rc_mldsa::<ml_dsa::MlDsa65>(b, "ML-DSA-65");
    rc_mldsa::<ml_dsa::MlDsa87>(b, "ML-DSA-87");
    rc_slh::<slh_dsa::Shake128f>(b, "SLH-DSA-SHAKE-128f");
    rc_slh::<slh_dsa::Shake128s>(b, "SLH-DSA-SHAKE-128s");
    rc_slh::<slh_dsa::Shake256s>(b, "SLH-DSA-SHAKE-256s");
    rc_slh::<slh_dsa::Sha2_128f>(b, "SLH-DSA-SHA2-128f");
    rc_slh::<slh_dsa::Sha2_128s>(b, "SLH-DSA-SHA2-128s");
    let l = "RustCrypto";
    if b.want("Ed25519") {
        use ed25519_dalek::{Signer, SigningKey, Verifier};
        b.t(l, "ed25519-dalek", "Ed25519", "keygen", || {
            let _ = SigningKey::from_bytes(&rnd::<32>()).verifying_key();
            true
        });
        let sk = SigningKey::from_bytes(&rnd::<32>());
        let vk = sk.verifying_key();
        let sig = sk.sign(&MSG);
        b.t(l, "ed25519-dalek", "Ed25519", "sign", || {
            let _ = sk.sign(&MSG);
            true
        });
        b.t(l, "ed25519-dalek", "Ed25519", "verify", || vk.verify(&MSG, &sig).is_ok());
    }
    if b.want("Ed448") {
        use ed448_goldilocks::elliptic_curve::Generate;
        use ed448_goldilocks::signature::{Signer, Verifier};
        use ed448_goldilocks::SigningKey;
        b.t(l, "ed448-goldilocks", "Ed448", "keygen", || {
            let _ = SigningKey::generate().verifying_key();
            true
        });
        let sk = SigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign(&MSG);
        b.t(l, "ed448-goldilocks", "Ed448", "sign", || {
            let _ = sk.sign(&MSG);
            true
        });
        b.t(l, "ed448-goldilocks", "Ed448", "verify", || vk.verify(&MSG, &sig).is_ok());
    }
    if b.want("X25519") {
        use x25519_dalek::{PublicKey, StaticSecret};
        b.t(l, "x25519-dalek", "X25519", "keygen", || {
            let _ = PublicKey::from(&StaticSecret::from(rnd::<32>()));
            true
        });
        let a = StaticSecret::from(rnd::<32>());
        let p = PublicKey::from(&StaticSecret::from(rnd::<32>()));
        b.t(l, "x25519-dalek", "X25519", "derive", || a.diffie_hellman(&p).was_contributory());
    }
    if b.want("X448") {
        let p = x448::x448(rnd::<56>(), x448::X448_BASEPOINT_BYTES).unwrap();
        b.t(l, "x448", "X448", "keygen", || x448::x448(rnd::<56>(), x448::X448_BASEPOINT_BYTES).is_some());
        let a = rnd::<56>();
        b.t(l, "x448", "X448", "derive", || x448::x448(a, p).is_some());
    }
    if b.want("SHA-256") {
        b.t(l, "sha2", "SHA-256", "hash", || black_box(sha2::Sha256::digest(black_box(&BUF[..])))[0] != 7 || true);
    }
    if b.want("SHA-512") {
        b.t(l, "sha2", "SHA-512", "hash", || black_box(sha2::Sha512::digest(black_box(&BUF[..])))[0] != 7 || true);
    }
    if b.want("SHA3-256") {
        b.t(l, "sha3", "SHA3-256", "hash", || black_box(sha3::Sha3_256::digest(black_box(&BUF[..])))[0] != 7 || true);
    }
    if b.want("SHAKE128") {
        use shake::digest::{ExtendableOutput, Update, XofReader};
        b.t(l, "shake", "SHAKE128", "hash", || {
            let mut h = shake::Shake128::default();
            h.update(black_box(&BUF[..]));
            let mut o = [0u8; 32];
            h.finalize_xof().read(&mut o);
            black_box(o);
            true
        });
    }
    if b.want("SHAKE256") {
        use shake::digest::{ExtendableOutput, Update, XofReader};
        b.t(l, "shake", "SHAKE256", "hash", || {
            let mut h = shake::Shake256::default();
            h.update(black_box(&BUF[..]));
            let mut o = [0u8; 64];
            h.finalize_xof().read(&mut o);
            black_box(o);
            true
        });
    }
}

// ---- ring ----

fn ring(b: &B) {
    use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
    let l = "ring";
    let k = "ring";
    if b.want("Ed25519") {
        b.t(l, k, "Ed25519", "keygen", || Ed25519KeyPair::from_seed_unchecked(&rnd::<32>()).is_ok());
        let kp = Ed25519KeyPair::from_seed_unchecked(&rnd::<32>()).unwrap();
        let sig = kp.sign(&MSG);
        b.t(l, k, "Ed25519", "sign", || kp.sign(&MSG).as_ref().len() == 64);
        let pk = UnparsedPublicKey::new(&ED25519, kp.public_key().as_ref().to_vec());
        b.t(l, k, "Ed25519", "verify", || pk.verify(&MSG, sig.as_ref()).is_ok());
    }
    if b.want("X25519") {
        use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
        let rng = ring::rand::SystemRandom::new();
        b.t(l, k, "X25519", "keygen", || {
            EphemeralPrivateKey::generate(&X25519, &rng).and_then(|s| s.compute_public_key()).is_ok()
        });
        let p = EphemeralPrivateKey::generate(&X25519, &rng).unwrap().compute_public_key().unwrap();
        let pk = UnparsedPublicKey::new(&X25519, p.as_ref().to_vec());
        // ring's X25519 key is used once: a fresh one per agreement, so
        // derive here also counts one key generation
        b.t(l, k, "X25519", "derive", || {
            let s = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
            agree_ephemeral(s, &pk, |_| ()).is_ok()
        });
    }
    if b.want("SHA-256") {
        b.t(l, k, "SHA-256", "hash", || ring::digest::digest(&ring::digest::SHA256, black_box(&BUF[..])).as_ref().len() == 32);
    }
    if b.want("SHA-512") {
        b.t(l, k, "SHA-512", "hash", || ring::digest::digest(&ring::digest::SHA512, black_box(&BUF[..])).as_ref().len() == 64);
    }
}

// ---- aws-lc-rs ----

fn awslc(b: &B) {
    use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_1024, ML_KEM_512, ML_KEM_768};
    let l = "aws-lc-rs";
    let k = "aws-lc-rs";
    for (alg, a) in [("ML-KEM-512", &ML_KEM_512), ("ML-KEM-768", &ML_KEM_768), ("ML-KEM-1024", &ML_KEM_1024)] {
        if !b.want(alg) {
            continue;
        }
        b.t(l, k, alg, "keygen", || DecapsulationKey::generate(a).and_then(|d| d.encapsulation_key()).is_ok());
        let dk = DecapsulationKey::generate(a).unwrap();
        let ek: EncapsulationKey = dk.encapsulation_key().unwrap();
        let (ct, _) = ek.encapsulate().unwrap();
        b.t(l, k, alg, "encaps", || ek.encapsulate().is_ok());
        b.t(l, k, alg, "decaps", || dk.decapsulate(ct.as_ref().into()).is_ok());
    }
    {
        use aws_lc_rs::signature::{
            KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65,
            ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
        };
        for (alg, s, v) in [
            ("ML-DSA-44", &ML_DSA_44_SIGNING, &ML_DSA_44),
            ("ML-DSA-65", &ML_DSA_65_SIGNING, &ML_DSA_65),
            ("ML-DSA-87", &ML_DSA_87_SIGNING, &ML_DSA_87),
        ] {
            if !b.want(alg) {
                continue;
            }
            b.t(l, k, alg, "keygen", || PqdsaKeyPair::generate(s).is_ok());
            let kp = PqdsaKeyPair::generate(s).unwrap();
            let mut sig = vec![0u8; s.signature_len()];
            kp.sign(&MSG, &mut sig).unwrap();
            b.t(l, k, alg, "sign", || kp.sign(&MSG, &mut sig).is_ok());
            let pk = UnparsedPublicKey::new(v, kp.public_key().as_ref().to_vec());
            b.t(l, k, alg, "verify", || pk.verify(&MSG, &sig).is_ok());
        }
    }
    if b.want("Ed25519") {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
        b.t(l, k, "Ed25519", "keygen", || Ed25519KeyPair::generate().is_ok());
        let kp = Ed25519KeyPair::generate().unwrap();
        let sig = kp.sign(&MSG);
        b.t(l, k, "Ed25519", "sign", || kp.sign(&MSG).as_ref().len() == 64);
        let pk = UnparsedPublicKey::new(&ED25519, kp.public_key().as_ref().to_vec());
        b.t(l, k, "Ed25519", "verify", || pk.verify(&MSG, sig.as_ref()).is_ok());
    }
    if b.want("X25519") {
        use aws_lc_rs::agreement::{agree, PrivateKey, UnparsedPublicKey, X25519};
        b.t(l, k, "X25519", "keygen", || PrivateKey::generate(&X25519).and_then(|s| s.compute_public_key()).is_ok());
        let a = PrivateKey::generate(&X25519).unwrap();
        let p = PrivateKey::generate(&X25519).unwrap().compute_public_key().unwrap();
        let pk = UnparsedPublicKey::new(&X25519, p.as_ref().to_vec());
        b.t(l, k, "X25519", "derive", || agree(&a, &pk, aws_lc_rs::error::Unspecified, |_| Ok(())).is_ok());
    }
    use aws_lc_rs::digest;
    for (alg, a) in [
        ("SHA-256", &digest::SHA256),
        ("SHA-512", &digest::SHA512),
        ("SHA3-256", &digest::SHA3_256),
    ] {
        if b.want(alg) {
            b.t(l, k, alg, "hash", || digest::digest(a, black_box(&BUF[..])).as_ref().len() > 0);
        }
    }
}

// ---- libcrux ----

fn libcrux(b: &B) {
    let l = "libcrux";
    macro_rules! kem {
        ($alg:expr, $m:ident) => {
            if b.want($alg) {
                use libcrux_ml_kem::$m;
                b.t(l, "libcrux-ml-kem", $alg, "keygen", || {
                    let _ = $m::generate_key_pair(rnd());
                    true
                });
                let kp = $m::generate_key_pair(rnd());
                let (ct, k1) = $m::encapsulate(kp.public_key(), rnd());
                b.t(l, "libcrux-ml-kem", $alg, "encaps", || {
                    let _ = $m::encapsulate(kp.public_key(), rnd());
                    true
                });
                b.t(l, "libcrux-ml-kem", $alg, "decaps", || $m::decapsulate(kp.private_key(), &ct) == k1);
            }
        };
    }
    kem!("ML-KEM-512", mlkem512);
    kem!("ML-KEM-768", mlkem768);
    kem!("ML-KEM-1024", mlkem1024);
    macro_rules! dsa {
        ($alg:expr, $m:ident) => {
            if b.want($alg) {
                use libcrux_ml_dsa::$m;
                b.t(l, "libcrux-ml-dsa", $alg, "keygen", || {
                    let _ = $m::generate_key_pair(rnd());
                    true
                });
                let kp = $m::generate_key_pair(rnd());
                let sig = $m::sign(&kp.signing_key, &MSG, b"", rnd()).unwrap();
                b.t(l, "libcrux-ml-dsa", $alg, "sign", || $m::sign(&kp.signing_key, &MSG, b"", rnd()).is_ok());
                b.t(l, "libcrux-ml-dsa", $alg, "verify", || {
                    $m::verify(&kp.verification_key, &MSG, b"", &sig).is_ok()
                });
            }
        };
    }
    dsa!("ML-DSA-44", ml_dsa_44);
    dsa!("ML-DSA-65", ml_dsa_65);
    dsa!("ML-DSA-87", ml_dsa_87);
    if b.want("Ed25519") {
        b.t(l, "libcrux-ed25519", "Ed25519", "keygen", || {
            let mut pk = [0u8; 32];
            libcrux_ed25519::secret_to_public(&mut pk, &rnd::<32>());
            true
        });
        let sk = rnd::<32>();
        let mut pk = [0u8; 32];
        libcrux_ed25519::secret_to_public(&mut pk, &sk);
        let sig = libcrux_ed25519::sign(&MSG, &sk).unwrap();
        b.t(l, "libcrux-ed25519", "Ed25519", "sign", || libcrux_ed25519::sign(&MSG, &sk).is_ok());
        b.t(l, "libcrux-ed25519", "Ed25519", "verify", || libcrux_ed25519::verify(&MSG, &pk, &sig).is_ok());
    }
    if b.want("X25519") {
        b.t(l, "libcrux-curve25519", "X25519", "keygen", || {
            let mut pk = [0u8; 32];
            libcrux_curve25519::secret_to_public(&mut pk, &rnd::<32>());
            true
        });
        let a = rnd::<32>();
        let mut p = [0u8; 32];
        libcrux_curve25519::secret_to_public(&mut p, &rnd::<32>());
        b.t(l, "libcrux-curve25519", "X25519", "derive", || {
            let mut s = [0u8; 32];
            libcrux_curve25519::ecdh(&mut s, &p, &a).is_ok()
        });
    }
    if b.want("SHA3-256") {
        b.t(l, "libcrux-sha3", "SHA3-256", "hash", || black_box(libcrux_sha3::sha256(black_box(&BUF[..])))[0] != 7 || true);
    }
    if b.want("SHAKE128") {
        b.t(l, "libcrux-sha3", "SHAKE128", "hash", || black_box(libcrux_sha3::shake128::<32>(black_box(&BUF[..])))[0] != 7 || true);
    }
    if b.want("SHAKE256") {
        b.t(l, "libcrux-sha3", "SHAKE256", "hash", || black_box(libcrux_sha3::shake256::<64>(black_box(&BUF[..])))[0] != 7 || true);
    }
}

// ---- fips203, fips204, fips205 ----

fn fips(b: &B) {
    let l = "fips20x";
    macro_rules! kem {
        ($alg:expr, $m:ident) => {
            if b.want($alg) {
                use fips203::traits::{Decaps, Encaps, KeyGen};
                use fips203::$m;
                b.t(l, "fips203", $alg, "keygen", || $m::KG::try_keygen().is_ok());
                let (ek, dk) = $m::KG::try_keygen().unwrap();
                let (k1, ct) = ek.try_encaps().unwrap();
                b.t(l, "fips203", $alg, "encaps", || ek.try_encaps().is_ok());
                b.t(l, "fips203", $alg, "decaps", || dk.try_decaps(&ct).map(|k| k == k1).unwrap_or(false));
            }
        };
    }
    kem!("ML-KEM-512", ml_kem_512);
    kem!("ML-KEM-768", ml_kem_768);
    kem!("ML-KEM-1024", ml_kem_1024);
    macro_rules! dsa {
        ($krate:ident, $alg:expr, $m:ident, $($h:expr)?) => {
            if b.want($alg) {
                use $krate::traits::{Signer, Verifier};
                use $krate::$m;
                let kn = stringify!($krate);
                b.t(l, kn, $alg, "keygen", || $m::try_keygen().is_ok());
                let (pk, sk) = $m::try_keygen().unwrap();
                let sig = sk.try_sign(&MSG, b"" $(, $h)?).unwrap();
                b.t(l, kn, $alg, "sign", || sk.try_sign(&MSG, b"" $(, $h)?).is_ok());
                b.t(l, kn, $alg, "verify", || pk.verify(&MSG, &sig, b""));
            }
        };
    }
    dsa!(fips204, "ML-DSA-44", ml_dsa_44,);
    dsa!(fips204, "ML-DSA-65", ml_dsa_65,);
    dsa!(fips204, "ML-DSA-87", ml_dsa_87,);
    dsa!(fips205, "SLH-DSA-SHAKE-128f", slh_dsa_shake_128f, true);
    dsa!(fips205, "SLH-DSA-SHAKE-128s", slh_dsa_shake_128s, true);
    dsa!(fips205, "SLH-DSA-SHAKE-256s", slh_dsa_shake_256s, true);
    dsa!(fips205, "SLH-DSA-SHA2-128f", slh_dsa_sha2_128f, true);
    dsa!(fips205, "SLH-DSA-SHA2-128s", slh_dsa_sha2_128s, true);
}

fn main() {
    let b = B {
        secs: std::env::var("BENCH_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(1.0),
        algs: std::env::var("BENCH_ALGS")
            .map(|s| s.split_whitespace().map(String::from).collect())
            .unwrap_or_default(),
        lock: include_str!("../Cargo.toml"),
    };
    let which: Vec<String> = std::env::args().skip(1).collect();
    let on = |n: &str| which.is_empty() || which.iter().any(|w| w == n);
    if on("rustcrypto") {
        rustcrypto(&b);
    }
    if on("ring") {
        ring(&b);
    }
    if on("aws-lc-rs") {
        awslc(&b);
    }
    if on("libcrux") {
        libcrux(&b);
    }
    if on("fips") {
        fips(&b);
    }
}
