// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
//! The hooks: progress, a stop request, temporary files and the random
//! source, and what happens when a hook panics. The hooks are those of
//! the process, so the tests run one at a time under a lock.

use noqtis::hooks::{self, Hooks, Stage, Tmp};
use noqtis::{cap, sign, Code};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

static ONE: Mutex<()> = Mutex::new(());

fn capsule(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nqrshk{}{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("a.txt"), "a result").unwrap();
    let b: Vec<u8> = (0..40000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(d.join("b.bin"), b).unwrap();
    d
}

fn opts(pk: &[u8]) -> cap::Opts {
    cap::Opts {
        trust: Some(pk.to_vec()),
        ..Default::default()
    }
}

#[test]
fn progress_tmp_stop() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let d = capsule("p");
    let (pk, sk) = sign::keygen("ML-DSA-65", None).unwrap();
    let st = Arc::new(Mutex::new(Vec::new()));
    let ev = Arc::new(Mutex::new(Vec::new()));
    let (s2, e2) = (st.clone(), ev.clone());
    let h = Hooks {
        progress: Some(Box::new(move |s, a, b| s2.lock().unwrap().push((s, a, b)))),
        tmp: Some(Box::new(move |e, p| {
            assert!(!p.as_os_str().is_empty());
            e2.lock().unwrap().push(e)
        })),
        ..Hooks::default()
    };
    hooks::with(h, || cap::seal(&d, "ML-DSA-65", &sk, &pk, None)).unwrap();
    let s = st.lock().unwrap().clone();
    assert!(s.iter().all(|x| x.0 == Stage::Hash));
    let l = s.last().unwrap();
    assert_eq!(l.1, l.2);
    let e = ev.lock().unwrap().clone();
    assert!(e.contains(&Tmp::Pre) && e.contains(&Tmp::New) && e.contains(&Tmp::End));
    assert!(cap::check(&d, &opts(&pk)).unwrap().ok());
    // set back when with returns
    st.lock().unwrap().clear();
    cap::check(&d, &opts(&pk)).unwrap();
    assert!(st.lock().unwrap().is_empty());
    let no = || Hooks {
        stop: Some(Box::new(|| false)),
        ..Hooks::default()
    };
    assert!(hooks::with(no(), || cap::check(&d, &opts(&pk)))
        .unwrap()
        .ok());
    let yes = || Hooks {
        stop: Some(Box::new(|| true)),
        ..Hooks::default()
    };
    let r = hooks::with(yes(), || cap::check(&d, &opts(&pk)));
    assert_eq!(r.unwrap_err().kind(), Code::Stopped);
    std::fs::remove_file(d.join("noqtis.json")).unwrap();
    std::fs::remove_file(d.join("noqtis.sig")).unwrap();
    let r = hooks::with(yes(), || cap::seal(&d, "ML-DSA-65", &sk, &pk, None));
    assert_eq!(r.unwrap_err().kind(), Code::Stopped);
    assert!(!d.join("noqtis.sig").exists());
    // the stages of an SLH-DSA signature
    let (_, ssk) = sign::keygen("SLH-DSA-SHA2-128f", None).unwrap();
    let st2 = Arc::new(Mutex::new(Vec::new()));
    let s3 = st2.clone();
    let h = Hooks {
        progress: Some(Box::new(move |s, _, _| s3.lock().unwrap().push(s))),
        ..Hooks::default()
    };
    hooks::with(h, || {
        sign::sign("SLH-DSA-SHA2-128f", &ssk, b"m", &sign::Opts::default())
    })
    .unwrap();
    assert!(st2.lock().unwrap().contains(&Stage::Sign));
    assert_eq!(format!("{:?}", Hooks::default()), "Hooks");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_hook_that_panics() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let d = capsule("x");
    let (pk, sk) = sign::keygen("ML-DSA-65", None).unwrap();
    let mk = |w: u8| match w {
        0 => Hooks {
            progress: Some(Box::new(|_, _, _| panic!("boom"))),
            ..Hooks::default()
        },
        1 => Hooks {
            stop: Some(Box::new(|| panic!("boom"))),
            ..Hooks::default()
        },
        _ => Hooks {
            tmp: Some(Box::new(|_, _| panic!("boom"))),
            ..Hooks::default()
        },
    };
    for w in 0..3u8 {
        let code = Arc::new(Mutex::new(None));
        let c2 = code.clone();
        let (dd, s, p) = (d.clone(), sk.clone(), pk.clone());
        let r = catch_unwind(AssertUnwindSafe(|| {
            hooks::with(mk(w), move || {
                let r = cap::seal(&dd, "ML-DSA-65", &s, &p, None);
                *c2.lock().unwrap() = Some(r.map_err(|e| e.kind()));
            })
        }));
        let m = r.unwrap_err();
        assert_eq!(m.downcast_ref::<&str>(), Some(&"boom"));
        let got = code.lock().unwrap().take().unwrap();
        if w < 2 {
            // stopped before anything was written
            assert_eq!(got, Err(Code::Stopped));
            assert!(!d.join("noqtis.sig").exists());
        } else {
            // the temporary files come after the hashing: the seal is made
            assert_eq!(got, Ok(()));
            assert!(cap::check(&d, &opts(&pk)).unwrap().ok());
        }
    }
    // a panic of the closure itself goes on
    let r = catch_unwind(|| hooks::with(Hooks::default(), || panic!("own")));
    assert_eq!(r.unwrap_err().downcast_ref::<&str>(), Some(&"own"));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn rng() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let fixed = || Hooks {
        rng: Some(Box::new(|b: &mut [u8]| {
            b.iter_mut().enumerate().for_each(|(i, x)| *x = i as u8);
            true
        })),
        ..Hooks::default()
    };
    assert_eq!(
        hooks::with(fixed(), || noqtis::random(4)).unwrap(),
        [0, 1, 2, 3]
    );
    let a = hooks::with(fixed(), || sign::keygen("ML-DSA-65", None)).unwrap();
    let b = hooks::with(fixed(), || sign::keygen("ML-DSA-65", None)).unwrap();
    assert_eq!(a, b);
    assert_ne!(noqtis::random(16).unwrap(), noqtis::random(16).unwrap());
    let no = Hooks {
        rng: Some(Box::new(|_: &mut [u8]| false)),
        ..Hooks::default()
    };
    let r = hooks::with(no, || noqtis::random(4));
    assert_eq!(r.unwrap_err().kind(), Code::Rand);
    let r = catch_unwind(|| {
        hooks::with(
            Hooks {
                rng: Some(Box::new(|_: &mut [u8]| panic!("no entropy"))),
                ..Hooks::default()
            },
            || noqtis::random(4),
        )
    });
    assert_eq!(r.unwrap_err().downcast_ref::<&str>(), Some(&"no entropy"));
    // nested: the outer hooks come back
    let zero = Hooks {
        rng: Some(Box::new(|b: &mut [u8]| {
            b.fill(0);
            true
        })),
        ..Hooks::default()
    };
    let r = hooks::with(fixed(), || {
        assert_eq!(hooks::with(zero, || noqtis::random(2)).unwrap(), [0, 0]);
        noqtis::random(2)
    });
    assert_eq!(r.unwrap(), [0, 1]);
    // an empty request
    assert!(hooks::with(fixed(), || noqtis::random(0))
        .unwrap()
        .is_empty());
}
