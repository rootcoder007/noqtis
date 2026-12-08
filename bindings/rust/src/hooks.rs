// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
//! Hooks the library calls during a call: progress, a stop request, the
//! temporary files it writes through, and the random source.
//!
//! [`with`] sets them for the time a closure runs and sets the ones
//! before back when it returns. A hook runs on the thread doing the work
//! and must be `Send + Sync`: the hooks are those of the whole process,
//! and a call made on another thread while they are set uses them too.
//! A panic in a hook never unwinds through the library: it is caught,
//! the library is asked to stop at its next check, and [`with`] resumes
//! it once the closure has returned. A random source that fails (returns
//! `false` or panics) makes the call fail with [`Code::Rand`](crate::Code);
//! the library never falls back to another source.
//!
//! `rng` is for tests and deterministic test vectors only: every key,
//! signature, salt and nonce made while it is set comes from it. The
//! allocation hook (nqsetal) is not offered: Rust owns its memory, and
//! the library's allocator is the one it wipes.
//!
//! ```
//! use noqtis::hooks::{self, Hooks};
//!
//! let fixed = Hooks {
//!     rng: Some(Box::new(|b: &mut [u8]| {
//!         b.iter_mut().enumerate().for_each(|(i, x)| *x = i as u8);
//!         true
//!     })),
//!     ..Hooks::default()
//! };
//! let r = hooks::with(fixed, || noqtis::random(4))?;
//! assert_eq!(r, [0, 1, 2, 3]);
//! # Ok::<(), noqtis::Error>(())
//! ```

use crate::ffi;
use std::any::Any;
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

/// The stage a progress report is of. Without a progress hook the library
/// draws its own bar on standard error when that is a terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stage {
    /// The bytes of the files a seal or a check hashes.
    Hash,
    /// The trees of an SLH-DSA signature.
    Sign,
    /// The slices of an Argon2id derivation (a key under a passphrase).
    Kdf,
    /// Bytes encrypted or decrypted.
    Data,
}

/// What happens to a temporary file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tmp {
    /// It is about to be made.
    Pre,
    /// It was made (the library's file).
    New,
    /// It was not made (never the library's file).
    Not,
    /// It was renamed into place or removed.
    End,
}

/// The hooks; each `None` when not wanted.
#[derive(Default)]
#[allow(clippy::type_complexity)]
pub struct Hooks {
    /// The stage, the work done and the total, `done` from 0 to `total`.
    pub progress: Option<Box<dyn Fn(Stage, u64, u64) + Send + Sync>>,
    /// Asked as the files are hashed; `true` ends the call with
    /// [`Code::Stopped`](crate::Code). It must be quick and must not call
    /// noqtis.
    pub stop: Option<Box<dyn Fn() -> bool + Send + Sync>>,
    /// Told of each temporary file a seal, a timestamp or a data record
    /// is written through.
    pub tmp: Option<Box<dyn Fn(Tmp, &Path) + Send + Sync>>,
    /// Fills the buffer with random bytes and returns `true`, or returns
    /// `false` when it cannot.
    pub rng: Option<Box<dyn Fn(&mut [u8]) -> bool + Send + Sync>>,
}

impl std::fmt::Debug for Hooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hooks")
    }
}

struct State {
    h: Option<Arc<Hooks>>,
    panic: Option<Box<dyn Any + Send>>,
    bad: bool,
}

static ST: Mutex<State> = Mutex::new(State {
    h: None,
    panic: None,
    bad: false,
});

fn st() -> MutexGuard<'static, State> {
    ST.lock().unwrap_or_else(|e| e.into_inner())
}

// the hooks set, or None once one has failed
fn cur() -> Option<Arc<Hooks>> {
    let s = st();
    if s.bad {
        None
    } else {
        s.h.clone()
    }
}

fn keep(p: Box<dyn Any + Send>) {
    let mut s = st();
    if s.panic.is_none() && !s.bad {
        s.panic = Some(p);
    }
    s.bad = true;
}

// runs f, keeping a panic; None after one
fn run<T>(f: impl FnOnce() -> T) -> Option<T> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => Some(v),
        Err(p) => {
            keep(p);
            None
        }
    }
}

extern "C" fn prog(stage: c_int, done: u64, total: u64, _: *mut c_void) {
    if let Some(f) = cur().filter(|h| h.progress.is_some()) {
        let s = match stage {
            2 => Stage::Sign,
            3 => Stage::Kdf,
            4 => Stage::Data,
            _ => Stage::Hash,
        };
        run(|| (f.progress.as_ref().unwrap())(s, done, total));
    }
}

extern "C" fn stop(_: *mut c_void) -> c_int {
    let Some(h) = cur() else {
        return 1; // a hook failed
    };
    match &h.stop {
        None => 0,
        Some(f) => run(f).unwrap_or(true) as c_int,
    }
}

extern "C" fn tmp(ev: c_int, path: *const c_char, _: *mut c_void) {
    let e = match ev {
        0 => Tmp::Pre,
        1 => Tmp::New,
        2 => Tmp::Not,
        _ => Tmp::End,
    };
    if let Some(h) = cur().filter(|h| h.tmp.is_some()) {
        // SAFETY: the library passes a NUL-terminated path
        let b = unsafe { CStr::from_ptr(path) }.to_bytes();
        #[cfg(unix)]
        let p = Path::new(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b));
        #[cfg(not(unix))]
        let s = String::from_utf8_lossy(b);
        #[cfg(not(unix))]
        let p = Path::new(&*s);
        run(|| (h.tmp.as_ref().unwrap())(e, p));
    }
}

extern "C" fn rng(buf: *mut u8, len: usize, _: *mut c_void) -> c_int {
    let Some(h) = cur().filter(|h| h.rng.is_some()) else {
        return 1;
    };
    let b: &mut [u8] = if len == 0 {
        &mut []
    } else {
        // SAFETY: the library gives len writable bytes at buf
        unsafe { std::slice::from_raw_parts_mut(buf, len) }
    };
    (!run(|| (h.rng.as_ref().unwrap())(b)).unwrap_or(false)) as c_int
}

fn install(h: Option<&Hooks>) {
    let any = h.is_some_and(|h| {
        h.progress.is_some() || h.stop.is_some() || h.tmp.is_some() || h.rng.is_some()
    });
    let has = |f: fn(&Hooks) -> bool| h.is_some_and(f);
    // SAFETY: the functions are 'static; the user pointers are unused
    unsafe {
        ffi::nqsetprog(
            has(|h| h.progress.is_some()).then_some(prog as ffi::Progfn),
            std::ptr::null_mut(),
        );
        ffi::nqsetstop(any.then_some(stop as ffi::Stopfn), std::ptr::null_mut());
        let t = has(|h| h.tmp.is_some()).then_some(tmp as ffi::Tmpfn);
        ffi::nqsettmp(t, std::ptr::null_mut());
        ffi::nqdsettmp(t, std::ptr::null_mut());
        ffi::nqsetrng(
            has(|h| h.rng.is_some()).then_some(rng as ffi::Rngfn),
            std::ptr::null_mut(),
        );
    }
}

/// Runs `f` with the hooks `h` set, then sets the ones before back. A
/// panic of a hook is resumed here once `f` has returned (or, when `f`
/// panics too, `f`'s is).
pub fn with<R>(h: Hooks, f: impl FnOnce() -> R) -> R {
    let new = Arc::new(h);
    let old = {
        let mut s = st();
        s.bad = false;
        s.panic = None;
        s.h.replace(new.clone())
    };
    install(Some(&new));
    let r = catch_unwind(AssertUnwindSafe(f));
    let p = {
        let mut s = st();
        s.bad = false;
        s.h = old.clone();
        s.panic.take()
    };
    install(old.as_deref());
    match r {
        Err(e) => resume_unwind(e),
        Ok(v) => {
            if let Some(p) = p {
                resume_unwind(p);
            }
            v
        }
    }
}
