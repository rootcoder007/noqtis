// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
//! Environment snapshots (noqtis-env-1, noqtis-env(5)): the machine
//! results were made on. [`snapshot`] takes one, [`put`] writes one into
//! a capsule folder as `noqtis.env.json` for a seal to cover ([`seal`]
//! does both), [`like`] takes one the way a recorded one was taken, and
//! [`diff`] lists what differs between two.
//!
//! On Linux a snapshot holds the host and its OS release, packages
//! (dpkg, pacman, rpm), sysctls, the SHA-256 of `/etc/os-release` and of
//! the files a config names, the environment variables it names, and
//! mounts; elsewhere the system, its version and the machine, with notes
//! saying what was not read. The host name, systemd units and listening
//! sockets are off unless a flag asks for them; no environment variable
//! is recorded unless the config names it, and files are only hashed.

use crate::cap::cpath;
use crate::{ffi, Error, Result};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::path::Path;
use std::ptr;

/// The host name.
pub const HOST: u32 = 1;
/// Systemd units.
pub const UNITS: u32 = 2;
/// Listening sockets.
pub const NET: u32 = 4;
/// Leave out packages.
pub const NO_PKG: u32 = 0x100;
/// Leave out sysctls.
pub const NO_SYS: u32 = 0x200;
/// Leave out the hashed files.
pub const NO_CFG: u32 = 0x400;
/// Leave out environment variables.
pub const NO_ENV: u32 = 0x800;
/// Leave out units.
pub const NO_UNIT: u32 = 0x1000;
/// Leave out listening sockets.
pub const NO_NET: u32 = 0x2000;
/// Leave out mounts.
pub const NO_MNT: u32 = 0x4000;
/// The snapshot's file name in a capsule folder.
pub const FILE: &str = "noqtis.env.json";

const WHY: usize = 600;

/// One difference between two snapshots: the part, the key within it,
/// and the value in each (`None` where one has none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffRow {
    /// The part: "host", "packages", "sysctls", ...
    pub section: String,
    /// The member or element's key ("" for a whole part).
    pub key: String,
    /// The value in the first snapshot.
    pub was: Option<String>,
    /// The value in the second snapshot.
    pub now: Option<String>,
}

fn fail(code: c_int, why: &[c_char]) -> Error {
    // SAFETY: the library NUL-terminates why (it was zeroed before)
    let w = unsafe { CStr::from_ptr(why.as_ptr()) }.to_string_lossy();
    if w.is_empty() {
        Error::new(code)
    } else {
        Error::why(code, w.into_owned())
    }
}

fn cs(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| Error::why(-1, "a string with a NUL byte"))
}

/// Text from f, in a buffer grown until it fits: a machine can change
/// between two calls.
fn grow(mut f: impl FnMut(*mut c_char, usize, &mut usize, *mut c_char) -> c_int) -> Result<String> {
    let mut why = [0 as c_char; WHY];
    let mut cap = 1usize << 20;
    let mut rc = -2;
    for _ in 0..4 {
        let mut b = vec![0u8; cap];
        let mut n = 0usize;
        rc = f(b.as_mut_ptr() as *mut c_char, cap, &mut n, why.as_mut_ptr());
        if rc == 0 {
            b.truncate(n);
            return String::from_utf8(b).map_err(|_| Error::new(-4));
        }
        if rc != -2 {
            break;
        }
        cap = n + n / 4 + 4096;
    }
    Err(fail(rc, &why))
}

fn opt(s: Option<&str>) -> Result<Option<CString>> {
    s.map(cs).transpose()
}

/// The snapshot of this machine as canonical JSON. `config` is JSON text
/// with `config_paths`, `env_keys` and `skip`; `flags` any of the
/// constants of this module.
pub fn snapshot(config: Option<&str>, flags: u32) -> Result<String> {
    snapshot_at(None, config, flags)
}

/// [`snapshot`] with every file read under `root` (a copy of a machine's
/// `/proc` and `/etc`); no program is run then.
pub fn snapshot_at(root: Option<&Path>, config: Option<&str>, flags: u32) -> Result<String> {
    let r = root.map(cpath).transpose()?;
    let c = opt(config)?;
    let cn = config.map_or(0, str::len);
    grow(|o, cap, n, w| {
        // SAFETY: valid strings (or NULL) and buffers
        unsafe {
            ffi::nqdenv(
                r.as_ref().map_or(ptr::null(), |x| x.as_ptr()),
                c.as_ref().map_or(ptr::null(), |x| x.as_ptr()),
                cn,
                flags,
                o,
                cap,
                n,
                w,
                WHY,
            )
        }
    })
}

/// Writes the snapshot into the folder `dir` as `noqtis.env.json`, so
/// that a seal made next covers it.
pub fn put(dir: impl AsRef<Path>, config: Option<&str>, flags: u32) -> Result<()> {
    let d = cpath(dir.as_ref())?;
    let c = opt(config)?;
    let mut why = [0 as c_char; WHY];
    // SAFETY: valid strings (or NULL) and buffer
    let rc = unsafe {
        ffi::nqdenvput(
            d.as_ptr(),
            ptr::null(),
            c.as_ref().map_or(ptr::null(), |x| x.as_ptr()),
            config.map_or(0, str::len),
            flags,
            why.as_mut_ptr(),
            WHY,
        )
    };
    if rc != 0 {
        return Err(fail(rc, &why));
    }
    Ok(())
}

/// Writes the snapshot into `dir` ([`put`]) and seals it
/// ([`crate::cap::seal`]), so that the seal covers it.
pub fn seal(
    dir: impl AsRef<Path>,
    alg: &str,
    sk: &[u8],
    pk: &[u8],
    meta: Option<&str>,
    config: Option<&str>,
    flags: u32,
) -> Result<()> {
    put(dir.as_ref(), config, flags)?;
    crate::cap::seal(dir, alg, sk, pk, meta)
}

/// A snapshot of this machine (under `root`) taken as `recorded` was:
/// the same parts, files and variables.
pub fn like(recorded: &str, root: Option<&Path>) -> Result<String> {
    let a = cs(recorded)?;
    let r = root.map(cpath).transpose()?;
    grow(|o, cap, n, w| {
        // SAFETY: valid strings (or NULL) and buffers
        unsafe {
            ffi::nqdenvlike(
                a.as_ptr(),
                recorded.len(),
                r.as_ref().map_or(ptr::null(), |x| x.as_ptr()),
                o,
                cap,
                n,
                w,
                WHY,
            )
        }
    })
}

/// A JSON string (or null) at the start of s, decoded, and the rest.
fn jsv(s: &str) -> Option<(Option<String>, &str)> {
    if let Some(r) = s.strip_prefix("null") {
        return Some((None, r));
    }
    let mut it = s.strip_prefix('"')?.char_indices();
    let mut out = String::new();
    let body = &s[1..];
    while let Some((i, c)) = it.next() {
        match c {
            '"' => return Some((Some(out), &body[i + 1..])),
            '\\' => {
                let (_, e) = it.next()?;
                match e {
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let h: String = (0..4).filter_map(|_| it.next().map(|x| x.1)).collect();
                        out.push(char::from_u32(u32::from_str_radix(&h, 16).ok()?)?);
                    }
                    x => out.push(x),
                }
            }
            x => out.push(x),
        }
    }
    None
}

/// What differs between snapshots `a` and `b`; empty when nothing does.
pub fn diff(a: &str, b: &str) -> Result<Vec<DiffRow>> {
    let ac = cs(a)?;
    let bc = cs(b)?;
    let s = grow(|o, cap, n, w| {
        // SAFETY: valid strings and buffers
        unsafe {
            ffi::nqdenvdiff(
                ac.as_ptr(),
                a.len(),
                bc.as_ptr(),
                b.len(),
                o,
                cap,
                n,
                w,
                WHY,
            )
        }
    })?;
    let bad = || Error::why(-4, "a difference that does not parse");
    let mut rows = Vec::new();
    let mut p = s.strip_prefix('[').ok_or_else(bad)?;
    while let Some(r) = p.strip_prefix('{') {
        let mut v: [Option<String>; 4] = Default::default();
        let mut q = r;
        for (i, f) in ["\"key\":", ",\"now\":", ",\"section\":", ",\"was\":"]
            .iter()
            .enumerate()
        {
            let (x, rest) = jsv(q.strip_prefix(f).ok_or_else(bad)?).ok_or_else(bad)?;
            v[i] = x;
            q = rest;
        }
        let [key, now, section, was] = v;
        rows.push(DiffRow {
            section: section.unwrap_or_default(),
            key: key.unwrap_or_default(),
            was,
            now,
        });
        p = q.strip_prefix('}').ok_or_else(bad)?;
        p = p.strip_prefix(',').unwrap_or(p);
    }
    Ok(rows)
}

/// Checks a config as [`snapshot`] reads it and returns its warnings (an
/// unknown key); an error for one that is refused.
pub fn check_config(config: &str) -> Result<Vec<String>> {
    let c = cs(config)?;
    let mut why = [0 as c_char; WHY];
    // SAFETY: valid string and buffer
    let rc = unsafe { ffi::nqdenvcfg(c.as_ptr(), config.len(), why.as_mut_ptr(), WHY) };
    if rc != 0 {
        return Err(fail(rc, &why));
    }
    // SAFETY: NUL-terminated by the library
    let w = unsafe { CStr::from_ptr(why.as_ptr()) }.to_string_lossy();
    Ok(if w.is_empty() {
        Vec::new()
    } else {
        w.split("; ").map(String::from).collect()
    })
}
