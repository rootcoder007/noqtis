// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
//! Compiles the noqtis C library into the crate: every .c file of every
//! module folder under src/ (the set CMake's src/*/*.c glob takes) and of
//! the data layer nqd/, from
//! the repository when the crate sits in it, else from vendor/ (a copy
//! made by tools/vendor.sh, which `cargo package` ships).

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    let me = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let top = me.join("..").join("..");
    if top.join("include").join("noqtis.h").is_file() && top.join("src").join("core").is_dir() {
        return top;
    }
    let v = me.join("vendor");
    if !v.join("include").join("noqtis.h").is_file() {
        panic!("noqtis: vendor/ is missing and ../../src is not here (run tools/vendor.sh)");
    }
    v
}

fn sources(src: &Path) -> Vec<PathBuf> {
    let mut mods: Vec<PathBuf> = fs::read_dir(src)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    mods.sort();
    let mut out = Vec::new();
    for m in mods {
        let mut fs: Vec<PathBuf> = fs::read_dir(&m)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "c"))
            .collect();
        fs.sort();
        out.extend(fs);
    }
    out
}

fn main() {
    // the compiler's version, for data::env's runtime
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let v = std::process::Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.split_whitespace().nth(1).map(str::to_string))
        .unwrap_or_default();
    println!("cargo:rustc-env=NQRUSTC={v}");
    let top = root();
    let src = top.join("src");
    let inc = top.join("include");
    let mut files = sources(&src);
    // the data layer (include/nqd.h), a library of its own beside the core
    let nqd = top.join("nqd");
    let mut d: Vec<PathBuf> = fs::read_dir(&nqd)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "c"))
        .collect();
    d.sort();
    files.extend(d);
    let mut b = cc::Build::new();
    b.include(&inc)
        .include(&src)
        .define("NQBUILD", None)
        .warnings(false);
    if b.get_compiler().is_like_msvc() {
        b.flag_if_supported("/std:c11")
            .define("_CRT_SECURE_NO_WARNINGS", None);
    } else {
        b.flag("-std=c11").flag("-fvisibility=hidden");
        // no fused multiply-add, as the CMake build: a data record's
        // statistics come out to the same bits on every platform
        b.flag_if_supported("-ffp-contract=off");
    }
    // SLH-DSA signs far too slowly unoptimised: a debug build of the
    // crate still gets an optimised library
    if std::env::var("OPT_LEVEL").as_deref() == Ok("0") {
        b.opt_level(2);
    }
    let tls = std::env::var_os("CARGO_FEATURE_TLS").is_some();
    if tls {
        b.define("NQTLSON", None);
    }
    b.files(&files);
    b.compile("noqtis");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // BCryptGenRandom, the CSPRNG nqrand uses on Windows
        println!("cargo:rustc-link-lib=bcrypt");
        // the registry: the environment snapshot's installed programs
        println!("cargo:rustc-link-lib=advapi32");
        if tls {
            // the HTTPS client's sockets and the ROOT certificate store
            println!("cargo:rustc-link-lib=ws2_32");
            println!("cargo:rustc-link-lib=crypt32");
        }
    }
    if tls && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        // the trust settings of the Keychain (src/tls/sys.c)
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        // dlopen, for PKCS #11 modules: in libdl before glibc 2.34
        println!("cargo:rustc-link-lib=dl");
    }
    println!("cargo:rerun-if-changed={}", src.display());
    println!("cargo:rerun-if-changed={}", inc.join("noqtis.h").display());
    println!("cargo:rerun-if-changed={}", nqd.display());
    println!("cargo:rerun-if-changed={}", inc.join("nqd.h").display());
}
