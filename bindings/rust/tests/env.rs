// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
//! Environment snapshots: a mocked Linux machine read exactly, the
//! config's refusals, differences, and a capsule sealed with a snapshot.

use noqtis::{cap, env, sign};
use std::fs;
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nqrsenv-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn machine(name: &str) -> PathBuf {
    let m = tmp(name);
    for (k, v) in [
        ("proc/sys/kernel/ostype", "Linux\n"),
        ("proc/sys/kernel/osrelease", "6.1.0\n"),
        ("proc/sys/kernel/arch", "aarch64\n"),
        ("proc/sys/kernel/hostname", "box\n"),
        ("proc/sys/vm/swappiness", "60\n"),
        ("etc/os-release", "ID=alpine\nVERSION_ID=3.22.0\n"),
        ("etc/app.conf", "hello\n"),
        (
            "var/lib/dpkg/status",
            "Package: zlib\nStatus: install ok installed\nVersion: 1.3\n",
        ),
        ("proc/mounts", "none / tmpfs rw 0 0\n"),
    ] {
        let p = m.join(k);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, v).unwrap();
    }
    m
}

#[test]
fn snapshot_of_a_made_up_machine() {
    let m = machine("snap");
    let s = env::snapshot_at(Some(&m), Some(r#"{"config_paths":["/etc/app.conf"]}"#), 0).unwrap();
    for want in [
        r#""host":{"arch":"aarch64","kernel":"Linux","kernel_release":"6.1.0","os":"linux","os_id":"alpine","os_version":"3.22.0"}"#,
        r#"{"path":"/etc/app.conf","sha256":"5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03","size":6}"#,
        r#""packages":[{"from":"dpkg","name":"zlib","version":"1.3"}]"#,
    ] {
        assert!(s.contains(want), "{want} not in {s}");
    }
    assert!(!s.contains("box"));
    let h = env::snapshot_at(Some(&m), None, env::HOST | env::NO_MNT).unwrap();
    assert!(h.contains(r#""hostname":"box""#) && !h.contains(r#""mounts""#));
    fs::remove_dir_all(m).unwrap();
}

#[test]
fn config() {
    assert_eq!(
        env::check_config(r#"{"env_keys":["LANG"],"x":1}"#).unwrap(),
        vec![r#"config: unknown key "x" left out"#.to_string()]
    );
    for bad in [
        r#"{"env_keys":["API_TOKEN"]}"#,
        r#"{"config_paths":["rel"]}"#,
        "[]",
    ] {
        assert!(env::check_config(bad).is_err(), "{bad}");
    }
    assert!(env::snapshot(None, 1 << 20).is_err());
}

#[test]
#[cfg_attr(
    windows,
    ignore = "on Windows the snapshot walks no /proc tree, so a changed sysctl is not seen"
)]
fn differences() {
    let m = machine("diff");
    std::env::set_var("NQRSENV", "a");
    let a = env::snapshot_at(Some(&m), Some(r#"{"env_keys":["NQRSENV"]}"#), 0).unwrap();
    assert!(env::diff(&a, &a).unwrap().is_empty());
    std::env::set_var("NQRSENV", "b\n\"c");
    fs::write(m.join("proc/sys/vm/swappiness"), "10\n").unwrap();
    let b = env::like(&a, Some(&m)).unwrap();
    let d = env::diff(&a, &b).unwrap();
    assert_eq!(
        d,
        vec![
            env::DiffRow {
                section: "sysctls".into(),
                key: "vm.swappiness".into(),
                was: Some("60".into()),
                now: Some("10".into())
            },
            env::DiffRow {
                section: "env".into(),
                key: "NQRSENV".into(),
                was: Some("a".into()),
                now: Some("b\n\"c".into())
            },
        ]
    );
    std::env::remove_var("NQRSENV");
    fs::remove_dir_all(m).unwrap();
}

#[test]
fn seal_with_a_snapshot() {
    let d = tmp("cap");
    fs::write(d.join("a.txt"), "1\n").unwrap();
    let (pk, sk) = sign::keygen("ML-DSA-44", None).unwrap();
    env::seal(
        &d,
        "ML-DSA-44",
        &sk,
        &pk,
        None,
        Some(r#"{"skip":["packages"]}"#),
        0,
    )
    .unwrap();
    let s = fs::read_to_string(d.join(env::FILE)).unwrap();
    assert!(s.contains(r#""format":"noqtis-env-1""#) && !s.contains(r#""packages""#));
    let o = cap::Opts {
        trust: Some(pk.clone()),
        ..Default::default()
    };
    let r = cap::check(&d, &o).unwrap();
    assert!(r.ok());
    fs::remove_dir_all(d).unwrap();
}
