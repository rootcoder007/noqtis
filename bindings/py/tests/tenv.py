# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
"""Environment snapshots: a mocked Linux machine (a folder holding its
/proc and /etc) read exactly, the config's refusals, differences, and a
capsule sealed with its snapshot."""
import json
import sys

import pytest

import noqtis
from noqtis import env, sign
from noqtis._err import DecodeError


def machine(root):
    files = {
        "proc/sys/kernel/ostype": "Linux\n",
        "proc/sys/kernel/osrelease": "6.1.0\n",
        "proc/sys/kernel/arch": "aarch64\n",
        "proc/sys/kernel/hostname": "box\n",
        "proc/sys/vm/swappiness": "60\n",
        "etc/os-release": 'ID=alpine\nVERSION_ID=3.22.0\n',
        "etc/app.conf": "hello\n",
        "var/lib/dpkg/status":
            "Package: zlib\nStatus: install ok installed\nVersion: 1.3\n",
        "proc/mounts": "none / tmpfs rw 0 0\n",
    }
    for k, v in files.items():
        p = root / k
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(v.encode())
    return root


@pytest.fixture
def m(tmp_path):
    return machine(tmp_path / "m")


def test_snapshot(m):
    s = env.snapshot({"config_paths": ["/etc/app.conf"]}, root=m)
    assert s["format"] == "noqtis-env-1"
    assert s["host"] == {"arch": "aarch64", "kernel": "Linux",
                         "kernel_release": "6.1.0", "os": "linux",
                         "os_id": "alpine", "os_version": "3.22.0"}
    assert s["packages"] == [{"from": "dpkg", "name": "zlib",
                              "version": "1.3"}]
    if sys.platform != "win32":  # Windows walks no /proc tree
        assert s["sysctls"]["vm.swappiness"] == "60"
    assert {"path": "/etc/app.conf", "size": 6, "sha256":
            "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
            } in s["configs"]
    assert "listeners" not in s and "hostname" not in s["host"]
    t = env.text(root=m, include=["hostname"], skip=["mounts", "packages"])
    assert '"hostname":"box"' in t and '"mounts"' not in t
    assert json.loads(t)["notes"] == ["skipped: packages",
                                      "skipped: mounts"]


def test_config():
    assert env.check_config({"env_keys": ["LANG"], "x": 1}) == [
        'config: unknown key "x" left out']
    for bad in ({"env_keys": ["API_TOKEN"]}, {"config_paths": ["rel"]},
                {"skip": ["host"]}, '{"skip":[],"skip":[]}', "[]"):
        with pytest.raises(DecodeError):
            env.check_config(bad)
    with pytest.raises(ValueError):
        env.snapshot(include=["sysctls"])


@pytest.mark.skipif(sys.platform == "win32",
                    reason="on Windows the snapshot walks no /proc tree, "
                           "so a changed sysctl is not seen")
def test_diff_and_like(m, monkeypatch):
    monkeypatch.setenv("NQPYENV", "a")
    a = env.snapshot({"env_keys": ["NQPYENV"]}, root=m)
    assert env.diff(a, a) == []
    assert env.diff(a, env.like(a, root=m)) == []
    monkeypatch.setenv("NQPYENV", "b")
    (m / "proc/sys/vm/swappiness").write_text("10\n")
    assert env.diff(a, env.like(a, root=m)) == [
        {"key": "vm.swappiness", "now": "10", "section": "sysctls",
         "was": "60"},
        {"key": "NQPYENV", "now": "b", "section": "env", "was": "a"}]


def test_seal_with_env(tmp_path):
    d = tmp_path / "cap"
    d.mkdir()
    (d / "a.txt").write_text("1\n")
    pk, sk = sign.keygen("ML-DSA-44")
    noqtis.seal(d, sk, pk, env=True, env_config={"skip": ["packages"]})
    rec = json.loads((d / env.FILE).read_text())
    assert rec["format"] == "noqtis-env-1" and "packages" not in rec
    r = noqtis.check(d, pk=pk)
    assert r.ok
    assert any(env.FILE in x.detail for x in r)
    assert env.like(rec)["format"] == "noqtis-env-1"
