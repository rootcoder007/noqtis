# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
"""The hooks: progress, a stop request, temporary files and the random
source, and what happens when a hook raises."""
import threading

import pytest

import noqtis
from noqtis import sign


def capsule(tmp_path):
    d = tmp_path / "cap"
    d.mkdir()
    (d / "a.txt").write_text("a result")
    (d / "b.bin").write_bytes(bytes(i % 251 for i in range(40000)))
    return d


def test_progress_tmp_stop(tmp_path):
    d = capsule(tmp_path)
    pk, sk = sign.keygen("ML-DSA-65")
    st, ev = [], []
    with noqtis.Hooks(progress=lambda s, a, b: st.append((s, a, b)),
                      tmp=lambda e, p: ev.append((e, p))):
        noqtis.seal(d, sk, pk)
    assert {s for s, _, _ in st} == {"hash"}
    assert st[-1][1] == st[-1][2]
    assert {"pre", "new", "end"} <= {e for e, _ in ev}
    assert all(isinstance(p, str) and p for _, p in ev)
    assert noqtis.check(d, pk).ok
    # set back when the block ends
    st.clear()
    noqtis.check(d, pk)
    assert st == []
    with noqtis.Hooks(stop=lambda: False):
        assert noqtis.check(d, pk).ok
    with pytest.raises(noqtis.StopError):
        with noqtis.Hooks(stop=lambda: True):
            noqtis.check(d, pk)
    (d / "noqtis.json").unlink()
    (d / "noqtis.sig").unlink()
    with pytest.raises(noqtis.StopError):
        with noqtis.Hooks(stop=lambda: 1):
            noqtis.seal(d, sk, pk)
    assert not (d / "noqtis.sig").exists()
    # the stages of an SLH-DSA signature
    spk, ssk = sign.keygen("SLH-DSA-SHA2-128f")
    st.clear()
    with noqtis.Hooks(progress=lambda s, a, b: st.append(s)):
        sign.sign("SLH-DSA-SHA2-128f", ssk, b"m")
    assert "sign" in st


class Boom(Exception):
    pass


def boom(*a):
    raise Boom("boom")


def test_a_hook_that_raises(tmp_path):
    d = capsule(tmp_path)
    pk, sk = sign.keygen("ML-DSA-65")
    for kw in ({"progress": boom}, {"stop": boom}):
        with pytest.raises(noqtis.StopError) as e:
            with noqtis.Hooks(**kw):
                noqtis.seal(d, sk, pk)
        assert isinstance(e.value.__cause__, Boom)
        assert not (d / "noqtis.sig").exists()
    # the temporary files come after the hashing: the seal is made, and
    # the exception raised when the block ends
    with pytest.raises(Boom):
        with noqtis.Hooks(tmp=boom):
            noqtis.seal(d, sk, pk)
    assert noqtis.check(d, pk).ok

    class Bad:
        def __bool__(self):
            raise Boom("bool")

    with pytest.raises(noqtis.StopError) as e:
        with noqtis.Hooks(stop=Bad):
            noqtis.check(d, pk)
    assert isinstance(e.value.__cause__, Boom)
    # a cause already there is kept
    with pytest.raises(ValueError) as e:
        with noqtis.Hooks(tmp=boom):
            noqtis.seal(d, sk, pk)
            raise ValueError("x") from KeyError("k")
    assert isinstance(e.value.__cause__, KeyError)
    with pytest.raises(TypeError):
        noqtis.Hooks(progress=1)
    with pytest.raises(TypeError):
        noqtis._noqtis.hooks((1, None, None, None))
    with pytest.raises(noqtis.ArgError):
        noqtis._noqtis.hooks((None,))
    assert noqtis._noqtis.hkexc() is None


def test_rng(tmp_path):
    fixed = lambda n: bytes(i % 256 for i in range(n))  # noqa: E731
    with noqtis.Hooks(rng=fixed):
        assert noqtis.rand(4) == b"\x00\x01\x02\x03"
        a = sign.keygen("ML-DSA-65")
    with noqtis.Hooks(rng=fixed):
        assert sign.keygen("ML-DSA-65") == a
    assert noqtis.rand(16) != noqtis.rand(16)
    with pytest.raises(noqtis.RandError) as e:
        with noqtis.Hooks(rng=lambda n: b"x"):
            noqtis.rand(4)
    assert isinstance(e.value.__cause__, ValueError)
    with pytest.raises(noqtis.RandError) as e:
        with noqtis.Hooks(rng=boom):
            noqtis.rand(4)
    assert isinstance(e.value.__cause__, Boom)
    # nested blocks set the outer hooks back
    with noqtis.Hooks(rng=fixed):
        with noqtis.Hooks(rng=lambda n: bytes(n)):
            assert noqtis.rand(2) == b"\0\0"
        assert noqtis.rand(2) == b"\0\1"
    # a hook is called from the thread that does the work
    who = []
    d = capsule(tmp_path)
    pk, sk = sign.keygen("ML-DSA-65")
    t = threading.Thread(target=noqtis.seal, args=(d, sk, pk))
    with noqtis.Hooks(progress=lambda *a: who.append(threading.get_ident())):
        t.start()
        t.join()
    assert set(who) == {t.ident}
