# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
"""Stream objects shared by threads (one lock each), an empty signature
(False, as documented), hash names in every spelling, and the 1 GiB
limit on a path read whole."""
import os
import threading

import pytest

import noqtis
from noqtis import kem, sign

N, T = 2000, 8


def hammer(f):
    ts = [threading.Thread(target=lambda: [f(b"x") for _ in range(N)])
          for _ in range(T)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


def test_shared_signer_verifier():
    pk, sk = sign.keygen("ML-DSA-44")
    s = sign.Signer("ML-DSA-44", sk)
    hammer(s.update)
    sig = s.finish()
    assert sign.verify("ML-DSA-44", pk, b"x" * (N * T), sig)
    v = sign.Verifier("ML-DSA-44", pk)
    hammer(v.update)
    assert v.finish(sig)


def test_shared_hasher_kt():
    h, k = noqtis.Hasher("SHA3-256"), noqtis.KT(128)
    hammer(h.update)
    hammer(k.update)
    assert h.digest() == noqtis.hash("SHA3-256", b"x" * (N * T))
    assert k.digest() == noqtis.kt128(b"x" * (N * T))


def test_shared_boxer():
    pk, _ = kem.keygen("ML-KEM-768")
    b = kem.Boxer("ML-KEM-768", pk, chunk=1024)
    out = []
    ts = [threading.Thread(target=lambda: out.append(b.update(b"y" * 1024)))
          for _ in range(T)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    # each chunk sealed whole, under its own number: none repeats
    assert len(out) == T and len(set(out)) == T
    assert all(len(c) == 1024 + 16 for c in out)


def test_empty_signature_is_false():
    pk, _ = sign.keygen("ML-DSA-44")
    assert sign.verify("ML-DSA-44", pk, b"m", b"") is False
    assert sign.verify("ML-DSA-44", pk, b"m", b"\x01") is False
    v = sign.Verifier("ML-DSA-44", pk)
    v.update(b"m")
    assert v.finish(b"") is False


@pytest.mark.parametrize("name", ["SHA-512", "sha512", "Sha_512",
                                  "SHA-512/224", "sha512-224", "SHA3-256",
                                  "sha3_256", "SHAKE128"])
def test_hash_names(name):
    assert noqtis.hash(name, b"abc")


def test_blob_limit(tmp_path):
    if not os.path.exists("/dev/zero"):
        pytest.skip("no /dev/zero")
    with pytest.raises(noqtis.LimitError):
        noqtis.check(proof="/dev/zero")
    big = tmp_path / "big"
    with open(big, "wb") as f:
        f.truncate((1 << 30) + 1)  # sparse: no disk used
    with pytest.raises(noqtis.LimitError):
        noqtis.check(proof=str(big))


def test_token_shared():
    import os

    from noqtis.token import Token
    mod = os.environ.get("NQTOKPATH")
    if not mod:
        pytest.skip("NQTOKPATH is not set")
    t = Token(mod)
    s = t.tokens()[0].slot
    t.login(s, "1234")
    k = t.generate("ML-DSA-44", "py-shared")
    pk = t.publickey(k)
    bad = []

    def run(g):
        for _ in range(5):
            try:
                sig = t.sign(k, bytes([g]))
            except noqtis.StateError:
                return  # closed by the last thread
            if not sign.verify("ML-DSA-44", pk, bytes([g]), sig):
                bad.append(g)
        if g == 7:
            t.close()
    ts = [threading.Thread(target=run, args=(g,)) for g in range(8)]
    for x in ts:
        x.start()
    for x in ts:
        x.join()
    t.close()
    assert not bad
