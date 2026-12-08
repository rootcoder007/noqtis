# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
"""FrodoKEM, eFrodoKEM, X-Wing and the FrodoKEM hybrids: the names and
sizes, a known X-Wing vector, seeds, and sealing."""
import io

import pytest

import noqtis
from noqtis import kem

NEW = {
    # name: (pk, sk, ct, ss)
    "FrodoKEM-640-AES": (9616, 19888, 9752, 16),
    "FrodoKEM-640-SHAKE": (9616, 19888, 9752, 16),
    "FrodoKEM-976-AES": (15632, 31296, 15792, 24),
    "FrodoKEM-976-SHAKE": (15632, 31296, 15792, 24),
    "FrodoKEM-1344-AES": (21520, 43088, 21696, 32),
    "FrodoKEM-1344-SHAKE": (21520, 43088, 21696, 32),
    "eFrodoKEM-640-AES": (9616, 19888, 9720, 16),
    "eFrodoKEM-640-SHAKE": (9616, 19888, 9720, 16),
    "eFrodoKEM-976-AES": (15632, 31296, 15744, 24),
    "eFrodoKEM-976-SHAKE": (15632, 31296, 15744, 24),
    "eFrodoKEM-1344-AES": (21520, 43088, 21632, 32),
    "eFrodoKEM-1344-SHAKE": (21520, 43088, 21632, 32),
    "X-Wing": (1216, 32, 1120, 32),
    "X25519-FrodoKEM-640-SHAKE": (9648, 64, 9784, 16),
    "X448-FrodoKEM-976-SHAKE": (15688, 96, 15848, 24),
    "X448-FrodoKEM-1344-SHAKE": (21576, 112, 21752, 32),
}

# draft-connolly-cfrg-xwing-kem-11, Appendix C, the first vector
XW_SK = bytes.fromhex(
    "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
XW_ESEED = bytes.fromhex(
    "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2"
    "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2")
XW_SS = bytes.fromhex(
    "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384")


def test_names_and_sizes():
    by = {a.name: a for a in noqtis.algs("kem")}
    for n, (pk, sk, ct, ss) in NEW.items():
        a = by[n]
        assert (a.pk, a.sk, a.ct, a.ss) == (pk, sk, ct, ss), n


def test_xwing_vector():
    pk, sk = kem.keygen("X-Wing", XW_SK)
    assert sk == XW_SK and len(pk) == 1216
    ct, ss = kem.encap("X-Wing", pk, XW_ESEED)
    assert ss == XW_SS
    assert kem.decap("X-Wing", sk, ct) == XW_SS


@pytest.mark.parametrize("n,seeds", [
    ("FrodoKEM-640-SHAKE", (64, 48)),
    ("eFrodoKEM-640-AES", (48, 16)),
    ("X25519-FrodoKEM-640-SHAKE", (64, 80)),
])
def test_seeded(n, seeds):
    ks, es = seeds
    k1 = kem.keygen(n, bytes(range(ks)))
    assert k1 == kem.keygen(n, bytes(range(ks)))
    e1 = kem.encap(n, k1[0], bytes(es))
    assert e1 == kem.encap(n, k1[0], bytes(es))
    assert kem.decap(n, k1[1], e1[0]) == e1[1]
    with pytest.raises(noqtis.NoqtisError):
        kem.keygen(n, bytes(ks - 1))


@pytest.mark.parametrize("n", ["FrodoKEM-640-AES", "X-Wing",
                               "X448-FrodoKEM-976-SHAKE"])
def test_seal_and_box(n):
    pk, sk = kem.keygen(n)
    msg = b"a message for a lattice key" * 50
    s = kem.seal(n, pk, msg, b"ctx")
    assert kem.open(n, sk, s, b"ctx") == msg
    with pytest.raises(noqtis.VerifyError):
        kem.open(n, sk, s, b"other")
    out = io.BytesIO()
    kem.box(n, pk, io.BytesIO(msg), out)
    back = io.BytesIO()
    kem.unbox(n, sk, io.BytesIO(out.getvalue()), back)
    assert back.getvalue() == msg


def test_ephemeral_not_sealed():
    pk, _ = kem.keygen("eFrodoKEM-640-SHAKE")
    with pytest.raises(noqtis.NoqtisError):
        kem.seal("eFrodoKEM-640-SHAKE", pk, b"m")
