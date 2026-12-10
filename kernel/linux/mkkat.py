#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
"""Writes kat.h, the known answers of nqtest.c, from tests/vectors: a few
vectors per algorithm, inputs as bytes, outputs as their SHA3-256.
Run from kernel/linux: python3 mkkat.py > kat.h"""
import hashlib, json, os

V = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../tests/vectors")


def load(d, f):
    with open(os.path.join(V, "acvp", d, f)) as fh:
        j = json.load(fh)
    return j[-1] if isinstance(j, list) else j


def lit(b):
    return '"' + "".join("\\x%02x" % c for c in b) + '"', len(b)


def dg(b):
    return "{" + ",".join("0x%02x" % c for c in hashlib.sha3_256(b).digest()) + "}"


def exp(d):
    e = load(d, "expectedResults.json")
    return {t["tcId"]: t for g in e["testGroups"] for t in g["tests"]}


SNAME = {"ML-DSA-44": "NQMLDSA44", "ML-DSA-65": "NQMLDSA65",
         "ML-DSA-87": "NQMLDSA87", "SLH-DSA-SHA2-128f": "NQSLH128F",
         "SLH-DSA-SHAKE-128f": "NQSLHK128F", "Ed25519": "NQED25519"}
KNAME = {"ML-KEM-512": "NQMLKEM512", "ML-KEM-768": "NQMLKEM768",
         "ML-KEM-1024": "NQMLKEM1024"}
out = []
w = out.append


def kg(name, alg, seed, pk, sk):
    s, n = lit(seed)
    w('  {%s, "%s", (const u8 *)%s, %d, %s, %s},' % (alg, name, s, n, dg(pk), dg(sk)))


# key generation from the standard's seeds: ML-KEM, then the signatures
w("static const struct nqkg kkg[] = {")
p, e = load("ML-KEM-keyGen-FIPS203", "prompt.json"), exp("ML-KEM-keyGen-FIPS203")
for g in p["testGroups"]:
    t = g["tests"][0]
    x = e[t["tcId"]]
    kg(g["parameterSet"], KNAME[g["parameterSet"]],
       bytes.fromhex(t["d"] + t["z"]), bytes.fromhex(x["ek"]), bytes.fromhex(x["dk"]))
w("};")
w("static const struct nqkg skg[] = {")
p, e = load("ML-DSA-keyGen-FIPS204", "prompt.json"), exp("ML-DSA-keyGen-FIPS204")
for g in p["testGroups"]:
    t = g["tests"][0]
    x = e[t["tcId"]]
    kg(g["parameterSet"], SNAME[g["parameterSet"]], bytes.fromhex(t["seed"]),
       bytes.fromhex(x["pk"]), bytes.fromhex(x["sk"]))
p, e = load("SLH-DSA-keyGen-FIPS205", "prompt.json"), exp("SLH-DSA-keyGen-FIPS205")
for g in p["testGroups"]:
    if g["parameterSet"] in SNAME:
        t = g["tests"][0]
        x = e[t["tcId"]]
        kg(g["parameterSet"], SNAME[g["parameterSet"]],
           bytes.fromhex(t["skSeed"] + t["skPrf"] + t["pkSeed"]),
           bytes.fromhex(x["pk"]), bytes.fromhex(x["sk"]))
w("};")


def sg(name, alg, kgd, sk, m, cx, sig):
    a, b, c = lit(sk), lit(m), lit(cx)
    w('  {%s, "%s", %d, (const u8 *)%s, %d, (const u8 *)%s, %d, (const u8 *)%s, %d, %s},'
      % (alg, name, kgd, a[0], a[1], b[0], b[1], c[0], c[1], dg(sig)))


# deterministic signatures, external interface, pure: the shortest
# message of each set; Ed25519 (RFC 8032 7.1, tests 1 to 3) from its seed
w("static const struct nqsg sgen[] = {")
for d in ("ML-DSA-sigGen-FIPS204", "SLH-DSA-sigGen-FIPS205"):
    p, e = load(d, "prompt.json"), exp(d)
    for g in p["testGroups"]:
        if (g["parameterSet"] in ("ML-DSA-44", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f")
                and g.get("deterministic") and g.get("signatureInterface") == "external"
                and g.get("preHash") == "pure"):
            t = min(g["tests"], key=lambda t: len(t["message"]))
            sg(g["parameterSet"], SNAME[g["parameterSet"]], 0, bytes.fromhex(t["sk"]),
               bytes.fromhex(t["message"]), bytes.fromhex(t["context"]),
               bytes.fromhex(e[t["tcId"]]["signature"]))
with open(os.path.join(V, "ed", "rfc8032.json")) as fh:
    ed = [t for t in json.load(fh)["tests"] if t["alg"] == "Ed25519" and t["ctx"] == ""][:3]
for t in ed:
    sg("Ed25519", "NQED25519", 1, bytes.fromhex(t["sk"]), bytes.fromhex(t["msg"]), b"",
       bytes.fromhex(t["sig"]))
w("};")

# X-Wing (draft-connolly-cfrg-xwing-kem-11, Appendix C): ML-KEM-768 and
# X25519 key generation, encapsulation and decapsulation
w("static const struct nqxw xw[] = {")
with open(os.path.join(V, "xwing", "xwing-draft11.txt")) as fh:
    rows = [l.split() for l in fh if l.strip() and not l.startswith("#")][:2]
for sk, pk, es, ct, ss in rows:
    a, b = lit(bytes.fromhex(sk)), lit(bytes.fromhex(es))
    w("  {(const u8 *)%s, %d, (const u8 *)%s, %d, %s, %s, %s}," % (
        a[0], a[1], b[0], b[1], dg(bytes.fromhex(pk)), dg(bytes.fromhex(ct)),
        dg(bytes.fromhex(ss))))
w("};")

# X25519 and X448 through the crypto API (kpp): from each Wycheproof set
# the first three valid cases, which must agree, and the first two whose
# shared secret is zero, which noqtis.ko refuses
w("static const struct nqxk xk[] = {")
for f, cra in (("x25519", "curve25519"), ("x448", "curve448")):
    with open(os.path.join(V, "wycheproof", f + "_test.json")) as fh:
        ts = [t for g in json.load(fh)["testGroups"] for t in g["tests"]]
    good = [t for t in ts if t["result"] == "valid"][:3]
    zero = [t for t in ts if "ZeroSharedSecret" in t["flags"]][:2]
    for t, z in [(t, 0) for t in good] + [(t, 1) for t in zero]:
        sk, pk, ss = (bytes.fromhex(t[x]) for x in ("private", "public", "shared"))
        a, b, c = lit(sk), lit(pk), lit(ss)
        w('  {"%s", %d, %d, (const u8 *)%s, (const u8 *)%s, (const u8 *)%s, %d},'
          % (cra, t["tcId"], len(sk), a[0], b[0], c[0], z))
w("};")

print("/* SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception */")
print("/* Copyright 2026 Vansh Singh Ruhela (rootcoder007) */")
print("/* Written by mkkat.py from tests/vectors; do not edit. */")
print("\n".join(out))
