# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# extract RFC 8032 sections 7.1-7.3 test vectors into JSON, or with a
# second argument 448 those of section 7.4 (Ed448)
import json, re, sys
t = open(sys.argv[1]).read().split("\n")
e448 = sys.argv[2:] == ["448"]
first, last, n = ("7.4.  Test Vectors for Ed448", "7.5.", 114) if e448 else \
    ("7.1.  Test Vectors for Ed25519", "7.4.", 64)
s = next(i for i, l in enumerate(t) if l.startswith(first))
e = next(i for i, l in enumerate(t) if l.startswith(last))
lines = t[s:e]
hexre = re.compile(r"^\s+([0-9a-f]{2,})\s*$")
out, cur, key = [], None, None
for l in lines:
    st = l.strip()
    if st == "ALGORITHM:":
        cur = {"alg": None, "sk": "", "pk": "", "msg": "", "ctx": "", "sig": ""}
        out.append(cur); key = "alg"; continue
    if cur is None: continue
    m = re.match(r"^(SECRET KEY|PUBLIC KEY|MESSAGE|CONTEXT|SIGNATURE)", st)
    if m:
        key = {"SECRET KEY": "sk", "PUBLIC KEY": "pk", "MESSAGE": "msg",
               "CONTEXT": "ctx", "SIGNATURE": "sig"}[m.group(1)]
        continue
    if key == "alg" and st:
        cur["alg"] = st; key = None; continue
    h = hexre.match(l)
    if h and key in ("sk", "pk", "msg", "ctx", "sig"):
        cur[key] += h.group(1)
for v in out:
    assert len(v["sk"]) == n and len(v["pk"]) == n and len(v["sig"]) == 2 * n, v
json.dump({"source": "RFC 8032 section 7.4" if e448 else "RFC 8032 sections 7.1-7.3",
           "tests": out}, sys.stdout, indent=1)
print(file=sys.stderr, end=f"{len(out)} vectors: " + ", ".join(sorted(set(v['alg'] for v in out))) + "\n")
