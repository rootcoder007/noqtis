#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Writes rfc10073.txt from the RFC's text: the JSON of appendix E with the
# page breaks taken out, one line per test case: tcId, x5c, pk and s
# (over m, with the empty context), in hex.
#   python3 -I rfcx.py rfc10073.txt > rfc10073.txt.new
import base64
import json
import re
import sys

lines = open(sys.argv[1], encoding="utf-8").read().split("\n")
s = [i for i, l in enumerate(lines) if l.startswith("Appendix E.")][-1]
st = next(i for i in range(s, len(lines)) if lines[i].strip() == "{")
keep = []
for l in lines[st:]:
    if "\f" in l or l.startswith("RFC 10073 ") or re.match(r"^\S.*\[Page \d+\]$", l):
        continue
    if re.match(r"^(Appendix F|Acknowledgements|Authors)", l):
        break
    keep.append(l.strip())
txt = "".join(keep)
d = json.loads(txt[: txt.rfind("}") + 1])
assert base64.b64decode(d["m"]) == b"The quick brown fox jumps over the lazy dog."
print("# RFC 10073 appendix E: tcId, x5c, pk and s (over m, empty context), hex")
for t in d["tests"]:
    print(" ".join([t["tcId"]] + [base64.b64decode(t[k]).hex() for k in ("x5c", "pk", "s")]))
