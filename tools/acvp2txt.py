#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# Turn ACVP vector sets into the text format tests/conformance/tconf.c
# reads. The text format exists for two reasons: the harness needs no
# JSON reader, so the same corpus can drive the tests of a binding that
# has none; and a record is one field per line, so a diff of two
# revisions of a vector set shows the field that changed.
#
#   acvp2txt.py <dir> [--limit n] [-o <file>] [<set> ...]
#
# <dir> holds one folder per set, as tools/vectors.sh fetched them
# (<dir>/<set>/prompt.json and expectedResults.json). With
# --limit n only the first n tests of each group are written (n = 0, the
# default, writes all); tests/conformance/mlkem-external.txt is the
# --limit 1 output, so it can be rebuilt from upstream and compared.
#
# A record is:
#
#   record <kind>
#   <field> <value>          one per line, in the order below
#   end
#
# where a value is hex without spaces ("ctx" may be empty) and the fields
# are, by kind:
#
#   mlkem-keygen   alg tc d z ek dk
#   mlkem-encap    alg tc ek m c k
#   mlkem-decap    alg tc dk c k
#   mlkem-ekcheck  alg tc ek pass           pass 0 or 1
#   mlkem-dkcheck  alg tc dk pass
#   mldsa-keygen   alg tc seed pk sk
#   slhdsa-keygen  alg tc seed pk sk
#   mldsa-sigver   alg tc pk msg ctx sig pass
#   slhdsa-sigver  alg tc pk msg ctx sig pass
#
# The output names, in a fixed order, are the sets below. Nothing in it
# depends on when it ran or on the order the files came out of a
# directory listing.
import hashlib
import json
import os
import sys

# the set, and the record kind per group: a string for a single kind, or
# "mlkem" for a set whose groups name their own function
SETS = [
    ("ML-KEM-keyGen-FIPS203", "mlkem-keygen"),
    ("ML-KEM-encapDecap-FIPS203", "mlkem"),
    ("ML-DSA-keyGen-FIPS204", "mldsa-keygen"),
    ("ML-DSA-sigVer-FIPS204", "mldsa-sigver"),
    ("SLH-DSA-keyGen-FIPS205", "slhdsa-keygen"),
    ("SLH-DSA-sigVer-FIPS205", "slhdsa-sigver"),
]

# the ML-KEM groups of an encapDecap set, by the group's "function"
MKFUNC = {
    "encapsulation": "mlkem-encap",
    "decapsulation": "mlkem-decap",
    "encapsulationKeyCheck": "mlkem-ekcheck",
    "decapsulationKeyCheck": "mlkem-dkcheck",
}

# the vector set's name for a field, where this format has a shorter one
ACVP_NAME = {"msg": "message", "sig": "signature", "ctx": "context"}

FIELDS = {
    "mlkem-keygen": ("d", "z"),
    "mlkem-encap": ("ek", "m"),
    "mlkem-decap": ("dk", "c"),
    "mlkem-ekcheck": ("ek",),
    "mlkem-dkcheck": ("dk",),
    "mldsa-keygen": ("seed",),
    "slhdsa-keygen": ("seed",),
    "mldsa-sigver": ("pk", "msg", "ctx", "sig"),
    "slhdsa-sigver": ("pk", "msg", "ctx", "sig"),
}
WANT = {
    "mlkem-keygen": ("ek", "dk"),
    "mlkem-encap": ("c", "k"),
    "mlkem-decap": ("k",),
    "mlkem-ekcheck": ("pass",),
    "mlkem-dkcheck": ("pass",),
    "mldsa-keygen": ("pk", "sk"),
    "slhdsa-keygen": ("pk", "sk"),
    "mldsa-sigver": ("pass",),
    "slhdsa-sigver": ("pass",),
}


def die(msg):
    sys.stderr.write("acvp2txt: %s\n" % msg)
    sys.exit(2)


def field(t, name):
    v = t.get(name)
    if v is None:
        return ""
    if isinstance(v, bool):
        return "1" if v else "0"
    return str(v)


def load(store, name):
    d = os.path.join(store, name)
    try:
        with open(os.path.join(d, "prompt.json")) as f:
            p = json.load(f)
        with open(os.path.join(d, "expectedResults.json")) as f:
            e = json.load(f)
    except OSError as x:
        die("%s: %s (run tools/vectors.sh fetch)" % (d, x.strerror))
    return p, e


def emit(w, kind, alg, tc, fv):
    w.write("record %s\n" % kind)
    w.write("alg %s\n" % alg)
    w.write("tc %s\n" % tc)
    for k in FIELDS[kind]:
        w.write("%s %s\n" % (k, fv[k]))
    for k in WANT[kind]:
        w.write("%s %s\n" % (k, fv[k]))
    w.write("end\n")


def conv(store, name, kind, limit, w, skip):
    p, e = load(store, name)
    exp = {}
    for g in e["testGroups"]:
        for t in g["tests"]:
            exp[t["tcId"]] = t
    for g in p["testGroups"]:
        k = MKFUNC.get(g.get("function"), kind) if kind == "mlkem" else kind
        alg = g["parameterSet"]
        # the message of a sigVer group is what the library hashes: the
        # pure variant only. A pre-hash group has already hashed it, and
        # an internal one signs mu, which the public API does not verify.
        if kind.endswith("sigver") and (
            g.get("preHash", "pure") != "pure"
            or g.get("signatureInterface", "external") != "external"
        ):
            skip[0] += len(g["tests"])
            continue
        for j, t in enumerate(g["tests"]):
            if limit and j >= limit:
                break
            et = exp.get(t["tcId"])
            if et is None:
                die("%s: tc %s has no expected result" % (name, t["tcId"]))
            fv = {}
            for f in FIELDS[k] + WANT[k]:
                if f == "pass":
                    fv[f] = field(et, "testPassed")
                elif f in ACVP_NAME:
                    fv[f] = field(t, ACVP_NAME[f])
                elif f == "seed":
                    if kind == "slhdsa-keygen":
                        fv[f] = (field(t, "skSeed") + field(t, "skPrf")
                                 + field(t, "pkSeed"))
                    else:
                        fv[f] = field(t, "seed")
                elif f in t:
                    fv[f] = field(t, f)
                else:
                    fv[f] = field(et, f)
            emit(w, k, alg, t["tcId"], fv)


def pins(names):
    """The manifest's current lines for the sets being converted, as the
    comments at the head of the file: the URL and digest each set was
    fetched from, so the file says where its records come from."""
    here = os.path.dirname(os.path.abspath(__file__))
    man = os.path.join(here, "vectors.manifest")
    out = []
    try:
        with open(man) as f:
            for line in f:
                f_ = line.split()
                if len(f_) == 4 and f_[0] == "current":
                    for n in names:
                        if "/" + n + "/" in "/" + f_[2]:
                            out.append("#   %s  %s  %s\n"
                                       % (f_[1], f_[2], f_[3]))
    except OSError:
        pass
    return out


def main(argv):
    limit, out, dirs, store = 0, None, [], None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--limit":
            i += 1
            limit = int(argv[i])
        elif a == "-o":
            i += 1
            out = argv[i]
        elif store is None:
            store = a
        else:
            dirs.append(a)
        i += 1
    if store is None:
        die("usage: acvp2txt.py <dir> [--limit n] [-o <file>] [<set> ...]")
    w = sys.stdout if out is None else open(out, "w")
    skip = [0]
    w.write("# noqtis conformance vectors, text format 1\n")
    w.write("#\n# Converted by tools/acvp2txt.py from the ACVP-Server files\n"
            "# tools/vectors.manifest pins as current:\n")
    for line in pins([n for n, _ in SETS if not dirs or n in dirs]):
        w.write(line)
    w.write("#\n")
    for name, kind in SETS:
        if dirs and name not in dirs:
            continue
        conv(store, name, kind, limit, w, skip)
    if out is not None:
        w.close()
    else:
        w.flush()
    if skip[0]:
        sys.stderr.write("acvp2txt: %d sigVer tests skipped (pre-hash or "
                         "internal interface)\n" % skip[0])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
