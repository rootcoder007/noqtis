#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# Turn C2SP x509-limbo's limbo.json into the text format
# tests/limbo/tlimbo.c reads. The format is the one
# tests/conformance/README.md describes: one record, one field per line,
# hex without spaces, so the C harness needs no JSON reader.
#
#   limbo2txt.py <limbo.json> [-o <file>]
#
# A record is:
#
#   record x509-limbo
#   id <testcase id>
#   group <first component of the id>
#   kind SERVER|CLIENT
#   features <comma-separated tags, or ->
#   sigalgs <comma-separated algorithms, or ->
#   keyusage <comma-separated usages, or ->
#   eku <comma-separated purposes, or ->
#   maxdepth <n, or ->
#   crls <count>
#   time <seconds since the epoch, or now>
#   want 0|1
#   peer none | peer <DNS|IP> <value>
#   anchor <hex of one DER certificate>      one line per trusted_certs
#   inter <hex>                              one line per intermediate
#   leaf <hex>
#   end
#
# The fields that are not certificates are the testcase's inputs, kept
# so that the harness can say which cases it cannot hold the library to
# (a caller's key-usage constraint, a CRL, a depth limit) rather than
# dropping them. The converter does not decide scope; tlimbo does, and
# reports every case it did not run with the feature it would need.
#
# Everything is deterministic: records keep the order of limbo.json and
# no field depends on when the conversion ran. Times are ISO 8601 with an
# offset in limbo.json and seconds in the record; the two fractional
# seconds in the corpus are truncated, which changes no validity window.
import base64
import calendar
import datetime
import json
import sys


def unarmor(pem):
    """The DER bytes of the first PEM block in pem."""
    out = []
    inside = False
    for line in pem.splitlines():
        s = line.strip()
        if s.startswith("-----BEGIN CERTIFICATE-----"):
            inside = True
            continue
        if s.startswith("-----END CERTIFICATE-----"):
            break
        if inside:
            out.append(s)
    if not out:
        raise SystemExit("limbo2txt.py: certificate block not found")
    return base64.b64decode("".join(out), validate=True)


def seconds(stamp):
    """ISO 8601 with an offset, as seconds since the epoch (UTC)."""
    dt = datetime.datetime.fromisoformat(stamp)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return calendar.timegm(dt.utctimetuple())


def field(out, name, value):
    out.append("%s %s" % (name, value))


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print("usage: limbo2txt.py <limbo.json> [-o <file>]", file=sys.stderr)
        return 2
    src = argv[1]
    dst = None
    i = 2
    while i < len(argv):
        if argv[i] == "-o" and i + 1 < len(argv):
            dst = argv[i + 1]
            i += 2
        else:
            print("limbo2txt.py: unknown argument %s" % argv[i], file=sys.stderr)
            return 2
    with open(src, "rb") as f:
        suite = json.load(f)
    if suite.get("version") != 1:
        raise SystemExit("limbo2txt.py: version %r, not 1" % suite.get("version"))

    out = []
    n = 0
    for tc in suite["testcases"]:
        out.append("record x509-limbo")
        field(out, "id", tc["id"])
        field(out, "group", tc["id"].split("::")[0])
        field(out, "kind", tc["validation_kind"])
        field(out, "features", ",".join(tc["features"]) or "-")
        field(out, "sigalgs", ",".join(tc["signature_algorithms"]) or "-")
        field(out, "keyusage", ",".join(tc["key_usage"]) or "-")
        field(out, "eku", ",".join(tc["extended_key_usage"]) or "-")
        depth = tc["max_chain_depth"]
        field(out, "maxdepth", "-" if depth is None else str(depth))
        field(out, "crls", str(len(tc["crls"])))
        when = tc["validation_time"]
        field(out, "time", "now" if when is None else str(seconds(when)))
        field(out, "want", "1" if tc["expected_result"] == "SUCCESS" else "0")
        peer = tc["expected_peer_name"]
        if peer is None:
            field(out, "peer", "none")
        else:
            field(out, "peer", "%s %s" % (peer["kind"], peer["value"]))
        for pem in tc["trusted_certs"]:
            field(out, "anchor", unarmor(pem).hex().upper())
        for pem in tc["untrusted_intermediates"]:
            field(out, "inter", unarmor(pem).hex().upper())
        field(out, "leaf", unarmor(tc["peer_certificate"]).hex().upper())
        out.append("end")
        n += 1

    text = "\n".join(out) + "\n"
    if dst is None:
        sys.stdout.write(text)
    else:
        with open(dst, "w", encoding="ascii", newline="\n") as f:
            f.write(text)
    print("limbo2txt.py: %d cases" % n, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
