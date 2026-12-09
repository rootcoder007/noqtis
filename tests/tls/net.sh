#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Opt-in interoperation test of the TLS 1.3 client with public HTTPS
# servers (NQNET=1; ctest counts 77 as skipped otherwise), with the
# system's CA bundle or SSL_CERT_FILE:
#
#   NQNET=1 sh net.sh path/to/tlcli path/to/tlget [path/to/hget]
#
# tlcli does the handshake (and prints the suite and group chosen; with
# -1, the hybrid share only, to draw HelloRetryRequests), tlget the
# tool's GET with redirects, hget the library's HTTPS client (nqhreq)
# on the open-data hosts crimlab reads, TLS 1.2-only ones among them;
# for those it prints one table row per host: version, suite, group,
# extended master secret, the leaf's key (from tlcli) and the status. Public servers change: a failure here is a
# reason to look, not proof of a bug.
set -u
if [ "${NQNET:-0}" != 1 ]; then
  echo "net.sh: set NQNET=1 to talk to public servers; skipped"
  exit 77
fi
cli=$1
get=$2
hg=${3:-}
ca=${SSL_CERT_FILE:-}
if [ -z "$ca" ]; then
  for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt \
    /etc/ssl/certs/ca-bundle.crt /etc/ssl/cert.pem /etc/ssl/ca-bundle.pem; do
    if [ -r "$f" ]; then ca=$f; break; fi
  done
fi
if [ -z "$ca" ]; then
  echo "net.sh: no CA bundle; set SSL_CERT_FILE"
  exit 77
fi
fails=0
n=0
for h in example.com www.google.com www.cloudflare.com github.com \
  letsencrypt.org www.rfc-editor.org www.wikipedia.org cdn.jsdelivr.net \
  www.microsoft.com www.digicert.com freetsa.org; do
  for m in "" -1; do
    n=$((n + 1))
    out=$("$cli" -n $m "$h" 443 "$ca" / 2>&1 | head -1)
    case $out in
    ok*) echo "ok   $h $m: $out" ;;
    *) echo "FAIL $h $m: $out"; fails=$((fails + 1)) ;;
    esac
  done
done
# 1.1.1.1: a certificate for an IP address; its / now redirects to
# one.one.one.one, another server, which the tool refuses to follow
# unasked, so a page it serves itself
for u in https://freetsa.org/ https://www.rfc-editor.org/rfc/rfc8448.txt \
  https://1.1.1.1/cdn-cgi/trace; do
  n=$((n + 1))
  out=$(SSL_CERT_FILE=$ca "$get" "$u" 2>&1 | head -1)
  case $out in
  ok*) echo "ok   GET $u: $out" ;;
  *) echo "FAIL GET $u: $out"; fails=$((fails + 1)) ;;
  esac
done
if [ -n "$hg" ]; then
  echo "| host | TLS | suite | group | EMS | key | status |"
  echo "|---|---|---|---|---|---|---|"
  for h in data.ontario.ca ckan0.cf.opendata.inter.prod-toronto.ca \
    donnees.montreal.ca open.canada.ca data.gov.uk data.gov.au \
    services.arcgis.com www150.statcan.gc.ca data.cityofnewyork.us \
    data.cityofchicago.org data.lacity.org www.siu.on.ca data.crimlab.dev \
    crimlab.dev ec.europa.eu data.police.uk api.usa.gov api.data.gov \
    cde.ucr.cjis.gov api.github.com github.com bocsar.nsw.gov.au \
    geodash.vpd.ca bjs.ojp.gov; do
    n=$((n + 1))
    out=$(SSL_CERT_FILE=$ca "$hg" -0 "https://$h/" 2>&1 | head -1)
    key=$("$cli" -n "$h" 443 "$ca" / 2>&1 | sed -n 's/^key //p')
    case $out in
    ok*)
      set -- $out
      echo "| $h | $4 | $5 | $6 | $7 | ${key:-?} | $2 |"
      ;;
    *)
      echo "| $h | FAIL: $out | | | | ${key:-?} | |"
      fails=$((fails + 1))
      ;;
    esac
  done
fi
echo "net.sh: $n cases, $fails failed"
[ $fails -eq 0 ]
