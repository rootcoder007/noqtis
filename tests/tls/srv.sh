#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The TLS client (1.3, and 1.2) against OpenSSL's s_server (3.5 or later, for
# X25519MLKEM768) on the loopback, one server per case, with the test
# PKI of tests/vectors/tls/pki. OpenSSL is only the peer here; noqtis
# never links it. Run by ctest as
#
#   sh srv.sh path/to/tlcli [path/to/tlget on|off [path/to/noqtis]]
#
# Each case starts a server, runs tlcli (or tlget, the tool's HTTP
# client) and checks the first line it prints against a pattern. Exit 0
# when every case passes.
set -u
cli=$1
get=${2:-}
tlson=${3:-off}
nq=${4:-}
pki=$(cd "$(dirname "$0")/../vectors/tls/pki" && pwd)
o=${OPENSSL:-openssl}
tmp=$(mktemp -d)
port=$((20000 + $$ % 20000))
fails=0
n=0
trap 'rm -rf "$tmp"' EXIT
# noqtis get follows these: none from the caller's environment here
unset https_proxy HTTPS_PROXY http_proxy no_proxy NO_PROXY

# the peer: OpenSSL 3.5 or later (X25519MLKEM768 came in 3.5), or
# LibreSSL (OPENSSL=.../bin/openssl of a LibreSSL build), which serves
# the cases it has the options for; ctest counts 77 as skipped
lib=openssl
case $("$o" version 2>/dev/null) in
LibreSSL*) lib=libressl ;;
*)
  v=$("$o" version 2>/dev/null | sed -n 's/^OpenSSL \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
  set -- x $v
  if [ $# -lt 3 ] || [ "$2" -lt 3 ] || { [ "$2" -eq 3 ] && [ "$3" -lt 5 ]; }; then
    echo "srv.sh: needs OpenSSL 3.5 or later, or LibreSSL, as the peer; skipped"
    exit 77
  fi
  ;;
esac
echo "srv.sh: the peer is $("$o" version)"

# LibreSSL's s_server has no -cert_chain: it sends the chain it builds
# from -CAfile. A case that needs an option it does not
# have (TLS 1.3 cipher suites, signature schemes, record size, EMS off,
# a stapled response from a file, -6) is skipped and counted, never
# dropped without a word.
skips=0
lsargs() {
  crt=
  ch=
  out=
  while [ $# -gt 0 ]; do
    case $1 in
    -cert) crt=$2; shift 2 ;;
    -cert_chain) ch=$2; shift 2 ;;
    -ciphersuites | -sigalgs | -max_send_frag | -no_ems | -status_file | -6)
      echo "skip (LibreSSL's s_server has no $1)"
      return 1
      ;;
    *) out="$out $1"; shift ;;
    esac
  done
  [ -n "$crt" ] && out="-cert $crt$out"
  [ -n "$ch" ] && out="$out -CAfile $ch"
  echo "$out"
}

# serve ARGS...: an s_server on a fresh port; sets pid and port
serve() {
  port=$((port + 1))
  if [ $lib = libressl ]; then
    a=$(lsargs "$@") || {
      echo "$a: $*" | sed "s|$pki/||g"
      skips=$((skips + 1))
      return 1
    }
    # shellcheck disable=SC2086 # the words lsargs wrote, none with spaces
    set -- $a
  fi
  # the last server's log says ACCEPT too: gone before the wait reads
  rm -f "$tmp/log"
  ( cd "$tmp" && exec "$o" s_server -accept "$port" "$@" ) \
    > "$tmp/log" 2>&1 < /dev/null &
  pid=$!
  i=0
  while ! grep -q ACCEPT "$tmp/log" 2>/dev/null; do
    i=$((i + 1))
    if [ $i -gt 50 ] || ! kill -0 $pid 2>/dev/null; then
      # a LibreSSL without a group a case asks for (OpenBSD's has no
      # ffdhe2048): skipped and counted, as an option it lacks is
      if [ $lib = libressl ] && grep -q "Failed to set groups" "$tmp/log"; then
        echo "skip (this LibreSSL has no group of: $*)" | sed "s|$pki/||g"
        skips=$((skips + 1))
        return 1
      fi
      echo "s_server did not start: $*"
      cat "$tmp/log"
      return 1
    fi
    sleep 0.1
  done
}

# case NAME PATTERN TLCLI-ARGS... (the server is already up)
check() {
  name=$1
  pat=$2
  shift 2
  n=$((n + 1))
  # a server that printed ACCEPT may not take connections at once on a
  # slow VM: a refused connection is tried again, twice
  t=0
  while :; do
    out=$("$cli" "$@" 2>&1 | head -1)
    case $out in
    "fail: cannot connect"* | "noqtis get: "*": cannot connect"*) ;;
    *) break ;;
    esac
    t=$((t + 1))
    [ $t -gt 2 ] && break
    sleep 1
  done
  kill $pid 2>/dev/null
  wait $pid 2>/dev/null
  if [ $lib = libressl ]; then
    # what LibreSSL does otherwise: its -www server closes without a
    # close_notify (which the client reports), it has no extended master
    # secret in TLS 1.2, and it will not serve a certificate whose
    # keyUsage lacks digitalSignature at all
    # quoted: ksh (OpenBSD's sh) reads ( ) in a pattern as a group
    out=${out%" (no close_notify)"}
    case $pat in *" 0303 1") pat="${pat%1}0" ;; esac
    [ "$name" = "no digitalSignature" ] && pat="fail: *handshake_failure*"
  fi
  case $out in
  $pat) echo "ok   $name: $out" ;;
  *)
    if [ "$lib" = libressl ] && [ "$name" = "TLS 1.2, DHE refused" ] &&
       [ "$out" = "fail: cannot connect" ]; then
      echo "ok   $name: $out (LibreSSL closed instead of an alert)"
    else
      echo "FAIL $name: got '$out', wanted '$pat'"
      echo "  s_server said:"
      sed 's/^/    /' "$tmp/log" | head -20
      fails=$((fails + 1))
    fi
    ;;
  esac
}

c="-cert $pki/rsa.pem -key $pki/rsa.key -cert_chain $pki/inter.pem"
e="-cert $pki/ec.pem -key $pki/ec.key -cert_chain $pki/inter.pem"
r=$pki/root.pem
m0="-cert $pki/ms.pem -key $pki/ec.key -cert_chain $pki/inter.pem"

# X25519MLKEM768 asked for by name: some builds leave it out of their
# default groups (Rocky 9), and a few out altogether; then X25519
hy=11ec
hg="-groups X25519MLKEM768:X25519"
if serve $c -www -groups X25519MLKEM768 > /dev/null 2>&1; then
  kill $pid 2>/dev/null
  wait $pid 2>/dev/null
else
  echo "note: the peer does not serve X25519MLKEM768; X25519 expected"
  hy=001d
  hg=""
fi
serve $c -www $hg && check "RSA, X25519MLKEM768" "ok 1301 $hy 0 *" localhost $port $r
serve $c -www -groups X25519 && check "HelloRetryRequest to X25519" "ok 1301 001d 1 *" -1 localhost $port $r
serve $c -www -groups X25519 && check "X25519 share" "ok 1301 001d 0 *" localhost $port $r
serve $e -www $hg -ciphersuites TLS_CHACHA20_POLY1305_SHA256 && check "ECDSA P-256, ChaCha20" "ok 1303 $hy 0 *" localhost $port $r
serve -cert $pki/ec384.pem -key $pki/ec384.key -www $hg -ciphersuites TLS_AES_256_GCM_SHA384 && check "ECDSA P-384, AES-256" "ok 1302 $hy 0 *" localhost $port $r
serve $c -www -sigalgs rsa_pss_rsae_sha384 && check "RSA-PSS SHA-384" "ok 1301 *" localhost $port $r
serve $c -www && check "IPv4 address" "ok 1301 *" 127.0.0.1 $port $r
serve $c -www -6 -accept "[::1]:$((port + 1))" && check "IPv6 address" "ok 1301 *" -6 ::1 $port $r
serve $c -www && check "wrong host" "fail: *not for this host name*" example.com $port $r
serve -cert $pki/old.pem -key $pki/ec.key -cert_chain $pki/inter.pem -www && check "expired" "fail: *expired*" localhost $port $r
serve -cert $pki/evil.pem -key $pki/ec.key -cert_chain $pki/other.pem -www && check "untrusted root" "fail: *no valid path*" localhost $port $r
serve $c -www && check "anchors that are not its root" "fail: *no valid path*" localhost $port $pki/other.pem
serve -cert $pki/rsa.pem -key $pki/rsa.key -www && check "missing intermediate" "fail: *no valid path*" localhost $port $r
serve -cert $pki/cli.pem -key $pki/ec.key -cert_chain $pki/inter.pem -www && check "clientAuth only" "fail: *serverAuth*" localhost $port $r
serve -cert $pki/noku.pem -key $pki/rsa.key -cert_chain $pki/inter.pem -www && check "no digitalSignature" "fail: *keyUsage*" localhost $port $r
serve -cert $pki/cn.pem -key $pki/ec.key -cert_chain $pki/inter.pem -www && check "common name only" "fail: *not for this host name*" localhost $port $r
serve -cert $pki/crit.pem -key $pki/ec.key -cert_chain $pki/inter.pem -www && check "critical subjectAltName" "ok 1301 *" localhost $port $r
serve $c -www -verify 1 && check "CertificateRequest" "ok 1301 *" localhost $port $r
serve $c -www -max_send_frag 512 && check "small records" "ok 1301 *" localhost $port $r
serve $c -www -groups P-256 && check "HelloRetryRequest to P-256" "ok 1301 0017 1 *" localhost $port $r
serve $e -www -groups P-384 -ciphersuites TLS_AES_256_GCM_SHA384 && check "HelloRetryRequest to P-384" "ok 1302 0018 1 *" localhost $port $r
serve $c -www -groups ffdhe2048 && check "no common group" "fail: *handshake_failure*" localhost $port $r
# TLS 1.2 (src/tls/t12.c): ECDHE and an AEAD only, the extended master
# secret used when the server has it; the version and EMS are the last
# two fields
serve $c -www -tls1_2 && check "TLS 1.2, RSA, EMS" "ok c02f 001d 0 * 0303 1" localhost $port $r
serve $c -www -tls1_2 -no_ems && check "TLS 1.2, no EMS" "ok c02f 001d 0 * 0303 0" localhost $port $r
serve $c -www -tls1_2 -no_ems && check "TLS 1.2, no EMS, EMS required" "fail: *extended master secret*" -e localhost $port $r
serve $c -www -tls1_2 && check "TLS 1.2 refused (not offered)" "fail: *protocol_version*" -3 localhost $port $r
serve $c -www -tls1_2 -groups P-384 -cipher ECDHE-RSA-AES256-GCM-SHA384 && check "TLS 1.2, P-384, AES-256" "ok c030 0018 0 * 0303 1" localhost $port $r
serve $c -www -tls1_2 -groups P-256 -sigalgs RSA+SHA512 && check "TLS 1.2, P-256, PKCS #1 SHA-512" "ok c02f 0017 0 * 0303 1" localhost $port $r
serve $c -www -tls1_2 -sigalgs rsa_pss_rsae_sha256 && check "TLS 1.2, RSA-PSS" "ok c02f 001d 0 * 0303 1" localhost $port $r
serve $e -www -tls1_2 -cipher ECDHE-ECDSA-CHACHA20-POLY1305 && check "TLS 1.2, ECDSA, ChaCha20" "ok cca9 001d 0 * 0303 1" localhost $port $r
serve -cert $pki/ec384.pem -key $pki/ec384.key -www -tls1_2 -cipher ECDHE-ECDSA-AES256-GCM-SHA384 && check "TLS 1.2, ECDSA P-384" "ok c02c 001d 0 * 0303 1" localhost $port $r
serve $c -www -tls1_2 -cipher ECDHE-RSA-CHACHA20-POLY1305 -max_send_frag 512 && check "TLS 1.2, ChaCha20, small records" "ok cca8 001d 0 * 0303 1" localhost $port $r
serve $c -www -tls1_2 -cipher AES128-GCM-SHA256 && check "TLS 1.2, RSA key transport refused" "fail: *handshake_failure*" localhost $port $r
serve $c -www -tls1_2 -cipher ECDHE-RSA-AES128-SHA256 && check "TLS 1.2, CBC refused" "fail: *handshake_failure*" localhost $port $r
serve $c -www -tls1_2 -cipher DHE-RSA-AES128-GCM-SHA256 && check "TLS 1.2, DHE refused" "fail: *handshake_failure*" localhost $port $r
serve $c -www -tls1_2 -groups ffdhe2048:P-521 && check "TLS 1.2, no common group" "fail: *handshake_failure*" localhost $port $r
serve $c -www -tls1_2 && check "TLS 1.2, wrong host" "fail: *not for this host name*" example.com $port $r
serve -cert $pki/old.pem -key $pki/ec.key -cert_chain $pki/inter.pem -www -tls1_2 && check "TLS 1.2, expired" "fail: *expired*" localhost $port $r
serve -cert $pki/cli.pem -key $pki/ec.key -cert_chain $pki/inter.pem -www -tls1_2 && check "TLS 1.2, clientAuth only" "fail: *serverAuth*" localhost $port $r
serve $c -www -tls1_2 -verify 1 && check "TLS 1.2, CertificateRequest" "ok c02f *" localhost $port $r
serve $c -www -tls1_2 -status_file $pki/ocsp-good.der && check "TLS 1.2, OCSP staple, good" "ok c02f *" localhost $port $r
serve $c -www -tls1_2 -status_file $pki/ocsp-rev.der && check "TLS 1.2, OCSP staple, revoked" "fail: *is revoked*" localhost $port $r
serve $m0 -www -tls1_2 && check "TLS 1.2, must-staple, no staple" "fail: *must-staple*" localhost $port $r
# stapled OCSP responses (RFC 8446 4.4.2.1) and must-staple (RFC 7633)
serve $c -www -status_file $pki/ocsp-good.der && check "OCSP staple, good" "ok 1301 *" localhost $port $r
serve $c -www -status_file $pki/ocsp-rev.der && check "OCSP staple, revoked" "fail: *is revoked*" localhost $port $r
serve $c -www -status_file $pki/ocsp-old.der && check "OCSP staple, stale" "fail: *OCSP response does not check*" localhost $port $r
serve $c -www -status_file $pki/ocsp-oth.der && check "OCSP staple, wrong responder" "fail: *OCSP response does not check*" localhost $port $r
m="-cert $pki/ms.pem -key $pki/ec.key -cert_chain $pki/inter.pem"
serve $m -www && check "must-staple, no staple" "fail: *must-staple*" localhost $port $r
serve $m -www -status_file $pki/ocsp-ms.der && check "must-staple, stapled" "ok 1301 *" localhost $port $r
# ML-DSA certificates and CertificateVerify (draft-ietf-tls-mldsa-06):
# an ML-DSA-87 root issues ML-DSA-65 and ML-DSA-44 server certificates,
# made here with OpenSSL for each run
mlpki() {
  d=$tmp/ml
  mkdir -p "$d" || return 1
  printf '%s\n' "basicConstraints=critical,CA:FALSE" \
    "keyUsage=critical,digitalSignature" "extendedKeyUsage=serverAuth" \
    "subjectAltName=DNS:localhost" > "$d/leaf.ext"
  "$o" req -x509 -newkey ML-DSA-87 -nodes -keyout "$d/root.key" \
    -out "$d/root.pem" -subj /CN=ml-root -days 2 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" > /dev/null 2>&1 &&
  for a in 65 44; do
    "$o" req -newkey ML-DSA-$a -nodes -keyout "$d/l$a.key" \
      -out "$d/l$a.csr" -subj /CN=localhost > /dev/null 2>&1 &&
    "$o" x509 -req -in "$d/l$a.csr" -CA "$d/root.pem" \
      -CAkey "$d/root.key" -out "$d/l$a.pem" -days 2 \
      -extfile "$d/leaf.ext" > /dev/null 2>&1 || return 1
  done
}
# a peer whose TLS policy lists no ML-DSA signature scheme makes the
# certificates but will not sign a handshake with them (RHEL 9's default
# crypto policy: "no suitable signature algorithm"); one probe, and then
# the cases that need such a server are skipped and counted
mltls() {
  serve -cert $ml/l65.pem -key $ml/l65.key -www || return 1
  "$cli" localhost $port $ml/root.pem > /dev/null 2>&1
  kill $pid 2>/dev/null
  wait $pid 2>/dev/null
  ! grep -q "no suitable signature algorithm" "$tmp/log"
}
if mlpki; then
  ml=$tmp/ml
  if mltls; then
    serve -cert $ml/l65.pem -key $ml/l65.key -www $hg && check "ML-DSA-65 certificate, ML-DSA-87 root" "ok 1301 $hy 0 *" localhost $port $ml/root.pem
    serve -cert $ml/l44.pem -key $ml/l44.key -www $hg && check "ML-DSA-44 certificate" "ok 1301 $hy 0 *" localhost $port $ml/root.pem
    serve -cert $ml/l65.pem -key $ml/l65.key -www && check "ML-DSA, wrong root" "fail: *no valid path*" localhost $port $r
  else
    echo "skip (the peer's TLS policy allows no ML-DSA signature): the 3 cases of an ML-DSA server"
    skips=$((skips + 3))
  fi
  serve $c -www && check "RSA server, ML-DSA root" "fail: *no valid path*" localhost $port $ml/root.pem
else
  echo "note: the peer cannot make ML-DSA certificates; ML-DSA cases skipped"
fi
dd if=/dev/zero bs=1000 count=300 2>/dev/null | tr '\0' 'x' > "$tmp/big.txt"
serve $c -WWW -tls1_2 && check "TLS 1.2, a 300 kB reply" "ok c02f 001d 0 3000[0-9][0-9] 0303 1" localhost $port $r /big.txt
serve $c -WWW $hg && check "a 300 kB reply" "ok 1301 $hy 0 3000[0-9][0-9] 0304 1" localhost $port $r /big.txt

# the tool's client: GET over TLS, the system bundle overridden
getc() {
  name=$1
  pat=$2
  shift 2
  n=$((n + 1))
  # LibreSSL's s_server -WWW and -www end the reply by closing without a
  # close_notify; a reply that ends so may have been cut short, and the
  # library refuses it. With that peer, a case that should succeed must
  # meet that refusal instead
  if [ $lib = libressl ]; then
    case $pat in
    "ok "*)
      pat="fail: *without close_notify*"
      name="$name (no close_notify from LibreSSL: refused)"
      ;;
    esac
  fi
  out=$("$@" 2>&1 | head -1)
  case $out in
  $pat) echo "ok   $name: $out" ;;
  *)
    echo "FAIL $name: got '$out', wanted '$pat'"
    fails=$((fails + 1))
    ;;
  esac
}
if [ -n "$get" ]; then
  if [ "$tlson" = on ]; then
    serve $c -WWW
    getc "GET over TLS" "ok 300000 xxxx*" env SSL_CERT_FILE=$r "$get" \
      "https://localhost:$port/big.txt"
    getc "GET, wrong anchors" "fail: TLS with localhost: no valid path*" \
      env SSL_CERT_FILE=$pki/other.pem "$get" "https://localhost:$port/big.txt"
    getc "GET, no anchors file" "fail: *SSL_CERT_FILE names*" \
      env SSL_CERT_FILE=$tmp/none "$get" "https://localhost:$port/big.txt"
    getc "GET, CT on, no SCTs" "fail: TLS with localhost: *has no SCTs*" \
      env SSL_CERT_FILE=$r NOQTIS_CT_LOGS=$pki/ct-logs.json "$get" \
      "https://localhost:$port/big.txt"
    kill $pid 2>/dev/null
    wait $pid 2>/dev/null
    # Certificate Transparency (NOQTIS_CT_LOGS): a leaf with SCTs from the
    # test logs of two operators embedded
    serve -cert $pki/sct.pem -key $pki/ec.key -cert_chain $pki/inter.pem -WWW
    getc "GET, CT" "ok 300000 xxxx*" env SSL_CERT_FILE=$r \
      NOQTIS_CT_LOGS=$pki/ct-logs.json "$get" "https://localhost:$port/big.txt"
    getc "GET, CT, one operator listed" \
      "fail: TLS with localhost: Certificate Transparency: *1 log operator*" \
      env SSL_CERT_FILE=$r NOQTIS_CT_LOGS=$pki/ct-one.json "$get" \
      "https://localhost:$port/big.txt"
    getc "GET, CT, not a log list" "fail: NOQTIS_CT_LOGS * is not a log list*" \
      env SSL_CERT_FILE=$r NOQTIS_CT_LOGS=$r "$get" \
      "https://localhost:$port/big.txt"
    getc "GET, CT, no list file" "fail: cannot read NOQTIS_CT_LOGS*" \
      env SSL_CERT_FILE=$r NOQTIS_CT_LOGS=$tmp/none "$get" \
      "https://localhost:$port/big.txt"
    getc "GET, CT off" "ok 300000 xxxx*" env SSL_CERT_FILE=$r \
      NOQTIS_CT_LOGS= "$get" "https://localhost:$port/big.txt"
    kill $pid 2>/dev/null
    wait $pid 2>/dev/null
  else
    getc "https without NQTLS" "fail: https:// is not supported*" \
      "$get" "https://localhost:1/"
  fi
  # redirects, resolved without a server
  getc "redirect, absolute" "http://b.example/x" "$get" -r \
    http://a.example/p/q http://b.example/x
  getc "redirect, path" "http://a.example:8443/x?y" "$get" -r \
    http://a.example:8443/p/q /x?y
  getc "redirect, relative" "http://a.example/p/r.php" "$get" -r \
    http://a.example/p/q?z=1 r.php
  getc "redirect, relative to the root" "http://a.example/r" "$get" -r \
    http://a.example r
  getc "redirect, scheme-relative" "http://c.example/z" "$get" -r \
    http://a.example/ //c.example/z
  # which redirects ncget follows: the same server only
  getc "follow, same host" "same" "$get" -s http://a.example/p /q
  getc "follow, host in another case" "same" "$get" -s \
    http://a.example/p http://A.Example/q
  if [ "$tlson" = on ]; then
    getc "follow, http to https" "same" "$get" -s \
      http://a.example/p https://a.example/q
  fi
  getc "refuse, another host" "other" "$get" -s \
    http://a.example/p http://b.example/q
  getc "refuse, localhost" "other" "$get" -s \
    http://a.example/p http://127.0.0.1:8080/secret
  getc "refuse, another port" "other" "$get" -s \
    http://a.example:8000/p http://a.example:9000/q
  getc "refuse, scheme-relative to another host" "other" "$get" -s \
    http://a.example/p //c.example/z
fi

# noqtis get (cli/get.c over nqhreq): the body, or the head with -i
if [ -n "$nq" ] && [ "$tlson" = on ]; then
  u=https://localhost
  tcli=$cli
  cli=$nq
  serve $c -www $hg && check "get, TLS 1.3" "<HTML>*" get --ca $r $u:$port/
  # IPv4 only: localhost names ::1 first on most systems, so the client
  # must go on to the next address when the first one refuses
  serve -4 $c -www && check "get, IPv4-only server" "<HTML>*" get --ca $r $u:$port/
  serve $c -www -alpn http/1.1 && check "get, ALPN http/1.1" "<HTML>*" get --ca $r $u:$port/
  serve $c -www -tls1_2 -no_ems && check "get, TLS 1.2 no EMS" "<HTML>*" get --ca $r $u:$port/
  serve $c -www -tls1_2 -no_ems && check "get --ems, TLS 1.2 no EMS" "noqtis get: *extended master secret*" get --ems --ca $r $u:$port/
  serve $c -www -tls1_2 && check "get --no-fallback, TLS 1.2" "noqtis get: *protocol_version*" get --no-fallback --ca $r $u:$port/
  if [ $lib = libressl ]; then
    echo "skip (LibreSSL's -www reply has no status line for -i): get -o -i"
    skips=$((skips + 1))
  else
    serve $c -www && check "get -o -i" "HTTP/1.0 200 ok*" get -i -o "$tmp/body" --ca $r $u:$port/
  fi
  serve -cert $pki/old.pem -key $pki/ec.key -cert_chain $pki/inter.pem -www && check "get, expired" "noqtis get: *expired*" get --ca $r $u:$port/
  serve $c -www && check "get, system anchors only" "noqtis get: *no valid path*" get $u:$port/
  check "get, http:// without --plain" "noqtis get: *http:// URL, without TLS*" get http://localhost:1/
  check "get, no URL" "noqtis get: give one URL" get
  # through a proxy (tests/tls/pxy.c, NQPXY): CONNECT for https
  if [ -n "${NQPXY:-}" ] && [ $lib = libressl ]; then
    # the proxy cases read whole replies through the tunnel, which a
    # LibreSSL server ends without a close_notify
    echo "skip (LibreSSL's s_server ends replies without close_notify): the https_proxy cases"
    skips=$((skips + 1))
  elif [ -n "${NQPXY:-}" ]; then
    pb="noqtis get:"
    # getk: getc, then the server stopped
    getk() {
      getc "$@"
      kill $pid 2>/dev/null
      wait $pid 2>/dev/null
    }
    bad() {
      echo "FAIL $1"
      fails=$((fails + 1))
    }
    # proxy MODE: the test proxy on a free port; sets ppid and pport
    proxy() {
      rm -f "$tmp/pport" "$tmp/plog"
      "$NQPXY" "$1" "$tmp/pport" "$tmp/plog" > /dev/null 2>&1 &
      ppid=$!
      i=0
      while [ ! -s "$tmp/pport" ]; do
        i=$((i + 1))
        if [ $i -gt 50 ]; then
          echo "pxy did not start"
          return 1
        fi
        sleep 0.1
      done
      pport=$(cat "$tmp/pport")
      px=http://127.0.0.1:$pport
    }
    pstop() {
      kill $ppid 2>/dev/null
      wait $ppid 2>/dev/null
    }
    no=http://127.0.0.1:1
    proxy ok
    serve $c -www && getk "get via https_proxy" "<HTML>*" \
      env https_proxy=$px "$nq" get --ca $r $u:$port/
    grep -q "^CONNECT localhost:$port HTTP/1.1" "$tmp/plog" ||
      bad "get via https_proxy: no CONNECT in the proxy's log"
    serve $c -www && getk "get via HTTPS_PROXY, no scheme" "<HTML>*" \
      env HTTPS_PROXY=127.0.0.1:$pport "$nq" get --ca $r $u:$port/
    serve $c -www && getk "get --proxy" "<HTML>*" \
      env https_proxy=$no "$nq" get --proxy $px --ca $r $u:$port/
    serve $c -www && getk "get, no_proxy" "<HTML>*" \
      env https_proxy=$no no_proxy=example.com,localhost "$nq" get --ca $r \
      $u:$port/
    serve $c -www && getk "get --noproxy" "<HTML>*" \
      env https_proxy=$no "$nq" get --noproxy '*' --ca $r $u:$port/
    serve $c -www && getk "get --proxy \"\"" "<HTML>*" \
      env https_proxy=$no "$nq" get --proxy "" --ca $r $u:$port/
    if [ -n "${NQHGET:-}" ]; then
      serve $c -www && getk "the library reads no https_proxy" "ok 200 *" \
        env SSL_CERT_FILE=$r https_proxy=$no "$NQHGET" $u:$port/
    fi
    serve -cert $pki/evil.pem -key $pki/ec.key -cert_chain $pki/other.pem \
      -www && getk "get via proxy, untrusted root" "$pb *no valid path*" \
      "$nq" get --proxy $px --ca $r $u:$port/
    serve $c -www && getk "get via proxy, wrong host" \
      "$pb *not for this host name*" "$nq" get --proxy $px --ca $r \
      https://example.com:$port/
    getc "get --plain via proxy" "proxied" "$nq" get --plain --proxy $px \
      http://a.example/x
    grep -q "^GET http://a.example/x HTTP/1.1" "$tmp/plog" ||
      bad "get --plain via proxy: no absolute form in the proxy's log"
    getc "get --plain via http_proxy" "proxied" env http_proxy=$px "$nq" \
      get --plain http://a.example/x
    getc "get --plain, HTTP_PROXY not read" "$pb *cannot connect*" \
      env HTTP_PROXY=$px "$nq" get --plain http://127.0.0.1:1/
    pstop
    # Basic credentials: to the proxy only, never to the origin, never
    # printed. The origin is an s_server that prints what it is sent
    proxy auth
    port=$((port + 1))
    (
      printf 'HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n'
      sleep 5
    ) | (cd "$tmp" && exec "$o" s_server -accept "$port" $c -naccept 1) \
      > "$tmp/olog" 2>&1 &
    opid=$!
    i=0
    while ! grep -q ACCEPT "$tmp/olog" 2>/dev/null && [ $i -lt 50 ]; do
      i=$((i + 1))
      sleep 0.1
    done
    getc "get via proxy, credentials" "ok" "$nq" get \
      --proxy http://u:secret@127.0.0.1:$pport --ca $r $u:$port/
    kill $opid 2>/dev/null
    wait $opid 2>/dev/null
    grep -q "^GET / HTTP/1.1" "$tmp/olog" ||
      bad "get via proxy, credentials: the origin saw no request"
    if grep -qi "Proxy-Authorization" "$tmp/olog"; then
      bad "get via proxy, credentials: they reached the origin"
    fi
    grep -q "^Proxy-Authorization: Basic dTpzZWNyZXQ=" "$tmp/plog" ||
      bad "get via proxy, credentials: the proxy did not get them"
    serve $c -www && getk "get via proxy, 407" "$pb *asks for a user name*" \
      "$nq" get --proxy $px --ca $r $u:$port/
    out=$("$nq" get --proxy http://u:wrongsecret@127.0.0.1:$pport $u:1/ 2>&1)
    n=$((n + 1))
    case $out in
    *"refused the user name"*) echo "ok   get via proxy, wrong password" ;;
    *) bad "get via proxy, wrong password: got '$out'" ;;
    esac
    case $out in
    *wrongsecret* | *dTp3cm9uZ3NlY3JldA*) bad "the password was printed" ;;
    esac
    pstop
    proxy 403
    getc "get via proxy, 403" "$pb *refused the tunnel (HTTP 403)*" \
      "$nq" get --proxy $px $u:1/
    pstop
    # a proxy that never answers: the deadline (--secs) ends it
    proxy stall
    t0=$(date +%s)
    getc "get via a stalled proxy" "$pb *" "$nq" get --secs 2 --proxy $px \
      $u:1/
    t1=$(date +%s)
    [ $((t1 - t0)) -le 6 ] || bad "a stalled proxy took $((t1 - t0)) s"
    pstop
    getc "get, SOCKS proxy" "$pb *SOCKS proxies are not supported*" \
      "$nq" get --proxy socks5://127.0.0.1:1 $u:1/
    getc "get, proxy over TLS" "$pb *over TLS*" "$nq" get \
      --proxy https://127.0.0.1:1 $u:1/
  fi
  cli=$tcli
fi

echo "srv.sh: $n cases, $fails failed, $skips skipped for the peer ($lib)"
[ $fails -eq 0 ]
