#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Merges the JSON lines of dev/bench/run.sh: the median of the runs per
# library, algorithm and operation into results.json, and the tables
# into table.md (hashes in MB/s of a 16 KiB input, the rest in
# operations per second; the fastest of a row in bold; the last column
# is noqtis's default over the fastest). POSIX sh and awk.
#   dev/bench/merge.sh <raw.jsonl> <out dir>
set -eu
raw=$1
out=$2
awk '
function field(s, k,   r) {
  r = "\"" k "\":\"[^\"]*\""
  if (match(s, r))
    return substr(s, RSTART + length(k) + 4, RLENGTH - length(k) - 5)
  r = "\"" k "\":[0-9.eE+-]+"
  if (match(s, r))
    return substr(s, RSTART + length(k) + 3, RLENGTH - length(k) - 3)
  return ""
}
function med(key,   n, i, j, t, a) {
  n = split(vals[key], a, " ")
  for (i = 2; i <= n; i++)
    for (j = i; j > 1 && a[j - 1] + 0 > a[j] + 0; j--) {
      t = a[j]; a[j] = a[j - 1]; a[j - 1] = t
    }
  return n % 2 ? a[(n + 1) / 2] : (a[n / 2] + a[n / 2 + 1]) / 2
}
function fmt(v) {
  if (v == "") return ""
  if (v >= 100) return sprintf("%.0f", v)
  if (v >= 10) return sprintf("%.1f", v)
  return sprintf("%.2f", v)
}
function rank(l) {
  if (l == "noqtis") return "0"
  if (l == "noqtis-off") return "1"
  if (l == "noqtis-nomask") return "2"
  return "3" tolower(l)
}
BEGIN {
  order = "ML-KEM-512 ML-KEM-768 ML-KEM-1024 HQC-128 HQC-192 HQC-256 " \
    "FrodoKEM-640-SHAKE FrodoKEM-976-SHAKE FrodoKEM-1344-SHAKE " \
    "FrodoKEM-640-AES X-Wing X25519-FrodoKEM-640-SHAKE " \
    "X25519+ML-KEM-768+FrodoKEM-976-SHAKE " \
    "X448+ML-KEM-1024+FrodoKEM-1344-SHAKE " \
    "ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA-SHAKE-128f SLH-DSA-SHAKE-128s " \
    "SLH-DSA-SHAKE-256s SLH-DSA-SHA2-128f SLH-DSA-SHA2-128s Ed25519 Ed448 " \
    "ML-DSA-65+Ed25519 SLH-DSA-SHAKE-128s+ML-DSA-65+Ed25519 " \
    "SLH-DSA-SHAKE-256s+ML-DSA-87+Ed448 X25519 X448 " \
    "SHA-256 SHA-512 SHA3-256 SHAKE128 SHAKE256"
  na = split(order, algs, " ")
  nops = split("keygen encaps decaps sign verify derive hash", ops, " ")
  nk = split("kem sig dh hash", kinds, " ")
  title["kem"] = "Key encapsulation (operations per second)"
  title["sig"] = "Signatures (operations per second)"
  title["dh"] = "Key agreement (operations per second)"
  title["hash"] = "Hashes (MB/s, 16 KiB per call)"
}
/"ops_per_s"/ {
  l = field($0, "lib"); a = field($0, "alg"); o = field($0, "op")
  v = field($0, "ops_per_s")
  k = l SUBSEP a SUBSEP o
  if (k in vals) vals[k] = vals[k] " " v
  else vals[k] = v
  vv = field($0, "version")
  rowv[k] = vv
  if (index(" " ver[l] " ", " " vv " ") == 0)
    ver[l] = ver[l] == "" ? vv : ver[l] " " vv
  if (!(l in seenl)) { seenl[l] = 1; libs[++nl] = l }
  if (o == "encaps" || o == "decaps") kind[a] = "kem"
  else if (o == "sign" || o == "verify") kind[a] = "sig"
  else if (o == "derive") kind[a] = "dh"
  else if (o == "hash") kind[a] = "hash"
}
END {
  # the libraries in column order
  for (i = 2; i <= nl; i++)
    for (j = i; j > 1 && rank(libs[j - 1]) > rank(libs[j]); j--) {
      t = libs[j]; libs[j] = libs[j - 1]; libs[j - 1] = t
    }
  json = out "/results.json"
  printf "[" > json
  n = 0
  for (k in vals) {
    split(k, p, SUBSEP)
    rs = vals[k]
    gsub(/ /, ",", rs)
    printf "%s\n{\"lib\":\"%s\",\"version\":\"%s\",", n++ ? "," : "", \
      p[1], rowv[k] > json
    printf "\"alg\":\"%s\",\"op\":\"%s\",\"ops_per_s\":%s,\"runs\":[%s]}", \
      p[2], p[3], med(k), rs > json
  }
  print "\n]" > json
  md = out "/table.md"
  printf "" > md
  for (q = 1; q <= nk; q++) {
    kd = kinds[q]
    nc = 0
    for (i = 1; i <= nl; i++) {
      use = 0
      for (x = 1; x <= na; x++)
        if (kind[algs[x]] == kd)
          for (y = 1; y <= nops; y++)
            if ((libs[i] SUBSEP algs[x] SUBSEP ops[y]) in vals) use = 1
      if (use) cols[++nc] = libs[i]
    }
    if (nc == 0) continue
    printf "### %s\n\n| algorithm | op |", title[kd] >> md
    for (c = 1; c <= nc; c++) printf " %s |", cols[c] >> md
    printf " noqtis / fastest |\n|---|---|" >> md
    for (c = 1; c <= nc; c++) printf "---:|" >> md
    printf "---:|\n" >> md
    for (x = 1; x <= na; x++) {
      if (kind[algs[x]] != kd) continue
      for (y = 1; y <= nops; y++) {
        best = 0; row = ""; has = 0
        for (c = 1; c <= nc; c++) {
          k = cols[c] SUBSEP algs[x] SUBSEP ops[y]
          cell[c] = ""
          if (k in vals) {
            cell[c] = med(k) * (kd == "hash" ? 16384 / 1e6 : 1)
            if (cell[c] > best) best = cell[c]
            has++
          }
        }
        if (!has) continue
        printf "| %s | %s |", algs[x], ops[y] >> md
        for (c = 1; c <= nc; c++) {
          if (cell[c] == "") printf " |" >> md
          else if (cell[c] == best && has > 1)
            printf " **%s** |", fmt(cell[c]) >> md
          else printf " %s |", fmt(cell[c]) >> md
        }
        k = "noqtis" SUBSEP algs[x] SUBSEP ops[y]
        if ((k in vals) && has > 1)
          printf " %.3fx |\n", \
            med(k) * (kd == "hash" ? 16384 / 1e6 : 1) / best >> md
        else
          printf " |\n" >> md
      }
    }
    printf "\n" >> md
  }
  printf "### Versions\n\n| library | version |\n|---|---|\n" >> md
  for (i = 1; i <= nl; i++) printf "| %s | %s |\n", libs[i], ver[libs[i]] >> md
}' out="$out" "$raw"
echo "merge: $out/table.md, $out/results.json"
