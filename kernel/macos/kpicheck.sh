#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# kpicheck.sh KEXT [ARCH ...]: every symbol each slice of KEXT imports
# (nm -u) must be in kpi.txt, under a KPI bundle the kext's Info.plist
# names, and, for the slices of the ARCHs given (default: all), kmutil
# must resolve it in that bundle of this Mac's kernel collections (an
# Intel Mac has none for arm64e). kmutil libraries --undef-symbols alone
# proves nothing: for a symbol no KPI exports it prints nothing and exits
# 0. Exit 1 with the symbols that fail.
set -eu
k=${1:?usage: kpicheck.sh KEXT [ARCH ...]}
shift
here=$(cd "$(dirname "$0")" && pwd)
# kmutil refuses a path through a link (/tmp is one): give it the real one
k=$(cd "$k" && pwd -P)
bin=$k/Contents/MacOS/$(plutil -extract CFBundleExecutable raw "$k/Contents/Info.plist")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
# the KPIs the plist declares
plutil -extract OSBundleLibraries xml1 -o - "$k/Contents/Info.plist" |
  sed -n 's|.*<key>\(.*\)</key>.*|\1|p' | sort -u > "$t/libs"
sed -e '/^#/d' -e '/^$/d' "$here/kpi.txt" | awk '{print $1, $2}' | sort -u > "$t/list"
want=${*:-$(lipo -archs "$bin")}
bad=0
for a in $(lipo -archs "$bin"); do
  nm -u -arch "$a" "$bin" | sort -u > "$t/u.$a"
  km=0
  case " $want " in *" $a "*) km=1 ;; esac
  kmutil libraries -a "$a" -p "$k" --undef-symbols 2>/dev/null |
    sed -n 's/^[[:space:]]*\(_[A-Za-z0-9_]*\) in .*: \(com\.apple\.kpi\.[a-z]*\) (.*/\1 \2/p' |
    sort -u > "$t/k.$a" || :
  while read -r s; do
    w=$(awk -v s="$s" '$1 == s {print $2}' "$t/list")
    g=$(awk -v s="$s" '$1 == s {print $2}' "$t/k.$a")
    if [ -z "$w" ]; then
      echo "kpicheck: $a: $s is not in kpi.txt" >&2
      bad=1
    elif ! grep -qx "$w" "$t/libs"; then
      echo "kpicheck: $a: $s is in $w, which Info.plist does not name" >&2
      bad=1
    elif [ "$km" = 0 ]; then
      :
    elif [ -z "$g" ]; then
      echo "kpicheck: $a: kmutil finds no $s in this kernel's KPIs" >&2
      bad=1
    elif [ "$g" != "$w" ]; then
      echo "kpicheck: $a: kmutil resolves $s in $g, not in $w" >&2
      bad=1
    fi
  done < "$t/u.$a"
  [ "$bad" = 1 ] || echo "kpicheck: $a: $(wc -l < "$t/u.$a" | tr -d ' ') imports, each in kpi.txt$([ "$km" = 1 ] && echo " and resolved by kmutil")"
done
exit "$bad"
