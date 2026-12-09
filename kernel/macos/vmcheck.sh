#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# vmcheck.sh: vmtest.sh's exit statuses, with every system command it
# runs replaced by a stub (nothing is loaded, installed or logged): a
# status 0 or 3 only after this run's load and self-test, 4 when an
# nqmac was still loaded from before. Run by `make check`.
set -u
d=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/k"
for c in csrutil plutil codesign; do
  printf '#!/bin/sh\necho "System Integrity Protection status: disabled."\n' > "$T/bin/$c"
done
# shellcheck disable=SC2016 # the stub's own $1 and $@
printf '#!/bin/sh\n[ "$1" = -u ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n' > "$T/bin/id"
for c in diff ditto chown chmod sleep; do printf '#!/bin/sh\nexit 0\n' > "$T/bin/$c"; done
# kmutil: $T/loaded is the kernel's state; $T/mode says what unload does
# (now: unloads; pending: stays loaded until a restart)
cat > "$T/bin/kmutil" <<EOF
#!/bin/sh
echo "kmutil \$1" >> "$T/calls"
case \$1 in
showloaded) [ -f "$T/loaded" ] && echo "  1 0 0x1 0x1 0x1 dev.noqtis.nqmac (0.3.0) U <5>" ;;
load) : > "$T/loaded"; : > "$T/started" ;;
unload) [ "\$(cat "$T/mode")" = now ] && /bin/rm -f "$T/loaded" ;;
esac
exit 0
EOF
# log: the start routine's line, once this run loaded the kext
cat > "$T/bin/log" <<EOF
#!/bin/sh
[ -f "$T/started" ] && echo "nqmac: \$(cat "$T/self")"
exit 0
EOF
chmod +x "$T/bin/"*
bad=0
# before: loaded already (y/n); unload mode; self-test line; want status
for c in "n now self-test ok 0" "n pending self-test ok 3" \
  "y pending self-test ok 4" "y now self-test ok 0" \
  "n now self-test failed 1"; do
  # shellcheck disable=SC2086 # five fields, split on purpose
  set -- $c
  rm -f "$T/loaded" "$T/started" "$T/calls"
  [ "$1" = y ] && : > "$T/loaded"
  echo "$2" > "$T/mode"
  echo "$3 $4" > "$T/self"
  PATH=$T/bin:$PATH sh "$d/vmtest.sh" "$T/k" > "$T/out" 2>&1
  rc=$?
  ld=$(grep -c '^kmutil load' "$T/calls")
  if [ "$rc" != "$5" ] ||
    { { [ "$rc" = 0 ] || [ "$rc" = 3 ]; } && [ "$ld" != 1 ]; }; then
    echo "vmcheck: FAIL: loaded=$1 unload=$2 '$3 $4': status $rc (want $5), $ld loads"
    sed 's/^/  /' "$T/out"
    bad=1
  else
    echo "vmcheck: ok: loaded=$1 unload=$2 '$3 $4': status $rc, $ld loads"
  fi
done
exit $bad
