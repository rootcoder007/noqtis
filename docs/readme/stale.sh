#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# Lists the translations of README.md that lag behind it. Each translation
# ends with "<!-- source: README.md SHA256 H -->", H being the SHA-256 of
# the README.md it was made from with the language bar left out (every
# line naming docs/readme/README_). A translation whose H is not that of
# the README.md of today is printed. Usage: sh docs/readme/stale.sh
# Exit status: 0 when none lags, 1 when one does.
cd "$(dirname "$0")/../.." || exit 2
sha() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi
}
h=$(grep -v docs/readme/README_ README.md | sha | cut -d' ' -f1)
rc=0
for f in docs/readme/README_*.md; do
  [ -f "$f" ] || continue
  s=$(sed -n 's/.*source: README\.md SHA256 \([0-9a-f]*\).*/\1/p' "$f" | tail -n 1)
  if [ "$s" != "$h" ]; then
    echo "$f"
    rc=1
  fi
done
exit "$rc"
