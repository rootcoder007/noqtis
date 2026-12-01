#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
#
# dev/relicense.sh: noqtis moves to GPL-2.0-or-later from 0.3.0. Only
# NEWS.md (and the R package's) names the licence before 0.3.0.
#
# Mechanical and rerunnable: a second run changes nothing, and a run on a
# tree with new files (merged branches) relicenses those too. Needs git,
# perl and a system copy of the GPL version 2 text. Third-party test data keeps
# its own licence (REUSE.toml).
#
#   sh dev/relicense.sh
# REUSE-IgnoreStart
set -eu

top=$(git rev-parse --show-toplevel)
cd "$top"

C='Copyright 2026 Vansh Singh Ruhela (rootcoder007)'
OLD='MIT OR Apache-2\.0|Apache-2\.0 WITH LLVM-exception'
OLDNEWS='Releases up to 0.2.2 remain under Apache-2.0 WITH LLVM-exception.'
export C

# own files: everything but this script (third-party data carries no
# SPDX line of ours, so the patterns below never match it)
own() {
  git grep -z -l "$@" -- . ':!dev/relicense.sh' || true
}

# 1. SPDX lines, in every comment style
own -E "SPDX-License-Identifier: ($OLD)" |
  xargs -0 -r perl -i -pe \
    "s/SPDX-License-Identifier: (?:$OLD)/SPDX-License-Identifier: GPL-2.0-or-later/g"

# 8a. the -or-later identifier only, never the bare or -only one
own -E 'GPL-2\.0(-only)?([^-]|$)' |
  xargs -0 -r perl -i -pe 's/GPL-2\.0(?:-only)?(?=[^-]|$)/GPL-2.0-or-later/g'

# 2. the copyright line next to each SPDX line, in the same comment style
#    (a header written from a Python string keeps only what follows """)
own -e 'SPDX-License-Identifier: GPL-2.0-or-later' |
  xargs -0 -r git grep -z -L -E 'Copyright.*Vansh Singh Ruhela' -- |
  xargs -0 -r perl -i -pe '
    if (/^(.*?)SPDX-License-Identifier: GPL-2\.0-or-later(.*)$/) {
      my ($p, $s) = ($1, $2);
      $p =~ s/^.*"""//;
      $_ .= "$p$ENV{C}$s\n";
    }'

# 3. LICENSE: the GPL version 2 text exactly as the FSF published it with the
#    Franklin Street address (the text GitHub's licence detection matches
#    exactly; gnu.org now serves a later revision with a URL instead),
#    taken from a system copy with a known SHA-256. No copyright line in
#    the file: the notice is in README.md.
gplsum=8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643
ref=
for f in /usr/share/common-licenses/GPL-2 /usr/share/licenses/alternatives/COPYING \
  /usr/share/licenses/*/COPYING; do
  if [ -f "$f" ] && [ "$(sha256sum < "$f" | cut -d' ' -f1)" = "$gplsum" ]; then
    ref=$f
    break
  fi
done
if [ -z "$ref" ]; then
  echo "relicense: no local copy of the GPL version 2 text with SHA-256 $gplsum" >&2
  exit 1
fi
cp "$ref" LICENSE
cp LICENSE bindings/go/LICENSE
git rm -q -f --ignore-unmatch LICENSE-APACHE LICENSE-MIT \
  bindings/go/LICENSE-APACHE bindings/go/LICENSE-MIT \
  bindings/r/LICENSE bindings/r/inst/LICENSE.note NOTICE bindings/go/NOTICE
git add LICENSE bindings/go/LICENSE

# 4. where the build and the packages name the licence files
own -E 'LICENSE-(APACHE|MIT)' |
  xargs -0 -r perl -0 -i -pe '
    s/"LICENSE-APACHE",(\s*)"LICENSE-MIT",/"LICENSE",/g;
    s/^(\/?)LICENSE-APACHE\n\/?LICENSE-MIT\n/$1LICENSE\n/mg;
    s/^(\s*)grep -q (.)(\^?\/?)LICENSE-APACHE\$\2 list\.txt\n\s*grep -q \2\3LICENSE-MIT\$\2 list\.txt\n/$1grep -q $2$3LICENSE\$$2 list.txt\n/mg;
    s/^(\s*)vlicense LICENSE-APACHE\n\s*vlicense LICENSE-MIT\n/$1vlicense LICENSE\n/mg;
    s/LICENSE-APACHE and\n# LICENSE-MIT/LICENSE/g;
    s/"(\$\w+)\/LICENSE-APACHE" "\$\w+\/LICENSE-MIT"/"$1\/LICENSE"/g;
    s/\("LICENSE-APACHE", "LICENSE-MIT"\)/("LICENSE",)/g;
    s/\["LICENSE-APACHE", "LICENSE-MIT"\]/["LICENSE"]/g;
    s/\{LICENSE-APACHE,LICENSE-MIT\}/LICENSE/g;
    s/(-C \S+ )LICENSE-APACHE -C \S+ LICENSE-MIT/$1LICENSE/g;
    s/(\S*)LICENSE-APACHE \1LICENSE-MIT/$1LICENSE/g;
  '

# 5. manifests and package recipes
sub() { # sub FILE PERL-0-EXPR
  if [ -f "$1" ]; then perl -0 -i -pe "$2" "$1"; fi
}
sub bindings/r/DESCRIPTION 's/^License: .*$/License: GPL (>= 2)/m'
sub bindings/java/pom.xml.in 's{<licenses>.*?</licenses>}{<licenses>
    <license>
      <name>GNU General Public License v2.0 or later</name>
      <url>https://www.gnu.org/licenses/old-licenses/gpl-2.0.html</url>
      <distribution>repo</distribution>
    </license>
  </licenses>}s'
sub CITATION.cff 's/^# MIT OR Apache-2\.0 \(see .*\n# means any one of them\.\nlicense:\n(?:  - .*\n)+/license: GPL-2.0-or-later\n/m'
sub flake.nix 's/license = with pkgs\.lib\.licenses; \[ mit asl20 \];/license = pkgs.lib.licenses.gpl2Plus;/'
sub packaging/community/nixpkgs/pkgs/by-name/no/noqtis/package.nix \
  's/license = with lib\.licenses; \[\s*mit\s*asl20\s*\];/license = lib.licenses.gpl2Plus;/'
sub packaging/brew/noqtis.rb 's/license any_of: \["MIT", "Apache-2\.0"\]/license "GPL-2.0-or-later"/'
for f in packaging/arch/PKGBUILD packaging/community/aur/PKGBUILD; do
  sub "$f" "s/^license=\\('MIT' 'Apache-2\\.0'\\)/license=('GPL-2.0-or-later')/m"
done
for f in packaging/void/template packaging/community/void/srcpkgs/noqtis/template; do
  sub "$f" 's/^license="MIT, Apache-2\.0"/license="GPL-2.0-or-later"/m'
done
for f in packaging/gentoo/*.ebuild packaging/community/guru/dev-libs/noqtis/*.ebuild; do
  sub "$f" 's/^LICENSE="\|\| \( MIT Apache-2\.0 \)"/LICENSE="GPL-2+"/m'
done
sub packaging/community/scoop/bucket/noqtis.json 's/"license": "MIT\|Apache-2\.0"/"license": "GPL-2.0-or-later"/'

cat > packaging/debian/copyright <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: noqtis
Source: https://github.com/rootcoder007/noqtis

Files: *
Copyright: 2026 Vansh Singh Ruhela (rootcoder007)
License: GPL-2+

License: GPL-2+
 This program is free software; you can redistribute it and/or modify
 it under the terms of the GNU General Public License as published by
 the Free Software Foundation; either version 2 of the License, or
 (at your option) any later version.
 .
 This program is distributed in the hope that it will be useful,
 but WITHOUT ANY WARRANTY; without even the implied warranty of
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 GNU General Public License for more details.
 .
 You should have received a copy of the GNU General Public License
 along with this program.  If not, see <https://www.gnu.org/licenses/>.
 .
 On Debian systems, the complete text of the GNU General Public License
 version 2 can be found in "/usr/share/common-licenses/GPL-2".
EOF

# 6. prose
sub README.md "s/^## Licence\\n.*\\z/## Licence

$C

noqtis is free software: you can redistribute it and\\/or modify it under
the terms of the GNU General Public License as published by the Free
Software Foundation, either version 2 of the License, or (at your
option) any later version (SPDX: \`GPL-2.0-or-later\`). The text is in
[LICENSE](LICENSE).

Contributions are accepted under the same licence; see
[CONTRIBUTING.md](CONTRIBUTING.md).
/ms"
sub CONTRIBUTING.md 's/^noqtis is licensed under MIT OR Apache-2\.0.*?conditions\.\n/noqtis is licensed under the GNU General Public License, version 2 or
(at your option) any later version (GPL-2.0-or-later). A contribution
is accepted under the same licence; the `Signed-off-by` line records
that you have the right to submit it so.
/ms'
for f in bindings/go/README.md bindings/java/README.md bindings/py/README.md bindings/rust/README.md; do
  sub "$f" 's/^Licensed under MIT OR Apache-2\.0, at your option\./Licensed under the GNU General Public License, version 2 or (at your
option) any later version (GPL-2.0-or-later)./m'
done
sub bindings/npm/README.md 's/^MIT OR Apache-2\.0, at your option\. See LICENSE-MIT and LICENSE-APACHE\./GPL-2.0-or-later: the GNU General Public License, version 2 or (at your
option) any later version. See LICENSE./m'
sub bindings/py/docs/licence.rst 's/^Licence\n=======\n.*\z/Licence
=======

noqtis, its bindings and this manual are licensed under the GNU General
Public License, version 2 or (at your option) any later version (SPDX:
``GPL-2.0-or-later``). The text is ``LICENSE`` in the repository and in
the package.

Contributions are accepted under the same licence.
/ms'
sub bindings/r/inst/COPYRIGHTS 's/and licensed under the MIT license or the Apache License, Version 2\.0,\nat the user.s option \(SPDX: MIT OR Apache-2\.0\)\./and licensed under the GNU General Public License, version 2 or (at
your option) any later version (SPDX: GPL-2.0-or-later)./;
  s/^The licence field reads MIT \+ file LICENSE.*?as R asks\.\n/The licence field reads GPL (>= 2): the GNU General Public License,
version 2 or any later version. R carries the licence texts, so the
package ships no LICENSE file.
/ms'

# 7. NEWS, under 0.3.0
sub NEWS.md "s/^- noqtis is now available under MIT or Apache-2\\.0.*\\n/- noqtis is now licensed under the GNU GPL, version 2 or later. $OLDNEWS\\n/m"
sub bindings/r/NEWS.md "s/^- The package is now available under MIT or Apache 2\\.0.*\\n/- noqtis is now licensed under the GNU GPL, version 2 or later. $OLDNEWS\\n/m"

# 8. every other "MIT OR Apache-2.0" licence field (Cargo, npm, Python,
#    conan, conda, vcpkg, winget, wolfi, RPM, Alpine, Docker, SBOM)
own -E 'MIT OR Apache-2\.0' |
  tr '\0' '\n' | grep -v -E '(^|/)NEWS\.md$' | tr '\n' '\0' |
  xargs -0 -r perl -i -pe 's/\(MIT OR Apache-2\.0\)|MIT OR Apache-2\.0/GPL-2.0-or-later/g'

# 8b. REUSE: own files without a comment header take the project licence
#     from REUSE.toml; third-party test data keeps its own
mkdir -p LICENSES
txt2text() {
  for f in LICENSES/*.txt; do
    [ -e "$f" ] || continue
    case $f in
      LICENSES/GPL-2.0-or-later.txt) ;;
      *) mv "$f" "${f%.txt}.text" ;;
    esac
  done
}
txt2text
cp "$ref" LICENSES/GPL-2.0-or-later.txt
cat > LICENSES/LicenseRef-US-Government-Work.text <<'EOF2'
Works of the United States government (here: test vectors of the NIST
Automated Cryptographic Validation Protocol and Cryptographic Algorithm
Validation Program), which are not subject to copyright protection in the
United States (17 U.S.C. 105). Copied unchanged.
EOF2
cat > LICENSES/LicenseRef-IETF-Trust.text <<'EOF2'
Text and test vectors taken from RFCs published by the IETF.
Copyright (c) IETF Trust and the persons identified as the document
authors. All rights reserved. Used under the IETF Trust Legal Provisions
Relating to IETF Documents, https://trustee.ietf.org/license-info.
EOF2
cat > LICENSES/LicenseRef-HQC-Public-Domain.text <<'EOF2'
The HQC reference implementation and its known-answer files
(https://gitlab.com/pqc-hqc/hqc, tag v5.1.0) are in the public domain.
The files here are taken or computed from those known-answer files.
EOF2
cat > LICENSES/LicenseRef-Public-Certificates.text <<'EOF2'
Certificates, timestamp responses and Certificate Transparency log
metadata that certificate authorities, timestamp authorities and log
operators publish for public use, copied unchanged for testing. Their
publishers state no licence for them.
EOF2
cat > REUSE.toml <<'EOF2'
version = 1

[[annotations]]
path = "**"
precedence = "closest"
SPDX-FileCopyrightText = "2026 Vansh Singh Ruhela (rootcoder007)"
SPDX-License-Identifier = "GPL-2.0-or-later"

[[annotations]]
path = ["tests/vectors/acvp/**", "tests/vectors/cavp/**", "fuzz/corpus/fjson/cb28450c24afb7bf24330af8b6e6cdb3625fd589", "fuzz/corpus/fjson/5aa8e1d5d92d707dbc65a99debafa2b82fbdf59b", "fuzz/corpus/fjson/b7236aa4ab5f9d8094160402d9603eb0bbbda776"]
precedence = "closest"
SPDX-FileCopyrightText = "National Institute of Standards and Technology (US government work)"
SPDX-License-Identifier = "LicenseRef-US-Government-Work"

[[annotations]]
path = "tests/vectors/wycheproof/**"
precedence = "closest"
SPDX-FileCopyrightText = "The Wycheproof authors (https://github.com/C2SP/wycheproof)"
SPDX-License-Identifier = "Apache-2.0"

[[annotations]]
path = ["tests/vectors/tls/rfc8448.txt", "tests/vectors/b2b/rfc7693.txt", "tests/vectors/kt/rfc9861.txt", "tests/vectors/sym/rfc.txt", "tests/vectors/argon2/rfc9106.txt", "tests/vectors/ed/rfc8032.json"]
precedence = "closest"
SPDX-FileCopyrightText = "IETF Trust and the persons identified as the document authors"
SPDX-License-Identifier = "LicenseRef-IETF-Trust"

[[annotations]]
path = "tests/vectors/b2b/blake2b-kat.txt"
precedence = "closest"
SPDX-FileCopyrightText = "The BLAKE2 authors (https://github.com/BLAKE2/BLAKE2)"
SPDX-License-Identifier = "CC0-1.0 OR OpenSSL OR Apache-2.0"

[[annotations]]
path = ["tests/vectors/hqc/hqc-kat-digests.txt", "tests/vectors/hqc/hqc-rs.txt"]
precedence = "closest"
SPDX-FileCopyrightText = "The HQC authors (https://pqc-hqc.org)"
SPDX-License-Identifier = "LicenseRef-HQC-Public-Domain"

[[annotations]]
path = ["tests/vectors/tls/ct/**", "tests/vectors/der/public/**"]
precedence = "closest"
SPDX-FileCopyrightText = "Their certificate, timestamp and log operators"
SPDX-License-Identifier = "LicenseRef-Public-Certificates"

[[annotations]]
path = "bindings/r/tests/testthat/fixtures/kat.txt"
precedence = "closest"
SPDX-FileCopyrightText = ["National Institute of Standards and Technology (US government work)", "IETF Trust and the persons identified as the document authors", "The BLAKE2 authors (https://github.com/BLAKE2/BLAKE2)"]
SPDX-License-Identifier = "LicenseRef-US-Government-Work AND LicenseRef-IETF-Trust AND (CC0-1.0 OR OpenSSL OR Apache-2.0)"
EOF2
git rm -q -f --ignore-unmatch LICENSES/MIT.txt
if command -v reuse >/dev/null 2>&1; then
  reuse download --all >/dev/null
fi
txt2text
git add LICENSES REUSE.toml

# 9. checks
if git grep -n -E '\[yyyy\]|\[name of copyright owner\]|<name of author>|\[fullname\]' \
  -- . ':!LICENSE' ':!bindings/go/LICENSE' ':!LICENSES' ':!dev/relicense.sh'; then
  echo "relicense: a placeholder copyright line is left (above)" >&2
  exit 1
fi
if own -E "SPDX-License-Identifier: ($OLD)" | grep -q . ||
  own -E 'GPL-2\.0(-only)?([^-]|$)' | grep -q .; then
  echo "relicense: old SPDX lines are left" >&2
  exit 1
fi
echo "relicense: done; what still names Apache or the LLVM exception:"
git grep -n -i -E 'apache|llvm-exception' -- . ':!tests/vectors' ':!dev/relicense.sh' || true
# REUSE-IgnoreEnd
