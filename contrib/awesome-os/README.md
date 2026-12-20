# Awesome-OS capability recipe for NOQTIS (upstream-provided)

I maintain NOQTIS, and I wrote this so `cap-noqtis` builds the library instead
of describing it. The wrapper names the library but does not build it, and
`prebuilt/manifest` carries one placeholder digest used for four different
platforms (`win32_x86_64`, `linux_x86_64`, `linux_aarch64`, `darwin_arm64`) with
no release behind it. Somebody downstream will pin that digest, which makes it
worse than a missing line.

## What to copy where

| file here | destination in the capability repo |
| :--- | :--- |
| `scripts/build-native.mts` | `scripts/build-native.mts` |
| `tests/capability.test.mts` | `tests/capability.test.mts` |
| `NOTICE.txt` | `NOTICE`, appended to the existing one |
| this `README.md` | keep it under `contrib/awesome-os/`, or fold it into your own |

## Running it

```bash
node scripts/build-native.mts            # build, stage, hash, write prebuilt/manifest
node scripts/build-native.mts --dry-run  # configure and build, write nothing
node scripts/build-native.mts --build-dir /tmp/b  # reuse a build tree
node --test tests/capability.test.mts    # manifest shape, no reused digest
```

The script finds the repository root by walking up to `CMakeLists.txt`, takes the
version from `project(noqtis VERSION ...)`, and builds with
`-DCMAKE_BUILD_TYPE=Release -DNQSHARED=ON` so you get both the versioned shared
library and the static one. It stages `libnoqtis.{so,dylib,dll,a}` and the
`noqtis` tool, packs them into one deterministic tarball
(`--sort=name --mtime=@0 --owner=0 --group=0`), and writes the SHA-256 of that
tarball under the platform it actually built on. Other platforms stay absent
until somebody builds them there.

The build tree goes to the system temp directory unless you pass `--build-dir`,
and the script writes a `prebuilt/.gitignore` that keeps the staged layer and the
tarball out of `git add -A`. Only `prebuilt/manifest` is meant to be committed.

The manifest carries two hashes. `source` is the SHA-256 of `git archive` at the
commit being built: it is the same on every machine and every run, so it is the
value to check against upstream. The per-platform line is the SHA-256 of the
layer this run produced; for a compiled layer it can change between builds
because of linker build-ids and archive headers, which is normal. The source pin
is what makes the artefact comparable, and it is the line to check first.

Requirements: CMake 3.20 or newer and a C11 compiler. The optional OQS backend
stays off unless you point `CMAKE_PREFIX_PATH` at a liboqs, and there is nothing
else to install, since NOQTIS has no dependencies of its own.

CI should run this once per target: one job per architecture, each writing its
own line into `prebuilt/manifest`.

## Licence and attribution

NOQTIS is GPL-2.0-or-later. The Apache-2.0 licence of the capability
repository applies to the files in that repository. It does not alter the
licence of NOQTIS, which remains GPL-2.0-or-later wherever it is distributed.

A distributed image, package or layer that includes NOQTIS is required by
Section 3 of the GPL to carry the corresponding source code and the notice in
`NOTICE.txt` alongside it.

Author: **Vansh Singh Ruhela** (`rootcoder007`), ORCID
[0009-0004-1750-3592](https://orcid.org/0009-0004-1750-3592),
<https://github.com/rootcoder007/noqtis>, <https://noqtis.dev>.

## If something does not build

Open an issue at <https://github.com/rootcoder007/noqtis/issues> with the CMake
log. I would rather fix the build for your target than have you carry a patch.
