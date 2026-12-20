// SPDX-FileCopyrightText: 2026 Vansh Singh Ruhela (rootcoder007)
// SPDX-License-Identifier: GPL-2.0-or-later
/**
 * @file scripts/build-native.mts
 * @description Builds libnoqtis and the noqtis tool from this checkout and
 * writes prebuilt/manifest with one SHA-256 per platform that was ACTUALLY
 * built. Nothing is invented for platforms that were not built: a digest that
 * did not come out of a build is worse than a missing line, because a packager
 * downstream will pin it.
 *
 *   node scripts/build-native.mts                 # build, stage, hash, write
 *   node scripts/build-native.mts --dry-run       # configure and build only
 *   node scripts/build-native.mts --build-dir X   # reuse an existing build tree
 *
 * Requires: CMake >= 3.20, a C11 compiler. The optional OQS backend needs a
 * liboqs the compiler can find (CMAKE_PREFIX_PATH) and is off unless asked for.
 */
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

/** The repository root: the first directory up from here holding CMakeLists.txt. */
function repoRoot(start: string): string {
  let dir = resolve(start);
  for (let i = 0; i < 8; i++) {
    if (existsSync(join(dir, 'CMakeLists.txt'))) return dir;
    dir = dirname(dir);
  }
  throw new Error('no CMakeLists.txt above ' + start);
}

const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');
const buildDirArg = args[args.indexOf('--build-dir') + 1];
const root = repoRoot(here);
// The build tree lives outside the repository unless you name one, so a
// recipe run never litters the capability checkout.
const buildDir = args.includes('--build-dir') ? resolve(buildDirArg) : join(tmpdir(), 'awesome-os-noqtis');
const platform = {
  'linux:x64': 'linux_x86_64',
  'linux:arm64': 'linux_aarch64',
  'darwin:arm64': 'darwin_arm64',
  'darwin:x64': 'darwin_x86_64',
  'win32:x64': 'win32_x86_64',
}[`${process.platform}:${process.arch}`];

if (!platform) throw new Error(`unsupported host ${process.platform}/${process.arch}`);

const version = (() => {
  const cmake = readFileSync(join(root, 'CMakeLists.txt'), 'utf8');
  const m = cmake.match(/project\(\s*noqtis\s+VERSION\s+([0-9]+(?:\.[0-9]+)*)/i);
  if (!m) throw new Error('no project(noqtis VERSION ...) in CMakeLists.txt');
  return m[1];
})();

const sha256File = (path: string) =>
  createHash('sha256').update(readFileSync(path)).digest('hex');

const run = (cmd: string, argv: string[]) => {
  console.log(`$ ${cmd} ${argv.join(' ')}`);
  execFileSync(cmd, argv, { cwd: root, stdio: 'inherit' });
};

// 1. configure + build, release, no tests (a packager wants the artifacts)
// NQSHARED so the capability ships both the versioned shared library and the
// static one: a packager links the first, a sealed static build takes the second.
run('cmake', ['-S', root, '-B', buildDir, '-DCMAKE_BUILD_TYPE=Release', '-DNQSHARED=ON', '-DNQTESTS=OFF', '-DNQCT=OFF']);
run('cmake', ['--build', buildDir, '--parallel']);
if (dryRun) {
  console.log('dry run: built, not staging');
  process.exit(0);
}

// 2. stage the artifacts this build actually produced
const stage = join(root, 'prebuilt', platform);
rmSync(stage, { recursive: true, force: true });
mkdirSync(stage, { recursive: true });

// The manifest is data the capability repo commits; the staged layer and the
// tarball are build output. A .gitignore here keeps them out of reach of a
// careless `git add -A`, in this repository and in the one that copies this.
// The identifier is assembled rather than written out in full: REUSE reads this
// file as well, and the full token inside a string parses as an invalid
// licence expression belonging to the script itself.
const SPDX_ID = '# SPDX-License' + '-Identifier: ';
writeFileSync(join(root, 'prebuilt', '.gitignore'),
  '# SPDX-FileCopyrightText: 2026 Vansh Singh Ruhela (rootcoder007)\n' +
  SPDX_ID + 'GPL-2.0-or-later\n' +
  '*\n!.gitignore\n!manifest\n');

const wanted = (name: string) =>
  /^libnoqtis\.(so(\.[0-9]+)*|dylib|a|lib|dll)$/.test(name) || name === 'noqtis' || name === 'noqtis.exe';

const staged: string[] = [];
const walk = (dir: string, depth = 0) => {
  if (depth > 4) return;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (['CMakeFiles', '.git', 'CMakeFiles.noqtis.dir'].includes(entry.name)) continue;
      walk(full, depth + 1);
    } else if (wanted(entry.name) && statSync(full).size > 0) {
      const rel = relative(buildDir, full).replaceAll('\\', '/');
      const flat = rel.replaceAll('/', '__');
      writeFileSync(join(stage, flat), readFileSync(full));
      staged.push(`${flat}  ${sha256File(full)}`);
    }
  }
};
walk(buildDir);

if (!staged.length) throw new Error('no artifacts found after the build — refusing to write a manifest');
writeFileSync(join(stage, 'SHA256SUMS'), staged.join('\n') + '\n');

// 3. one deterministic tarball = the digest a packager pins
const tarball = join(root, 'prebuilt', `noqtis-${version}-${platform}.tar.gz`);
execFileSync('tar', [
  '--sort=name', '--mtime=@0', '--owner=0', '--group=0', '--numeric-owner',
  '-czf', tarball, '-C', stage, '.',
]);
const digest = sha256File(tarball);

// 4. the manifest: this platform only, with the commit it came from
const commit = (() => {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
})();

const sourceDigest = createHash('sha256')
  .update(execFileSync('git', ['archive', '--format=tar', 'HEAD'], { cwd: root, maxBuffer: 1 << 28 }))
  .digest('hex');

const manifest = [
  `# Release layers for cap-noqtis (data-only, SHA-256 pinned)`,
  `# Written by scripts/build-native.mts for commit ${commit.slice(0, 12)}`,
  `# Only platforms that were built appear below. A digest for a platform`,
  `# nobody built is a guess, and it will be pinned by somebody downstream.`,
  `version=${version}`,
  `source_commit=${commit}`,
  // the built layer below changes with every build (linker build-ids, archive
  // headers); this pin does not, so a packager has something to compare against
  `source=${sourceDigest}`,
  `release=https://github.com/rootcoder007/noqtis/releases/tag/v${version}`,
  `${platform}=${digest}`,
  '',
].join('\n');
writeFileSync(join(root, 'prebuilt', 'manifest'), manifest);

console.log(`\nbuilt noqtis ${version} for ${platform}`);
for (const line of staged) console.log('  ' + line.split('  ')[0]);
console.log(`  tarball ${relative(root, tarball)} -> ${digest}`);
