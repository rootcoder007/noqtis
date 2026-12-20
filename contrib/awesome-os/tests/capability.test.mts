// SPDX-FileCopyrightText: 2026 Vansh Singh Ruhela (rootcoder007)
// SPDX-License-Identifier: GPL-2.0-or-later
/**
 * @file tests/capability.test.mts
 * @description Checks the prebuilt manifest the build script writes: every
 * digest is a real SHA-256, and no two platforms share one. A single digest
 * repeated across four platforms means nobody built three of them.
 */
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

// The manifest lives at the repository root, which is not necessarily the
// parent of this file: walk up until the tree that owns it (DESCRIPTION or
// CMakeLists.txt) is found, so the test works wherever the recipe is copied.
const root = (() => {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 8; i++) {
    if (existsSync(join(dir, 'CMakeLists.txt')) || existsSync(join(dir, 'DESCRIPTION'))) return dir;
    dir = dirname(dir);
  }
  throw new Error('no CMakeLists.txt or DESCRIPTION above the test file');
})();
const manifestPath = join(root, 'prebuilt', 'manifest');

const parse = (text: string) => {
  const out: Record<string, string> = {};
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq > 0) out[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return out;
};

test('prebuilt/manifest exists and parses', () => {
  assert.ok(existsSync(manifestPath), 'run scripts/build-native.mts first');
  const m = parse(readFileSync(manifestPath, 'utf8'));
  assert.match(m.version ?? '', /^[0-9]+\.[0-9]+\.[0-9]+$/);
  assert.match(m.source_commit ?? '', /^[0-9a-f]{7,40}$/);
});

test('every platform digest is a SHA-256', () => {
  const m = parse(readFileSync(manifestPath, 'utf8'));
  const platforms = Object.keys(m).filter((k) => /^(linux|darwin|win32)_[a-z0-9_]+$/.test(k));
  assert.ok(platforms.length > 0, 'no platform digests written');
  for (const p of platforms) assert.match(m[p], /^[0-9a-f]{64}$/, `${p} is not a SHA-256`);
});

test('no digest is reused across platforms', () => {
  const m = parse(readFileSync(manifestPath, 'utf8'));
  const seen = new Map<string, string>();
  for (const [k, v] of Object.entries(m)) {
    if (!/^(linux|darwin|win32)_[a-z0-9_]+$/.test(k)) continue;
    assert.ok(!seen.has(v), `${k} shares its digest with ${seen.get(v)} — one of them was not built`);
    seen.set(v, k);
  }
});
