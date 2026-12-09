// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
// Hash names in every spelling the library and the other bindings take,
// an empty signature (false, not an error), and the 1 GiB limit on a
// file read into a capsule.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { closeSync, mkdtempSync, openSync, rmSync, writeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { init, hash, sign, codes, NoqtisError } from '../lib/main.js';
import { readCapsule } from '../lib/node.js';

await init();

test('hash names: case, -, / and _ ignored', () => {
  const m = new TextEncoder().encode('abc');
  for (const [n, c] of [['SHA-512', 'sha512'], ['Sha_512', 'sha512'],
    ['SHA-512/224', 'sha512-224'], ['sha3_256', 'sha3-256'], ['SHAKE128', 'shake128']]) {
    assert.deepEqual(hash(n, m), hash(c, m), n);
  }
  const { publicKey, secretKey } = sign.keygen('ML-DSA-44');
  const s = sign.sign('ML-DSA-44', secretKey, m, { prehash: 'SHA-512' });
  assert.equal(sign.verify('ML-DSA-44', publicKey, m, s, { prehash: 'sha512' }), true);
});

test('an empty signature is false', () => {
  const { publicKey } = sign.keygen('ML-DSA-44');
  assert.equal(sign.verify('ML-DSA-44', publicKey, new Uint8Array(1), new Uint8Array(0)), false);
  assert.equal(sign.verify('ML-DSA-44', publicKey, new Uint8Array(1), new Uint8Array(1)), false);
});

test('readCapsule refuses a file over 1 GiB', () => {
  const d = mkdtempSync(join(tmpdir(), 'nqnpm-'));
  try {
    const fd = openSync(join(d, 'big'), 'w');
    writeSync(fd, new Uint8Array(1), 0, 1, 2 ** 30); // sparse
    closeSync(fd);
    assert.throws(() => readCapsule(d), (e) => e instanceof NoqtisError && e.code === codes.ELIM);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});
