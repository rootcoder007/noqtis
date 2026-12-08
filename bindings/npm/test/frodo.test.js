// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
// FrodoKEM, eFrodoKEM, X-Wing and the FrodoKEM hybrids: sizes, the first
// X-Wing vector of draft-connolly-cfrg-xwing-kem-11, round trips,
// sealing, and the refusal to seal to an eFrodoKEM key.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { init, algs, kem, NoqtisError } from '../lib/main.js';

await init();

const hex = (u8) => Buffer.from(u8).toString('hex');
const unhex = (s) => new Uint8Array(Buffer.from(s, 'hex'));

test('names and sizes', () => {
  const by = Object.fromEntries(algs().filter((a) => a.kind === 'kem')
    .map((a) => [a.name, a]));
  const want = {
    'FrodoKEM-640-AES': [9616, 19888, 9752, 16],
    'FrodoKEM-976-SHAKE': [15632, 31296, 15792, 24],
    'FrodoKEM-1344-AES': [21520, 43088, 21696, 32],
    'eFrodoKEM-640-SHAKE': [9616, 19888, 9720, 16],
    'X-Wing': [1216, 32, 1120, 32],
    'X25519-FrodoKEM-640-SHAKE': [9648, 64, 9784, 16],
    'X448-FrodoKEM-976-SHAKE': [15688, 96, 15848, 24],
    'X448-FrodoKEM-1344-SHAKE': [21576, 112, 21752, 32],
  };
  for (const [n, s] of Object.entries(want)) {
    const a = by[n];
    assert.deepEqual([a.publicKey, a.secretKey, a.ciphertext, a.sharedSecret],
      s, n);
  }
});

test('X-Wing vector', () => {
  const sk0 = unhex('7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26');
  const es = unhex('3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2'
    + '35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2');
  const ss0 = 'd2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384';
  const k = kem.keygen('X-Wing', { seed: sk0 });
  assert.equal(hex(k.secretKey), hex(sk0));
  const e = kem.encap('X-Wing', k.publicKey, { seed: es });
  assert.equal(hex(e.sharedSecret), ss0);
  assert.equal(hex(kem.decap('X-Wing', k.secretKey, e.ciphertext)), ss0);
});

test('round trips and sealing', () => {
  const msg = new TextEncoder().encode('lattice '.repeat(200));
  for (const n of ['FrodoKEM-640-SHAKE', 'eFrodoKEM-640-AES',
    'X25519-FrodoKEM-640-SHAKE']) {
    const { publicKey: pk, secretKey: sk } = kem.keygen(n);
    const { ciphertext: ct, sharedSecret: ss } = kem.encap(n, pk);
    assert.equal(hex(kem.decap(n, sk, ct)), hex(ss), n);
    const bad = ct.slice();
    bad[0] ^= 1;
    assert.notEqual(hex(kem.decap(n, sk, bad)), hex(ss), n);
    if (n.startsWith('e')) {
      assert.throws(() => kem.seal(n, pk, msg), NoqtisError);
      continue;
    }
    const s = kem.seal(n, pk, msg);
    assert.equal(hex(kem.open(n, sk, s)), hex(msg), n);
  }
});
