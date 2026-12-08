// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
// Environment snapshots: a mocked Linux machine given as files and read
// exactly, configs, differences, and sealDir with a snapshot.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { init, sign, env, codes, NoqtisError } from '../lib/main.js';
import { checkDir, envLike, envSnapshot, sealDir } from '../lib/node.js';

await init();

const enc = new TextEncoder();
const machine = () => new Map(Object.entries({
  'proc/sys/kernel/ostype': 'Linux\n',
  'proc/sys/kernel/osrelease': '6.1.0\n',
  'proc/sys/kernel/arch': 'aarch64\n',
  'proc/sys/kernel/hostname': 'box\n',
  'proc/sys/vm/swappiness': '60\n',
  'etc/os-release': 'ID=alpine\nVERSION_ID=3.22.0\n',
  'etc/app.conf': 'hello\n',
  'var/lib/dpkg/status': 'Package: zlib\nStatus: install ok installed\nVersion: 1.3\n',
  'proc/mounts': 'none / tmpfs rw 0 0\n',
}).map(([k, v]) => [k, enc.encode(v)]));

test('a snapshot of a mocked machine', () => {
  const s = env.snapshot({ files: machine(),
    config: { config_paths: ['/etc/app.conf'], env_keys: ['NQJSENV'] },
    vars: { NQJSENV: 'x' } });
  for (const want of [
    '"host":{"arch":"aarch64","kernel":"Linux","kernel_release":"6.1.0","os":"linux","os_id":"alpine","os_version":"3.22.0"}',
    '{"path":"/etc/app.conf","sha256":"5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03","size":6}',
    '"packages":[{"from":"dpkg","name":"zlib","version":"1.3"}]',
    '"env":{"NQJSENV":"x"}',
  ]) assert.ok(s.includes(want), want);
  assert.ok(!s.includes('box'));
  const h = env.snapshot({ files: machine(), include: ['hostname'],
    skip: ['mounts'] });
  assert.ok(h.includes('"hostname":"box"') && !h.includes('"mounts"'));
});

test('configs are read strictly', () => {
  assert.deepEqual(env.checkConfig({ env_keys: ['LANG'], x: 1 }),
    ['config: unknown key "x" left out']);
  for (const bad of [{ env_keys: ['API_TOKEN'] }, { config_paths: ['rel'] },
    '{"skip":[],"skip":[]}']) {
    assert.throws(() => env.checkConfig(bad),
      (e) => e instanceof NoqtisError && e.code === codes.EDEC);
  }
  assert.throws(() => env.snapshot({ include: ['sysctls'] }));
});

test('differences', () => {
  const m = machine();
  const a = env.snapshot({ files: m });
  assert.deepEqual(env.diff(a, a), []);
  assert.deepEqual(env.diff(a, env.like(a, { files: m })), []);
  m.set('proc/sys/vm/swappiness', enc.encode('10\n'));
  assert.deepEqual(env.diff(a, env.like(a, { files: m })), [
    { key: 'vm.swappiness', now: '10', section: 'sysctls', was: '60' }]);
});

test('sealDir with a snapshot of this machine', () => {
  const d = mkdtempSync(join(tmpdir(), 'nqjsenv'));
  try {
    writeFileSync(join(d, 'a.txt'), '1\n');
    const k = sign.keygen('ML-DSA-44');
    sealDir(d, 'ML-DSA-44', k.secretKey, k.publicKey,
      { env: { skip: ['packages'] } });
    const r = readFileSync(join(d, env.FILE), 'utf8');
    assert.ok(r.includes('"format":"noqtis-env-1"') && !r.includes('"packages"'));
    assert.equal(checkDir(d, { trust: k.publicKey }).ok, true);
    const now = envLike(r);
    assert.ok(now.includes('"format":"noqtis-env-1"'));
    assert.ok(envSnapshot().includes('"host"'));
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});
