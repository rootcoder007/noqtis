// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
//
// Node helpers (`noqtis/node`): capsules on disk. The library checks and
// seals capsules in its in-memory file system; these read a folder with
// node:fs into it and write the seal back. A link or a special file in the
// folder is refused (NQEARG), as the C library refuses it; nothing is
// followed. The whole folder is held in memory, so this suits capsules
// that fit in memory; the CLI streams larger ones.

import { lstatSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { env as procenv } from 'node:process';
import { join } from 'node:path';

import { capsule, codes, env, NoqtisError } from './index.js';

/** Every regular file under dir as a Map of '/'-separated path -> bytes. */
export function readCapsule(dir) {
  const files = new Map();
  const todo = [''];
  while (todo.length > 0) {
    const rel = todo.pop();
    const abs = rel === '' ? dir : join(dir, ...rel.split('/'));
    for (const name of readdirSync(abs).sort()) {
      const r = rel === '' ? name : `${rel}/${name}`;
      const st = lstatSync(join(abs, name));
      if (st.isDirectory()) {
        todo.push(r);
      } else if (st.isFile()) {
        // at most 1 GiB a file, the CLI's limit (NCRDMAX)
        if (st.size > 2 ** 30) {
          throw new NoqtisError(codes.ELIM, `${r} is over 1 GiB`);
        }
        files.set(r, readFileSync(join(abs, name)));
      } else {
        throw new NoqtisError(codes.EARG, `${r} is not a regular file`);
      }
    }
  }
  return files;
}

/**
 * capsule.check on a folder: { ok, code, checks }. `opts.lineage` may name
 * folders as well as give capsules as files; dir may be null with
 * `opts.proof`.
 */
export function checkDir(dir, opts = {}) {
  const o = { ...opts };
  if (Array.isArray(o.lineage)) {
    o.lineage = o.lineage.map((x) => (typeof x === 'string'
      ? readCapsule(x) : x));
  }
  return capsule.check(dir === null ? null : readCapsule(dir), o);
}

/**
 * capsule.seal on a folder: writes noqtis.json and noqtis.sig into it.
 * `opts.env` true (or envSnapshot's options) first writes a snapshot of
 * this machine into it as noqtis.env.json, so the seal covers it.
 */
export function sealDir(dir, alg, secretKey, publicKey, opts = {}) {
  if (opts.env) {
    const s = envSnapshot(opts.env === true ? {} : opts.env);
    writeFileSync(join(dir, env.FILE), s);
  }
  const { env: _e, ...so } = opts;
  const files = readCapsule(dir);
  const out = capsule.seal(files, alg, secretKey, publicKey, so);
  writeFileSync(join(dir, 'noqtis.json'), out['noqtis.json']);
  writeFileSync(join(dir, 'noqtis.sig'), out['noqtis.sig']);
  return out;
}

/**
 * The packages of a Node project, for data.env's opts.packages: those of
 * dir's package-lock.json (lockfile version 2 or 3: name, version, and
 * source its resolved address, or "local"), read with no network; [] when
 * there is none.
 */
export function packages(dir = '.') {
  let lock;
  try {
    lock = JSON.parse(readFileSync(join(dir, 'package-lock.json'), 'utf8'));
  } catch {
    return [];
  }
  const out = new Map();
  for (const [k, v] of Object.entries(lock.packages || {})) {
    if (k === '' || !v || typeof v.version !== 'string') continue;
    const name = v.name || k.slice(k.lastIndexOf('node_modules/') + 13);
    if (!out.has(name)) {
      out.set(name, { name, version: v.version,
        source: typeof v.resolved === 'string' ? v.resolved : 'local' });
    }
  }
  return [...out.values()].sort((a, b) => (a.name < b.name ? -1 : 1));
}

// ---- environment snapshots ----

// a file's bytes, or nothing when it cannot be read
function rd(p) {
  try {
    return readFileSync(p);
  } catch {
    return null;
  }
}

// every readable file under the folder abs, as rel/... keys of out
function tree(out, abs, rel, depth = 0) {
  let names;
  try {
    names = readdirSync(abs);
  } catch {
    return;
  }
  for (const n of names) {
    const a = join(abs, n);
    const r = `${rel}/${n}`;
    let st;
    try {
      st = lstatSync(a);
    } catch {
      continue;
    }
    if (st.isDirectory() && depth < 12 && r !== 'proc/sys/fs/binfmt_misc') {
      tree(out, a, r, depth + 1);
    } else if (st.isFile()) {
      const b = rd(a);
      if (b !== null && b.length <= 4096) out.set(r, b);
    }
  }
}

function envconfig(opts) {
  const c = opts.config;
  if (c === undefined || c === null) return {};
  return typeof c === 'string' ? JSON.parse(c) : c;
}

/**
 * The files of this machine a snapshot reads, as env.snapshot takes them
 * in `files`: on Linux /proc/sys, os-release, /proc/mounts, the dpkg and
 * pacman databases and, with include listeners, /proc/net; elsewhere the
 * system's name, release and machine from node:os. And the files the
 * config's config_paths name.
 */
export function envFiles(opts = {}) {
  const files = new Map();
  const inc = opts.include || [];
  if (os.platform() === 'linux') {
    tree(files, '/proc/sys', 'proc/sys');
    for (const p of ['/etc/os-release', '/usr/lib/os-release', '/proc/mounts',
      '/var/lib/dpkg/status']) {
      const b = rd(p);
      if (b !== null) files.set(p.slice(1), b);
    }
    let pk = [];
    try {
      pk = readdirSync('/var/lib/pacman/local');
    } catch {
      pk = [];
    }
    for (const n of pk) {
      const b = rd(join('/var/lib/pacman/local', n, 'desc'));
      if (b !== null) files.set(`var/lib/pacman/local/${n}/desc`, b);
    }
    if (inc.includes('listeners')) {
      for (const n of ['tcp', 'tcp6', 'udp', 'udp6']) {
        const b = rd(`/proc/net/${n}`);
        if (b !== null) files.set(`proc/net/${n}`, b);
      }
    }
  } else {
    const k = (n, v) => files.set(`proc/sys/kernel/${n}`, Buffer.from(`${v}\n`));
    k('ostype', os.type());
    k('osrelease', os.release());
    k('arch', typeof os.machine === 'function' ? os.machine() : os.arch());
    if (inc.includes('hostname')) k('hostname', os.hostname());
  }
  for (const p of envconfig(opts).config_paths || []) {
    if (typeof p !== 'string' || !p.startsWith('/')) continue;
    const b = rd(p);
    if (b !== null && !files.has(p.slice(1))) files.set(p.slice(1), b);
  }
  return files;
}

// only the variables a config names are read (a snapshot records no
// other)
function envvars(keys) {
  const v = {};
  for (const k of keys) v[k] = procenv[k];
  return v;
}

/**
 * env.snapshot of this machine: the files envFiles gathers and the
 * variables the config names. Options as env.snapshot's.
 */
export function envSnapshot(opts = {}) {
  return env.snapshot({ ...opts, files: envFiles(opts),
    vars: envvars(envconfig(opts).env_keys || []) });
}

/** env.like on this machine, for the recorded snapshot (JSON text). */
export function envLike(recorded) {
  const r = JSON.parse(recorded);
  const include = [];
  if (r.host && r.host.hostname !== undefined) include.push('hostname');
  if (r.listeners !== undefined) include.push('listeners');
  const config = { config_paths: (r.configs || []).map((c) => c.path) };
  return env.like(recorded, { files: envFiles({ config, include }),
    vars: envvars(Object.keys(r.env || {})) });
}
