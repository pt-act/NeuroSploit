// Filesystem engine for the `keys.json` key pool — the exact mirror of
// `neurosploit-rs/crates/harness/src/keypool_store.rs`: the `.keypool.lock`
// protocol, private atomic writes, legacy migration, and the
// recover-before-scrub normalize.
//
// Scrub rule: once a locked session has established a valid v2 main —
// arrived, recovered, migrated, or just written — every obsolete `keys.json.*`
// sidecar (`.bak`, `.v1.bak`, `.tmp-*`, `.corrupt-*`) is removed. Recovery
// always precedes scrubbing, so the crash window after a `.bak` rotation is
// still recoverable. When no layer is valid the bytes are quarantined with a
// warning and nothing is scrubbed.

'use strict';

const fs = require('fs');
const path = require('path');

const schema = require('./keypool-schema');

const KEYS_FILE = 'keys.json';
const V1_BAK = 'keys.json.v1.bak';
const LOCK_FILE = '.keypool.lock';
const LOCK_STALE_SECS = 30;

let tmpSeq = 0;

// ---------- time ----------

function nowUnix() {
  return Math.floor(Date.now() / 1000);
}

// RFC3339 UTC, second precision: `2026-12-14T10:00:00Z`. The Rust side parses
// both this and the millisecond `toISOString()` form.
function rfc3339(unix) {
  return `${new Date(unix * 1000).toISOString().slice(0, 19)}Z`;
}

function parseRfc3339(s) {
  const t = Date.parse(s);
  return Number.isFinite(t) ? Math.floor(t / 1000) : null;
}

// ---------- paths / private writes ----------

function keysPath(dir) {
  return path.join(dir, KEYS_FILE);
}

function tmpPath(dir) {
  return path.join(dir, `${KEYS_FILE}.tmp-${process.pid}-${++tmpSeq}`);
}

function ensurePrivateDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(dir, 0o700); } catch { /* best effort */ }
}

function writeMode600(p, bytes) {
  const fd = fs.openSync(p, 'w', 0o600);
  try {
    fs.writeFileSync(fd, bytes);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

// Tmp with mode 0600 set *before* any secret byte is written, then fsync,
// then rename over the target. No rotation: used where a `.bak` of the
// replaced content must not exist (migration, recovery).
function writePrivate(p, bytes) {
  const dir = path.dirname(p);
  ensurePrivateDir(dir);
  const tmp = tmpPath(dir);
  try {
    writeMode600(tmp, bytes);
    fs.renameSync(tmp, p);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* already gone */ }
    throw err;
  }
}

// The rotated write: tmp 0600 → fsync → `keys.json` → `keys.json.bak` →
// rename-in. At every instant the main path holds the old content, the new
// content, or nothing (old content one step away in `.bak`).
function writeKeys(dir, bytes) {
  ensurePrivateDir(dir);
  const tmp = tmpPath(dir);
  try {
    writeMode600(tmp, bytes);
    const main = keysPath(dir);
    if (fs.existsSync(main)) fs.renameSync(main, path.join(dir, `${KEYS_FILE}.bak`));
    fs.renameSync(tmp, main);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* already gone */ }
    throw err;
  }
}

// Once a valid v2 main is established in this locked session, every obsolete
// `keys.json.*` sidecar goes. Recovery always runs before this, so the `.bak`
// crash layer is only consumed, never destroyed unconsulted.
function scrubObsolete(dir) {
  let names;
  try { names = fs.readdirSync(dir); } catch { return; }
  for (const name of names) {
    if (name.startsWith('keys.json.')) {
      try { fs.unlinkSync(path.join(dir, name)); } catch { /* best effort */ }
    }
  }
}

function quarantine(p, warnings, quarantined) {
  if (!fs.existsSync(p)) return false;
  const q = `${p}.corrupt-${Date.now()}`;
  try {
    fs.copyFileSync(p, q);
    try { fs.chmodSync(q, 0o600); } catch { /* best effort */ }
    fs.unlinkSync(p);
    warnings.push(`WARNING: corrupt key pool quarantined → ${q} (was ${p})`);
    quarantined.push(q);
    return true;
  } catch {
    return false;
  }
}

// ---------- lock ----------

function sleepMs(ms) {
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  } catch {
    const end = Date.now() + ms;
    while (Date.now() < end) { /* busy fallback */ }
  }
}

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === 'EPERM';
  }
}

function readLockFile(p) {
  let raw;
  try { raw = fs.readFileSync(p, 'utf8'); } catch { return null; }
  let v;
  try { v = JSON.parse(raw); } catch { return null; } // malformed: mtime fallback
  if (!v || typeof v !== 'object') return null;
  return {
    token: typeof v.token === 'string' ? v.token : '',
    pid: Number.isInteger(v.pid) ? v.pid : -1,
    heartbeat: typeof v.heartbeat === 'string' ? v.heartbeat : '',
  };
}

// Stale = no heartbeat for 30 s AND the owner pid is dead. A malformed lock
// falls back to file mtime as its heartbeat; its owner cannot be proven
// alive, so the dead-pid side is satisfied.
function lockStale(p, nowSec) {
  const lock = readLockFile(p);
  if (lock) {
    const hb = parseRfc3339(lock.heartbeat);
    const age = hb === null ? Infinity : nowSec - hb;
    return age >= LOCK_STALE_SECS && !pidAlive(lock.pid);
  }
  let age = Infinity;
  try { age = nowSec - Math.floor(fs.statSync(p).mtimeMs / 1000); } catch { /* gone */ }
  return age >= LOCK_STALE_SECS;
}

function makeGuard(p, token) {
  return {
    token,
    heartbeat() {
      const lock = readLockFile(p);
      if (!lock || lock.token !== token) throw new Error('key pool lock is no longer ours');
      writeMode600(p, JSON.stringify({ token, pid: process.pid, heartbeat: rfc3339(nowUnix()) }));
    },
    release() {
      const lock = readLockFile(p);
      if (lock && lock.token === token) {
        try { fs.unlinkSync(p); } catch { /* already gone */ }
      }
    },
  };
}

// Acquire `.keypool.lock` (O_EXCL create, 0600) with a 10 s default budget.
function acquireLock(dir, timeoutMs = 10000) {
  ensurePrivateDir(dir);
  const p = path.join(dir, LOCK_FILE);
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      const fd = fs.openSync(p, 'wx', 0o600);
      const token = schema.newEntryId();
      try {
        fs.writeFileSync(fd, JSON.stringify({ token, pid: process.pid, heartbeat: rfc3339(nowUnix()) }));
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      return makeGuard(p, token);
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      if (lockStale(p, nowUnix())) {
        try { fs.unlinkSync(p); } catch { /* raced away */ }
        continue;
      }
      if (Date.now() >= deadline) {
        const err = new Error('timed out waiting for .keypool.lock');
        err.code = 'ELOCKTIMEOUT';
        throw err;
      }
      sleepMs(50);
    }
  }
}

// ---------- classify / migrate / normalize ----------

// What the bytes on disk look like. A `version` key counts as the v2 marker
// when it is a number or `providers` is present — so a legacy provider
// literally named `version` still migrates.
function classify(text) {
  let v;
  try { v = JSON.parse(text); } catch (e) { return { shape: 'invalid', reason: `unparseable: ${e.message}` }; }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { shape: 'invalid', reason: 'keys file is not an object' };
  const isV2 = (typeof v.version === 'number') || Object.prototype.hasOwnProperty.call(v, 'providers');
  if (isV2) return { shape: 'v2', value: v };
  if (Object.values(v).every((x) => typeof x === 'string')) return { shape: 'legacy', map: v };
  return { shape: 'invalid', reason: 'not a keys file' };
}

// Legacy flat map → one-entry pools. Stored values migrate verbatim; empty
// values carry no secret and are skipped. Ids are fresh opaque ids.
function legacyToV2(legacy) {
  const file = schema.emptyFile();
  for (const [provider, key] of Object.entries(legacy)) {
    if (!key) continue;
    file.providers[provider] = [{ id: schema.newEntryId(), key, label: null, extra: {} }];
  }
  return file;
}

// All-or-nothing: legacy bytes go to `keys.json.v1.bak` (0600) first; the v2
// write is verified by re-parse before the backup is removed. Any failure
// leaves `keys.json` byte-identical.
function migrate(dir, legacy) {
  const main = keysPath(dir);
  const legacyBytes = fs.readFileSync(main);
  writeMode600(path.join(dir, V1_BAK), legacyBytes);
  const file = legacyToV2(legacy);
  const body = JSON.stringify(schema.fileToValue(file), null, 2);
  try {
    writePrivate(main, body);
    const verified = (() => {
      try { return schema.parseFile(JSON.parse(fs.readFileSync(main, 'utf8'))); } catch { return null; }
    })();
    if (!verified) throw new Error('keys.json v2 migration verification failed');
    fs.unlinkSync(path.join(dir, V1_BAK));
    return file;
  } catch (err) {
    try { writePrivate(main, legacyBytes); } catch { /* legacy bytes may be untouched already */ }
    try { fs.unlinkSync(path.join(dir, V1_BAK)); } catch { /* best effort */ }
    throw err;
  }
}

function readV2File(text) {
  const c = classify(text);
  if (c.shape !== 'v2') return null;
  try { return schema.parseFile(c.value); } catch { return null; }
}

// The shared reader core, always under the held lock: inspect main → migrate
// or recover from a validated `.bak` → verify v2 → only then scrub obsolete
// copies. No valid layer anywhere: quarantine the bytes, warn, and report no
// saved keys — never a partial pool, never silent loss.
function normalize(dir) {
  ensurePrivateDir(dir);
  const warnings = [];
  const quarantined = [];
  let migrated = false;
  let recovered = false;

  const main = keysPath(dir);
  let text = null;
  try { text = fs.readFileSync(main, 'utf8'); } catch { /* missing */ }

  let file = text === null ? null : readV2File(text);
  if (text !== null && file === null) {
    const c = classify(text);
    if (c.shape === 'legacy') {
      file = migrate(dir, c.map);
      warnings.push('legacy keys.json migrated to version 2 pools');
      migrated = true;
    }
  }

  if (file === null) {
    // Recovery branch — main is missing or invalid. Only a *validated*
    // (parseable v2) `.bak` may be recovered.
    const bak = path.join(dir, `${KEYS_FILE}.bak`);
    let bakText = null;
    try { bakText = fs.readFileSync(bak, 'utf8'); } catch { /* missing */ }
    const bakFile = bakText === null ? null : readV2File(bakText);
    if (bakFile) {
      writePrivate(main, bakText);
      warnings.push('keys.json recovered from keys.json.bak');
      recovered = true;
      file = bakFile;
    } else {
      quarantine(main, warnings, quarantined);
      quarantine(bak, warnings, quarantined);
      // Nothing valid anywhere: the quarantined bytes stay (never silent
      // loss); absent state is fresh and creates nothing.
      return { file: schema.emptyFile(), warnings, quarantined, migrated, recovered };
    }
  }

  scrubObsolete(dir);
  return { file, warnings, quarantined, migrated, recovered };
}

module.exports = {
  KEYS_FILE,
  V1_BAK,
  LOCK_FILE,
  nowUnix,
  rfc3339,
  parseRfc3339,
  keysPath,
  ensurePrivateDir,
  writePrivate,
  writeKeys,
  scrubObsolete,
  acquireLock,
  withLock(dir, fn) {
    const guard = acquireLock(dir);
    try {
      return fn(guard);
    } finally {
      guard.release();
    }
  },
  classify,
  legacyToV2,
  normalize,
};
