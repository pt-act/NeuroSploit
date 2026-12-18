'use strict';

// SEC-025a acceptance tests for the shared key-pool storage, in JS:
// migration, lock protocol, crash-point recovery, private interim copies,
// and the health transition table / CAS / tombstones. The Rust twin lives in
// neurosploit-rs/crates/harness/src/keypool_*.rs.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { once } = require('node:events');
const { spawn } = require('node:child_process');
const { test } = require('node:test');

const keypool = require('../keypool');
const store = require('../keypool-store');
const schema = require('../keypool-schema');
const health = require('../keypool-health');

const T0 = 1796800000; // 2026-12-09T07:06:40Z

function scratch(t, name) {
  const dir = fs.mkdtempSync(path.join(__dirname, `.keypool-${name}-`));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('migration moves legacy scalars into one-entry pools and unknowns survive', (t) => {
  const dir = scratch(t, 'migrate');
  fs.writeFileSync(path.join(dir, 'keys.json'), JSON.stringify({ openai: 'sk-old-key-123456', moonshot: '' }));
  const s = keypool.readKeyPool(dir);
  assert.equal(s.warnings.filter((w) => w.includes('migrated')).length, 1);
  assert.equal(keypool.poolEntries(s.file, 'openai').length, 1);
  assert.equal(keypool.poolEntries(s.file, 'openai')[0].key, 'sk-old-key-123456');
  assert.equal(keypool.poolEntries(s.file, 'moonshot').length, 0, 'empty legacy values carry no secret');
  assert.equal(fs.existsSync(path.join(dir, store.V1_BAK)), false, 'v1.bak removed after the verified v2 write');

  // Unknown fields and providers survive the round trip through a mutation.
  const p = store.keysPath(dir);
  const v = JSON.parse(fs.readFileSync(p, 'utf8'));
  v.top_note = { keep: true };
  v.providers.openai[0].entry_note = 'kept';
  v.providers.custom_x = [{ id: 'AAAAAAAAaaaa', key: 'k-unknown-key-1234', label: null }];
  fs.writeFileSync(p, JSON.stringify(v, null, 2));
  const s2 = keypool.readKeyPool(dir);
  assert.equal(s2.file.extra.top_note.keep, true);
  assert.equal(keypool.poolEntries(s2.file, 'openai')[0].extra.entry_note, 'kept');
  assert.equal(keypool.poolEntries(s2.file, 'custom_x')[0].key, 'k-unknown-key-1234');
  keypool.addEntry(dir, 'openai', 'sk-second-key-12345', null);
  const rewritten = JSON.parse(fs.readFileSync(p, 'utf8'));
  assert.equal(rewritten.top_note.keep, true, 'unknown top-level fields survive a rewrite');
  assert.equal(rewritten.providers.openai[0].entry_note, 'kept', 'unknown entry fields survive a rewrite');
  assert.equal(rewritten.providers.custom_x.length, 1, 'unknown providers survive a rewrite');
});

test('concurrent first reads produce exactly one v2 migration', async (t) => {
  const dir = scratch(t, 'concurrent');
  fs.writeFileSync(path.join(dir, 'keys.json'), JSON.stringify({ openai: 'sk-legacy-key-12345' }));
  const modulePath = path.join(__dirname, '..', 'keypool.js');
  const script = `const s = require(${JSON.stringify(modulePath)}).readKeyPool(${JSON.stringify(dir)});
process.stdout.write(JSON.stringify({ migrated: s.warnings.some((w) => w.includes('migrated')) }));`;
  const run = () => new Promise((resolve) => {
    const c = spawn(process.execPath, ['-e', script]);
    let out = '';
    c.stdout.on('data', (d) => { out += d; });
    c.on('close', () => resolve(JSON.parse(out)));
  });
  const [a, b] = await Promise.all([run(), run()]);
  assert.equal(Number(a.migrated) + Number(b.migrated), 1, 'exactly one reader migrates');
  const v = JSON.parse(fs.readFileSync(store.keysPath(dir), 'utf8'));
  assert.equal(v.version, 2);
  assert.equal(v.providers.openai[0].key, 'sk-legacy-key-12345');
});

test('a failed migration leaves the legacy file byte-identical', (t) => {
  const dir = scratch(t, 'failmig');
  const legacy = '{"openai":"sk-legacy-key-12345"}';
  fs.writeFileSync(path.join(dir, 'keys.json'), legacy);
  fs.mkdirSync(path.join(dir, store.V1_BAK)); // blocks the v1.bak backup write
  assert.throws(() => keypool.readKeyPool(dir));
  assert.equal(fs.readFileSync(path.join(dir, 'keys.json'), 'utf8'), legacy);
});

test('crash point: a validated .bak recovers, the sweep removes every interim copy', (t) => {
  const dir = scratch(t, 'recover');
  const good = JSON.stringify(schema.fileToValue({
    providers: { openai: [{ id: 'AAAAAAAAaaaa', key: 'sk-recovered-key-12', label: null, extra: {} }] },
    extra: {},
  }), null, 2);
  fs.writeFileSync(path.join(dir, 'keys.json.bak'), good);
  fs.writeFileSync(path.join(dir, 'keys.json.tmp-1'), 'CANARY-tmp-secret');
  fs.writeFileSync(path.join(dir, 'keys.json.corrupt-1'), 'CANARY-corrupt-secret');
  const n = store.normalize(dir);
  assert.equal(n.recovered, true);
  assert.equal(keypool.poolEntries(n.file, 'openai')[0].key, 'sk-recovered-key-12');
  const sidecars = fs.readdirSync(dir).filter((x) => x.startsWith('keys.json.'));
  assert.deepEqual(sidecars, [], 'recovery sweep removes every obsolete keys.json.* copy');
  assert.equal(fs.existsSync(path.join(dir, 'keys.json')), true);
  assert.equal(fs.readdirSync(dir).join(' ').includes('CANARY'), false, 'canary absent after the recovery sweep');
});

test('crash point: nothing valid anywhere quarantines the bytes, never silent loss', (t) => {
  const dir = scratch(t, 'quarantine');
  fs.writeFileSync(path.join(dir, 'keys.json'), 'CANARY-main-not-json{{{');
  fs.writeFileSync(path.join(dir, 'keys.json.bak'), 'CANARY-bak-not-json');
  const n = store.normalize(dir);
  assert.equal(keypool.poolEntries(n.file, 'openai').length, 0, 'no saved keys');
  assert.equal(n.quarantined.length, 2);
  assert.ok(n.warnings.some((w) => w.includes('quarantined')));
  const preserved = n.quarantined.map((q) => fs.readFileSync(q, 'utf8')).join(' ');
  assert.ok(preserved.includes('CANARY-main-not-json'), 'quarantined bytes preserved');
  assert.ok(preserved.includes('CANARY-bak-not-json'), 'quarantined bytes preserved');
});

test('interim copies are private 0600', (t) => {
  const dir = scratch(t, 'modes');
  fs.writeFileSync(path.join(dir, 'keys.json'), 'not json at all');
  fs.writeFileSync(path.join(dir, 'keys.json.bak'), 'also not json');
  const n = store.normalize(dir);
  for (const q of n.quarantined) {
    assert.equal(fs.statSync(q).mode & 0o777, 0o600, 'quarantine copies are 0600');
  }
  keypool.addEntry(dir, 'openai', 'sk-rotate-key-12345', null);
  keypool.addEntry(dir, 'openai', 'sk-rotate-key-67890', null); // rotates a .bak
  assert.equal(fs.statSync(store.keysPath(dir)).mode & 0o777, 0o600);
  assert.equal(fs.statSync(path.join(dir, 'keys.json.bak')).mode & 0o777, 0o600, 'rotation sidecar is 0600');
});

test('a lock steal is refused while the owner is alive', (t) => {
  const dir = scratch(t, 'lock-alive');
  store.ensurePrivateDir(dir);
  fs.writeFileSync(path.join(dir, store.LOCK_FILE),
    JSON.stringify({ token: 'not-ours', pid: process.pid, heartbeat: store.rfc3339(store.nowUnix()) }),
    { mode: 0o600 });
  assert.throws(() => store.acquireLock(dir, 200), (e) => e.code === 'ELOCKTIMEOUT');
});

test('stale takeover needs both an old heartbeat and a dead pid', async (t) => {
  const dir = scratch(t, 'lock-stale');
  store.ensurePrivateDir(dir);
  const p = path.join(dir, store.LOCK_FILE);
  const child = spawn(process.execPath, ['-e', '']);
  await once(child, 'exit');
  const deadPid = child.pid;

  fs.writeFileSync(p, JSON.stringify({ token: 'x', pid: deadPid, heartbeat: store.rfc3339(store.nowUnix() - 60) }));
  const guard = store.acquireLock(dir, 1000);
  assert.ok(guard.token, 'dead pid + old heartbeat is taken over');
  guard.release();

  fs.writeFileSync(p, JSON.stringify({ token: 'x', pid: deadPid, heartbeat: store.rfc3339(store.nowUnix()) }));
  assert.throws(() => store.acquireLock(dir, 200), (e) => e.code === 'ELOCKTIMEOUT', 'dead pid + fresh heartbeat is not stale');

  fs.writeFileSync(p, JSON.stringify({ token: 'x', pid: process.pid, heartbeat: store.rfc3339(store.nowUnix() - 60) }));
  assert.throws(() => store.acquireLock(dir, 200), (e) => e.code === 'ELOCKTIMEOUT', 'alive pid + old heartbeat is not stale');
});

test('release without the token never unlinks a successor lock', (t) => {
  const dir = scratch(t, 'lock-token');
  const guard = store.acquireLock(dir);
  fs.writeFileSync(path.join(dir, store.LOCK_FILE),
    JSON.stringify({ token: 'successor-token', pid: process.pid, heartbeat: store.rfc3339(store.nowUnix()) }));
  guard.release();
  assert.equal(fs.existsSync(path.join(dir, store.LOCK_FILE)), true);
});

test('previews show stars or the bare last four, same literals as the Rust side', () => {
  assert.equal(schema.preview('sk-ant-api03-SECRETSECRET-xyz'), '-xyz');
  assert.equal(schema.preview('short'), '*****');
});

test('every health transition row matches field by field', () => {
  const base = {
    state: 'cooling', cooldownUntil: store.rfc3339(T0 - 60), failures: 3,
    lastUsedAt: store.rfc3339(T0 - 120), deletedAt: null, revision: 4, extra: {},
  };
  let r = health.transition(null, health.Event.created());
  assert.deepEqual([r.state, r.cooldownUntil, r.failures, r.lastUsedAt, r.deletedAt, r.revision],
    ['healthy', null, 0, null, null, 1]);
  r = health.transition(base, health.Event.rotatingFailure('d1'));
  assert.deepEqual([r.state, r.cooldownUntil, r.failures, r.lastUsedAt, r.deletedAt, r.revision],
    ['cooling', 'd1', 4, base.lastUsedAt, null, 5]);
  r = health.transition(base, health.Event.authFailure());
  assert.deepEqual([r.state, r.cooldownUntil, r.failures, r.lastUsedAt, r.deletedAt],
    ['auth_failed', null, 4, base.lastUsedAt, null]);
  r = health.transition(base, health.Event.successfulUse('t1'));
  assert.deepEqual([r.state, r.cooldownUntil, r.failures, r.lastUsedAt, r.deletedAt],
    ['healthy', null, 0, 't1', null]);
  r = health.transition(base, health.Event.coolingExpiry());
  assert.deepEqual([r.state, r.cooldownUntil, r.failures, r.lastUsedAt, r.deletedAt],
    ['healthy', null, 3, base.lastUsedAt, null]);
  r = health.transition(base, health.Event.operatorCooldown('t2'));
  assert.deepEqual([r.state, r.cooldownUntil, r.failures, r.lastUsedAt, r.deletedAt],
    ['cooling', 't2', 3, base.lastUsedAt, null]);
  r = health.transition(base, health.Event.operatorMarkHealthy());
  assert.deepEqual([r.state, r.cooldownUntil, r.failures, r.lastUsedAt, r.deletedAt],
    ['healthy', null, 0, base.lastUsedAt, null]);
  r = health.transition(base, health.Event.deleted('t3'));
  assert.deepEqual([r.state, r.cooldownUntil, r.failures, r.lastUsedAt, r.deletedAt, r.revision],
    ['deleted', null, 3, base.lastUsedAt, 't3', 5]);
});

test('a stale CAS is discarded and an operator update is forced, both orders', (t) => {
  const dir = scratch(t, 'cas');
  store.withLock(dir, (guard) => health.applyEventUnlocked(dir, 'entry-a', health.Event.created(), T0, guard));
  assert.equal(health.forceHealth(dir, 'entry-a', health.Event.operatorMarkHealthy(), T0), true);
  assert.equal(health.casHealth(dir, 'entry-a', 1, health.Event.authFailure(), T0), false);
  assert.equal(health.readHealth(dir, T0).entries.get('entry-a').revision, 2, 'the stale CAS changed nothing');
  assert.equal(health.casHealth(dir, 'entry-a', 1, health.Event.authFailure(), T0), false);
  assert.equal(health.forceHealth(dir, 'entry-a', health.Event.operatorCooldown(store.rfc3339(T0 + 900)), T0), true);
  const rec = health.readHealth(dir, T0).entries.get('entry-a');
  assert.equal(rec.state, 'cooling');
  assert.equal(rec.revision, 3);
});

test('tombstones survive before day seven and drop after the injected clock', (t) => {
  const dir = scratch(t, 'tomb');
  store.withLock(dir, (guard) => {
    health.applyEventUnlocked(dir, 'entry-c', health.Event.created(), T0, guard);
    health.applyEventUnlocked(dir, 'entry-c', health.Event.deleted(store.rfc3339(T0)), T0, guard);
  });
  assert.equal(health.readHealth(dir, T0 + 6 * 86400).entries.get('entry-c').state, 'deleted');
  assert.equal(health.readHealth(dir, T0 + 7 * 86400).entries.size, 0);
});

test('deletion and a stale update never resurrect an entry', (t) => {
  const dir = scratch(t, 'resurrect');
  store.withLock(dir, (guard) => {
    health.applyEventUnlocked(dir, 'entry-b', health.Event.created(), T0, guard);
    health.applyEventUnlocked(dir, 'entry-b', health.Event.deleted(store.rfc3339(T0)), T0, guard);
  });
  assert.equal(health.casHealth(dir, 'entry-b', 1, health.Event.successfulUse('t'), T0), false);
  assert.equal(health.readHealth(dir, T0).entries.get('entry-b').state, 'deleted');
  assert.equal(health.casHealth(dir, 'entry-b', 99, health.Event.authFailure(), T0), false);
  store.withLock(dir, (guard) => health.applyEventUnlocked(dir, 'entry-b', health.Event.deleted(store.rfc3339(T0 + 10)), T0 + 10, guard));
  assert.equal(health.readHealth(dir, T0 + 10).entries.get('entry-b').state, 'deleted');
  assert.equal(health.forceHealth(dir, 'entry-b', health.Event.operatorMarkHealthy(), T0 + 10), false);
});
