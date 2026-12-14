// Public facade over the versioned key pool — the exact mirror of
// `neurosploit-rs/crates/harness/src/keypool.rs`. Every read and mutation runs
// under `.keypool.lock` and normalizes first (legacy migration, `.bak`
// recovery, quarantine), then keeps the health sidecar in step. Absent state
// is fresh: nothing is created just by looking.

'use strict';

const fs = require('fs');
const path = require('path');

const schema = require('./keypool-schema');
const store = require('./keypool-store');
const health = require('./keypool-health');

const KEYS_FILE = store.KEYS_FILE;

function liveIds(file) {
  const ids = new Set();
  for (const entries of Object.values(file.providers)) {
    for (const e of entries) ids.add(e.id);
  }
  return ids;
}

function readLocked(dir, now, _guard) {
  const norm = store.normalize(dir);
  health.syncUnlocked(dir, liveIds(norm.file), now, _guard);
  return { file: norm.file, warnings: norm.warnings, quarantined: norm.quarantined };
}

// Absent state is fresh: nothing there to migrate, recover, or scrub, so
// nothing is created either.
function nothingSaved(dir) {
  return !fs.existsSync(store.keysPath(dir))
    && !fs.existsSync(path.join(dir, `${KEYS_FILE}.bak`))
    && !fs.existsSync(path.join(dir, store.V1_BAK));
}

// The shared reader. Real clock.
function readKeyPool(dir) {
  return readAt(dir, store.nowUnix());
}

// The shared reader with an injected clock (tests, replay).
function readAt(dir, now) {
  if (nothingSaved(dir)) {
    return { file: schema.emptyFile(), warnings: [], quarantined: [] };
  }
  return store.withLock(dir, (guard) => readLocked(dir, now, guard));
}

function invalid(msg) {
  const err = new Error(msg);
  err.code = 'EINVAL';
  return err;
}

// Append one entry to a provider's pool under the lock. A duplicate secret in
// the same provider is rejected (`EEXIST`); the pool is never replaced. The
// new entry starts healthy.
function addEntryAt(dir, provider, key, label, now) {
  const trimmed = String(key).trim();
  if (!trimmed) throw invalid('empty key');
  return store.withLock(dir, (guard) => {
    const state = readLocked(dir, now, guard);
    const file = state.file;
    const pool = file.providers[provider] || (file.providers[provider] = []);
    if (pool.some((e) => e.key === trimmed)) {
      const err = new Error('duplicate secret in provider');
      err.code = 'EEXIST';
      throw err;
    }
    const entry = {
      id: schema.newEntryId(),
      key: trimmed,
      label: label == null ? null : String(label),
      extra: {},
    };
    pool.push(entry);
    writeKeysFile(dir, file);
    health.applyEventUnlocked(dir, entry.id, health.Event.created(), now, guard);
    health.syncUnlocked(dir, liveIds(file), now, guard);
    return entry;
  });
}

function addEntry(dir, provider, key, label) {
  return addEntryAt(dir, provider, key, label, store.nowUnix());
}

// Tombstone one entry (by id) and scrub secret-bearing sidecars before
// releasing the lock, so a backup can never resurrect the deleted secret.
function removeEntryAt(dir, provider, id, now) {
  return store.withLock(dir, (guard) => {
    const state = readLocked(dir, now, guard);
    const file = state.file;
    const pool = file.providers[provider];
    const pos = pool ? pool.findIndex((e) => e.id === id) : -1;
    if (pos < 0) return false;
    pool.splice(pos, 1);
    writeKeysFile(dir, file);
    health.applyEventUnlocked(dir, id, health.Event.deleted(store.rfc3339(now)), now, guard);
    health.syncUnlocked(dir, liveIds(file), now, guard);
    store.scrubObsolete(dir);
    return true;
  });
}

function removeEntry(dir, provider, id) {
  return removeEntryAt(dir, provider, id, store.nowUnix());
}

// Clear a provider: every entry tombstoned, sidecars scrubbed, all under one
// lock hold. Returns how many entries were removed.
function clearProviderAt(dir, provider, now) {
  return store.withLock(dir, (guard) => {
    const state = readLocked(dir, now, guard);
    const file = state.file;
    const pool = file.providers[provider] || [];
    const ids = pool.map((e) => e.id);
    if (ids.length === 0) return 0;
    delete file.providers[provider];
    writeKeysFile(dir, file);
    for (const id of ids) {
      health.applyEventUnlocked(dir, id, health.Event.deleted(store.rfc3339(now)), now, guard);
    }
    health.syncUnlocked(dir, liveIds(file), now, guard);
    store.scrubObsolete(dir);
    return ids.length;
  });
}

function clearProvider(dir, provider) {
  return clearProviderAt(dir, provider, store.nowUnix());
}

function writeKeysFile(dir, file) {
  store.writeKeys(dir, JSON.stringify(schema.fileToValue(file), null, 2));
}

// Every entry of a provider's pool, in file order.
function poolEntries(file, provider) {
  return file.providers[provider] || [];
}

module.exports = {
  KEYS_FILE,
  VERSION: schema.VERSION,
  preview: schema.preview,
  newEntryId: schema.newEntryId,
  Event: health.Event,
  readKeyPool,
  readAt,
  addEntry,
  addEntryAt,
  removeEntry,
  removeEntryAt,
  clearProvider,
  clearProviderAt,
  poolEntries,
  readHealth: health.readHealth,
  casHealth: health.casHealth,
  forceHealth: health.forceHealth,
};
