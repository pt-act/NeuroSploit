// Health sidecar `keypool-health.json` — the exact mirror of
// `neurosploit-rs/crates/harness/src/keypool_health.rs`: one record per entry
// id `{state,cooldownUntil,failures,lastUsedAt,deletedAt,revision}`, the
// SEC-025a transition table (revision +1 each, applied under the pool lock),
// compare-and-swap async updates, operator-forced updates, `deletedAt + 7
// days` tombstones, and lazy settling on read. A malformed sidecar or record
// is quarantined and health resets to healthy defaults. The clock is injected.

'use strict';

const fs = require('fs');
const path = require('path');

const store = require('./keypool-store');

const HEALTH_FILE = 'keypool-health.json';
const TOMBSTONE_SECS = 7 * 86400;

const STATES = ['healthy', 'cooling', 'auth_failed', 'deleted'];

// Every row of the transition table, as tagged event values.
const Event = {
  created: () => ({ kind: 'Created' }),
  rotatingFailure: (deadline) => ({ kind: 'RotatingFailure', deadline }),
  authFailure: () => ({ kind: 'AuthFailure' }),
  successfulUse: (at) => ({ kind: 'SuccessfulUse', at }),
  coolingExpiry: () => ({ kind: 'CoolingExpiry' }),
  operatorCooldown: (until) => ({ kind: 'OperatorCooldown', until }),
  operatorMarkHealthy: () => ({ kind: 'OperatorMarkHealthy' }),
  deleted: (at) => ({ kind: 'Deleted', at }),
};

// Apply one transition-table row. Non-`Created` events need a previous
// record; `null` means the event does not apply.
function transition(prev, ev) {
  if (ev.kind !== 'Created' && !prev) return null;
  const p = prev || { state: 'healthy', failures: 0, lastUsedAt: null, extra: {}, revision: 0 };
  const rec = {
    state: p.state,
    cooldownUntil: null,
    failures: p.failures,
    lastUsedAt: p.lastUsedAt,
    deletedAt: null,
    revision: p.revision + 1,
    extra: { ...p.extra },
  };
  switch (ev.kind) {
    case 'Created':
      rec.state = 'healthy';
      rec.failures = 0;
      rec.lastUsedAt = null;
      break;
    case 'RotatingFailure':
      rec.state = 'cooling';
      rec.cooldownUntil = ev.deadline;
      rec.failures = p.failures + 1;
      break;
    case 'AuthFailure':
      rec.state = 'auth_failed';
      rec.failures = p.failures + 1;
      break;
    case 'SuccessfulUse':
      rec.state = 'healthy';
      rec.failures = 0;
      rec.lastUsedAt = ev.at;
      break;
    case 'CoolingExpiry':
      rec.state = 'healthy';
      break;
    case 'OperatorCooldown':
      rec.state = 'cooling';
      rec.cooldownUntil = ev.until;
      break;
    case 'OperatorMarkHealthy':
      rec.state = 'healthy';
      rec.failures = 0;
      break;
    case 'Deleted':
      rec.state = 'deleted';
      rec.deletedAt = ev.at;
      break;
    default:
      return null;
  }
  return rec;
}

// null or a valid RFC3339 UTC timestamp; anything else is malformed.
function parseTsField(v) {
  if (v === null) return { ok: true, value: null };
  if (typeof v === 'string' && store.parseRfc3339(v) !== null) return { ok: true, value: v };
  return { ok: false };
}

const KNOWN_FIELDS = ['state', 'cooldownUntil', 'failures', 'lastUsedAt', 'deletedAt', 'revision'];

function parseRecord(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  if (!STATES.includes(v.state)) return null;
  const cooldown = parseTsField(v.cooldownUntil);
  const lastUsed = parseTsField(v.lastUsedAt);
  const deleted = parseTsField(v.deletedAt);
  if (!cooldown.ok || !lastUsed.ok || !deleted.ok) return null;
  if (!Number.isInteger(v.failures) || v.failures < 0) return null;
  if (!Number.isInteger(v.revision) || v.revision < 0) return null;
  const extra = {};
  for (const [k, val] of Object.entries(v)) {
    if (!KNOWN_FIELDS.includes(k)) extra[k] = val;
  }
  return {
    state: v.state,
    cooldownUntil: cooldown.value,
    failures: v.failures,
    lastUsedAt: lastUsed.value,
    deletedAt: deleted.value,
    revision: v.revision,
    extra,
  };
}

function recordToValue(rec) {
  return {
    ...rec.extra,
    state: rec.state,
    cooldownUntil: rec.cooldownUntil,
    failures: rec.failures,
    lastUsedAt: rec.lastUsedAt,
    deletedAt: rec.deletedAt,
    revision: rec.revision,
  };
}

function healthPath(dir) {
  return path.join(dir, HEALTH_FILE);
}

// `Map(id → record)` for a valid document (or absent state), `null` for a
// malformed one — the caller quarantines and resets.
function parseSidecar(raw) {
  let v;
  try { v = JSON.parse(raw); } catch (e) { return { error: `unparseable: ${e.message}` }; }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { error: 'sidecar is not an object' };
  const version = v.version;
  if (!Number.isInteger(version) || version < 0) return { error: 'version missing' };
  if (version !== 2) return { error: `unsupported health sidecar version ${version}` };
  const out = new Map();
  if (v.entries !== undefined) {
    const eo = v.entries;
    if (!eo || typeof eo !== 'object' || Array.isArray(eo)) return { error: 'entries is not an object' };
    for (const [id, rec] of Object.entries(eo)) {
      const parsed = parseRecord(rec);
      if (!parsed) return { error: `malformed entry ${id}` };
      out.set(id, parsed);
    }
  }
  return { entries: out };
}

function writeSidecar(dir, entries) {
  const eo = {};
  for (const [id, rec] of entries) eo[id] = recordToValue(rec);
  const body = JSON.stringify({ version: 2, entries: eo }, null, 2);
  store.writePrivate(healthPath(dir), body);
}

// Load entries, resetting to healthy defaults (with a quarantine + warning)
// when the sidecar or any record is malformed.
function load(dir) {
  let raw;
  try { raw = fs.readFileSync(healthPath(dir), 'utf8'); } catch { return { entries: new Map(), warnings: [], quarantined: [] }; }
  const parsed = parseSidecar(raw);
  if (parsed.entries) return { entries: parsed.entries, warnings: [], quarantined: [] };
  const warnings = [
    `WARNING: malformed key pool health sidecar quarantined (${parsed.error}); health resets to healthy`,
  ];
  const quarantined = [];
  const q = `${healthPath(dir)}.corrupt-${Date.now()}`;
  try {
    fs.copyFileSync(healthPath(dir), q);
    try { fs.chmodSync(q, 0o600); } catch { /* best effort */ }
    fs.unlinkSync(healthPath(dir));
    quarantined.push(q);
  } catch { /* nothing quarantined */ }
  return { entries: new Map(), warnings, quarantined };
}

// Lazy expiry + tombstone drop on read: an expired cooling record flips to
// healthy; deleted tombstones vanish at `deletedAt + 7 days`. Persisted only
// when something changed.
function settle(dir, entries, now) {
  let dirty = false;
  const expired = [];
  for (const [id, rec] of entries) {
    if (rec.state === 'cooling') {
      const due = rec.cooldownUntil === null ? 0 : (store.parseRfc3339(rec.cooldownUntil) ?? 0);
      if (now >= due) {
        const next = transition(rec, Event.coolingExpiry());
        if (next) {
          entries.set(id, next);
          dirty = true;
        }
      }
    }
  }
  for (const [id, rec] of entries) {
    if (rec.state === 'deleted') {
      const ts = rec.deletedAt === null ? null : store.parseRfc3339(rec.deletedAt);
      const gone = ts === null ? true : now >= ts + TOMBSTONE_SECS;
      if (gone) expired.push(id);
    }
  }
  for (const id of expired) {
    entries.delete(id);
    dirty = true;
  }
  if (dirty) {
    try { writeSidecar(dir, entries); } catch { /* best effort */ }
  }
  return entries;
}

// Read the settled health state under the pool lock.
function readHealth(dir, now) {
  return store.withLock(dir, () => {
    const { entries, warnings, quarantined } = load(dir);
    return { entries: settle(dir, entries, now), warnings, quarantined };
  });
}

// Asynchronous failure/success recording: applies only when `entryId` is live
// and its revision still matches `expectedRevision`. A stale CAS and a CAS
// against a deleted/missing entry are discarded — never resurrects.
function casHealth(dir, entryId, expectedRevision, ev, now) {
  return store.withLock(dir, () => {
    const entries = settle(dir, load(dir).entries, now);
    const rec = entries.get(entryId);
    const live = rec && rec.state !== 'deleted' && rec.revision === expectedRevision;
    if (!live) return false;
    const next = transition(rec, ev);
    if (next) {
      entries.set(entryId, next);
      writeSidecar(dir, entries);
    }
    return true;
  });
}

// Operator-forced update: applied to a live entry regardless of any in-flight
// expectation, against the revision read under lock. Deleted/missing entries
// are never resurrected.
function forceHealth(dir, entryId, ev, now) {
  return store.withLock(dir, () => {
    const entries = settle(dir, load(dir).entries, now);
    const rec = entries.get(entryId);
    const live = rec && rec.state !== 'deleted';
    if (!live) return false;
    const next = transition(rec, ev);
    if (next) {
      entries.set(entryId, next);
      writeSidecar(dir, entries);
    }
    return true;
  });
}

// Record a pool-lock-held transition (entry created/deleted by a mutation).
// `null` when the event does not apply. `guard` is the caller's held lock.
function applyEventUnlocked(dir, entryId, ev, _now, _guard) {
  const entries = load(dir).entries;
  const next = transition(entries.get(entryId), ev);
  if (!next) return null;
  entries.set(entryId, next);
  writeSidecar(dir, entries);
  return next;
}

// Heal both crash directions under the caller's lock: live pool entries
// without a record become `Created` (healthy), live records without a pool
// entry become tombstones. Existing tombstones are untouched.
function syncUnlocked(dir, liveIds, now, _guard) {
  const entries = load(dir).entries;
  let dirty = false;
  for (const id of liveIds) {
    if (!entries.has(id)) {
      const rec = transition(null, Event.created());
      if (rec) {
        entries.set(id, rec);
        dirty = true;
      }
    }
  }
  const orphaned = [...entries.entries()]
    .filter(([id, r]) => r.state !== 'deleted' && !liveIds.has(id))
    .map(([id]) => id);
  for (const id of orphaned) {
    const next = transition(entries.get(id), Event.deleted(store.rfc3339(now)));
    if (next) {
      entries.set(id, next);
      dirty = true;
    }
  }
  if (dirty) writeSidecar(dir, entries);
}

module.exports = {
  HEALTH_FILE,
  TOMBSTONE_SECS,
  Event,
  transition,
  readHealth,
  casHealth,
  forceHealth,
  applyEventUnlocked,
  syncUnlocked,
};
