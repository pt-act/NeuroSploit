// Pure schema for the versioned `keys.json` key pool — the exact mirror of
// `neurosploit-rs/crates/harness/src/keypool_schema.rs`.
//
// `{"version":2,"providers":{"<provider>":[{"id","key","label?","…"}]}}`.
// Unknown fields survive a parse/serialize round trip. Reading is strict only
// where the contract says so: a non-2 version, duplicate entry ids, or
// type-invalid structures make the whole file invalid — never a partial pool.

'use strict';

const crypto = require('crypto');

const VERSION = 2;

// Display-only preview: <12 chars all stars, otherwise the bare last 4.
function preview(key) {
  const k = String(key).trim();
  return k.length < 12 ? '*'.repeat(k.length) : k.slice(-4);
}

// Opaque, stable entry id: 32 hex chars, fits ^[A-Za-z0-9_-]{8,64}$.
function newEntryId() {
  return crypto.randomBytes(16).toString('hex');
}

function parseEntry(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('entry is not an object');
  if (typeof v.id !== 'string') throw new Error('entry id is not a string');
  if (typeof v.key !== 'string') throw new Error('entry key is not a string');
  if (v.label !== undefined && v.label !== null && typeof v.label !== 'string') {
    throw new Error('entry label is not a string');
  }
  const extra = {};
  for (const [k, val] of Object.entries(v)) {
    if (k !== 'id' && k !== 'key' && k !== 'label') extra[k] = val;
  }
  return {
    id: v.id,
    key: v.key,
    label: v.label === undefined || v.label === null ? null : v.label,
    extra,
  };
}

function entryToValue(e) {
  return {
    ...e.extra,
    id: e.id,
    key: e.key,
    ...(e.label === null || e.label === undefined ? {} : { label: e.label }),
  };
}

// Parse a v2 document. Throws when the file is invalid as a whole — the
// caller quarantines it, never a partial pool.
function parseFile(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('keys file is not an object');
  if (typeof v.version !== 'number') throw new Error('version is not a number');
  if (v.version !== VERSION) throw new Error(`unsupported keys file version ${v.version}`);
  const providers = {};
  const seen = new Set();
  if (v.providers !== undefined) {
    if (!v.providers || typeof v.providers !== 'object' || Array.isArray(v.providers)) {
      throw new Error('providers is not an object');
    }
    for (const [name, arr] of Object.entries(v.providers)) {
      if (!Array.isArray(arr)) throw new Error('provider entries is not an array');
      providers[name] = arr.map(parseEntry);
    }
  }
  for (const entries of Object.values(providers)) {
    for (const e of entries) {
      if (seen.has(e.id)) throw new Error(`duplicate entry id ${e.id}`);
      seen.add(e.id);
    }
  }
  const extra = {};
  for (const [k, val] of Object.entries(v)) {
    if (k !== 'version' && k !== 'providers') extra[k] = val;
  }
  return { providers, extra };
}

function fileToValue(file) {
  const providers = {};
  for (const [name, entries] of Object.entries(file.providers)) {
    providers[name] = entries.map(entryToValue);
  }
  return { ...file.extra, version: VERSION, providers };
}

function emptyFile() {
  return { providers: {}, extra: {} };
}

module.exports = {
  VERSION,
  preview,
  newEntryId,
  parseEntry,
  entryToValue,
  parseFile,
  fileToValue,
  emptyFile,
};
