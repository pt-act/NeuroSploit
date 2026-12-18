'use strict';

// SEC-025c acceptance tests at the web-console boundary: the key-pool array
// contract (masked entries + custom rows), the role matrix for every mutation
// (new + legacy), schema/key/label boundaries, sanitize_name parity, legacy
// POST semantics, the read-only probe mapping, DetectOutcome sanitization,
// operator-forced health, reveal gating/no-store, and the heavy rate limit.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const { fixture, stubProbes, probeReply } = require('./keypool-fixture.js');

const ENTRY_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

// A masked entry carries id/preview/health but never the key; `?reveal=1`
// (admin) is the only surface that adds it back.
function assertMasked(entry) {
  assert.equal('key' in entry, false, 'the key never leaves the store masked');
  assert.ok(ENTRY_ID_RE.test(entry.id), `entry id matches the syntax: ${entry.id}`);
  assert.equal(typeof entry.preview, 'string');
  assert.ok(entry.health, 'every entry carries health');
  assert.equal(typeof entry.health.state, 'string');
  assert.ok('cooldownUntil' in entry.health);
  assert.ok('nextAvailable' in entry.health);
  assert.equal(typeof entry.health.failures, 'number');
}

test('array contract: masked entries, custom rows, admin reveal is no-store', async (t) => {
  const app = fixture(t);
  fs.writeFileSync(path.join(app.configDir, 'custom_providers.json'), JSON.stringify({
    acme: { base_url: 'https://acme.test/v1' },
  }));
  app.keypool.addEntry(app.configDir, 'openai', 'sk-openai-secret-24680', 'prod');
  app.keypool.addEntry(app.configDir, 'acme', 'acme-key-one-135790', null);
  app.keypool.addEntry(app.configDir, 'acme', 'acme-key-two-012345', 'backup');
  await app.start();
  const admin = await app.login();

  const rows = await (await app.request('/api/keys', { headers: admin.headers })).json();
  assert.ok(Array.isArray(rows), 'the contract is an array');
  const rowOf = Object.fromEntries(rows.map((r) => [r.provider, r]));
  // SPA `.find`/`.filter` over provider/set keeps working; entries are additive.
  assert.equal(rowOf.openai.set, true);
  assert.equal(rowOf.acme.set, true, 'a registered custom provider with a pool is a row');
  assert.equal(rowOf.groq.set, false, 'a built-in with no key reads unset');
  assert.equal(rowOf.openai.entries.length, 1);
  assert.equal(rowOf.acme.entries.length, 2);
  for (const row of rows) for (const entry of row.entries) assertMasked(entry);
  assert.equal(rowOf.openai.entries[0].label, 'prod', 'labels survive masking');

  // Canary absent on the masked read: no key anywhere in the payload.
  assert.equal(JSON.stringify(rows).includes('sk-openai-secret-24680'), false, 'no key leaks masked');

  // Admin reveal returns keys and is explicitly no-store.
  const revealed = await app.request('/api/keys?reveal=1', { headers: admin.headers });
  assert.equal(revealed.headers.get('cache-control'), 'no-store');
  const revRows = await revealed.json();
  const revOpenai = revRows.find((r) => r.provider === 'openai').entries[0];
  assert.equal(revOpenai.key, 'sk-openai-secret-24680', 'reveal is the one surface that returns the key');
});

test('role matrix: every key mutation and reveal is refused below tier D', async (t) => {
  const app = fixture(t);
  const entry = app.keypool.addEntry(app.configDir, 'groq', 'gsk-role-check-123456', null);
  await app.start();

  const targets = [
    ['POST', `/api/keys/groq/entries`, { key: 'gsk-should-not-add-1234' }],
    ['DELETE', `/api/keys/groq/entries/${entry.id}`, undefined],
    ['POST', `/api/keys/groq/entries/${entry.id}/verify`, {}],
    ['POST', `/api/keys/groq/entries/${entry.id}/cooldown`, {}],
    ['POST', `/api/keys/groq/entries/${entry.id}/healthy`, {}],
    ['POST', `/api/keys`, { provider: 'groq', key: 'gsk-should-not-add-5678' }],
    ['DELETE', `/api/keys/groq`, undefined],
    ['POST', `/api/keys/verify`, { provider: 'groq', key: 'gsk-x' }],
    ['GET', `/api/keys?reveal=1`, undefined],
  ];

  for (const account of [app.accounts.viewer, app.accounts.operator]) {
    const auth = await app.login(account);
    for (const [method, route, body] of targets) {
      const res = await app.request(route, { method, body, headers: auth.headers });
      assert.equal(res.status, 403, `${auth.role} must not ${method} ${route}`);
    }
  }

  // An admin clears the same tier and is not refused.
  const admin = await app.login();
  const ok = await app.request(`/api/keys/groq/entries/${entry.id}/healthy`, { method: 'POST', body: {}, headers: admin.headers });
  assert.equal(ok.status, 200);
});

test('schema + boundaries: key/label lengths, control chars, entry id', async (t) => {
  const app = fixture(t);
  await app.start();
  const admin = await app.login();
  const add = (body) => app.request('/api/keys/groq/entries', { method: 'POST', body, headers: admin.headers });

  // Key: trimmed length 1..4096, no CR/LF/control.
  assert.equal((await add({ key: '   ' })).status, 400, 'a blank key is invalid');
  assert.equal((await add({ key: 'k'.repeat(4096) })).status, 201, '4096 is the accepted max');
  assert.equal((await add({ key: 'k'.repeat(4097) })).status, 400, '4097 is rejected');
  assert.equal((await add({ key: 'bad\nkey' })).status, 400, 'a newline is rejected');
  assert.equal((await add({ key: 'bad\rkey' })).status, 400, 'a CR is rejected');
  assert.equal((await add({ key: `bad${String.fromCharCode(0)}key` })).status, 400, 'a NUL is rejected');

  // Label: trimmed <=64, no CR/LF/control.
  assert.equal((await add({ key: 'gsk-label-ok-123456', label: 'l'.repeat(64) })).status, 201, '64 is the accepted max');
  assert.equal((await add({ key: 'gsk-label-long-12345', label: 'l'.repeat(65) })).status, 400, '65 is rejected');
  assert.equal((await add({ key: 'gsk-label-ctrl-12345', label: 'bad\nlabel' })).status, 400, 'a label newline is rejected');

  // Entry id syntax is enforced before any lookup.
  const del = await app.request('/api/keys/groq/entries/not!an!id', { method: 'DELETE', headers: admin.headers });
  assert.equal(del.status, 400, 'a malformed entry id is 400, not 404');
});

test('sanitize_name parity: messy + leading _/- providers stay manageable', async (t) => {
  const app = fixture(t);
  fs.writeFileSync(path.join(app.configDir, 'custom_providers.json'), JSON.stringify({
    runpod_1: { base_url: 'https://runpod.test/v1' },
    '_lead-provider': { base_url: 'https://lead.test/v1' },
    mycorp: { base_url: 'https://corp.test/v1' },
  }));
  await app.start();
  const admin = await app.login();

  // The route sanitizes the raw URL segment exactly like
  // custom_providers::sanitize_name (trim, lowercase, keep [a-z0-9_-], cap 40),
  // so the entry lands under the registered sanitized name.
  const addUnder = (raw, key) => app.request(`/api/keys/${encodeURIComponent(raw)}/entries`, {
    method: 'POST', body: { key }, headers: admin.headers,
  });
  assert.equal((await addUnder('  RunPod_1  ', 'runpod-key-1234567')).status, 201, 'RunPod_1 -> runpod_1');
  assert.equal((await addUnder('My Corp!!', 'corp-key-12345678')).status, 201, 'My Corp!! -> mycorp');
  assert.equal((await addUnder('_Lead-Provider!!', 'lead-key-1234567')).status, 201, 'leading _ survives and maps to _lead-provider');

  const rows = await (await app.request('/api/keys', { headers: admin.headers })).json();
  const rowOf = Object.fromEntries(rows.map((r) => [r.provider, r]));
  assert.equal(rowOf.runpod_1.set, true);
  assert.equal(rowOf.mycorp.set, true);
  assert.equal(rowOf['_lead-provider'].set, true, 'a leading-_ provider is present and manageable');

  // A name that sanitizes to empty is refused.
  assert.equal((await addUnder('日本語', 'jp-key-12345678')).status, 400, 'a name with no legal chars is invalid');

  // Manageable = removable too (leading-_ provider entry deletes cleanly).
  const id = rowOf['_lead-provider'].entries[0].id;
  assert.equal((await app.request(`/api/keys/_lead-provider/entries/${id}`, { method: 'DELETE', headers: admin.headers })).status, 200);
});

test('legacy POST: append (never replace), duplicate 409, clear on empty, SPA verify shape', async (t) => {
  const app = fixture(t);
  stubProbes(t, probeReply.ok);
  await app.start();
  const admin = await app.login();
  const post = (body) => app.request('/api/keys', { method: 'POST', body, headers: admin.headers });
  const pool = () => {
    const state = app.keypool.readKeyPool(app.configDir);
    return app.keypool.poolEntries(state.file, 'groq');
  };

  // First key appends and answers the embedded verify the three SPA save flows
  // read (ok = valid, message sanitized).
  const first = await (await post({ provider: 'groq', key: 'gsk-first-12345678' })).json();
  assert.equal(first.ok, true);
  assert.deepEqual(first.verify, { valid: true, reachable: true, ok: true, message: 'key verified' });
  assert.equal(pool().length, 1);

  // A duplicate secret changes nothing and answers 409.
  const dup = await post({ provider: 'groq', key: 'gsk-first-12345678' });
  assert.equal(dup.status, 409);
  assert.equal(pool().length, 1);

  // A second, different key APPENDS — the pool is never replaced.
  await post({ provider: 'groq', key: 'gsk-second-1234567' });
  assert.equal(pool().length, 2);

  // An empty key clears the provider: every entry tombstoned, verify null.
  const cleared = await (await post({ provider: 'groq', key: '' })).json();
  assert.deepEqual(cleared, { ok: true, verify: null });
  assert.equal(pool().length, 0);
});

test('probe mapping is read-only and covers every outcome; verify never mutates health', async (t) => {
  const app = fixture(t);
  fs.writeFileSync(path.join(app.configDir, 'custom_providers.json'), JSON.stringify({ acme: { base_url: 'https://acme.test/v1' } }));
  const groq = app.keypool.addEntry(app.configDir, 'groq', 'gsk-probe-12345678', null);
  const acme = app.keypool.addEntry(app.configDir, 'acme', 'acme-probe-1234567', null);
  await app.start();
  const admin = await app.login();

  const healthBefore = fs.readFileSync(app.healthFile, 'utf8');

  let reply = () => ({ status: 200, ok: true, json: async () => ({ data: [] }) });
  stubProbes(t, () => reply());
  const verify = (provider, id) => app.request(`/api/keys/${provider}/entries/${id}/verify`, {
    method: 'POST', body: {}, headers: admin.headers,
  }).then((r) => r.json());

  // 200 -> proven valid.
  reply = () => ({ status: 200, ok: true, json: async () => ({ data: [] }) });
  assert.deepEqual(await verify('groq', groq.id), { valid: true, reachable: true });
  // 401 / 403 -> reached the provider, proves nothing.
  reply = () => ({ status: 401, ok: false, json: async () => ({ error: 'CANARY-RAW-UPSTREAM' }) });
  assert.deepEqual(await verify('groq', groq.id), { valid: false, reachable: true });
  reply = () => ({ status: 403, ok: false, json: async () => ({ error: 'CANARY-RAW-UPSTREAM' }) });
  assert.deepEqual(await verify('groq', groq.id), { valid: false, reachable: true });
  // 429 -> reached, but the key is not proven valid.
  reply = () => ({ status: 429, ok: false, json: async () => ({ error: 'CANARY-RAW-UPSTREAM' }) });
  assert.deepEqual(await verify('groq', groq.id), { valid: false, reachable: true });
  // 5xx -> unreachable.
  reply = () => ({ status: 500, ok: false, json: async () => ({ error: 'CANARY-RAW-UPSTREAM' }) });
  assert.deepEqual(await verify('groq', groq.id), { valid: false, reachable: false });
  // malformed JSON -> unreachable.
  reply = () => ({ status: 200, ok: true, json: async () => { throw new SyntaxError('CANARY-RAW-UPSTREAM'); } });
  assert.deepEqual(await verify('groq', groq.id), { valid: false, reachable: false });
  // network error -> unreachable.
  reply = () => Promise.reject(new TypeError('CANARY-RAW-UPSTREAM fetch failed'));
  assert.deepEqual(await verify('groq', groq.id), { valid: false, reachable: false });
  // timeout (abort) -> unreachable.
  reply = () => Promise.reject(Object.assign(new Error('CANARY-RAW-UPSTREAM aborted'), { name: 'AbortError' }));
  assert.deepEqual(await verify('groq', groq.id), { valid: false, reachable: false });
  // non-probeable provider -> explicit not-probeable, never a raw body.
  assert.deepEqual(await verify('acme', acme.id), { valid: false, reachable: false, error: 'not probeable' });

  // Probing is read-only: the health record is byte-identical afterward.
  assert.equal(fs.readFileSync(app.healthFile, 'utf8'), healthBefore, 'verify never mutates health');
});

test('detect preserves DetectOutcome and strips anything raw (canary)', async (t) => {
  const app = fixture(t);
  const outcome = {
    detected: [{ provider: 'openai', label: 'OpenAI', base_url: 'https://api.openai.com/v1', models: ['gpt-5.2', 'gpt-5.1'], recommended: 'gpt-5.2' }],
    note: 'detected via probe',
    contacted: ['openai'],
    candidates: ['openai', 'anthropic'],
    rejected: ['anthropic'],
    raw_upstream_body: 'CANARY-RAW-DETECT-BODY',
    raw_error: 'CANARY-RAW-DETECT-ERROR',
  };
  const fakeDetect = path.join(app.root, 'fake-detect');
  fs.writeFileSync(fakeDetect, `#!${process.execPath}\nprocess.stdout.write(JSON.stringify(${JSON.stringify(outcome)}));\n`, { mode: 0o755 });
  app.setEnv({ NEUROSPLOIT_BIN: fakeDetect });
  await app.start();
  const admin = await app.login();

  const r = await app.request('/api/keys/detect', {
    method: 'POST',
    body: { key: 'sk-detect-12345678', provider: 'openai', baseUrl: 'https://api.openai.com/v1', probeAll: true },
    headers: admin.headers,
  });
  assert.equal(r.status, 200);
  const out = await r.json();

  // The DetectOutcome shape survives for the SPA (label / models / recommended / note).
  assert.equal(out.note, 'detected via probe');
  assert.equal(out.detected.length, 1);
  assert.equal(out.detected[0].provider, 'openai');
  assert.equal(out.detected[0].label, 'OpenAI');
  assert.deepEqual(out.detected[0].models, ['gpt-5.2', 'gpt-5.1']);
  assert.equal(out.detected[0].recommended, 'gpt-5.2');
  assert.deepEqual(out.contacted, ['openai']);
  assert.deepEqual(out.candidates, ['openai', 'anthropic']);
  assert.deepEqual(out.rejected, ['anthropic']);

  // Nothing raw leaks through the field allowlist.
  assert.equal(JSON.stringify(out).includes('CANARY-RAW-DETECT'), false, 'no raw upstream body or error leaves the server');
  assert.equal('raw_upstream_body' in out, false);
  assert.equal('raw_error' in out, false);
});

test('operator cooldown and mark-healthy force the entry health', async (t) => {
  const app = fixture(t);
  const entry = app.keypool.addEntry(app.configDir, 'groq', 'gsk-ops-123456789', null);
  await app.start();
  const admin = await app.login();
  const base = `/api/keys/groq/entries/${entry.id}`;

  // Operator cooldown wins and the fresh masked entry reports cooling.
  const cooled = await (await app.request(`${base}/cooldown`, { method: 'POST', body: { minutes: 30 }, headers: admin.headers })).json();
  assert.equal(cooled.health.state, 'cooling');
  assert.ok(cooled.health.cooldownUntil, 'a cooldown sets the until-instant');

  // Out-of-range minutes is refused before any health change.
  assert.equal((await app.request(`${base}/cooldown`, { method: 'POST', body: { minutes: 0 }, headers: admin.headers })).status, 400);
  assert.equal((await app.request(`${base}/cooldown`, { method: 'POST', body: { minutes: 1441 }, headers: admin.headers })).status, 400);

  // Operator mark-healthy resets failures to 0.
  const healthy = await (await app.request(`${base}/healthy`, { method: 'POST', body: {}, headers: admin.headers })).json();
  assert.equal(healthy.health.state, 'healthy');
  assert.equal(healthy.health.failures, 0);
});

test('heavy rate limit caps every non-GET /api/keys mutation', async (t) => {
  const app = fixture(t);
  const entry = app.keypool.addEntry(app.configDir, 'groq', 'gsk-ratelimit-12345', null);
  await app.start();
  const admin = await app.login();

  let last;
  for (let i = 0; i < 11; i += 1) {
    last = await app.request(`/api/keys/groq/entries/${entry.id}/cooldown`, { method: 'POST', body: {}, headers: admin.headers });
  }
  assert.equal(last.status, 429, 'the 11th mutation in a minute is refused');
  assert.ok(last.headers.get('retry-after'), '429 carries Retry-After');
});
