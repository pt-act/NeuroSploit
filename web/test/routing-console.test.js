'use strict';

// C6 — the routing observability web contract: the parsed run tail
// (/api/runs/:id/routing), the routing_json marker feed, typed park phases,
// and the run-detail summary. The canaries here are obviously fake strings —
// they only ever exist to prove they never leave a surface.

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const { randomUUID } = require('node:crypto');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { test } = require('node:test');

const { fixture } = require('./keypool-fixture.js');

const RID = 'ns-1700000000000-routing.example';
const CANARY_KEY = 'CANARY-PLANTED-KEY-9876543210';

function fakeChild() {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.stdin = new PassThrough();
  child.exitCode = null;
  child.killed = false;
  child.kill = () => { child.killed = true; return true; };
  return child;
}

// routing.jsonl lines + status.json into the fixture's runs/<RID>/.
function writeRun(app, { lines, statusRouting }) {
  const dir = path.join(app.root, 'runs', RID);
  fs.mkdirSync(dir, { recursive: true });
  const raw = lines.length ? `${lines.join('\n')}\n` : '';
  fs.writeFileSync(path.join(dir, 'routing.jsonl'), raw);
  fs.writeFileSync(path.join(dir, 'status.json'), JSON.stringify({
    state: 'running', ts: 0, key_rotations: 3,
    routing: statusRouting,
  }));
  return dir;
}

function served(label, i) {
  return {
    v: 1, ts: 1700000000 + i, ev: 'served', task: 'Exploit', label,
    provider: 'litellm', model: 'm1',
    entry: { id: 'k1', preview: '1111', env: false },
    kind: null, code: null, deadline: null, reason: null,
    attempts_used: 1, selections_used: 1,
  };
}

function terminal(kind, code) {
  return {
    v: 1, ts: 1700000099, ev: 'terminal', task: 'Default', label: 't',
    provider: 'litellm', model: 'm1', entry: null,
    kind, code, deadline: kind === 'quota' ? 1700000060 : null,
    reason: 'park evidence', attempts_used: 1, selections_used: 1,
  };
}

// SSE frames -> {type, data}, with a bounded read so a broken feed fails the
// test instead of hanging it.
function sseReader(res) {
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  return async function nextEvent() {
    for (;;) {
      while (buf.includes('\n\n')) {
        const frame = buf.slice(0, buf.indexOf('\n\n'));
        buf = buf.slice(buf.indexOf('\n\n') + 2);
        let type = 'message';
        let data = '';
        for (const line of frame.split('\n')) {
          if (line.startsWith('event:')) type = line.slice(6).trim();
          else if (line.startsWith('data:')) data += line.slice(5).trim();
        }
        if (data) return { type, data: JSON.parse(data) };
      }
      const chunk = await Promise.race([
        reader.read(),
        new Promise((_, reject) => setTimeout(() => reject(new Error('SSE timeout')), 5000)),
      ]);
      if (chunk.done) throw new Error('SSE closed early');
      buf += decoder.decode(chunk.value, { stream: true });
    }
  };
}

async function drainToSnapshot(nextEvent) {
  for (let i = 0; i < 20; i++) {
    const evt = await nextEvent();
    if (evt.type === 'snapshot') return evt.data;
  }
  throw new Error('no snapshot frame');
}

async function nextRouting(nextEvent) {
  for (let i = 0; i < 20; i++) {
    const evt = await nextEvent();
    if (evt.type === 'routing') return evt.data.data;
  }
  throw new Error('no routing frame');
}

// A launched job with a mock CLI child, its SSE stream open and synced.
async function launchedJob(t) {
  const children = [];
  t.mock.method(childProcess, 'execFileSync', () => 'fixture 1.0.0');
  t.mock.method(childProcess, 'spawn', () => {
    const child = fakeChild();
    children.push(child);
    return child;
  });
  const fakeBin = path.join(os.tmpdir(), `routing-fake-bin-${randomUUID()}`);
  fs.writeFileSync(fakeBin, 'not an executable');
  t.after(() => fs.rmSync(fakeBin, { force: true }));
  const app = fixture(t, { fakeBin });
  await app.start();
  const auth = await app.login(app.accounts.operator);
  const launch = await app.request('/api/exploit', {
    method: 'POST', body: { mode: 'run', target: 'routing.example' }, headers: auth.headers,
  });
  assert.equal(launch.status, 200);
  const { id } = await launch.json();
  const sse = await app.request(`/api/exploit/${id}/events`, { headers: auth.headers });
  assert.equal(sse.status, 200);
  const nextEvent = sseReader(sse);
  await drainToSnapshot(nextEvent);
  return { app, auth, id, child: children[0], nextEvent };
}

test('routing api returns masked summary and a bounded tail', async (t) => {
  const app = fixture(t);
  await app.start();
  const summary = {
    events: 250, truncated: false, served: 2, served_labeled: 1,
    label_missing: 1, last_terminal: { kind: 'quota', ts: 1700000009 },
  };
  const lines = [];
  for (let i = 0; i < 250; i++) lines.push(JSON.stringify(served(`e${i}`, i)));
  lines.push('{"ev":"served","label":"garbage line'); // torn mid-file write: unparsed
  const dir = writeRun(app, { lines, statusRouting: summary });
  fs.appendFileSync(path.join(dir, 'routing.jsonl'), '{"ev":"served","label":"torn-tail'); // no newline

  // Tier R: a read-only console account may fetch it; the route is no-store.
  const auth = await app.login(app.accounts.viewer);
  const res = await app.request(`/api/runs/${RID}/routing`, { headers: auth.headers });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  const body = await res.json();
  assert.deepEqual(Object.keys(body).sort(), ['events', 'summary', 'truncated', 'unparsed_lines']);
  assert.deepEqual(body.summary, summary, 'the exact summary rides along');
  assert.equal(body.truncated, false);
  assert.equal(body.events.length, 200, 'the tail is bounded at the last 200 parsed events');
  assert.equal(body.events[0].label, 'e50', 'oldest surviving is the 51st append');
  assert.equal(body.events[199].label, 'e249', 'the newest is never dropped');
  assert.equal(body.unparsed_lines, 1, 'the garbage line counts; the torn tail is expected and not counted');

  const text = JSON.stringify(body);
  assert.ok(text.includes('"preview":"1111"'), 'the mask ships: {text}');
  assert.ok(!text.includes(CANARY_KEY), 'no raw key on any surface');
  for (const ev of body.events) {
    assert.deepEqual(Object.keys(ev.entry).sort(), ['env', 'id', 'preview'], 'entry carries the mask only');
  }
});

test('routing api drops unknown fields including a planted key', async (t) => {
  const app = fixture(t);
  await app.start();
  const planted = {
    ...served('alpha', 0),
    key: CANARY_KEY, // planted at the event level
    future_field: 'CANARY-PLANTED-KEY-9876543210',
    entry: { id: 'k1', preview: '1111', env: false, key: CANARY_KEY, bogus: 1 },
  };
  writeRun(app, {
    lines: [
      JSON.stringify(planted),
      JSON.stringify({ ev: 'banana', key: CANARY_KEY }), // unknown ev: unparsed
      `not json ${CANARY_KEY}`, // unparsed
    ],
    statusRouting: { events: 1, truncated: false, served: 1, served_labeled: 1, label_missing: 0, last_terminal: null },
  });
  const auth = await app.login(app.accounts.admin);
  const body = await (await app.request(`/api/runs/${RID}/routing`, { headers: auth.headers })).json();
  assert.equal(body.events.length, 1);
  assert.equal(body.unparsed_lines, 2);
  const ev = body.events[0];
  assert.equal(ev.ev, 'served', 'the event itself survives');
  assert.ok(!('key' in ev), 'the planted key field is dropped, not masked');
  assert.ok(!('future_field' in ev), 'unknown fields are dropped');
  assert.ok(!('key' in ev.entry) && !('bogus' in ev.entry), 'the entry allowlist drops them too');
  assert.deepEqual(Object.keys(ev.entry).sort(), ['env', 'id', 'preview']);
  assert.ok(!JSON.stringify(body).includes(CANARY_KEY), 'the canary never reaches the response');
});

test('routing_json markers become routing feed events', async (t) => {
  const { child, nextEvent } = await launchedJob(t);
  const classified = {
    ...served('alpha', 0), ev: 'classified', kind: 'auth', code: 'auth_failed', reason: 'rotated',
  };
  child.stdout.write(`  · routing_json: ${JSON.stringify(classified)}\n`);
  child.stdout.write('  · routing_json: {torn marker\n'); // malformed: ignored, never fatal
  child.stdout.write(`  · routing_json: ${JSON.stringify(terminal('quota', 'wait'))}\n`);
  child.stdout.write('  · sentinel line after the markers\n');

  const seen = [];
  for (let i = 0; i < 30; i++) {
    const evt = await nextEvent();
    seen.push(evt);
    if (evt.type === 'log' && evt.data.line.includes('sentinel line')) break;
  }
  const routed = seen.filter((e) => e.type === 'routing');
  assert.equal(routed.length, 2, 'two markers -> two feed events; the torn marker is ignored');
  assert.equal(routed[0].data.data.ev, 'classified');
  assert.equal(routed[0].data.data.label, 'alpha', 'the parsed event reaches the feed');
  assert.equal(routed[1].data.data.ev, 'terminal');
  assert.ok(seen.some((e) => e.type === 'log' && e.data.line.includes('sentinel line')), 'ingest survives a malformed marker');
});

test('typed park markers set the quota and auth phases', async (t) => {
  const { app, auth, id, child, nextEvent } = await launchedJob(t);
  const phaseAfter = async (line) => {
    child.stdout.write(line);
    await nextRouting(nextEvent); // ingest ran to completion — no polling race
    const snap = await (await app.request(`/api/exploit/${id}`, { headers: auth.headers })).json();
    return snap.phase;
  };
  assert.equal(
    await phaseAfter(`  · routing_json: ${JSON.stringify(terminal('quota', 'wait'))}\n`),
    'paused (quota)', 'a quota-classified terminal parks the run on quota');
  assert.equal(
    await phaseAfter(`  · routing_json: ${JSON.stringify(terminal('auth', 'park'))}\n`),
    'paused (auth)', 'an auth-classified terminal parks the run on auth');
  assert.equal(
    await phaseAfter(`  · routing_json: ${JSON.stringify(terminal(null, 'giveup'))}\n`),
    'paused (auth)', 'kind:null is not park evidence — the phase stays where it was');
});

test('routing summary flows into the run detail payload', async (t) => {
  const app = fixture(t);
  await app.start();
  const summary = {
    events: 7, truncated: true, served: 2, served_labeled: 1, label_missing: 1,
    last_terminal: { kind: 'quota', ts: 1700000009 },
  };
  writeRun(app, { lines: [JSON.stringify(served('alpha', 0))], statusRouting: summary });
  const auth = await app.login(app.accounts.admin);
  const detail = await (await app.request(`/api/runs/${RID}`, { headers: auth.headers })).json();
  assert.deepEqual(detail.status.routing, summary, 'run detail carries the exact routing summary');
  assert.equal(detail.status.key_rotations, 3, 'alongside the authoritative rotation counter');
});
