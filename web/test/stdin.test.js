'use strict';

// SEC-003 acceptance — interactive REPL stdin allowlist: A-STDIN-1..10 over the
// exported gateStdin/classifyStdinLine seam and both live input routes
// (POST /api/exploit/:id/input, POST /api/repl/:id/input). Both TN directions
// are literal loops: the refusal matrix (gate must refuse everything the child
// could act on) and the golden set (gate must pass everything the dock sends),
// each row asserting the recording fixture child's stdin stayed untouched.

const assert = require('node:assert/strict');
const { randomBytes, randomUUID, scryptSync } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const web = path.resolve(__dirname, '..');
const randomValue = () => randomBytes(32).toString('base64url');

function storedUser(username, role, password) {
  const salt = randomBytes(16);
  return {
    username, role, sessionVersion: randomUUID(),
    password: `${salt.toString('hex')}:${scryptSync(password, salt, 64).toString('hex')}`,
  };
}

// The fixture BIN records its stdin verbatim into a per-job record file and
// lingers on the open pipe (cat blocks until EOF — the job stays alive across
// the assertions). `exec` makes the spawned PID the recorder itself, so SIGINT
// kills it deterministically (A-STDIN-8). The --version probe fast-paths so
// module load stays instant and writes no record.
const BIN_SCRIPT = `#!/bin/sh
PATH=/usr/bin:/bin
export PATH
if [ "$1" = '--version' ]; then echo 'neurosploit 4.6.0'; exit 0; fi
exec cat > "$NS_FIXTURE_RECORD_DIR/rec.$$.stdin"
`;

function fixture(t, overrides = {}) {
  const root = fs.mkdtempSync(path.join(__dirname, '.stdin-'));
  const serverFile = path.join(root, 'web', 'server.js');
  const configDir = path.join(root, '.neurosploit');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of ['server.js', 'keypool.js', 'keypool-schema.js', 'keypool-store.js', 'keypool-health.js', 'public/index.html', 'public/login.html']) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }
  const accounts = {
    admin: { username: randomUUID(), password: randomValue(), role: 'admin' },
    ops: { username: randomUUID(), password: randomValue(), role: 'operator' },
    viewer: { username: randomUUID(), password: randomValue(), role: 'viewer' },
  };
  const users = Object.values(accounts).map((a) => storedUser(a.username, a.role, a.password));
  fs.mkdirSync(configDir, { mode: 0o700 });
  fs.writeFileSync(path.join(configDir, 'auth-users.json'), JSON.stringify(users), { mode: 0o600 });

  const recordDir = path.join(root, 'records');
  fs.mkdirSync(recordDir);
  const fakeBin = path.join(root, 'fixture-bin');
  fs.writeFileSync(fakeBin, BIN_SCRIPT, { mode: 0o755 });
  const env = {
    NS_JWT_SECRET: randomValue(), NS_DEFAULT_PASSWORD: undefined,
    NEUROSPLOIT_WEB_HOST: undefined, NEUROSPLOIT_WEB_AUTH: undefined,
    NEUROSPLOIT_WEB_TRUSTED_HOSTS: undefined, NEUROSPLOIT_WEB_TRUST_LOOPBACK_PROXY: undefined,
    NEUROSPLOIT_WEB_JOB_TTL_MIN: undefined, NEUROSPLOIT_WEB_REPL_IDLE_MIN: undefined,
    NEUROSPLOIT_WEB_PATH_ROOT: undefined,
    NS_PG_USER: undefined, POSTGRES_USER: undefined, DATABASE_URL: undefined,
    NEUROSPLOIT_BIN: fakeBin, NS_FIXTURE_RECORD_DIR: recordDir, PATH: '',
    ...overrides,
  };
  const previous = Object.fromEntries(Object.keys(env).map((key) => [key, process.env[key]]));
  function setEnv(values) {
    for (const [key, value] of Object.entries(values)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
  setEnv(env);
  const output = [];
  t.mock.method(console, 'log', (...args) => output.push(args.join(' ')));
  t.mock.method(console, 'error', (...args) => output.push(args.join(' ')));
  t.mock.method(console, 'warn', (...args) => output.push(args.join(' ')));

  let server;
  async function stop() {
    if (!server?.listening) return;
    const closed = once(server, 'close');
    server.close();
    server.closeAllConnections();
    await closed;
  }
  t.after(async () => {
    try {
      // The recorder BIN lingers on its stdin pipe by design — kill every
      // fixture child (its PID is the record-file name) or the test process's
      // event loop never drains. Job 'close' handlers are best-effort.
      for (const f of fs.existsSync(recordDir) ? fs.readdirSync(recordDir) : []) {
        const m = /^rec\.(\d+)\.stdin$/.exec(f);
        if (m) { try { process.kill(Number(m[1]), 'SIGKILL'); } catch { /* gone */ } }
      }
      await stop();
    } finally {
      delete require.cache[serverFile];
      fs.rmSync(root, { recursive: true, force: true });
      setEnv(previous);
    }
  });
  async function start(options = {}) {
    await stop();
    delete require.cache[serverFile];
    server = require(serverFile).startServer({ port: 0, ...options });
    await once(server, 'listening');
    await (await request('/api/auth/status')).text(); // let account bootstrap settle
    return server;
  }
  function request(route, { method = 'GET', body, headers = {} } = {}) {
    const { port } = server.address();
    return fetch(`http://127.0.0.1:${port}${route}`, {
      method, headers: { ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(5000),
    });
  }
  return { root, configDir, serverFile, accounts, recordDir, output, setEnv, start, request };
}

async function login(app, account) {
  const response = await app.request('/api/auth/login', { method: 'POST', body: account });
  assert.equal(response.status, 200);
  const { token, role } = await response.json();
  return { role, headers: { Authorization: `Bearer ${token}` } };
}

function unitMod(t, overrides = {}) {
  const app = fixture(t, overrides);
  delete require.cache[app.serverFile];
  return { app, mod: require(app.serverFile) };
}

async function waitFor(fn, ms = 5000) {
  const deadline = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > deadline) throw new Error('timed out waiting for fixture output');
    await new Promise((r) => setTimeout(r, 25));
  }
}

function stdinFiles(recordDir) {
  return fs.readdirSync(recordDir).filter((f) => f.endsWith('.stdin')).sort()
    .map((f) => path.join(recordDir, f));
}
function readAll(recordDir) {
  return stdinFiles(recordDir).map((f) => fs.readFileSync(f, 'utf8')).join('');
}

// Launch a minimal REPL-backed job and return its stdin transcript seam: the
// record file plus the scripted launch prefix (the C5 golden for a bare run
// body) captured as the baseline — everything after it is input-route output.
async function jobTranscript(app, auth, target) {
  const res = await app.request('/api/exploit', { method: 'POST', headers: auth.headers, body: { mode: 'run', target } });
  const out = await res.json();
  assert.equal(res.status, 200, JSON.stringify(out));
  const { id } = out;
  const base = `/target ${target}\n/sub off\n/mcp off\n/only clear\n/run\n`;
  const file = await waitFor(() => stdinFiles(app.recordDir)[0]);
  await waitFor(() => fs.readFileSync(file, 'utf8') === base);
  return { id, file, base };
}

async function sendJob(app, auth, id, body) {
  return app.request(`/api/exploit/${id}/input`, { method: 'POST', headers: auth.headers, body });
}
async function sendSession(app, auth, id, body) {
  return app.request(`/api/repl/${id}/input`, { method: 'POST', headers: auth.headers, body });
}

// ---------------------------------------------------------------------------
// Pinned matrices. SAFE/DANGEROUS are the spec's C2 tables (DANGEROUS is the
// alias-complete 27-token set incl. /onboard — implementation PIN 2); UNLISTED
// is the spec's "dispatch-accepted but unlisted → plain 400" row.
// ---------------------------------------------------------------------------
const SAFE = ['/pause', '/continue', '/resume', '/stop', '/status', '/agents', '/help'];
const DANGEROUS = [
  '/quit', '/q', '/exit',
  '/target', '/url',
  '/proxy', '/burp',
  '/key',
  '/creds',
  '/scope', '/onboard',
  '/scope-file', '/scopefile', '/import-scope',
  '/authorize', '/inscope-set', '/grant',
  '/authorization', '/authz', '/program',
  '/scope-out', '/outofscope', '/oos', '/exclude',
  '/inscope', '/policy',
  '/sandbox',
];
const UNLISTED = ['/run', '/recon', '/votes', '/only', '/hold', '/sub', '/model', '/auth', '/qit'];

// F-1 smuggling shapes: the wire carries at most one trailing newline, so any
// CR/LF still present after stripping it is a second command (PIN 1 rows).
const SMUGGLING = ['/status\n/proxy http://evil', '/status\r/proxy http://evil'];
const CONTROL_ROWS = ['x\0y', 'x\x03y', '\u{0085}/quit'];

// ---------------------------------------------------------------------------
// A-STDIN-1 — shape matrix over both live routes: embedded CR/LF smuggling and
// control bytes are refused, and the refused bytes never reach the child.
// ---------------------------------------------------------------------------

test('A-STDIN-1 shape matrix: smuggling/control rows 400 on both routes, child stdin untouched', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);

  // job route — `line` form (plus the F-4 row: exact ^C on the job route).
  const { id } = await jobTranscript(app, auth, 'https://a1.example');
  for (const payload of [...SMUGGLING, ...CONTROL_ROWS, '\x03']) {
    const res = await sendJob(app, auth, id, { line: payload });
    assert.equal(res.status, 400, `job route must refuse ${JSON.stringify(payload)}`);
    assert.equal((await res.json()).error, 'invalid input line');
  }

  // session route — `data` form (exact ^C there is the SIGINT carve-out, A-STDIN-8).
  const session = await (await app.request('/api/repl', { method: 'POST', headers: auth.headers })).json();
  for (const payload of [...SMUGGLING, ...CONTROL_ROWS]) {
    const res = await sendSession(app, auth, session.id, { data: payload });
    assert.equal(res.status, 400, `session route must refuse ${JSON.stringify(payload)}`);
    assert.equal((await res.json()).error, 'invalid input line');
  }

  // Child-untouched proof: a forwarded sentinel per route, then the complete
  // recording transcripts carry no refused payload (never a partial line).
  assert.equal((await sendJob(app, auth, id, { line: 'a1-job-sentinel' })).status, 200);
  assert.equal((await sendSession(app, auth, session.id, { data: 'a1-session-sentinel\n' })).status, 200);
  await waitFor(() => readAll(app.recordDir).includes('a1-job-sentinel\n') && readAll(app.recordDir).includes('a1-session-sentinel\n'));
  const records = readAll(app.recordDir);
  for (const payload of [...SMUGGLING, ...CONTROL_ROWS, '\x03']) {
    assert.ok(!records.includes(payload), `refused ${JSON.stringify(payload)} must never reach any child record`);
  }
});

// ---------------------------------------------------------------------------
// A-STDIN-2 — job-route allowlist matrix (default-deny): SAFE forwards
// verbatim, DANGEROUS refuses without confirm, unlisted tokens refuse.
// ---------------------------------------------------------------------------

test('A-STDIN-2 allowlist matrix: SAFE verbatim, DANGEROUS needs confirm, unlisted refused', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const { id, file, base } = await jobTranscript(app, auth, 'https://a2.example');

  for (const tok of SAFE) {
    const res = await sendJob(app, auth, id, { line: tok });
    assert.equal(res.status, 200, `SAFE ${tok} must forward`);
  }
  const refused = [];
  for (const tok of [...DANGEROUS, ...UNLISTED]) {
    const res = await sendJob(app, auth, id, { line: tok });
    assert.equal(res.status, 400, `${tok} must be refused`);
    assert.equal((await res.json()).error, DANGEROUS.includes(tok) ? 'command requires confirmation' : 'command not allowed');
    refused.push(tok);
  }
  assert.equal((await sendJob(app, auth, id, { line: 'a2-sentinel' })).status, 200);

  const expected = SAFE.map((tok) => tok + '\n').join('') + 'a2-sentinel\n';
  await waitFor(() => fs.readFileSync(file, 'utf8').length >= base.length + expected.length);
  const delta = fs.readFileSync(file, 'utf8').slice(base.length);
  assert.equal(delta, expected, 'child stdin must carry exactly the SAFE lines + sentinel');
  for (const tok of refused) assert.ok(!delta.includes(tok), `refused ${tok} must never reach the child`);
});

// ---------------------------------------------------------------------------
// A-STDIN-3 — tier/confirm matrix: viewer 403 (shipped W gate), operator has
// no tier D, admin + confirm:true forwards and is feed-logged with peer.
// ---------------------------------------------------------------------------

test('A-STDIN-3 tier/confirm matrix: viewer 403, operator refused, admin+confirm forwards and logs', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const ops = await login(app, app.accounts.ops);
  const viewer = await login(app, app.accounts.viewer);
  const { id, file, base } = await jobTranscript(app, auth, 'https://a3.example');

  // Shipped W-gate regression: a viewer never reaches the route body.
  const v = await sendJob(app, viewer, id, { line: '/status' });
  assert.equal(v.status, 403);
  assert.equal((await v.json()).error, 'this console account is read-only');

  // No tier D: confirm:true changes nothing (every DANGEROUS token).
  for (const tok of DANGEROUS) {
    const res = await sendJob(app, ops, id, { line: tok, confirm: true });
    assert.equal(res.status, 400, `operator must not run ${tok}`);
    assert.equal((await res.json()).error, 'command requires confirmation');
  }
  // Admin without confirm → 400 (representative; the ×27 row is A-STDIN-2).
  const nc = await sendJob(app, auth, id, { line: '/quit' });
  assert.equal(nc.status, 400);
  assert.equal((await nc.json()).error, 'command requires confirmation');

  // Admin + strict confirm:true → forwarded verbatim and feed-logged (C5).
  for (const tok of DANGEROUS) {
    const res = await sendJob(app, auth, id, { line: tok, confirm: true });
    assert.equal(res.status, 200, `admin+confirm must run ${tok}`);
  }
  assert.equal((await sendJob(app, auth, id, { line: 'a3-sentinel' })).status, 200);
  const expected = DANGEROUS.map((tok) => tok + '\n').join('') + 'a3-sentinel\n';
  await waitFor(() => fs.readFileSync(file, 'utf8').length >= base.length + expected.length);
  assert.equal(fs.readFileSync(file, 'utf8').slice(base.length), expected);

  const log = await (await app.request(`/api/exploit/${id}/log`, { headers: auth.headers })).text();
  for (const tok of DANGEROUS) {
    assert.ok(log.includes(`stdin dangerous ${tok} (confirm:true) peer=`), `feed must log ${tok} with peer + confirm`);
  }
});

// ---------------------------------------------------------------------------
// A-STDIN-4 — normalization (WI-01): the gate classifies the trimStart'd first
// token, so whitespace/NBSP/LS/BOM-prefixed commands are commands, not text,
// and NEL (the rust-trim/JS-trimStart difference) is refused outright.
// ---------------------------------------------------------------------------

test('A-STDIN-4 normalization: prefixed commands classified as commands, NEL refused char class', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const { id, file, base } = await jobTranscript(app, auth, 'https://a4.example');

  const rows = [
    [' /quit', 'command requires confirmation'],
    ['\t/target http://evil', 'command requires confirmation'],
    ['\u{00A0}/sandbox', 'command requires confirmation'],
    ['\u{2028}/quit', 'command requires confirmation'],
    ['\u{FEFF}/quit', 'command requires confirmation'],
    ['\u{0085}/quit', 'invalid input line'],
  ];
  for (const [payload, reason] of rows) {
    const res = await sendJob(app, auth, id, { line: payload });
    assert.equal(res.status, 400, `${JSON.stringify(payload)} must be refused`);
    assert.equal((await res.json()).error, reason, `${JSON.stringify(payload)} classified wrong`);
  }

  // Golden: " /pause" forwards AS A COMMAND — command rows are not feed-logged,
  // free text is, so the feed discriminates the classification (WI-01 TN).
  assert.equal((await sendJob(app, auth, id, { line: ' /pause' })).status, 200);
  assert.equal((await sendJob(app, auth, id, { line: 'a4-sentinel' })).status, 200);
  const expected = ' /pause\na4-sentinel\n';
  await waitFor(() => fs.readFileSync(file, 'utf8').length >= base.length + expected.length);
  const delta = fs.readFileSync(file, 'utf8').slice(base.length);
  assert.equal(delta, expected);
  for (const [payload] of rows) assert.ok(!delta.includes(payload), `${JSON.stringify(payload)} must never reach the child`);
  const log = await (await app.request(`/api/exploit/${id}/log`, { headers: auth.headers })).text();
  assert.ok(!log.includes('/pause'), '" /pause" must be logged-free as a command, not as free text');
  assert.ok(log.includes('a4-sentinel'), 'the free-text sentinel must be feed-logged');
});

// ---------------------------------------------------------------------------
// A-STDIN-5 — free text (C3): steering lines forward verbatim and are
// feed-logged with peer + preview (the audited residual).
// ---------------------------------------------------------------------------

test('A-STDIN-5 free text: steering lines (incl. non-ASCII) forward verbatim and log with peer', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const { id, file, base } = await jobTranscript(app, auth, 'https://a5.example');

  const lines = ['keep going', 'élève příliš žluťoučký — sigue con la fase dos'];
  for (const line of lines) {
    const res = await sendJob(app, auth, id, { line });
    assert.equal(res.status, 200, `free text must forward: ${line}`);
  }
  const expected = lines.map((l) => l + '\n').join('');
  await waitFor(() => fs.readFileSync(file, 'utf8').length >= base.length + expected.length);
  assert.equal(fs.readFileSync(file, 'utf8').slice(base.length), expected, 'free text must forward verbatim');

  const log = await (await app.request(`/api/exploit/${id}/log`, { headers: auth.headers })).text();
  for (const line of lines) {
    const entry = log.split('\n').find((l) => l.includes(`stdin text peer=`) && l.includes(line));
    assert.ok(entry, `feed must log free text with peer: ${line}`);
    assert.ok(/peer=\S+/.test(entry));
  }
});

// ---------------------------------------------------------------------------
// A-STDIN-6 — refusal audit: entries carry the peer address and a ≤200-char
// control-char-free preview; accepted DANGEROUS entries carry peer + confirm;
// session refusals console.warn with peer (C5).
// ---------------------------------------------------------------------------

test('A-STDIN-6 refusal audit: peer + sanitized ≤200-char preview, confirm on DANGEROUS, console.warn on session', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const { id, file, base } = await jobTranscript(app, auth, 'https://a6.example');

  // A refused 300-char payload with embedded control bytes.
  const long = '/x\n' + 'A'.repeat(300);
  assert.equal((await sendJob(app, auth, id, { line: long })).status, 400);
  // Accepted DANGEROUS (admin + confirm) and free text for the positive rows.
  assert.equal((await sendJob(app, auth, id, { line: '/quit', confirm: true })).status, 200);
  assert.equal((await sendJob(app, auth, id, { line: 'a6-free-text' })).status, 200);
  await waitFor(() => fs.readFileSync(file, 'utf8').length > base.length);

  const entries = (await (await app.request(`/api/exploit/${id}/log`, { headers: auth.headers })).text()).split('\n');
  const refusal = entries.find((l) => l.includes('stdin refused (invalid input line)'));
  assert.ok(refusal, 'the refusal must be feed-logged');
  const preview = refusal.slice(refusal.indexOf('line=') + 'line='.length);
  assert.equal(preview.length, 200, 'preview must be clipped to 200 chars');
  assert.ok(!/[\x00-\x1F\x7F\u0085]/.test(refusal), 'feed entries must be control-char-free');
  assert.ok(/peer=\S+/.test(refusal), 'feed entries must carry the peer');
  const dangerous = entries.find((l) => l.includes('stdin dangerous /quit'));
  assert.ok(dangerous && dangerous.includes('confirm:true') && /peer=\S+/.test(dangerous));
  const text = entries.find((l) => l.includes('stdin text') && l.includes('a6-free-text'));
  assert.ok(text && /peer=\S+/.test(text));
  for (const entry of entries.filter((l) => l.startsWith('[web] stdin'))) {
    assert.ok(!/[\x00-\x1F\x7F\u0085]/.test(entry), `entry must be control-char-free: ${JSON.stringify(entry)}`);
  }

  // Session route refusals: console.warn carries the peer (C5).
  const session = await (await app.request('/api/repl', { method: 'POST', headers: auth.headers })).json();
  assert.equal((await sendSession(app, auth, session.id, { data: 'a\x03b\n' })).status, 400);
  assert.ok(app.output.some((l) => l.includes('stdin refused') && /peer=\S+/.test(l)), 'session refusal must console.warn with peer');
});

// ---------------------------------------------------------------------------
// A-STDIN-7 — 64 KB body cap → 413 on both routes (shipped readBody regression).
// ---------------------------------------------------------------------------

test('A-STDIN-7 64 KB cap: oversized bodies 413 on both routes', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const { id } = await jobTranscript(app, auth, 'https://a7.example');
  const big = 'x'.repeat(70_000);

  const job = await sendJob(app, auth, id, { line: big });
  assert.equal(job.status, 413);
  assert.equal((await job.json()).error, 'request body too large');
  const session = await (await app.request('/api/repl', { method: 'POST', headers: auth.headers })).json();
  const ses = await sendSession(app, auth, session.id, { data: big });
  assert.equal(ses.status, 413);
  assert.equal((await ses.json()).error, 'request body too large');
});

// ---------------------------------------------------------------------------
// A-STDIN-8 — session route: the full command surface forwards (no allowlist
// there by decision), exact ^C is SIGINT (child really signalled), embedded ^C
// in text is refused.
// ---------------------------------------------------------------------------

test('A-STDIN-8 session route: commands forward, exact ^C signals the child, embedded ^C refused', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const session = await (await app.request('/api/repl', { method: 'POST', headers: auth.headers })).json();
  const file = await waitFor(() => stdinFiles(app.recordDir)[0]);

  for (const line of ['/config', '/model', '/run', '/only clear']) {
    assert.equal((await sendSession(app, auth, session.id, { data: line + '\n' })).status, 200);
  }
  assert.equal((await sendSession(app, auth, session.id, { line: '/help' })).status, 200); // legacy form
  const emb = await sendSession(app, auth, session.id, { data: 'st\x03op\n' });
  assert.equal(emb.status, 400);
  assert.equal((await emb.json()).error, 'invalid input line');

  const expected = '/config\n/model\n/run\n/only clear\n/help\n';
  await waitFor(() => fs.readFileSync(file, 'utf8').length >= expected.length);
  assert.equal(fs.readFileSync(file, 'utf8'), expected, 'session stdin must carry exactly the forwarded commands');
  assert.ok(!fs.readFileSync(file, 'utf8').includes('\x03'), 'embedded ^C must never reach the child');

  // Exact ^C → SIGINT (live behavior kept; exact match replaces includes()).
  const res = await sendSession(app, auth, session.id, { data: '\x03' });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true, signalled: 'SIGINT' });
  // The child really died: its stdin stops accepting (409 'session has ended').
  await waitFor(async () => (await sendSession(app, auth, session.id, { data: 'ping' })).status === 409);
});

// ---------------------------------------------------------------------------
// A-STDIN-9 — export unit matrix: gateStdin/classifyStdinLine reproduce the
// A-STDIN-1/2/4 matrices at unit level (plus count pins and edge shapes).
// ---------------------------------------------------------------------------

test('A-STDIN-9 export unit matrix: seam reproduces the shape/allowlist/normalization matrices', (t) => {
  const { mod } = unitMod(t);
  assert.equal(typeof mod.gateStdin, 'function');
  assert.equal(typeof mod.classifyStdinLine, 'function');

  // PIN 2 count pins: 7 SAFE, 27 DANGEROUS incl. /onboard.
  assert.equal(SAFE.length, 7);
  assert.equal(DANGEROUS.length, 27);
  assert.ok(DANGEROUS.includes('/onboard'));

  // A-STDIN-1 matrices at unit level (both modes).
  for (const payload of [...SMUGGLING, ...CONTROL_ROWS]) {
    for (const mode of ['job', 'session']) {
      const v = mod.gateStdin(payload, { mode });
      assert.equal(v.refuse, true, `${mode} must refuse ${JSON.stringify(payload)}`);
      assert.equal(v.status, 400);
      assert.equal(v.reason, 'invalid input line');
    }
  }
  // F-4 asymmetry: exact ^C is SIGINT on the session route only.
  assert.deepEqual(mod.gateStdin('\x03', { mode: 'session' }), { ok: true, signal: 'SIGINT' });
  const jobInt = mod.gateStdin('\x03', { mode: 'job' });
  assert.equal(jobInt.refuse, true);
  assert.equal(jobInt.reason, 'invalid input line');

  // A-STDIN-2 matrices at unit level (job mode).
  for (const tok of SAFE) {
    const v = mod.gateStdin(tok, { mode: 'job' });
    assert.equal(v.ok, true, `SAFE ${tok}`);
    assert.equal(v.kind, 'command');
    assert.equal(v.token, tok);
    assert.equal(v.line, tok, 'SAFE tokens forward verbatim');
  }
  for (const tok of DANGEROUS) {
    for (const opts of [{}, { tierD: true }, { confirm: true }, { tierD: true, confirm: 'true' }]) {
      const v = mod.gateStdin(tok, { mode: 'job', ...opts });
      assert.equal(v.refuse, true, `${tok} must refuse without strict tierD+confirm (${JSON.stringify(opts)})`);
      assert.equal(v.reason, 'command requires confirmation');
    }
    const ok = mod.gateStdin(tok, { mode: 'job', tierD: true, confirm: true });
    assert.equal(ok.ok, true, `${tok} must forward on tierD + confirm:true`);
    assert.equal(ok.kind, 'dangerous');
    assert.equal(ok.token, tok);
  }
  for (const tok of UNLISTED) {
    const v = mod.gateStdin(tok, { mode: 'job', tierD: true, confirm: true });
    assert.equal(v.refuse, true, `unlisted ${tok} is default-deny even for admin+confirm`);
    assert.equal(v.reason, 'command not allowed');
  }

  // A-STDIN-4 matrices at unit level (WI-01 pins).
  for (const [payload, reason] of [
    [' /quit', 'command requires confirmation'],
    ['\t/target http://evil', 'command requires confirmation'],
    ['\u{00A0}/sandbox', 'command requires confirmation'],
    ['\u{2028}/quit', 'command requires confirmation'],
    ['\u{FEFF}/quit', 'command requires confirmation'],
    ['\u{0085}/quit', 'invalid input line'],
  ]) {
    const v = mod.gateStdin(payload, { mode: 'job' });
    assert.equal(v.refuse, true, `${JSON.stringify(payload)} must refuse`);
    assert.equal(v.reason, reason);
  }
  const normalized = mod.classifyStdinLine(' /quit');
  assert.equal(normalized.kind, 'command', 'leading whitespace must classify as command, not text');
  assert.equal(normalized.token, '/quit');
  const pause = mod.gateStdin(' /pause', { mode: 'job' });
  assert.equal(pause.ok, true);
  assert.equal(pause.token, '/pause');

  // Wire-shape edges: one trailing newline is the wire, a second is smuggling.
  assert.equal(mod.gateStdin('/status\n', { mode: 'job' }).ok, true);
  assert.equal(mod.gateStdin('/status\n\n', { mode: 'job' }).refuse, true);
  assert.equal(mod.gateStdin('/status\r\n', { mode: 'job' }).ok, true);
  assert.equal(mod.gateStdin('/status\r\n\r\n', { mode: 'job' }).refuse, true);
  // Empty remainder → no-op, nothing written.
  for (const raw of ['', '\n', '\r\n', '   ']) assert.deepEqual(mod.gateStdin(raw, { mode: 'job' }), { ok: true, noop: true });
  // Free text and the session route's unfiltered command surface.
  assert.equal(mod.gateStdin('keep going', { mode: 'job' }).kind, 'text');
  assert.equal(mod.gateStdin('/config', { mode: 'session' }).ok, true);
  assert.equal(mod.gateStdin('/qit', { mode: 'session' }).ok, true, 'no allowlist on the session route by decision');
});
