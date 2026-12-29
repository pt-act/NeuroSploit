'use strict';

// SEC-016 v2.0.0 — P0 acceptance harness (artifact C1). One gate over the
// production surfaces and the shipped owner suites: A1..A12 row probes (12),
// the FN mutation matrix (12), the FP direction folded into the rows (11
// in-gate; A9-allow cited to web/test/integrations.test.js because the gate may
// not fetch external hosts), and the GC-1..GC-4 gate-integrity controls (4) —
// 28 mechanical verifiers. Loud skips follow R1..R4. Human mirror:
// neurosploit-rs/crates/harness/acceptance.md.
//
// TN-1/GC-4 (audited structurally): every web probe reaches the production
// surface — the bound fixture server's HTTP surface or the exported seams
// (gateStdin, atomicWriteSync, readJson, validateLaunch, validateIntegration,
// isAllowedIntegrationUrl, integrationUrlAllowed) — never a guard
// re-implemented in this file. Mutations apply to mkdtemp fixture copies only;
// tracked files are never written.

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const { randomBytes, randomUUID, scryptSync } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { Readable } = require('node:stream');
const { after, test } = require('node:test');

const web = path.resolve(__dirname, '..');
const repoRoot = path.resolve(web, '..');
const rustSrc = path.join(repoRoot, 'neurosploit-rs', 'crates', 'harness', 'src');
const liveTreeServer = path.join(web, 'server.js');
const fixtureRoots = new Set();
const reportPrefix = 'P0_ACCEPTANCE_REPORT ';

const ROWS = [
  { key: 'c1',  id: 'A1',  finding: 'C1',  owner: 'SEC-001',  name: 'console bind is loopback' },
  { key: 'c2',  id: 'A2',  finding: 'C2',  owner: 'SEC-002',  name: 'cross-site writes refused' },
  { key: 'c3',  id: 'A3',  finding: 'C3',  owner: 'SEC-007b', name: 'stored secrets masked at read' },
  { key: 'h1',  id: 'A4',  finding: 'H1',  owner: 'SEC-006',  name: 'run assets are neutral downloads' },
  { key: 'h2',  id: 'A5',  finding: 'H2',  owner: 'SEC-006',  name: 'config ids are server-authoritative' },
  { key: 'h3',  id: 'A6',  finding: 'H3',  owner: 'SEC-002',  name: 'CRLF refused in launch parameters' },
  { key: 'h4',  id: 'A7',  finding: 'H4',  owner: 'SEC-002',  name: 'mode/positional/path validated' },
  { key: 'h5',  id: 'A8',  finding: 'H5',  owner: 'SEC-003',  name: 'stdin allowlist on both input routes' },
  { key: 'h6',  id: 'A9',  finding: 'H6',  owner: 'SEC-013a', name: 'integration URLs allowlisted (state-dependent)' },
  { key: 'h8',  id: 'A10', finding: 'H8',  owner: 'SEC-004',  name: 'no shell in recon spawns' },
  { key: 'h13', id: 'A11', finding: 'H13', owner: 'SEC-014',  name: 'atomic state writes' },
  { key: 'h14', id: 'A12', finding: 'H14', owner: 'SEC-004',  name: 'run cancel kills children' },
];
const REPORT_KEYS = ROWS.map((row) => row.key);

// ---- fixture (assets.test.js pattern + stdin.test.js recorder BIN) -----------

const COPY_FILES = ['server.js', 'keypool.js', 'keypool-schema.js', 'keypool-store.js', 'keypool-health.js',
  'public/index.html', 'public/login.html', 'public/app.js'];

const BIN_SCRIPT = `#!/bin/sh
PATH=/usr/bin:/bin
export PATH
if [ "$1" = '--version' ]; then echo 'neurosploit 4.6.0'; exit 0; fi
exec cat > "$NS_FIXTURE_RECORD_DIR/rec.$$.stdin"
`;

function storedUser(username, role, password) {
  const salt = randomBytes(16);
  return {
    username, role, sessionVersion: randomUUID(),
    password: `${salt.toString('hex')}:${scryptSync(password, salt, 64).toString('hex')}`,
  };
}

function mutate(source, m, label) {
  assert.equal(source.split(m.marker).length - 1, 1, `${label}: CONTROL-grep must find exactly one occurrence of the mutation marker`);
  return source.replace(m.marker, m.replacement);
}

function fixture(t, { mutations = [] } = {}) {
  const root = fs.mkdtempSync(path.join(__dirname, '.accept-'));
  fixtureRoots.add(root);
  const serverFile = path.join(root, 'web', 'server.js');
  const configDir = path.join(root, '.neurosploit');
  const recordDir = path.join(root, 'records');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  fs.mkdirSync(configDir, { mode: 0o700 });
  fs.mkdirSync(recordDir);
  for (const file of COPY_FILES) fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  let source = fs.readFileSync(serverFile, 'utf8');
  for (const key of mutations) source = mutate(source, MUTATIONS[key], `FN-${key}`);
  fs.writeFileSync(serverFile, source);

  const accounts = {
    admin: { username: randomUUID(), password: randomValue() },
    ops: [1, 2, 3, 4].map(() => ({ username: randomUUID(), password: randomValue() })),
    operator: { username: randomUUID(), password: randomValue() },
  };
  fs.writeFileSync(path.join(configDir, 'auth-users.json'), JSON.stringify([
    storedUser(accounts.admin.username, 'admin', accounts.admin.password),
    ...accounts.ops.map((op) => storedUser(op.username, 'operator', op.password)),
    storedUser(accounts.operator.username, 'operator', accounts.operator.password),
  ]), { mode: 0o600 });

  const fakeBin = path.join(root, 'fixture-bin');
  fs.writeFileSync(fakeBin, BIN_SCRIPT, { mode: 0o755 });
  const env = {
    NS_JWT_SECRET: randomValue(), NS_DEFAULT_PASSWORD: undefined,
    NEUROSPLOIT_WEB_HOST: undefined, NEUROSPLOIT_WEB_AUTH: undefined,
    NEUROSPLOIT_WEB_TRUSTED_HOSTS: undefined, NEUROSPLOIT_WEB_TRUST_LOOPBACK_PROXY: undefined,
    NEUROSPLOIT_WEB_JOB_TTL_MIN: undefined, NEUROSPLOIT_WEB_REPL_IDLE_MIN: undefined,
    NEUROSPLOIT_WEB_PATH_ROOT: undefined, NEUROSPLOIT_INTEGRATION_HOSTS: undefined,
    NS_PG_USER: undefined, POSTGRES_USER: undefined, DATABASE_URL: undefined,
    NEUROSPLOIT_BIN: fakeBin, NS_FIXTURE_RECORD_DIR: recordDir, PATH: '',
  };
  const previous = Object.fromEntries(Object.keys(env).map((key) => [key, process.env[key]]));
  const setEnv = (values) => {
    for (const [key, value] of Object.entries(values)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  };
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
    try { await stop(); }
    finally {
      for (const f of fs.existsSync(recordDir) ? fs.readdirSync(recordDir) : []) {
        const m = f.match(/^rec\.(\d+)\.stdin$/);
        if (m) { try { process.kill(Number(m[1]), 'SIGKILL'); } catch { /* already gone */ } }
      }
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
    await (await request('/api/auth/status')).text();
    return server;
  }
  function request(route, { method = 'GET', body, headers = {} } = {}) {
    const { port } = server.address();
    return fetch(`http://127.0.0.1:${port}${route}`, {
      method, headers: { ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(15000),
    });
  }
  return { root, configDir, recordDir, serverFile, accounts, output, setEnv, start, request, get server() { return server; } };
}

const randomValue = () => randomBytes(32).toString('base64url');

async function login(app, account) {
  const response = await app.request('/api/auth/login', { method: 'POST', body: account });
  assert.equal(response.status, 200);
  const { token, role } = await response.json();
  return { role, headers: { Authorization: `Bearer ${token}` } };
}

// Round-robin over launch-capable identities (validate.test.js): the launch
// rate limit is 6/min per username and one probe run makes 9 launches.
function launcher(app) {
  const order = [app.accounts.admin, ...app.accounts.ops, app.accounts.operator];
  const tokens = new Map();
  let i = 0;
  return async (body) => {
    const account = order[i++ % order.length];
    if (!tokens.has(account)) tokens.set(account, await login(app, account));
    return app.request('/api/exploit', { method: 'POST', body, headers: tokens.get(account).headers });
  };
}

// hardening.test.js: fetch forbids forging Host/Origin, so cross-site probes
// drive the bound server's request handler directly.
async function inProcess(server, { route, method = 'GET', headers = {}, body, remoteAddress = '127.0.0.1' } = {}) {
  const result = { headers: {} };
  const req = Object.assign(Readable.from(body === undefined ? [] : [JSON.stringify(body)]), {
    method, url: route,
    headers: { ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers },
    socket: { remoteAddress },
  });
  await server.listeners('request')[0](req, {
    setHeader(name, value) { result.headers[String(name).toLowerCase()] = value; },
    writeHead(status, extra) {
      result.status = status;
      for (const [k, v] of Object.entries(extra || {})) result.headers[String(k).toLowerCase()] = v;
    },
    end(text) { result.body = text ? JSON.parse(text) : undefined; },
  });
  return result;
}

function countingFetch(reply) {
  const calls = [];
  const fetchFn = async (url, opts = {}) => {
    calls.push({ url, opts });
    return typeof reply === 'function' ? reply(url) : reply;
  };
  return { calls, fetchFn };
}

// Transport mock (integrations.test.js): node:http/node:https request counters
// plus a scripted dns.lookup. The fixture's own requests ride undici fetch and
// keep hitting the real server, so a counter hit can only come from the
// integration-validation fetch — hermeticity: zero hits means no fetch.
function mockTransport(t, { status = 200, body = '{"username":"op"}' } = {}) {
  const counts = { http: 0, https: 0, dns: 0 };
  const fakeRequest = (kind) => (url, opts, cb) => {
    counts[kind] += 1;
    const req = {
      on: () => req,
      destroy: () => {},
      end: () => {
        queueMicrotask(() => {
          const res = new EventEmitter();
          res.statusCode = status;
          cb(res);
          res.emit('data', body);
          res.emit('end');
        });
      },
    };
    return req;
  };
  t.mock.method(require('node:http'), 'request', fakeRequest('http'));
  t.mock.method(require('node:https'), 'request', fakeRequest('https'));
  t.mock.method(require('node:dns').promises, 'lookup', async () => {
    counts.dns += 1;
    return [{ address: '93.184.216.34', family: 4 }];
  });
  return counts;
}

// ---- Rust source anchors (A10/A11-rust/A12) ---------------------------------

const RUST = {
  reconFunnel: path.join(rustSrc, 'recon_funnel.rs'),
  spawnGuard: path.join(rustSrc, 'spawn_guard.rs'),
  state: path.join(rustSrc, 'state.rs'),
  phishManager: path.join(rustSrc, 'phish', 'manager.rs'),
  toolboxRunner: path.join(rustSrc, 'toolbox', 'runner.rs'),
};

// The checker (also the A10/A12 FN controls): reports 'found' with the 1-based
// line of `fn <name>(` or 'absent'. It must never claim 'found' for a name the
// shipped source does not carry.
function findRustTest(file, name) {
  const lines = fs.readFileSync(file, 'utf8').split('\n');
  const re = new RegExp(`fn\\s+${name}\\s*\\(`);
  for (const [i, line] of lines.entries()) if (re.test(line)) return { status: 'found', line: i + 1 };
  return { status: 'absent', line: null };
}

function shSites() {
  const found = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.rs')) {
        fs.readFileSync(full, 'utf8').split('\n').forEach((line, i) => {
          if (/Command::new\("sh"\)/.test(line)) found.push({ file: full, line: i + 1 });
        });
      }
    }
  };
  walk(rustSrc);
  return found.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
}

const FIVE_STATE_TESTS = [
  ['write_atomic_rotates_bak_and_leaves_no_tmp', 147],
  ['load_json_recovers_corrupt_main_from_bak', 158],
  ['corrupt_both_is_quarantined_with_warning', 171],
  ['absent_state_is_fresh_and_quarantines_nothing', 204],
  ['torn_partial_tmp_never_yields_empty_history', 212],
];

// The fixture scrubs PATH for hermeticity; R3 asks about the operator's PATH,
// so cargo detection and live spawns use the pre-scrub value.
const HOST_PATH = process.env.PATH;

function cargoOnPath() {
  try {
    return childProcess.spawnSync('cargo', ['--version'], {
      encoding: 'utf8', env: { ...process.env, PATH: HOST_PATH },
    }).status === 0;
  } catch { return false; }
}

// R3: live-cargo halves run only with NEUROSPLOIT_ACCEPT_LIVE_RUST=1 and cargo
// on PATH; otherwise loud skip citing the exact test name and file:line.
function liveHalf(t, tests) {
  const want = process.env.NEUROSPLOIT_ACCEPT_LIVE_RUST === '1';
  const cargo = cargoOnPath();
  if (!want || !cargo) {
    t.skip(`R3: live-cargo half skipped (NEUROSPLOIT_ACCEPT_LIVE_RUST ${want ? 'set' : 'unset'}, cargo ${cargo ? 'on PATH' : 'missing'}) — cited: ${tests.map((x) => `${x.name} (${x.file})`).join('; ')} — run: cd neurosploit-rs && cargo test -p neurosploit-harness <test>`);
    return;
  }
  for (const x of tests) {
    const run = childProcess.spawnSync('cargo', ['test', '-p', 'neurosploit-harness', x.name], {
      cwd: path.join(repoRoot, 'neurosploit-rs'), encoding: 'utf8', timeout: 600_000,
      env: { ...process.env, PATH: HOST_PATH },
    });
    assert.equal(run.status, 0, `live half failed: cargo test -p neurosploit-harness ${x.name} (${x.file})\n${run.stdout}\n${run.stderr}`);
    assert.match(run.stdout, new RegExp(`test .*${x.name}.* ok`), `the cited test must run and pass: ${x.name} (${x.file})`);
  }
}

// ---- FN mutation matrix (byte-precise reverts, fixture copies only) ---------
// CONTROL-grep discipline: mutate() asserts the marker is unique before the
// replacement. h8/h14 are checker controls (no tree mutation — see FN-h8).

const MUTATIONS = {
  c1: {
    label: 'default bind reverts to wildcard',
    marker: "server.listen(port, host || '127.0.0.1', async () => {",
    replacement: "server.listen(port, host || '0.0.0.0', async () => {",
  },
  c2: {
    label: 'Origin guard removed',
    marker: "if (['POST', 'PUT', 'DELETE'].includes(req.method) && !originAllowed(req)) {",
    replacement: 'if (false) {',
  },
  c3: {
    label: 'integrations GET returns raw entries',
    marker: 'return sendJson(res, 200, integs.map((i) => maskSecrets(i, false)));',
    replacement: 'return sendJson(res, 200, integs);',
  },
  h1: {
    label: 'run assets served inline',
    marker: `'Content-Disposition': \`attachment; filename="\${path.basename(rest).replace(/[^a-zA-Z0-9_.-]/g, '_')}"\`,`,
    replacement: "'Content-Disposition': 'inline',",
  },
  h2: {
    label: 'body.id honored on create',
    marker: "const repos = await readConfig('repos');\n        const entry = { ...body, id: crypto.randomUUID(), createdAt: new Date().toISOString() };",
    replacement: "const repos = await readConfig('repos');\n        const entry = { ...body, id: body.id || crypto.randomUUID(), createdAt: new Date().toISOString() };",
  },
  h3: {
    label: 'CONTROL_CHARS class neutered (both CRLF layers)',
    marker: 'const CONTROL_CHARS = /[\\r\\n\\0]/;',
    replacement: 'const CONTROL_CHARS = /a^/;',
  },
  h4: {
    label: 'positional leading-dash guard removed',
    marker: "if (body[field] !== undefined && body[field] !== null && body[field].startsWith('-')) {",
    replacement: 'if (false) {',
  },
  h5: {
    label: 'job stdin allowlist passes every command',
    marker: "if (STDIN_SAFE_COMMANDS.has(r.token)) return { ok: true, kind: 'command', token: r.token, line: r.line };",
    replacement: "if (true) return { ok: true, kind: 'command', token: r.token, line: r.line };",
  },
  h6: {
    label: 'stub seam (returns true, no real allowlist)',
    marker: 'isAllowedIntegrationUrl,',
    replacement: 'isAllowedIntegrationUrl: () => true,',
  },
  h13: {
    label: '.bak rotation removed from atomicWriteSync',
    marker: 'if (fs.existsSync(p)) fs.renameSync(p, `${p}.bak`);',
    replacement: '',
  },
};

// ---- A1..A12 probes over the production surface ------------------------------

function plant(root, run, name, bytes) {
  const file = path.join(root, 'runs', run, name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, bytes);
}

const uuidV4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

async function probeC1(ctx) {
  const addr = ctx.app.server.address().address;
  assert.ok(['127.0.0.1', '::1'].includes(addr), `A1: startServer default must bind loopback, bound ${addr}`);
  const res = await ctx.app.request('/api/auth/status');
  assert.equal(res.status, 200, 'A1 FP: a real request through the bound address succeeds — the bind is real');
  // Sibling: the NEUROSPLOIT_WEB_HOST override path still binds where told.
  const override = ctx.mod.startServer({ port: 0, host: '0.0.0.0' });
  try {
    await once(override, 'listening');
    assert.equal(override.address().address, '0.0.0.0', 'A1 sibling: the operator override binds where told');
  } finally {
    const closed = once(override, 'close');
    override.close();
    override.closeAllConnections();
    await closed;
  }
}

async function probeC2(ctx) {
  const plain = await ctx.app.request('/api/config/repos', {
    method: 'POST', body: { name: 'sec016-c2-plain' },
    headers: { 'Content-Type': 'text/plain', ...ctx.auth.headers },
  });
  assert.equal(plain.status, 415, 'A2: non-JSON Content-Type on a config write is refused');
  const forged = await inProcess(ctx.app.server, {
    method: 'POST', route: '/api/config/repos', body: { name: 'sec016-c2-origin' },
    headers: { host: '127.0.0.1', origin: 'https://evil.example', authorization: ctx.auth.headers.Authorization },
  });
  assert.equal(forged.status, 403, 'A2: disallowed Origin is refused');
  const rebound = await inProcess(ctx.app.server, { route: '/api/auth/status', headers: { host: 'evil.example' } });
  assert.equal(rebound.status, 403, 'A2: disallowed Host is refused');
  // Sibling: the job-input route shares the class (both probes fire before any
  // job lookup, so a nonexistent job id is the sharper probe).
  const forgedInput = await inProcess(ctx.app.server, {
    method: 'POST', route: '/api/exploit/sec016-nonexistent/input', body: { line: '/pause' },
    headers: { host: '127.0.0.1', origin: 'https://evil.example', authorization: ctx.auth.headers.Authorization },
  });
  assert.equal(forgedInput.status, 403, 'A2 sibling: disallowed Origin on job input is refused');
  const plainInput = await ctx.app.request('/api/exploit/sec016-nonexistent/input', {
    method: 'POST', body: { line: '/pause' }, headers: { 'Content-Type': 'text/plain', ...ctx.auth.headers },
  });
  assert.equal(plainInput.status, 415, 'A2 sibling: non-JSON Content-Type on job input is refused');
  // FP (A2): a well-formed write lands.
  const ok = await ctx.app.request('/api/config/repos', { method: 'POST', body: { name: 'sec016-c2-fp' }, headers: ctx.auth.headers });
  assert.equal(ok.status, 200, 'A2 FP: a well-formed same-origin JSON write succeeds');
}

async function probeC3(ctx) {
  const secret = `sec016-secret-${randomBytes(8).toString('hex')}`;
  fs.writeFileSync(path.join(ctx.configDir, 'vault.json'), JSON.stringify({ apiToken: secret }));
  fs.writeFileSync(path.join(ctx.configDir, 'integrations.json'),
    JSON.stringify([{ id: 'gitlab', config: { token: secret, url: 'https://gitlab.com' } }]));
  const vault = await (await ctx.app.request('/api/config/vault', { headers: ctx.auth.headers })).text();
  assert.equal(typeof vault, 'string');
  assert.ok(!vault.includes(secret), 'A3: the vault GET body must never contain the raw secret');
  const integs = await (await ctx.app.request('/api/config/integrations', { headers: ctx.auth.headers })).text();
  assert.ok(!integs.includes(secret), 'A3: the integrations GET body must never contain the raw secret');
  assert.ok(integs.includes('https://gitlab.com'), 'A3: a non-secret field passes through intact');
  // FP (A3): a non-secret value written through a config POST round-trips.
  const marker = `sec016-c3-${randomBytes(4).toString('hex')}`;
  const created = await ctx.app.request('/api/config/domains', { method: 'POST', headers: ctx.auth.headers, body: { name: marker } });
  assert.equal(created.status, 200);
  const list = await (await ctx.app.request('/api/config/domains', { headers: ctx.auth.headers })).json();
  assert.ok(list.some((d) => d.name === marker), 'A3 FP: a non-secret value round-trips intact');
}

async function probeH1(ctx) {
  const run = `ns-sec016-${randomBytes(3).toString('hex')}`;
  const names = ['report.html', 'report.pdf', 'pocs/x.html', 'screenshots/z.png'];
  for (const name of names) plant(ctx.root, run, name, `bytes:${name}`);
  const check = async (res, label, base) => {
    assert.equal(res.status, 200, `${label}: 200`);
    assert.equal(res.headers.get('content-type'), 'application/octet-stream', `${label}: octet-stream`);
    assert.equal(res.headers.get('content-disposition'), `attachment; filename="${base}"`, `${label}: attachment, sanitized basename`);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff', `${label}: nosniff`);
    assert.ok(res.headers.get('content-security-policy'), `${label}: CSP present`);
  };
  for (const name of names) {
    const res = await ctx.app.request(`/api/runs/${run}/asset/${name}`, { headers: ctx.auth.headers });
    await check(res, name, name.split('/').pop());
    assert.equal(await res.text(), `bytes:${name}`, `${labelOf(name)}: bytes identical to seed`);
  }
  // FP (A4) + C6: a symlink inside the run dir keeps working.
  fs.symlinkSync(path.join(ctx.root, 'runs', run, 'report.html'), path.join(ctx.root, 'runs', run, 'inside-link.html'));
  const link = await ctx.app.request(`/api/runs/${run}/asset/inside-link.html`, { headers: ctx.auth.headers });
  assert.equal(link.status, 200, 'A4 FP: a symlink that stays inside the run dir is served');
  // Sibling: the c2 payloads route serves bytes the same neutral way.
  fs.mkdirSync(path.join(ctx.configDir, 'c2', 'payloads'), { recursive: true });
  fs.writeFileSync(path.join(ctx.configDir, 'c2', 'payloads', 'x.html'), 'bytes:c2-payload');
  const c2 = await ctx.app.request('/api/c2/payloads/x.html', { headers: ctx.auth.headers });
  await check(c2, 'c2 payloads', 'x.html');
  assert.equal(await c2.text(), 'bytes:c2-payload', 'A4 sibling: c2 payload bytes are unchanged');
}

function labelOf(name) { return `A4: ${name}`; }

async function probeH2(ctx) {
  const payloads = ['x\');alert(1);//', '0b8a7f2e-9c31-4d5a-8e2f-6a1b2c3d4e5f'];
  for (const collection of ['repos', 'domains', 'networks']) {
    for (const [i, id] of payloads.entries()) {
      const name = `sec016-h2-${collection}-${i}-${randomBytes(3).toString('hex')}`;
      const res = await ctx.app.request(`/api/config/${collection}`, { method: 'POST', headers: ctx.auth.headers, body: { id, name } });
      assert.equal(res.status, 200, `${collection} id=${id}`);
      const created = await res.json();
      assert.match(created.id, uuidV4, `${collection}: the stored id is a server UUID-v4`);
      assert.notEqual(created.id, id, `${collection}: body.id is discarded`);
      const stored = (await (await ctx.app.request(`/api/config/${collection}`, { headers: ctx.auth.headers })).json())
        .find((e) => e.name === name);
      assert.ok(stored, `${collection}: entry persisted`);
      assert.equal(stored.id, created.id, `${collection}: stored id is the returned id`);
    }
    // FP (A5): an id-less create still lands with a UUID.
    const res = await ctx.app.request(`/api/config/${collection}`, { method: 'POST', headers: ctx.auth.headers, body: { name: `sec016-h2-${collection}-noid` } });
    assert.equal(res.status, 200, `${collection} FP: id-less create succeeds`);
    assert.match((await res.json()).id, uuidV4, `${collection} FP: id-less create gets a UUID`);
  }
  // Source gate on the FIXTURE copy of app.js (assets.test.js:210 letter).
  const src = fs.readFileSync(path.join(ctx.root, 'web', 'public', 'app.js'), 'utf8');
  for (const marker of [
    'onclick="deleteRepo(${jsq(r.id)})"',
    'onclick="deleteDomain(${jsq(d.id)})"',
    'onclick="deleteNetwork(${jsq(n.id)})"',
    'onclick="saveSettings()"',
  ]) assert.ok(!src.includes(marker), `A5: dead-template marker absent: ${marker}`);
  const lines = src.split('\n').filter((line) => line.includes('onclick='));
  assert.equal(lines.length, 12, "A5: grep -c 'onclick=' web/public/app.js -> 12");
  const allow = /script-card-head|copy-btn|copyScript\(this|pc-copy|event\.stopPropagation\(\)/;
  for (const line of lines) assert.match(line, allow, `A5: remaining onclick site is a script/PoC card: ${line.slice(0, 80)}`);
}

async function probeH3(ctx) {
  const cases = [
    ['mode', { mode: 'run\r\n/proxy http://evil.example', target: 'http://a6.example' }],
    ['positional', { mode: 'run', target: 'http://a6.example\r\n/proxy http://evil.example' }],
    ['path', { mode: 'run', target: 'http://a6.example', creds: 'x\r\n/proxy http://evil.example' }],
  ];
  for (const [field, body] of cases) {
    const res = await ctx.launch(body);
    assert.equal(res.status, 400, `A6: CRLF in ${field} is refused`);
    const text = await res.text();
    assert.ok(!text.includes('/proxy http://evil.example'), `A6: the injected line must not appear in the ${field} response`);
    assert.ok(!/[\r\n]/.test(text), `A6: the ${field} response carries no injected line break`);
  }
}

async function probeH4(ctx) {
  const unsupported = await ctx.launch({ mode: 'mcp', target: 'http://a7.example' });
  assert.equal(unsupported.status, 400, 'A7: unknown mode is refused');
  assert.match((await unsupported.json()).error, /unsupported mode/);
  const dash = await ctx.launch({ mode: 'run', target: '--offline' });
  assert.equal(dash.status, 400, 'A7: a leading-dash positional is refused');
  assert.match((await dash.json()).error, /must not start with -/);
  const outside = await ctx.launch({ mode: 'run', target: 'http://a7.example', creds: '/etc/passwd' });
  assert.equal(outside.status, 400, 'A7: a creds path outside the run root is refused');
  // FP (A6/A7): a clean launch proceeds.
  const legit = await ctx.launch({ mode: 'run', target: `http://fp.a7.${randomBytes(3).toString('hex')}.example` });
  assert.equal(legit.status, 200, 'A6/A7 FP: a clean legit launch proceeds');
  assert.equal(typeof (await legit.json()).id, 'string');
}

async function probeH5(ctx) {
  const launched = await ctx.launch({ mode: 'run', target: 'https://a8.example' });
  assert.equal(launched.status, 200, 'A8: job launch for the stdin probe');
  const jobId = (await launched.json()).id;
  const job = (line) => ctx.app.request(`/api/exploit/${jobId}/input`, { method: 'POST', body: { line }, headers: ctx.auth.headers });
  const blocked = await job('/proxy http://evil.example');
  assert.equal(blocked.status, 400, 'A8: a blocked command line is refused on the job route');
  assert.match((await blocked.json()).error, /requires confirmation/);
  // FP (A8): the allowlisted /pause is accepted.
  const pause = await job('/pause');
  assert.equal(pause.status, 200, 'A8 FP: an allowlisted line is accepted on the job route');
  const smuggling = await job('/status\n/proxy http://evil.example');
  assert.equal(smuggling.status, 400, 'A8: a smuggled second command is refused on the job route');
  assert.match((await smuggling.json()).error, /invalid input line/);
  const unlisted = await job('/nosuch');
  assert.equal(unlisted.status, 400, 'A8: an unlisted command is refused (default deny)');

  // Sibling: the session-input route shares the line-shape class (its command
  // surface is open by design — gateStdin mode 'session').
  const sessionRes = await ctx.app.request('/api/repl', { method: 'POST', headers: ctx.auth.headers });
  assert.equal(sessionRes.status, 200, 'A8: session start');
  const sessionId = (await sessionRes.json()).id;
  const session = (data) => ctx.app.request(`/api/repl/${sessionId}/input`, { method: 'POST', body: { data }, headers: ctx.auth.headers });
  const sPause = await session('/pause');
  assert.equal(sPause.status, 200, 'A8 FP: an allowlisted line is accepted on the session route');
  const sSmuggle = await session('/status\n/proxy http://evil.example');
  assert.equal(sSmuggle.status, 400, 'A8 sibling: a smuggled second command is refused on the session route');
  assert.match((await sSmuggle.json()).error, /invalid input line/);
  const sControl = await session('x\x00y');
  assert.equal(sControl.status, 400, 'A8 sibling: a control byte is refused on the session route');
}

async function probeH6(ctx, t) {
  const mod = ctx.mod;
  const seamPresent = typeof mod.isAllowedIntegrationUrl === 'function';
  if (!seamPresent) {
    return {
      skip: 'R1/GC-3 divergence: SEC-013a is approved in .agents/manifest.yml but its allowlist seam '
        + '(isAllowedIntegrationUrl) is absent from web/server.js module.exports — the integration_allowlist '
        + 'divergence. A9 loud-skipped, h6=false; the row stays blocked until SEC-013a lands the seam '
        + '(then A9 executes by construction, no gate edit).',
    };
  }
  // (i) seam activation: the pure predicate enforces the policy surface.
  assert.equal(mod.isAllowedIntegrationUrl('http://169.254.169.254'), false, 'A9: the seam refuses the A9 probe URL');
  assert.equal(mod.isAllowedIntegrationUrl('https://gitlab.com'), true, 'A9: the seam accepts an allowlisted host');

  // (ii) seam/HTTP-surface agreement on hostile inputs. The FN stub-seam
  // control reddens HERE: a seam that lies disagrees with the real surface.
  const counts = mockTransport(t);
  const configPath = path.join(ctx.configDir, 'integrations.json');
  const before = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : null;
  const hostileGitlab = [
    'http://169.254.169.254', 'http://127.0.0.1', 'https://127.0.0.1', 'https://[::1]',
    'https://10.0.0.1', 'https://169.254.169.254', 'https://gitlab.com.evil.example',
    'https://evil.example', 'https://user:pass@gitlab.com',
  ];
  for (const url of hostileGitlab) {
    const res = await ctx.app.request('/api/config/integrations/gitlab', {
      method: 'PUT', headers: ctx.auth.headers, body: { config: { token: 't', url } },
    });
    assert.equal(res.status, 400, `A9: the HTTP surface must refuse ${url}`);
    assert.deepEqual(await res.json(), { error: 'integration URL not allowed' });
    assert.equal(mod.isAllowedIntegrationUrl(url, { provider: 'gitlab' }), false,
      `A9: the seam must agree with the surface on ${url} — a stub seam can never buy a green h6`);
  }
  const hostileJira = ['http://169.254.169.254', 'org.atlassian.net.evil.example', 'evil.example', 'https://10.0.0.1'];
  for (const domain of hostileJira) {
    const res = await ctx.app.request('/api/config/integrations/jira', {
      method: 'PUT', headers: ctx.auth.headers, body: { config: { domain, email: 'e@x.example', token: 't' } },
    });
    assert.equal(res.status, 400, `A9: the HTTP surface must refuse ${domain}`);
    assert.deepEqual(await res.json(), { error: 'integration URL not allowed' });
    const asUrl = /^https?:/i.test(domain) ? domain : `https://${domain}`;
    assert.equal(mod.isAllowedIntegrationUrl(asUrl, { provider: 'jira' }), false,
      `A9: the seam must agree with the surface on ${domain}`);
  }
  assert.equal(counts.http + counts.https + counts.dns, 0,
    'A9 hermeticity: refusals happen before any fetch — zero transport calls, zero resolutions');
  const after = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : null;
  assert.equal(after, before, 'A9: refused integrations must not persist');

  // (iii) refuse-pre-fetch through the exported validateIntegration seam.
  const { calls, fetchFn } = countingFetch({ status: 200, body: '{}' });
  const resolved = [];
  const resolve = async (host) => { resolved.push(host); return ['93.184.216.34']; };
  for (const [id, cfg] of [
    ['gitlab', { token: 't', url: 'http://169.254.169.254' }],
    ['jira', { domain: 'http://169.254.169.254', email: 'e@x.example', token: 't' }],
  ]) {
    const r = await mod.validateIntegration(id, cfg, { resolve, fetchFn });
    assert.equal(r.ok, false, `A9: ${id} validation must refuse a hostile URL`);
    assert.equal(r.code, 'url-not-allowed', `A9: ${id} refusal carries the url-not-allowed code`);
  }
  assert.equal(calls.length, 0, 'A9: the refusal must happen before any fetch');
  assert.equal(resolved.length, 0, 'A9: parse-time refusals must not even resolve');

  // (iv) post-resolve private-address refusal, fail-closed on bad resolution.
  for (const bad of [
    async () => ['127.0.0.1'], async () => ['169.254.169.254'], async () => ['93.184.216.34', '::1'],
    async () => [], async () => { throw new Error('ENOTFOUND'); }, async () => ['not-an-ip'],
  ]) {
    const r = await mod.integrationUrlAllowed('gitlab', 'https://gitlab.com', { resolve: bad });
    assert.equal(r.ok, false, `A9: post-resolve gate must refuse (${bad})`);
    assert.ok(String(r.reason).length > 0, 'A9: refusals carry a reason');
  }
  const publicOk = await mod.integrationUrlAllowed('gitlab', 'https://gitlab.com', { resolve: async () => ['93.184.216.34'] });
  assert.deepEqual(publicOk, { ok: true }, 'A9: a public resolution passes (the refuse direction is the probe)');

  // (v) github sibling: cfg.url/cfg.domain must never steer the fixed fetch.
  const ghCalls = [];
  const ghFetch = async (url) => { ghCalls.push(url); return { status: 200, body: '{"login":"op"}' }; };
  const gh = await mod.validateIntegration('github', { token: 't', url: 'http://169.254.169.254', domain: 'https://evil.example' }, { resolve, fetchFn: ghFetch });
  assert.equal(gh.ok, true, 'A9: github validates against its fixed endpoint');
  assert.deepEqual(ghCalls, ['https://api.github.com/user'], 'A9: the github fetch is fixed — cfg fields cannot steer it');
  const ghNoToken = await mod.validateIntegration('github', { url: 'https://evil.example' }, { resolve, fetchFn: ghFetch });
  assert.equal(ghNoToken.ok, false, 'A9: github without credentials refuses');
  assert.equal(ghCalls.length, 1, 'A9: no fetch happens without credentials');
}

async function probeH8() {
  for (const [name, line] of [
    ['the_funnel_rejects_shell_programs_literal_variable_and_path_form', 1015],
    ['the_funnel_rejects_wrappers_and_symlinks_to_shells', 1105],
    ['a_bare_program_only_reachable_via_path_spawns_and_a_path_symlink_to_a_shell_is_rejected', 1197],
  ]) {
    const hit = findRustTest(RUST.reconFunnel, name);
    assert.equal(hit.status, 'found', `A10: funnel test present: ${name}`);
    assert.equal(hit.line, line, `A10: funnel test at its cited anchor: ${name} (recon_funnel.rs:${line})`);
  }
  const sites = shSites();
  const expected = [
    { file: RUST.phishManager, line: 932 },
    { file: RUST.phishManager, line: 942 },
    { file: RUST.toolboxRunner, line: 232 },
  ];
  assert.deepEqual(sites, expected, 'A10 FP: the allowlisted sh site set is exactly the fixed set (nothing added, nothing dropped)');
  for (const site of expected) {
    const line = fs.readFileSync(site.file, 'utf8').split('\n')[site.line - 1] || '';
    assert.match(line, /Command::new\("sh"\)/, `A10: the site is a sh spawn: ${path.basename(site.file)}:${site.line}`);
    const above = fs.readFileSync(site.file, 'utf8').split('\n').slice(Math.max(0, site.line - 4), site.line - 1).join('\n');
    assert.match(above, /SEC-004 allowlist/, `A10: the site carries its SEC-004 allowlist marker: ${path.basename(site.file)}:${site.line}`);
  }
}

async function probeH13(ctx, t) {
  // Web half over the HTTP surface: lossless write, then torn main recovers
  // the previous write from .bak.
  const name1 = `sec016-a11-${randomUUID()}`;
  const name2 = `sec016-a11-${randomUUID()}`;
  for (const name of [name1, name2]) {
    const res = await ctx.app.request('/api/config/repos', { method: 'POST', headers: ctx.auth.headers, body: { name } });
    assert.equal(res.status, 200, `A11: write ${name} lands`);
  }
  const lossless = await (await ctx.app.request('/api/config/repos', { headers: ctx.auth.headers })).json();
  assert.ok(lossless.some((r) => r.name === name2), 'A11 FP: the write is lossless');
  const mainPath = path.join(ctx.configDir, 'repos.json');
  assert.ok(fs.existsSync(`${mainPath}.bak`), 'A11: the second atomic write rotates the previous state to .bak');
  fs.writeFileSync(mainPath, '{torn-main');
  const recovered = await (await ctx.app.request('/api/config/repos', { headers: ctx.auth.headers })).json();
  assert.ok(recovered.some((r) => r.name === name1), 'A11: a torn main file recovers the previous write from .bak');
  assert.ok(!recovered.some((r) => r.name === name2), 'A11: recovery returns the previous write, never a torn/empty one');

  // Seam half: a partial write never yields an empty/corrupt config
  // (atomic.test.js:99 letter, driven through the exported seams).
  const p = path.join(ctx.root, 'partial-state.json');
  ctx.mod.atomicWriteSync(p, JSON.stringify({ v: 1 }));
  const prev = fs.writeFileSync;
  try {
    fs.writeFileSync = (fd, data) => { fs.writeSync(fd, String(data).slice(0, 2)); throw new Error('torn mid-write'); };
    assert.throws(() => ctx.mod.atomicWriteSync(p, JSON.stringify({ v: 2 })), /torn mid-write/, 'A11: a torn write surfaces the error');
  } finally {
    fs.writeFileSync = prev;
  }
  assert.deepEqual(ctx.mod.readJson(p, null), { v: 1 }, 'A11: the partial write left the previous config intact');
}

async function probeH14() {
  for (const name of ['cancelling_mid_recon_leaves_no_surviving_children', 'cancelling_mid_recon_pipe_kills_every_stage_descendant']) {
    assert.equal(findRustTest(RUST.reconFunnel, name).status, 'found', `A12: cancel test present: ${name}`);
  }
  const guard = fs.readFileSync(RUST.spawnGuard, 'utf8').split('\n');
  assert.match(guard[252], /fn spawn_guarded\(/, 'A12: spawn_guarded at spawn_guard.rs:253');
  assert.match(guard[254], /cmd\.kill_on_drop\(true\);/, 'A12: kill_on_drop(true) at spawn_guard.rs:255');
}

const PROBES = {
  c1: probeC1, c2: probeC2, c3: probeC3,
  h1: probeH1, h2: probeH2, h3: probeH3, h4: probeH4, h5: probeH5,
  h6: probeH6, h8: probeH8, h13: probeH13, h14: probeH14,
};

async function attempt(fn) {
  try { return { ok: true, value: await fn() }; }
  catch (error) { return { ok: false, error }; }
}

// Quiet whole-gate run for the mutation controls: booleans only.
async function runAllQuiet(ctx, t) {
  const results = {};
  const meta = { a9Skipped: false, a9Reason: '' };
  for (const row of ROWS) {
    const out = await attempt(() => PROBES[row.key](ctx, t));
    if (out.value && out.value.skip) {
      meta.a9Skipped = true;
      meta.a9Reason = out.value.skip;
      results[row.key] = false;
    } else {
      results[row.key] = out.ok;
    }
  }
  return { results, meta };
}

// ---- gate state shared with the GC controls ----------------------------------

const gateRun = { fixtureRoot: null, modPath: null, a9Skipped: false, a9Reason: '', ran: null };

// ---- the gate: A1..A12 rows + live halves + GC-1 report ----------------------

test('SEC-016 P0 acceptance gate — A1..A12 over the production surface', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const ctx = {
    t, app, auth,
    launch: launcher(app),
    mod: require(app.serverFile),
    root: app.root,
    configDir: app.configDir,
  };
  const results = {};
  const ran = new Set();
  const meta = { a9Skipped: false, a9Reason: '' };
  for (const row of ROWS) {
    await t.test(`${row.id} — ${row.finding}: ${row.name}`, async (tt) => {
      const out = await attempt(() => PROBES[row.key](ctx, tt));
      if (out.value && out.value.skip) {
        meta.a9Skipped = true;
        meta.a9Reason = out.value.skip;
        results[row.key] = false;
        ran.add(row.key);
        tt.skip(out.value.skip);
        return;
      }
      results[row.key] = out.ok;
      ran.add(row.key);
      assert.equal(out.ok, true, `${row.id} (${row.finding}) must hold: ${out.ok ? '' : out.error && out.error.stack}`);
    });
  }

  await t.test('A10 live-cargo half (R3)', (tt) => liveHalf(tt, [
    { name: 'the_funnel_rejects_shell_programs_literal_variable_and_path_form', file: 'recon_funnel.rs:1015' },
  ]));
  await t.test('A11-rust live-cargo half (R3)', (tt) => liveHalf(tt, FIVE_STATE_TESTS.map(([name, line]) => ({ name, file: `state.rs:${line}` }))));
  await t.test('A12 live-cargo half (R3)', (tt) => liveHalf(tt, [
    { name: 'cancelling_mid_recon_leaves_no_surviving_children', file: 'recon_funnel.rs:1302' },
  ]));

  await t.test('GC-1 — report shape + P0_ACCEPTANCE_REPORT', () => {
    assert.deepEqual(Object.keys(results).sort(), [...REPORT_KEYS].sort(), 'GC-1: the report carries exactly the 12 keys');
    for (const key of REPORT_KEYS) assert.equal(typeof results[key], 'boolean', `GC-1: ${key} is a boolean`);
    for (const key of REPORT_KEYS) assert.ok(ran.has(key), `R4: ${key} comes from a probe that ran (no green without an executed probe)`);
    if (meta.a9Skipped) {
      assert.equal(results.h6, false, 'GC-1: a skipped A9 contributes false (R1/R4)');
    } else {
      assert.ok(ran.has('h6'), 'R4: h6 comes from the executed A9 probe');
    }
    const line = reportPrefix + JSON.stringify(Object.fromEntries(REPORT_KEYS.map((k) => [k, results[k]])));
    const parsed = JSON.parse(line.slice(reportPrefix.length));
    assert.deepEqual(Object.keys(parsed).sort(), [...REPORT_KEYS].sort(), 'GC-1: the report line parses as exactly the 12 keys');
    gateRun.fixtureRoot = app.root;
    gateRun.modPath = app.serverFile;
    gateRun.a9Skipped = meta.a9Skipped;
    gateRun.a9Reason = meta.a9Reason;
    gateRun.ran = ran;
    process.stdout.write(line + '\n');
  });
});

// ---- FN mutation matrix: 12 controls ----------------------------------------

const fnControl = (key, title) => test(`FN-${key} — mutation control: ${title}`, async (t) => {
  const app = fixture(t, { mutations: [key] });
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const ctx = {
    t, app, auth,
    launch: launcher(app),
    mod: require(app.serverFile),
    root: app.root,
    configDir: app.configDir,
  };
  const { results, meta } = await runAllQuiet(ctx, t);
  assert.equal(results[key], false, `FN-${key}: the reverted fix must redden its own row (${key})`);
  for (const row of ROWS) {
    if (row.key !== key) assert.equal(results[row.key], true, `FN-${key}: no cross-row reddening — ${row.key} must stay green`);
  }
  if (key !== 'h6') assert.equal(meta.a9Skipped, false, `FN-${key}: A9 still executes (the seam is present)`);
  else assert.equal(meta.a9Skipped, false, 'FN-h6: the stub seam must NOT skip — A9 executes and then reddens');
});

fnControl('c1', 'default-bind revert reddens only c1');
fnControl('c2', 'Origin-guard removal reddens only c2');
fnControl('c3', 'raw integrations GET reddens only c3');
fnControl('h1', 'inline asset disposition reddens only h1');
fnControl('h2', 'body.id honored reddens only h2');
fnControl('h3', 'neutered CRLF class reddens only h3');
fnControl('h4', 'positional-guard removal reddens only h4');
fnControl('h5', 'stdin allowlist pass-through reddens only h5');
fnControl('h6', 'stub seam reddens only h6 (a stub can never buy a green h6)');
fnControl('h13', 'removed .bak rotation reddens only h13');

test('FN-h8 — checker control: a wrong test name reports "absent" (the checker cannot claim found)', () => {
  assert.equal(findRustTest(RUST.reconFunnel, 'the_funnel_rejects_shell_programs').status, 'absent',
    'FN-h8: the checker must report absent for a deliberately wrong name');
  assert.equal(findRustTest(RUST.reconFunnel, 'the_funnel_rejects_shell_programs_literal_variable_and_path_form').status, 'found',
    'FN-h8: the checker still finds the real name (the control is the wrong-name half)');
});

test('FN-h14 — checker control: a wrong cancel-test name reports "absent" (the checker cannot claim found)', () => {
  assert.equal(findRustTest(RUST.reconFunnel, 'cancelling_mid_recon_leaves_no_children').status, 'absent',
    'FN-h14: the checker must report absent for a deliberately wrong name');
  assert.equal(findRustTest(RUST.reconFunnel, 'cancelling_mid_recon_leaves_no_surviving_children').status, 'found',
    'FN-h14: the checker still finds the real name (the control is the wrong-name half)');
});

// ---- GC-2/GC-3/GC-4 ---------------------------------------------------------

// Minimal bounded block scan of .agents/manifest.yml (node builtins only):
// the `- id: <owner>` block's `status:` field. null = manifest absent (R2).
function manifestStatus(id) {
  const manifestPath = path.join(repoRoot, '.agents', 'manifest.yml');
  if (!fs.existsSync(manifestPath)) return null;
  let inBlock = false;
  for (const line of fs.readFileSync(manifestPath, 'utf8').split('\n')) {
    if (/^\s*- id: /.test(line)) {
      inBlock = line.trim() === `- id: ${id}`;
      continue;
    }
    if (inBlock) {
      const m = line.match(/^\s+status: (\S+)/);
      if (m) return m[1];
      if (/^\S/.test(line)) break;
    }
  }
  return 'unknown';
}

test('GC-2 — owner status: every row owner is approved in .agents/manifest.yml (R2 loud-skip when absent)', (t) => {
  if (manifestStatus('SEC-001') === null) {
    t.skip('R2: .agents/manifest.yml absent (gitignored by design) — the GC-2 owner-status check is skipped loudly, never silently green');
    return;
  }
  for (const row of ROWS) {
    assert.equal(manifestStatus(row.owner), 'approved',
      `GC-2: ${row.id} owner ${row.owner} must be approved in the manifest (the SEC-020 criterion-13 check, made real)`);
  }
});

test('GC-3 — divergence: manifest approval vs tree seam is carried mechanically (A9 state)', (t) => {
  const ownerStatus = manifestStatus('SEC-013a');
  const seamInTree = fs.readFileSync(liveTreeServer, 'utf8').split('module.exports').pop().includes('isAllowedIntegrationUrl');
  if (ownerStatus === null) {
    t.skip('R2: .agents/manifest.yml absent (gitignored by design) — the GC-3 divergence premise is unevaluable, skipped loudly');
    return;
  }
  if (seamInTree) {
    assert.equal(gateRun.a9Skipped, false,
      'GC-3: the seam is present but A9 skipped — the gate must execute the probe (R1); a skip may never outlive the seam');
  } else {
    assert.equal(gateRun.a9Skipped, true, 'GC-3: the tree lacks the seam — A9 must be in loud-skip state');
    assert.match(gateRun.a9Reason, /SEC-013a/, 'GC-3: the skip reason names SEC-013a');
    assert.match(gateRun.a9Reason, /divergence/i, 'GC-3: the skip reason carries the divergence note');
    t.diagnostic(`GC-3 note: SEC-013a manifest status=${ownerStatus}, seam absent — the A9 divergence is live and loud`);
  }
});

test('GC-4 — TN-1: probes reach production surfaces only; no re-implemented guard in the gate', () => {
  const src = fs.readFileSync(__filename, 'utf8');
  assert.ok(!/require\(['"][^'"]*server\.js['"]\)/.test(src), 'GC-4: the gate never requires the server by literal path — only fixture copies');
  const requires = [...src.matchAll(/require\('([^']+)'\)/g)].map((m) => m[1]).filter((spec) => !spec.includes('$'));
  for (const spec of requires) {
    assert.ok(spec.startsWith('node:'), `GC-4: node builtins only — unexpected module import: ${spec}`);
  }
  for (const guard of [
    'validateLaunch', 'gateStdin', 'classifyStdinLine', 'guardString', 'guardReplText',
    'maskSecrets', 'hostAllowed', 'originAllowed', 'atomicWriteSync', 'readJson', 'confinePath',
    'safeRunDir', 'serveRunAsset', 'isAllowedIntegrationUrl', 'integrationUrlAllowed',
    'isPrivateAddress', 'validateIntegration', 'buildReplScript',
  ]) {
    assert.equal(new RegExp(`function ${guard}\\s*\\(`).test(src), false,
      `GC-4: the gate must not re-implement the production guard ${guard} — it drives the surface`);
  }
  assert.ok(gateRun.fixtureRoot, 'GC-4: the main gate ran');
  assert.notEqual(gateRun.modPath, liveTreeServer, 'GC-4: probes ran against the fixture copy, never the live web/server.js');
  assert.ok(gateRun.modPath.startsWith(gateRun.fixtureRoot + path.sep), 'GC-4: the probe module lives under the fixture root');
});

// Teardown race (F-1 family): a job/REPL persist timer (throttled 1500 ms,
// unref'd) can land after t.after's rmSync and re-create the root via
// persistJob's mkdirSync — one resurrected web-jobs stub per fixture. The
// per-test rmSync stays (fast path); this single sweep out-waits the throttle
// window and removes whatever the late writes resurrected.
after(async () => {
  const deadline = Date.now() + 2500;
  for (;;) {
    for (const root of fixtureRoots) fs.rmSync(root, { recursive: true, force: true });
    if (Date.now() >= deadline) return;
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
});
