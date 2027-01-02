'use strict';

// SEC-023 acceptance — REPL launch-path integrity: A-REPL-INJ-1 (buildReplScript
// fails closed: injection sweep + numeric matrix, seam and boundary agreeing),
// C5 golden lines, A-WEB-SCOPE-1 (--scope-file reaches REPL argv), C3 mode gate +
// argv containment, A-RESUME-1 (resume ceiling round-trip).

const assert = require('node:assert/strict');
const { randomBytes, randomUUID, scryptSync } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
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

// The fixture BIN records its argv (one token per line, `A:` prefixed so empty
// args survive) and copies the --scope-file content beside it, then lingers so
// the job stays alive across the assertions without racing cleanupJobTemp. The
// record is moved into place only after the loop, so readers never see a
// partial record or a missing scope copy.
const BIN_SCRIPT = `#!/bin/sh
PATH=/usr/bin:/bin
export PATH
base="$NS_FIXTURE_RECORD_DIR/rec.$$"
: > "$base.args.tmp"
prev=''
for a in "$@"; do
  printf 'A:%s\\n' "$a" >> "$base.args.tmp"
  if [ "$prev" = '--scope-file' ]; then cp "$a" "$base.scope"; fi
  prev="$a"
done
mv "$base.args.tmp" "$base.args"
sleep 3
`;

function fixture(t, overrides = {}) {
  const root = fs.mkdtempSync(path.join(__dirname, '.repl-integrity-'));
  const serverFile = path.join(root, 'web', 'server.js');
  const configDir = path.join(root, '.neurosploit');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of ['server.js', 'keypool.js', 'keypool-schema.js', 'keypool-store.js', 'keypool-health.js', 'public/index.html', 'public/login.html']) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }
  // 7 launch identities: the launch rate limit is 6/min per username and the
  // sweep/matrix launch far more than that per fixture.
  const accounts = {
    admin: { username: randomUUID(), password: randomValue() },
    ops: Array.from({ length: 6 }, () => ({ username: randomUUID(), password: randomValue() })),
  };
  const users = [
    storedUser(accounts.admin.username, 'admin', accounts.admin.password),
    ...accounts.ops.map((op) => storedUser(op.username, 'operator', op.password)),
  ];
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
    try { await stop(); }
    finally {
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

// Round-robin over launch-capable identities so one fixture can make many
// launches without tripping the per-username launch rate limit.
function launcher(app) {
  const order = [app.accounts.admin, ...app.accounts.ops];
  const tokens = new Map();
  let i = 0;
  return async (body) => {
    const account = order[i++ % order.length];
    if (!tokens.has(account)) tokens.set(account, await login(app, account));
    return app.request('/api/exploit', { method: 'POST', body, headers: tokens.get(account).headers });
  };
}

function unitMod(t, overrides = {}) {
  const app = fixture(t, overrides);
  delete require.cache[app.serverFile];
  return { app, mod: require(app.serverFile) };
}

function expect400(fn, field) {
  assert.throws(fn, (err) => {
    assert.equal(err.status, 400, `expected 400 for ${field}, got ${err.status}: ${err.message}`);
    assert.ok(String(err.message).includes(field), `error should name ${field}: ${err.message}`);
    return true;
  });
}

async function expect400Http(response, field) {
  const out = await response.json();
  assert.equal(response.status, 400, `expected 400 for ${field}, got ${response.status}: ${JSON.stringify(out)}`);
  assert.ok(String(out.error).includes(field), `error should name ${field}: ${out.error}`);
  return out;
}

// The fixture BIN's records, oldest first. The server probes the binary with
// `--version` at module load (binaryVersion, server.js:420) — that record is
// not a launch and is filtered out here.
function readRecords(recordDir) {
  return fs.readdirSync(recordDir)
    .filter((f) => f.endsWith('.args'))
    .map((f) => {
      const p = path.join(recordDir, f);
      const scopeFile = p.replace(/\.args$/, '.scope');
      return {
        at: fs.statSync(p).mtimeMs,
        args: fs.readFileSync(p, 'utf8').split('\n').filter((l) => l.startsWith('A:')).map((l) => l.slice(2)),
        scope: fs.existsSync(scopeFile) ? fs.readFileSync(scopeFile, 'utf8') : null,
      };
    })
    .filter((r) => !(r.args.length === 1 && r.args[0] === '--version'))
    .sort((a, b) => a.at - b.at);
}

async function waitFor(fn, ms = 5000) {
  const deadline = Date.now() + ms;
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() > deadline) throw new Error('timed out waiting for fixture output');
    await new Promise((r) => setTimeout(r, 25));
  }
}

function hasPair(argv, flag, value) {
  return argv.some((a, i) => a === flag && argv[i + 1] === value);
}

// The shipped global-flag set (the `global = true` args of the Cli struct in
// neurosploit-rs/app/src/main.rs; the spec cites the block as main.rs:54–217)
// ∪ {--scope-file} (SEC-023's hoisted flag). The REPL is spawned with NO
// subcommand, so an argv token outside this set makes clap abort and silently
// kills the engagement — this is the regression guard for that.
const GLOBAL_FLAGS = new Set([
  '--capability-token', '--session-in-scope', '--session-environment', '--session-policy',
  '--transport', '--pivot-proxy', '--oob-domain', '--oob-http', '--oob-dns', '--sms',
  '--intercept', '--sandbox', '--typesafe', '--authz-matrix', '--neo4j', '--collection',
  '--decision-backend', '--temperature', '--c2', '--c2-authorization', '--c2-persistence',
  '--c2-lateral', '--c2-allow-public', '--phish', '--phish-authorization', '--phish-capture',
  '--economy', '--tools', '--agent-tools', '--worker-tools', '--checkpoints', '--evasion',
  '--provision', '--mcp-server', '--stealth', '--validation', '--no-validate', '--no-gates',
  '--planner-model', '--engagement', '--no-auto-config', '--no-reactive', '--no-revalidate',
  '--no-evasion', '--no-sandbox', '--scope-file', '--execution-mode', '--accept-unfenced',
]);

const INJECTION = 'X\n/proxy http://evil';
// (field, value shape) for all 17 interpolated fields — lists carry the
// injected value as an item, string-or-list fields as the scalar form.
const SWEEP_FIELDS = [
  ['target', INJECTION], ['repo', INJECTION], ['models', [INJECTION]],
  ['votes', INJECTION], ['chainDepth', INJECTION], ['recon', INJECTION], ['maxAgents', INJECTION],
  ['focus', INJECTION], ['objective', INJECTION], ['outOfScope', INJECTION],
  ['creds', INJECTION], ['collectionPath', INJECTION], ['classes', INJECTION],
  ['budget', INJECTION], ['tokenLimit', INJECTION], ['compliance', [INJECTION]], ['agents', [INJECTION]],
];

const NUMERIC_MATRIX = [
  ['votes', 10], ['votes', 1.5], ['votes', -1],
  ['chainDepth', -1], ['chainDepth', 0.5],
  ['recon', 0], ['recon', 5], ['recon', 1.5],
  ['maxAgents', 1.5],
  ['tokenLimit', 0.5], ['tokenLimit', 2 ** 53],
];

// Every line the builder can emit — "no line beyond the builder's fixed
// command set is ever emitted" (A-REPL-INJ-1).
const FIXED_COMMANDS = /^\/(repo|target|model|sub|mcp|votes|chain|recon|agents|focus|objective|scope-out|creds|collection|research|class|revalidate|budget|compliance|only|quick|offline|run)(\s|$)/;

// ---------------------------------------------------------------------------
// A-REPL-INJ-1 sweep — the exported seam fails closed on its own (TN-2 first
// layer). Every interpolated field refuses a second-command value.
// ---------------------------------------------------------------------------

test('A-REPL-INJ-1 sweep: exported buildReplScript refuses every interpolated field (17)', (t) => {
  const { mod } = unitMod(t);
  assert.equal(SWEEP_FIELDS.length, 17);
  for (const [field, value] of SWEEP_FIELDS) {
    expect400(() => mod.buildReplScript({ mode: 'run', target: 'https://t.example', [field]: value }), field);
  }
});

// ---------------------------------------------------------------------------
// A-REPL-INJ-1 sweep — the HTTP boundary refuses the same bodies (TN-2 second
// layer): seam and boundary agree, field-named 400 either way.
// ---------------------------------------------------------------------------

test('A-REPL-INJ-1 sweep: HTTP boundary refuses the same injected bodies (TN-2 agreement)', async (t) => {
  const app = fixture(t);
  await app.start();
  const launch = launcher(app);
  let i = 0;
  for (const [field, value] of SWEEP_FIELDS) {
    const body = { mode: 'run', target: `https://sweep-${i++}.example` };
    body[field] = value;
    await expect400Http(await launch(body), field);
  }
  assert.equal(readRecords(app.recordDir).length, 0, 'no injected body may reach the binary');
});

// ---------------------------------------------------------------------------
// A-REPL-INJ-1 numeric matrix — the seam refuses what the REPL parsers would
// silently misapply (non-integers, out-of-domain values).
// ---------------------------------------------------------------------------

test('A-REPL-INJ-1 numeric matrix: exported seam refuses non-integer and out-of-domain numerics', (t) => {
  const { mod } = unitMod(t);
  for (const [field, value] of NUMERIC_MATRIX) {
    expect400(() => mod.buildReplScript({ mode: 'run', target: 'https://t.example', [field]: value }), field);
  }
});

test('A-REPL-INJ-1 numeric matrix: HTTP 400 fires from the seam inside the REPL launch', async (t) => {
  const app = fixture(t);
  await app.start();
  const launch = launcher(app);
  let i = 0;
  for (const [field, value] of NUMERIC_MATRIX) {
    const body = { mode: 'run', target: `https://matrix-${i++}.example`, [field]: value };
    const out = await expect400Http(await launch(body), field);
    // The boundary passes finite numerics through — the integer-domain wording
    // proves the refusal came from buildReplScript inside startJobViaRepl.
    assert.ok(String(out.error).includes('integer'), `seam message expected for ${field}: ${out.error}`);
  }
  assert.equal(readRecords(app.recordDir).length, 0, 'no malformed numeric may reach the binary');
});

// ---------------------------------------------------------------------------
// C5 golden lines — exact expected line array, fixed command set only.
// ---------------------------------------------------------------------------

test('C5 golden lines: preset body produces the exact script ending in /run', (t) => {
  const { mod } = unitMod(t);
  const lines = mod.buildReplScript({
    mode: 'run', target: 'https://t.example',
    votes: 3, chainDepth: 2, recon: 3, budget: 'aggressive',
  });
  assert.deepEqual(lines, [
    '/target https://t.example',
    '/sub off',
    '/mcp off',
    '/votes 3',
    '/chain 2',
    '/recon 3',
    '/budget aggressive',
    '/only clear',
    '/run',
  ]);
  for (const line of lines) assert.match(line, FIXED_COMMANDS);
});

test('C5 golden lines: a full body stays inside the fixed command set with boolean literals', (t) => {
  const { mod } = unitMod(t);
  const lines = mod.buildReplScript({
    mode: 'greybox', repo: 'https://github.com/o/r', target: 'https://app.example',
    models: ['anthropic:claude-opus-4-8', 'openai:gpt-5.1'],
    subscription: true, mcp: true, votes: 5, chainDepth: 3, recon: 4, maxAgents: 7,
    focus: 'SQLi', objective: 'find auth bypass', outOfScope: '/admin, logout',
    creds: '/tmp/creds.yaml', collectionPath: '/tmp/coll.json', research: true,
    classes: ['sqli', 'xss'], revalidatePoc: true, budget: 'balanced', tokenLimit: 5000,
    compliance: ['pci-dss', 'gdpr'], agents: ['sqli_union', 'xss_reflected'], quick: true,
  });
  assert.deepEqual(lines, [
    '/target https://app.example',
    '/repo https://github.com/o/r',
    '/model anthropic:claude-opus-4-8,openai:gpt-5.1',
    '/sub on',
    '/mcp on',
    '/votes 5',
    '/chain 3',
    '/recon 4',
    '/agents 7',
    '/focus SQLi',
    '/objective find auth bypass',
    '/scope-out /admin, logout',
    '/creds /tmp/creds.yaml',
    '/collection /tmp/coll.json',
    '/research on',
    '/class sqli,xss',
    '/revalidate on',
    '/budget balanced',
    '/budget token 5000',
    '/compliance pci-dss',
    '/compliance gdpr',
    '/only sqli_union,xss_reflected',
    '/quick',
    '/run',
  ]);
  for (const line of lines) assert.match(line, FIXED_COMMANDS);
});

test('C5 golden lines: unlimited budget and absent fields omit lines; 0 keeps its omit behavior', (t) => {
  const { mod } = unitMod(t);
  assert.deepEqual(mod.buildReplScript({ mode: 'run', target: 'https://t.example', budget: 'unlimited' }), [
    '/target https://t.example', '/sub off', '/mcp off', '/only clear', '/run',
  ]);
  // Absent optional fields are never over-rejected, and the falsy checks keep
  // the historical omit-line behaviour for a 0 knob value (0 = unset here;
  // chainDepth 0 is in-domain and still emits, disabling attack chaining).
  assert.deepEqual(mod.buildReplScript({ mode: 'run', target: 'https://t.example', votes: 0, maxAgents: 0, tokenLimit: 0 }), [
    '/target https://t.example', '/sub off', '/mcp off', '/only clear', '/run',
  ]);
  assert.deepEqual(mod.buildReplScript({ mode: 'run', target: 'https://t.example', chainDepth: 0 }), [
    '/target https://t.example', '/sub off', '/mcp off', '/chain 0', '/only clear', '/run',
  ]);
  for (const budget of ['eco', 'LOW', 'balanced', 'full', 'none']) {
    for (const line of mod.buildReplScript({ mode: 'run', target: 'https://t.example', budget })) assert.match(line, FIXED_COMMANDS);
  }
});

// ---------------------------------------------------------------------------
// A-WEB-SCOPE-1 — the wizard's hard scope reaches the REPL argv as a real file.
// ---------------------------------------------------------------------------

test('A-WEB-SCOPE-1: REPL launch argv carries --scope-file and the file equals the buildScopeYaml golden at 0600', async (t) => {
  const app = fixture(t);
  await app.start();
  const mod = require(app.serverFile); // same instance the route runs on
  const scope = {
    hard: ['example.com', '*.api.example.com'], exclude: ['admin.example.com'],
    observeOnly: ['login.example.com'], allowDestructive: true, forbidden: ['DELETE'],
  };
  const res = await launcher(app)({ mode: 'run', target: 'https://example.com', subscription: true, scope });
  assert.equal(res.status, 200);
  const rec = await waitFor(() => readRecords(app.recordDir)[0]);
  const i = rec.args.indexOf('--scope-file');
  assert.ok(i >= 0, `argv must carry --scope-file: ${JSON.stringify(rec.args)}`);
  const scopePath = rec.args[i + 1];
  assert.equal(typeof scopePath, 'string');
  assert.equal(fs.readFileSync(scopePath, 'utf8'), mod.buildScopeYaml(scope));
  assert.equal(rec.scope, mod.buildScopeYaml(scope), 'fixture BIN copy must match the golden too');
  assert.equal(fs.statSync(scopePath).mode & 0o777, 0o600);
});

test('A-WEB-SCOPE-1: no hard rules means no flag and no file (TN-3); authArgs unit emission', async (t) => {
  const app = fixture(t);
  await app.start();
  const mod = require(app.serverFile);
  // Unit: the emitted argv for a scopePath is exactly the flag pair.
  const p = path.join(app.root, 'scope.yaml');
  assert.deepEqual(mod.authArgs({ scopePath: p }), ['--scope-file', p]);
  assert.deepEqual(mod.authArgs({}), []);
  // Integration: without hard rules nothing is materialized and no flag rides.
  const { id } = await (await launcher(app)({
    mode: 'run', target: 'https://nohard.example', subscription: true,
    scope: { hard: [], exclude: ['x.example.com'], allowDestructive: true },
  })).json();
  const rec = await waitFor(() => readRecords(app.recordDir)[0]);
  assert.ok(!rec.args.includes('--scope-file'), `no flag without hard rules: ${JSON.stringify(rec.args)}`);
  assert.equal(rec.scope, null);
  assert.ok(!fs.existsSync(path.join(mod.tempMaterialDir(), `${id}.scope.yaml`)), 'no file without hard rules (TN-3)');
});

// ---------------------------------------------------------------------------
// C3 — mode gate re-grounded: the shipped allowlist refuses `yolo` before any
// spawn, and a REPL argv never carries a flag the spawned binary won't parse.
// ---------------------------------------------------------------------------

test("C3(a): mode 'yolo' is refused at the boundary and the binary is never invoked", async (t) => {
  const app = fixture(t);
  await app.start();
  await expect400Http(await launcher(app)({ mode: 'yolo', target: 'https://example.com' }), 'mode');
  assert.equal(readRecords(app.recordDir).length, 0, 'the recording BIN must never be invoked');
});

test('C3(b): representative REPL launch argv stays within the global flag set ∪ --scope-file', async (t) => {
  const app = fixture(t);
  await app.start();
  const res = await launcher(app)({
    mode: 'run', target: 'https://c3b.example', name: 'c3b-representative',
    subscription: true, models: ['anthropic:claude-opus-4-8', 'openai:gpt-5.1'],
    votes: 3, chainDepth: 2, recon: 3, maxAgents: 6,
    focus: 'access control', objective: 'prove reachability',
    outOfScope: '/admin', classes: ['idor'], budget: 'balanced', tokenLimit: 5000,
    compliance: ['pci-dss'], agents: ['idor_authz_matrix'],
    scope: { hard: ['c3b.example'], exclude: ['admin.c3b.example'], allowDestructive: true, forbidden: ['rm -rf'] },
    capability: 'cap-token-value', inScope: ['10.0.0.0/24'], environment: 'production',
    policyProfile: 'web', transport: 'socks5://127.0.0.1:1080',
    oobDomain: 'oob.example.com', oobHttp: '0.0.0.0:8080', oobDns: '0.0.0.0:5353',
    sms: 'webhook:https://hooks.example/x:1', typesafe: 'auto', decisionBackend: 'laya',
    intercept: 'burp', sandbox: 'kali-rolling', evasion: true,
    c2: true, c2Authorization: 'https://sow.example/1', c2Persistence: true, c2Lateral: true,
    extraArgs: {
      tools: true, agentTools: true, workerTools: true, provision: true, economy: true,
      validation: 'strict', checkpoints: 'enforce', mcpServers: ['nmap'], offline: true,
    },
  });
  assert.equal(res.status, 200);
  const rec = await waitFor(() => readRecords(app.recordDir)[0]);
  for (const tok of rec.args) {
    if (tok.startsWith('--')) assert.ok(GLOBAL_FLAGS.has(tok), `argv token outside the global flag set: ${tok}`);
  }
  assert.ok(rec.args.includes('--scope-file'), 'the ceiling must ride the representative launch');
});

// ---------------------------------------------------------------------------
// A-RESUME-1 — a resumed job relaunches under its original authorization
// ceiling (argv members round-trip; the scope file is re-materialized).
// ---------------------------------------------------------------------------

test('A-RESUME-1 unit: sanitizeLaunch keeps the ceiling and authArgs reproduces the argv; secrets stay excluded', (t) => {
  const { mod } = unitMod(t);
  const body = {
    mode: 'run', target: 'https://resume.example', name: 'resume-unit',
    auth: 'super-secret', roles: ['admin'], collectionData: '{"openapi":"3"}', creds: '/tmp/creds.yaml',
    capability: 'cap-token', inScope: ['10.0.0.0/24'], environment: 'production', policyProfile: 'ot',
    transport: 'socks5://127.0.0.1:1080', oobDomain: 'oob.example.com', oobHttp: '0.0.0.0:8080',
    oobDns: '0.0.0.0:5353', sms: 'webhook:https://hooks.example/x:1', intercept: 'burp',
    decisionBackend: 'laya', sandbox: 'kali-rolling', evasion: true,
    c2: true, c2Authorization: 'https://sow.example/1', c2Persistence: true, c2Lateral: true,
    scope: { hard: ['resume.example'], exclude: ['admin.resume.example'], allowDestructive: true, forbidden: ['f'] },
  };
  const launch = mod.sanitizeLaunch(body);
  for (const field of ['capability', 'inScope', 'environment', 'policyProfile', 'transport', 'oobDomain', 'oobHttp', 'oobDns', 'sms', 'intercept', 'decisionBackend', 'scope']) {
    assert.deepEqual(launch[field], body[field], `sanitizeLaunch must keep ${field}`);
  }
  for (const secret of ['auth', 'roles', 'collectionData', 'creds']) {
    assert.ok(!(secret in launch) || launch[secret] === undefined, `secret ${secret} must never persist`);
  }
  // authArgs over the sanitized launch reproduces the original argv on
  // exactly the enumerated members (scope re-materializes to scopePath).
  const p = '/tmp/resume.scope.yaml';
  assert.deepEqual(mod.authArgs({ ...launch, scopePath: p }), mod.authArgs({ ...body, scopePath: p }));
  const argv = mod.authArgs({ ...launch, scopePath: p });
  for (const [flag, value] of [
    ['--capability-token', 'cap-token'], ['--session-in-scope', '10.0.0.0/24'],
    ['--session-environment', 'production'], ['--session-policy', 'ot'],
    ['--transport', 'socks5://127.0.0.1:1080'], ['--oob-domain', 'oob.example.com'],
    ['--oob-http', '0.0.0.0:8080'], ['--oob-dns', '0.0.0.0:5353'],
    ['--sms', 'webhook:https://hooks.example/x:1'], ['--intercept', 'burp'],
    ['--decision-backend', 'laya'], ['--c2-authorization', 'https://sow.example/1'],
    ['--sandbox', 'kali-rolling'], ['--scope-file', p],
  ]) assert.ok(hasPair(argv, flag, value), `${flag} ${value} must round-trip through authArgs`);
  for (const flag of ['--c2-persistence', '--c2-lateral', '--c2', '--evasion']) {
    assert.ok(argv.includes(flag), `${flag} must round-trip through authArgs`);
  }
});

test('A-RESUME-1 integration: a seeded interrupted record resumes under its original ceiling', async (t) => {
  const app = fixture(t);
  const id = randomUUID();
  const scope = {
    hard: ['resume.example'], exclude: ['admin.resume.example'],
    observeOnly: ['login.resume.example'], allowDestructive: true, forbidden: ['rm -rf'],
  };
  const launch = {
    mode: 'run', target: 'https://resume.example', subscription: true,
    models: ['anthropic:claude-opus-4-8'], name: 'resume-integration',
    capability: 'cap-token', inScope: ['10.0.0.0/24'], environment: 'production', policyProfile: 'web',
    transport: 'socks5://127.0.0.1:1080', oobDomain: 'oob.example.com', oobHttp: '0.0.0.0:8080',
    oobDns: '0.0.0.0:5353', sms: 'webhook:https://hooks.example/x:1', intercept: 'burp',
    decisionBackend: 'laya', sandbox: 'kali-rolling', evasion: true,
    c2: true, c2Authorization: 'https://sow.example/1', c2Persistence: true, c2Lateral: true,
    scope,
  };
  fs.mkdirSync(path.join(app.configDir, 'web-jobs'), { recursive: true });
  fs.writeFileSync(path.join(app.configDir, 'web-jobs', `${id}.json`), JSON.stringify({
    id, interactive: true, done: false, target: launch.target, name: launch.name,
    launch, feedTail: [], savedAt: Date.now(), startedAt: Date.now(),
  }));
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const res = await app.request(`/api/exploit/${id}/resume`, { method: 'POST', headers: auth.headers });
  assert.equal(res.status, 200, JSON.stringify(await res.json()));
  const rec = await waitFor(() => readRecords(app.recordDir)[0]);
  for (const [flag, value] of [
    ['--capability-token', 'cap-token'], ['--session-in-scope', '10.0.0.0/24'],
    ['--session-environment', 'production'], ['--session-policy', 'web'],
    ['--transport', 'socks5://127.0.0.1:1080'], ['--oob-domain', 'oob.example.com'],
    ['--oob-http', '0.0.0.0:8080'], ['--oob-dns', '0.0.0.0:5353'],
    ['--sms', 'webhook:https://hooks.example/x:1'], ['--intercept', 'burp'],
    ['--decision-backend', 'laya'], ['--c2-authorization', 'https://sow.example/1'],
    ['--sandbox', 'kali-rolling'],
  ]) assert.ok(hasPair(rec.args, flag, value), `${flag} ${value} missing from resumed argv`);
  for (const flag of ['--c2-persistence', '--c2-lateral', '--c2', '--evasion', '--scope-file']) {
    assert.ok(rec.args.includes(flag), `${flag} missing from resumed argv`);
  }
  // The scope file is re-materialized on resume and its content is the golden.
  const mod = require(app.serverFile);
  assert.equal(rec.scope, mod.buildScopeYaml(scope), 're-materialized scope must match the golden');
});
