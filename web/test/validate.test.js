'use strict';

// SEC-002 acceptance — wizard input validation: C1 mode allowlist + rawArgs
// shape, C2 positional guard, C3 field-enumerated scalar/array/numeric guards,
// C4 path confinement, C5 temp materialization, C6 run-asset containment.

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

function fixture(t, overrides = {}) {
  const root = fs.mkdtempSync(path.join(__dirname, '.validate-'));
  const serverFile = path.join(root, 'web', 'server.js');
  const configDir = path.join(root, '.neurosploit');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of ['server.js', 'keypool.js', 'keypool-schema.js', 'keypool-store.js', 'keypool-health.js', 'public/index.html', 'public/login.html']) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }
  // Extra operator identities: the launch rate limit is 6/min per username,
  // and the acceptance matrices launch far more than that per fixture.
  const accounts = {
    admin: { username: randomUUID(), password: randomValue() },
    operator: { username: randomUUID(), password: randomValue() },
    viewer: { username: randomUUID(), password: randomValue() },
    ops: Array.from({ length: 4 }, () => ({ username: randomUUID(), password: randomValue() })),
  };
  const users = [
    storedUser(accounts.admin.username, 'admin', accounts.admin.password),
    storedUser(accounts.operator.username, 'operator', accounts.operator.password),
    storedUser(accounts.viewer.username, 'viewer', accounts.viewer.password),
    ...accounts.ops.map((op) => storedUser(op.username, 'operator', op.password)),
  ];
  fs.mkdirSync(configDir, { mode: 0o700 });
  fs.writeFileSync(path.join(configDir, 'auth-users.json'), JSON.stringify(users), { mode: 0o600 });

  const fakeBin = path.join(root, 'fixture-bin');
  fs.writeFileSync(fakeBin, 'not an executable');
  const env = {
    NS_JWT_SECRET: randomValue(), NS_DEFAULT_PASSWORD: undefined,
    NEUROSPLOIT_WEB_HOST: undefined, NEUROSPLOIT_WEB_AUTH: undefined,
    NEUROSPLOIT_WEB_TRUSTED_HOSTS: undefined, NEUROSPLOIT_WEB_TRUST_LOOPBACK_PROXY: undefined,
    NEUROSPLOIT_WEB_JOB_TTL_MIN: undefined, NEUROSPLOIT_WEB_REPL_IDLE_MIN: undefined,
    NEUROSPLOIT_WEB_PATH_ROOT: undefined,
    NS_PG_USER: undefined, POSTGRES_USER: undefined, DATABASE_URL: undefined,
    NEUROSPLOIT_BIN: fakeBin, PATH: '',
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
  const url = () => `http://127.0.0.1:${server.address().port}`;
  return { root, configDir, serverFile, accounts, output, setEnv, start, request, url };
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
  const order = [app.accounts.admin, ...app.accounts.ops, app.accounts.operator];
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

// ---------------------------------------------------------------------------
// Unit — validateLaunch, exported for direct tests
// ---------------------------------------------------------------------------

test('C1 mode allowlist: unsupported modes are refused, exact string match', (t) => {
  const { mod } = unitMod(t);
  for (const body of [{ mode: 'mcp' }, { mode: 'skills' }, { mode: 'internal' }, { mode: 'AI' }, { mode: 'MCP' }, { mode: 5 }, { mode: {} }]) {
    assert.throws(() => mod.validateLaunch(body), (err) => {
      assert.equal(err.status, 400);
      assert.equal(err.message, 'unsupported mode');
      return true;
    });
  }
  mod.validateLaunch({ mode: 'run', target: 'http://a.example' }); // ok
  mod.validateLaunch({ target: 'http://a.example' }); // absent mode behaves as run
  mod.validateLaunch({ mode: 'pr', rawArgs: ['pr', 'owner/repo', '12'] });
});

test('C1 pr rawArgs shape: exactly 3 strings, no dot segments, no dash elements', (t) => {
  const { mod } = unitMod(t);
  const bad = [
    { mode: 'pr' },
    { mode: 'pr', rawArgs: 'pr a/b 12' },
    { mode: 'pr', rawArgs: ['pr', 'a/b', '12', '--comment'] },
    { mode: 'pr', rawArgs: ['pr', 'a', '12'] },
    { mode: 'pr', rawArgs: ['pr', 'a/b/c', '12'] },
    { mode: 'pr', rawArgs: ['pr', 'a/b', '0'] },
    { mode: 'pr', rawArgs: ['pr', 'a/b', '-1'] },
    { mode: 'pr', rawArgs: ['pr', 'a/b', '01'] },
    { mode: 'pr', rawArgs: ['pr', 'a/b', '-x'] },
    { mode: 'pr', rawArgs: ['pr', 'a/..', '12'] },
    { mode: 'pr', rawArgs: ['pr', './b', '12'] },
    { mode: 'pr', rawArgs: ['pr', '../b', '12'] },
    { mode: 'pr', rawArgs: ['pr', 'a/.', '12'] },
    { mode: 'pr', rawArgs: ['x', 'a/b', '12'] },
    { mode: 'pr', rawArgs: ['pr', 'a/b', 12] },
  ];
  for (const body of bad) {
    assert.throws(() => mod.validateLaunch(body), (err) => {
      assert.equal(err.status, 400);
      assert.equal(err.message, 'invalid pr request');
      return true;
    }, JSON.stringify(body));
  }
  for (const body of [{ mode: 'run', target: 'http://a', rawArgs: ['pr', 'a/b', '1'] }, { rawArgs: ['pr', 'a/b', '1'] }]) {
    assert.throws(() => mod.validateLaunch(body), (err) => {
      assert.equal(err.status, 400);
      assert.equal(err.message, 'rawArgs is only accepted for mode pr');
      return true;
    });
  }
});

test('C2 positional guard: argv[2] values may not become flags', (t) => {
  const { mod } = unitMod(t);
  expect400(() => mod.validateLaunch({ target: '--offline' }), 'target');
  expect400(() => mod.validateLaunch({ mode: 'whitebox', repo: '--research' }), 'repo');
  expect400(() => mod.validateLaunch({ mode: 'mobile', artifactPath: '--x' }), 'artifactPath');
  const body = { target: '  http://a  ' };
  mod.validateLaunch(body);
  assert.equal(body.target, 'http://a', 'strings are trimmed in place');
  mod.validateLaunch({ target: '/absolute/whitebox/path' }); // leading / stays legal
});

test('C3 CRLF/NUL guard: every scripted string field refuses CR, LF, NUL', (t) => {
  const { mod } = unitMod(t);
  const cases = [
    ['target', { target: 'http://a\r\n/proxy http://evil' }],
    ['target', { target: 'http://a\nb' }],
    ['target', { target: 'http://a\0b' }],
    ['repo', { repo: 'a/b\r\n/quit' }],
    ['artifactPath', { artifactPath: 'x\r\ny' }],
    ['focus', { focus: 'x\r\ny' }],
    ['objective', { objective: 'x\r\ny' }],
    ['models', { models: ['gpt\r\n/quit'] }],
    ['classes', { classes: 'x\r\ny' }],
    ['inScope', { inScope: ['x\r\ny'] }],
    ['creds', { creds: 'x\r\ny' }],
    ['collectionPath', { collectionPath: 'x\r\ny' }],
    ['cloudLabel', { cloudLabel: 'x\r\ny' }],
    ['outOfScope', { outOfScope: 'x\r\ny' }],
    ['name', { name: 'x\0y' }],
  ];
  for (const [field, body] of cases) expect400(() => mod.validateLaunch(body), field);
  const long = { target: 'a'.repeat(2049) };
  expect400(() => mod.validateLaunch(long), 'target');
});

test('C3 numeric guard: number|string, non-empty, finite — arrays/bool/empty refused', (t) => {
  const { mod } = unitMod(t);
  const fields = ['votes', 'chainDepth', 'recon', 'maxAgents', 'tokenLimit', 'samplePerRoute', 'deepTestLimit'];
  for (const field of fields) {
    for (const bad of ['1\r\n/quit', 'Infinity', '-Infinity', 'abc', '0x', ['1'], [1], '', '   ', true, false, {}, NaN, Infinity]) {
      expect400(() => mod.validateLaunch({ [field]: bad }), field);
    }
    const a = { [field]: 5 };
    mod.validateLaunch(a);
    assert.equal(a[field], 5);
    const b = { [field]: '5' };
    mod.validateLaunch(b);
    assert.equal(b[field], 5, `${field}: "5" coerces to the finite number 5`);
    const c = { [field]: ' 7 ' };
    mod.validateLaunch(c);
    assert.equal(c[field], 7);
    const d = { [field]: null };
    mod.validateLaunch(d);
    assert.equal(d[field], null, 'null is treated as absent');
  }
});

test('C3 enums: checkpoints off|record|enforce; decisionBackend typesafe|laya', (t) => {
  const { mod } = unitMod(t);
  expect400(() => mod.validateLaunch({ checkpoints: 'record\r\n/quit' }), 'checkpoints');
  expect400(() => mod.validateLaunch({ checkpoints: 'Record' }), 'checkpoints');
  expect400(() => mod.validateLaunch({ checkpoints: 5 }), 'checkpoints');
  for (const v of ['off', 'record', 'enforce']) mod.validateLaunch({ checkpoints: v });
  const absent = {};
  mod.validateLaunch(absent);
  assert.equal(absent.checkpoints, undefined, 'absent stays absent — buildArgs applies the record default');
  // Top-level decisionBackend rides into authArgs as --decision-backend.
  expect400(() => mod.validateLaunch({ decisionBackend: 'evil' }), 'decisionBackend');
  expect400(() => mod.validateLaunch({ decisionBackend: 'TypeSafe' }), 'decisionBackend');
  expect400(() => mod.validateLaunch({ decisionBackend: '' }), 'decisionBackend');
  for (const v of ['typesafe', 'laya']) mod.validateLaunch({ decisionBackend: v });
});

test('type enforcement: scalars are strings, lists are arrays of strings — 400 named, never 500', (t) => {
  const { mod } = unitMod(t);
  const bad = [
    ['target', { target: 5 }],
    ['repo', { repo: {} }],
    ['focus', { focus: ['a'] }],
    ['models', { models: 'gpt' }],
    ['models', { models: [5] }],
    ['agents', { agents: {} }],
    ['compliance', { compliance: [true] }],
    ['inScope', { inScope: 'a' }],
    ['classes', { classes: [1] }],
    ['outOfScope', { outOfScope: { a: 1 } }],
    ['name', { name: false }],
    ['auth', { auth: 5 }],
    ['roles', { roles: 5 }],
    ['collectionData', { collectionData: 5 }],
  ];
  for (const [field, body] of bad) expect400(() => mod.validateLaunch(body), field);
  expect400(() => mod.validateLaunch(null), 'body');
  expect400(() => mod.validateLaunch([1]), 'body');
  expect400(() => mod.validateLaunch('x'), 'body');
  mod.validateLaunch({
    models: ['gpt'], agents: ['recon'], compliance: ['pci'], inScope: ['x'],
    classes: ['web'], outOfScope: 'oos', auth: 'X-Test: 1', roles: [{ name: 'r', header: 'h' }],
    collectionData: '{"info":{}}', target: 'http://a.example',
  });
  expect400(() => mod.validateLaunch({ models: Array.from({ length: 65 }, () => 'x') }), 'models');
});

// ---------------------------------------------------------------------------
// HTTP — the boundary itself
// ---------------------------------------------------------------------------

test('mode allowlist at the HTTP boundary; absent mode behaves as run', async (t) => {
  const app = fixture(t);
  await app.start();
  const send = launcher(app);
  for (const mode of ['mcp', 'skills', 'internal', 'AI']) {
    const res = await send({ mode, target: 'http://a.example' });
    const out = await res.json();
    assert.equal(res.status, 400);
    assert.equal(out.error, 'unsupported mode');
  }
  const ok = await send({ target: 'http://a.example' });
  assert.equal(ok.status, 200);
  const out = await ok.json();
  assert.equal(typeof out.id, 'string');
  assert.equal(out.interactive, true, 'absent mode launches like run');
});

test('nine modes launch 200 with an explicit mode per row', async (t) => {
  const app = fixture(t);
  await app.start();
  const send = launcher(app);
  // Mobile first needs an uploaded artifact (raw-body upload).
  const auth = await login(app, app.accounts.admin);
  const upRes = await fetch(`${app.url()}/api/upload?name=dummy.bin`, {
    method: 'POST', headers: auth.headers, body: Buffer.from('not an executable'),
    signal: AbortSignal.timeout(5000),
  });
  assert.equal(upRes.status, 200);
  const uploaded = await upRes.json();
  const rows = [
    { body: { mode: 'run', target: 'http://a.example' }, interactive: true },
    { body: { mode: 'whitebox', repo: 'a/b' }, interactive: true },
    { body: { mode: 'greybox', repo: 'a/b', target: 'http://a.example' }, interactive: true },
    { body: { mode: 'host', target: '192.0.2.1' }, interactive: false },
    { body: { mode: 'network', target: '192.0.2.0/24' }, interactive: false },
    { body: { mode: 'ad', target: 'corp.example' }, interactive: false },
    { body: { mode: 'aitest', target: 'http://a.example' }, interactive: false },
    { body: { mode: 'cloud', cloudProvider: 'aws' }, interactive: false },
    { body: { mode: 'mobile', artifactPath: uploaded.path }, interactive: false },
  ];
  for (const row of rows) {
    const res = await send(row.body);
    const out = await res.json();
    assert.equal(res.status, 200, `${row.body.mode}: ${JSON.stringify(out)}`);
    assert.equal(typeof out.id, 'string');
    assert.equal(out.interactive, row.interactive, `${row.body.mode} launch path`);
  }
});

test('pr rawArgs shape at the HTTP boundary', async (t) => {
  const app = fixture(t);
  await app.start();
  const send = launcher(app);
  const ok = await send({ mode: 'pr', rawArgs: ['pr', 'owner/repo', '12'], target: 'owner/repo#12' });
  assert.equal(ok.status, 200);
  for (const rawArgs of [undefined, ['pr', 'a/b', '12', '--comment'], ['pr', 'ab', '12'], ['pr', 'a/b', '0'], ['pr', 'a/b', '-1'], ['pr', 'a/b', '-x'], ['pr', 'a/..', '12'], ['pr', './b', '12'], ['pr', '../b', '12']]) {
    const res = await send({ mode: 'pr', rawArgs, target: 'owner/repo#12' });
    const out = await res.json();
    assert.equal(res.status, 400, `rawArgs ${JSON.stringify(rawArgs)}`);
    assert.equal(out.error, 'invalid pr request');
  }
  const stray = await send({ mode: 'run', target: 'http://a.example', rawArgs: ['pr', 'a/b', '1'] });
  assert.equal(stray.status, 400);
  assert.equal((await stray.json()).error, 'rawArgs is only accepted for mode pr');
});

test('positional guard at the HTTP boundary names the field', async (t) => {
  const app = fixture(t);
  await app.start();
  const send = launcher(app);
  const dash = await send({ target: '--offline' });
  assert.equal(dash.status, 400);
  assert.equal((await dash.json()).error, 'target: must not start with -');
  const repo = await send({ mode: 'whitebox', repo: '--research' });
  await expect400Http(repo, 'repo');
  const ok = await send({ target: 'http://a' });
  assert.equal(ok.status, 200);
});

test('CRLF guard at the HTTP boundary names the field', async (t) => {
  const app = fixture(t);
  await app.start();
  const send = launcher(app);
  const cases = [
    ['target', { mode: 'run', target: 'http://a\r\n/proxy http://evil' }],
    ['focus', { mode: 'run', target: 'http://a.example', focus: 'x\r\n/quit' }],
    ['objective', { mode: 'run', target: 'http://a.example', objective: 'x\r\ny' }],
    ['repo', { mode: 'whitebox', repo: 'a/b\r\n/quit' }],
    ['models', { mode: 'run', target: 'http://a.example', models: ['gpt\r\n/quit'] }],
    ['classes', { mode: 'run', target: 'http://a.example', classes: 'x\r\ny' }],
    ['inScope', { mode: 'run', target: 'http://a.example', inScope: ['x\r\ny'] }],
    ['creds', { mode: 'run', target: 'http://a.example', creds: 'x\r\ny' }],
    ['collectionPath', { mode: 'run', target: 'http://a.example', collectionPath: 'x\r\ny' }],
    ['cloudLabel', { mode: 'cloud', cloudProvider: 'aws', cloudLabel: 'x\r\ny' }],
    ['target', { mode: 'run', target: 'http://a\0b' }],
    ['target', { mode: 'run', target: 'http://a\nb' }],
  ];
  for (const [field, body] of cases) await expect400Http(await send(body), field);
});

test('numeric guard at the HTTP boundary: bad values 400 naming the field', async (t) => {
  const app = fixture(t);
  await app.start();
  const send = launcher(app);
  const fields = ['votes', 'chainDepth', 'recon', 'maxAgents', 'tokenLimit', 'samplePerRoute', 'deepTestLimit'];
  for (const field of fields) {
    for (const bad of ['1\r\n/quit', ['1']]) {
      await expect400Http(await send({ mode: 'host', target: 'http://num.example', [field]: bad }), field);
    }
  }
  await expect400Http(await send({ mode: 'host', target: 'http://num.example', votes: [1] }), 'votes');
  await expect400Http(await send({ mode: 'host', target: 'http://num.example', votes: '' }), 'votes');
  await expect400Http(await send({ mode: 'host', target: 'http://num.example', votes: true }), 'votes');
});

test('numeric guard at the HTTP boundary: 5 and "5" launch (coerced)', async (t) => {
  const app = fixture(t);
  await app.start();
  const send = launcher(app);
  const fields = ['votes', 'chainDepth', 'recon', 'maxAgents', 'tokenLimit', 'samplePerRoute', 'deepTestLimit'];
  for (const field of fields) {
    for (const good of [5, '5']) {
      const res = await send({ mode: 'host', target: `http://${field}-${good}.example`, [field]: good });
      assert.equal(res.status, 200, `${field}=${JSON.stringify(good)}: ${JSON.stringify(await res.clone().json())}`);
    }
  }
});

test('checkpoints and decisionBackend enums at the HTTP boundary', async (t) => {
  const app = fixture(t);
  await app.start();
  const send = launcher(app);
  await expect400Http(await send({ mode: 'host', target: 'http://a.example', checkpoints: 'record\r\n/quit' }), 'checkpoints');
  await expect400Http(await send({ mode: 'host', target: 'http://a.example', decisionBackend: 'evil' }), 'decisionBackend');
  for (const body of [
    { checkpoints: 'record' }, { checkpoints: 'off' }, { checkpoints: 'enforce' },
    { decisionBackend: 'typesafe' }, { decisionBackend: 'laya' },
  ]) {
    const res = await send({ mode: 'host', target: `http://${JSON.stringify(body)}.example`, ...body });
    assert.equal(res.status, 200, JSON.stringify(body));
  }
});

test('type enforcement at the HTTP boundary is 400 naming the field, never 500', async (t) => {
  const app = fixture(t);
  await app.start();
  const send = launcher(app);
  const cases = [
    ['target', { mode: 'run', target: 5 }],
    ['models', { mode: 'run', target: 'http://a.example', models: 'gpt' }],
    ['models', { mode: 'run', target: 'http://a.example', models: [5] }],
    ['votes', { mode: 'host', target: 'http://a.example', votes: [1] }],
    ['roles', { mode: 'host', target: 'http://a.example', auth: 'X: 1', roles: 5 }],
    ['collectionData', { mode: 'host', target: 'http://a.example', collectionData: 5 }],
    ['auth', { mode: 'host', target: 'http://a.example', auth: 5 }],
  ];
  for (const [field, body] of cases) await expect400Http(await send(body), field);
});

test('C4 path confinement matrix for creds and collectionPath', async (t) => {
  const app = fixture(t);
  await app.start();
  const send = launcher(app);
  fs.writeFileSync(path.join(app.root, 'creds-in-root.yaml'), 'x: 1\n');
  fs.writeFileSync(path.join(app.root, 'coll-in-root.json'), '{}');
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sec002-out-'));
  const outside = path.join(outsideDir, 'secret.yaml');
  fs.writeFileSync(outside, 'secret: 1\n');
  const escapeLink = path.join(app.root, 'escape.yaml');
  fs.symlinkSync(outside, escapeLink);
  const dirInRoot = path.join(app.root, 'a-directory');
  fs.mkdirSync(dirInRoot);
  t.after(() => fs.rmSync(outsideDir, { recursive: true, force: true }));

  for (const field of ['creds', 'collectionPath']) {
    const inRoot = field === 'creds' ? 'creds-in-root.yaml' : 'coll-in-root.json';
    const bad = [
      '/etc/passwd',
      '../../secret.yaml',
      escapeLink,
      dirInRoot,
      path.join(app.root, 'no-such-file'),
    ];
    for (const value of bad) {
      const res = await send({ mode: 'host', target: `http://${field}-bad.example`, [field]: value });
      await expect400Http(res, field);
    }
    for (const value of [path.join(app.root, inRoot), inRoot]) {
      const res = await send({ mode: 'host', target: `http://${field}-${value.length}-ok.example`, [field]: value });
      assert.equal(res.status, 200, `${field}=${value}: ${JSON.stringify(await res.clone().json())}`);
    }
  }
});

test('C4: NEUROSPLOIT_WEB_PATH_ROOT extends the roots; a dead root warns and the rest work', async (t) => {
  const extra = fs.mkdtempSync(path.join(os.tmpdir(), 'sec002-extra-'));
  fs.writeFileSync(path.join(extra, 'creds.yaml'), 'x: 1\n');
  fs.writeFileSync(path.join(extra, 'coll.json'), '{}');
  t.after(() => fs.rmSync(extra, { recursive: true, force: true }));

  // With the env root set, its files are accepted.
  const app1 = fixture(t, { NEUROSPLOIT_WEB_PATH_ROOT: extra });
  await app1.start();
  const send1 = launcher(app1);
  for (const [field, value] of [['creds', path.join(extra, 'creds.yaml')], ['collectionPath', path.join(extra, 'coll.json')]]) {
    const res = await send1({ mode: 'host', target: `http://extra-${field}.example`, [field]: value });
    assert.equal(res.status, 200, `${field}: ${JSON.stringify(await res.clone().json())}`);
  }

  // A second fixture started without the env var re-reads it and refuses.
  const app2 = fixture(t);
  await app2.start();
  const send2 = launcher(app2);
  for (const [field, value] of [['creds', path.join(extra, 'creds.yaml')], ['collectionPath', path.join(extra, 'coll.json')]]) {
    await expect400Http(await send2({ mode: 'host', target: `http://noextra-${field}.example`, [field]: value }), field);
  }
});

test('C4: a nonexistent NEUROSPLOIT_WEB_PATH_ROOT warns once and the other roots keep working', async (t) => {
  const dead = path.join(os.tmpdir(), 'sec002-nope-' + randomBytes(4).toString('hex'));
  const app = fixture(t, { NEUROSPLOIT_WEB_PATH_ROOT: dead });
  await app.start();
  const send = launcher(app);
  fs.writeFileSync(path.join(app.root, 'creds-in-root.yaml'), 'x: 1\n');
  const res = await send({ mode: 'host', target: 'http://deadroot.example', creds: 'creds-in-root.yaml' });
  assert.equal(res.status, 200, JSON.stringify(await res.clone().json()));
  assert.ok(app.output.some((line) => line.includes('skipping missing root')), 'the dead root is skipped with a warning');
});

test('C4 unit: __resetConfineRoots re-reads NEUROSPLOIT_WEB_PATH_ROOT within one module load', async (t) => {
  const extra = fs.mkdtempSync(path.join(os.tmpdir(), 'sec002-extra-'));
  const file = path.join(extra, 'creds.yaml');
  fs.writeFileSync(file, 'x: 1\n');
  t.after(() => fs.rmSync(extra, { recursive: true, force: true }));
  const { mod } = unitMod(t);
  await assert.rejects(() => mod.confinePath(file, 'creds'), (err) => err.status === 400 && err.message.includes('creds'));
  process.env.NEUROSPLOIT_WEB_PATH_ROOT = extra;
  t.after(() => delete process.env.NEUROSPLOIT_WEB_PATH_ROOT);
  mod.__resetConfineRoots();
  assert.equal(await mod.confinePath(file, 'creds'), fs.realpathSync(file));
});

test('C5 unit seam: 0700 temp dir, 0600 files, exact idempotent cleanup', async (t) => {
  const { app, mod } = unitMod(t);
  const dir = mod.tempMaterialDir();
  assert.match(path.basename(dir), /^neurosploit-web-/);
  assert.equal(fs.statSync(dir).mode & 0o077, 0, 'the mkdtemp dir is 0700');
  const id = randomUUID();
  const scopeFile = await mod.materializeScope({ scope: { hard: ['http://a.example'] } }, id);
  const credsFile = await mod.materializeCreds({ auth: 'X-Test: 1' }, id);
  const collFile = await mod.materializeCollection({ collectionData: '{"info":{}}' }, id);
  for (const file of [scopeFile, credsFile, collFile]) {
    assert.equal(path.dirname(file), dir);
    assert.equal(fs.statSync(file).mode & 0o077, 0, `${file} is 0600`);
  }
  // A user-supplied file outside the temp dir is never removed.
  fs.writeFileSync(path.join(app.root, 'user-creds.yaml'), 'x: 1\n');
  const userFile = await mod.materializeCreds({ creds: 'user-creds.yaml' }, randomUUID());
  assert.equal(userFile, fs.realpathSync(path.join(app.root, 'user-creds.yaml')));
  await mod.cleanupJobTemp(id);
  for (const file of [scopeFile, credsFile, collFile]) assert.ok(!fs.existsSync(file), `${file} removed`);
  await mod.cleanupJobTemp(id); // second call is a no-op
  assert.ok(fs.existsSync(path.join(app.root, 'user-creds.yaml')), 'user file untouched');
});

test('C5: repeated startServer in one module load reuses one temp dir', async (t) => {
  const app = fixture(t);
  delete require.cache[app.serverFile];
  const mod = require(app.serverFile);
  const first = mod.tempMaterialDir();
  const s1 = mod.startServer({ port: 0 });
  await once(s1, 'listening');
  const s2 = mod.startServer({ port: 0 });
  await once(s2, 'listening');
  assert.equal(mod.tempMaterialDir(), first, 'no second mkdtemp');
  for (const s of [s1, s2]) { s.close(); s.closeAllConnections(); }
});

test('C5 integration: three job files materialize 0600 and vanish at job close', async (t) => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'sec002-sleep-'));
  const stub = path.join(scratch, 'sleep-stub');
  fs.writeFileSync(stub, '#!/bin/sh\nexec sleep 300\n');
  fs.chmodSync(stub, 0o755);
  t.after(() => fs.rmSync(scratch, { recursive: true, force: true }));
  // PATH must reach sleep for the stub to actually hold the job open.
  const app = fixture(t, { NEUROSPLOIT_BIN: stub, PATH: '/usr/bin:/bin' });
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const res = await app.request('/api/exploit', {
    method: 'POST', headers: auth.headers,
    body: {
      mode: 'host', target: '192.0.2.1',
      auth: 'X-Test: 1',
      collectionData: '{"info":{"name":"sec002"}}',
      scope: { hard: ['http://a.example'] },
    },
  });
  assert.equal(res.status, 200, JSON.stringify(await res.clone().json()));
  const { id } = await res.json();
  const mod = require(app.serverFile);
  const dir = mod.tempMaterialDir();
  const names = [`${id}.creds.yaml`, `${id}.collection.json`, `${id}.scope.yaml`];
  for (const name of names) {
    const file = path.join(dir, name);
    assert.ok(fs.existsSync(file), `${name} exists while the job runs`);
    assert.equal(fs.statSync(file).mode & 0o077, 0, `${name} is 0600`);
  }
  // The test stops the child itself — no leaked sleep.
  const stop = await app.request(`/api/exploit/${id}/stop`, { method: 'POST', headers: auth.headers });
  assert.equal(stop.status, 200);
  let done = false;
  for (let i = 0; i < 100 && !done; i += 1) {
    const snap = await (await app.request(`/api/exploit/${id}`, { headers: auth.headers })).json();
    done = snap.done;
    if (!done) await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(done, 'the job reaches done after stop');
  for (const name of names) assert.ok(!fs.existsSync(path.join(dir, name)), `${name} removed at job close`);
});

test('checkpoints absent: the one-shot argv carries the record default', async (t) => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'sec002-stub-'));
  const argLog = path.join(scratch, 'args.log');
  const stub = path.join(scratch, 'record-stub');
  fs.writeFileSync(stub, `#!/bin/sh\nprintf '%s\\n' "$@" > '${argLog}'\nexit 0\n`);
  fs.chmodSync(stub, 0o755);
  t.after(() => fs.rmSync(scratch, { recursive: true, force: true }));
  const app = fixture(t, { NEUROSPLOIT_BIN: stub });
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const res = await app.request('/api/exploit', { method: 'POST', headers: auth.headers, body: { mode: 'host', target: '192.0.2.5' } });
  assert.equal(res.status, 200);
  const { id } = await res.json();
  for (let i = 0; i < 50; i += 1) {
    const snap = await (await app.request(`/api/exploit/${id}`, { headers: auth.headers })).json();
    if (snap.done) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  const argv = fs.readFileSync(argLog, 'utf8').trim().split('\n');
  const at = argv.indexOf('--checkpoints');
  assert.notEqual(at, -1, `argv should carry --checkpoints: ${argv.join(' ')}`);
  assert.equal(argv[at + 1], 'record');
});

test('C6 run-asset containment: traversal and symlink escapes are refused', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const runDir = path.join(app.root, 'runs', 'ns-sec002');
  fs.mkdirSync(runDir, { recursive: true });
  fs.writeFileSync(path.join(runDir, 'evidence.txt'), 'inside-run');
  const secret = path.join(app.root, 'outside-secret.txt');
  fs.writeFileSync(secret, 'outside');
  fs.symlinkSync(secret, path.join(runDir, 'leak.txt'));
  fs.symlinkSync('evidence.txt', path.join(runDir, 'inside-link.txt'));
  const get = (rel) => app.request(`/api/runs/ns-sec002/asset/${rel}`, { headers: auth.headers });

  const good = await get('evidence.txt');
  assert.equal(good.status, 200);
  assert.equal(await good.text(), 'inside-run');
  assert.equal((await get('inside-link.txt')).status, 200, 'a symlink that stays inside keeps working');
  assert.equal((await get('leak.txt')).status, 403, 'a symlink out of the run dir is refused');
  const traversal = await get('..%2F..%2Foutside-secret.txt');
  assert.equal(traversal.status, 403, 'traversal is refused');
  assert.equal((await get('missing.txt')).status, 404);
});
