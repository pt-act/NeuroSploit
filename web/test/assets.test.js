'use strict';

// SEC-006 acceptance — target-derived execution paths onto the console origin:
// C1 run assets are neutral downloads, C2 config CRUD ignores body.id, C3 the
// config surface has zero inline handlers (A-ASSET-1..6).

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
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

// Fixture pattern of hardening.test.js: mkdtemp root, copied server,
// startServer({port:0}).
function fixture(t) {
  const root = fs.mkdtempSync(path.join(__dirname, '.assets-'));
  const serverFile = path.join(root, 'web', 'server.js');
  const configDir = path.join(root, '.neurosploit');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of ['server.js', 'keypool.js', 'keypool-schema.js', 'keypool-store.js', 'keypool-health.js', 'public/index.html', 'public/login.html']) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }
  const accounts = { admin: { username: randomUUID(), password: randomValue() } };
  fs.mkdirSync(configDir, { mode: 0o700 });
  fs.writeFileSync(path.join(configDir, 'auth-users.json'), JSON.stringify([
    storedUser(accounts.admin.username, 'admin', accounts.admin.password),
  ]), { mode: 0o600 });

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
  return { root, configDir, serverFile, accounts, output, setEnv, start, request };
}

async function login(app, account) {
  const response = await app.request('/api/auth/login', { method: 'POST', body: account });
  assert.equal(response.status, 200);
  const { token, role } = await response.json();
  return { role, headers: { Authorization: `Bearer ${token}` } };
}

// The body of one top-level `header { … }` function: up to its column-0 close.
function fnBody(src, header) {
  const at = src.indexOf(header);
  assert.notEqual(at, -1, `region anchor present: ${header}`);
  const end = src.indexOf('\n}', at);
  assert.notEqual(end, -1, `region close present: ${header}`);
  return src.slice(at, end + 2);
}

function plant(runDir, name, bytes) {
  const file = path.join(runDir, name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, bytes);
  return file;
}

const getAsset = (app, auth, run, rel) =>
  app.request(`/api/runs/${run}/asset/${rel}`, { headers: auth.headers });

test('A-ASSET-1 header matrix: every run asset is a neutral download', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const names = ['report.html', 'report.pdf', 'report.md', 'evil.svg', 'pocs/x.html', 'pocs/y.sh', 'screenshots/z.png'];
  for (const name of names) plant(path.join(app.root, 'runs', 'ns-sec006'), name, `bytes:${name}`);

  for (const name of names) {
    const res = await getAsset(app, auth, 'ns-sec006', name);
    assert.equal(res.status, 200, name);
    assert.equal(res.headers.get('content-type'), 'application/octet-stream', name);
    const base = name.split('/').pop();
    assert.equal(res.headers.get('content-disposition'), `attachment; filename="${base}"`, name);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff', name);
    assert.ok(res.headers.get('content-security-policy'), `${name}: CSP present`);
    assert.equal(await res.text(), `bytes:${name}`, name);
  }
});

test('A-ASSET-2 bytes + filename: sanitized basename, subdir dropped', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const runDir = path.join(app.root, 'runs', 'ns-sec006');
  plant(runDir, 'pocs/evil name<script>.sh', '#!/bin/sh\necho hostile\n');
  plant(runDir, 'pocs/sub/deep name.bin', 'nested-bytes');

  const res = await getAsset(app, auth, 'ns-sec006', 'pocs/evil%20name%3Cscript%3E.sh');
  assert.equal(res.status, 200);
  assert.equal(await res.text(), '#!/bin/sh\necho hostile\n', 'exact bytes round-trip');
  assert.equal(res.headers.get('content-disposition'), 'attachment; filename="evil_name_script_.sh"');

  const deep = await getAsset(app, auth, 'ns-sec006', 'pocs/sub/deep%20name.bin');
  assert.equal(deep.status, 200);
  assert.equal(await deep.text(), 'nested-bytes');
  assert.equal(deep.headers.get('content-disposition'), 'attachment; filename="deep_name.bin"', 'nested path yields the basename only');
});

test('A-ASSET-3 confinement regression (SEC-002 C6): escapes stay refused', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const runDir = path.join(app.root, 'runs', 'ns-sec006');
  fs.mkdirSync(runDir, { recursive: true });
  fs.writeFileSync(path.join(runDir, 'evidence.txt'), 'inside-run');
  const secret = path.join(app.root, 'outside-secret.txt');
  fs.writeFileSync(secret, 'outside');
  fs.symlinkSync(secret, path.join(runDir, 'leak.txt'));
  fs.symlinkSync('evidence.txt', path.join(runDir, 'inside-link.txt'));

  assert.equal((await getAsset(app, auth, 'ns-sec006', '..%2F..%2Foutside-secret.txt')).status, 403, 'traversal is refused');
  assert.equal((await getAsset(app, auth, 'ns-sec006', 'leak.txt')).status, 403, 'symlink out of the run dir is refused');
  assert.equal((await getAsset(app, auth, 'ns-sec006', 'inside-link.txt')).status, 200, 'symlink inside keeps working');
  assert.equal((await getAsset(app, auth, 'ns-sec006', 'missing.txt')).status, 404);
});

test('A-ASSET-4 id override matrix: body.id is discarded across the three collections', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const payloads = ['"x"', 'x\');alert(1);//', '&' + 'quot;', '0b8a7f2e-9c31-4d5a-8e2f-6a1b2c3d4e5f'];

  for (const collection of ['repos', 'domains', 'networks']) {
    for (const [i, id] of payloads.entries()) {
      const name = `sec006-${collection}-${i}`;
      const res = await app.request(`/api/config/${collection}`, { method: 'POST', headers: auth.headers, body: { id, name } });
      assert.equal(res.status, 200, `${collection} id=${id}`);
      const created = await res.json();
      assert.match(created.id, uuid, `${collection} id=${id}: stored id is a server UUID-v4`);
      assert.notEqual(created.id, id, `${collection} id=${id}: body.id discarded`);
      const list = await (await app.request(`/api/config/${collection}`, { headers: auth.headers })).json();
      const stored = list.find((e) => e.name === name);
      assert.ok(stored, `${collection} id=${id}: entry persisted`);
      assert.equal(stored.id, created.id, `${collection} id=${id}: stored id is the returned id`);
      assert.match(stored.id, uuid, `${collection} id=${id}: stored id is a server UUID-v4`);
    }
    const res = await app.request(`/api/config/${collection}`, { method: 'POST', headers: auth.headers, body: { name: `sec006-${collection}-noid` } });
    assert.equal(res.status, 200, `${collection}: body without id`);
    assert.match((await res.json()).id, uuid, `${collection}: body without id still gets a UUID`);
  }
});

test('A-ASSET-5 config gate: zero inline handlers in the config surface', () => {
  const src = fs.readFileSync(path.join(web, 'public', 'app.js'), 'utf8');

  // The four dead-template marker strings cover the six dead sites.
  for (const marker of [
    'onclick="deleteRepo(${jsq(r.id)})"',
    'onclick="deleteDomain(${jsq(d.id)})"',
    'onclick="deleteNetwork(${jsq(n.id)})"',
    'onclick="saveSettings()"',
  ]) assert.ok(!src.includes(marker), `dead-template marker absent: ${marker}`);

  // Region scan: the live config renderer bodies hold zero inline handlers.
  for (const header of [
    'async function loadIntegrations()',
    'function assetRows(items, cfg)',
    'function wireAssetRows(body, items, del, test)',
    'async function openProviderKeysModal()',
    'async function loadDomains()',
    'async function loadNetworks()',
    'async function loadRepos()',
    'async function loadSettings()',
  ]) assert.ok(!fnBody(src, header).includes('onclick='), `no onclick= in ${header}`);

  const lines = src.split('\n').filter((line) => line.includes('onclick='));
  assert.equal(lines.length, 12, 'grep -c \'onclick=\' web/public/app.js -> 12');
  const allow = /script-card-head|copy-btn|copyScript\(this|pc-copy|event\.stopPropagation\(\)/;
  for (const line of lines) assert.match(line, allow, `remaining site is a script/PoC card: ${line.slice(0, 80)}`);
});

test('A-ASSET-6 regression: syntax checks pass and no new dependencies', () => {
  for (const file of ['server.js', 'public/app.js']) {
    const check = childProcess.spawnSync(process.execPath, ['--check', path.join(web, file)], { encoding: 'utf8' });
    assert.equal(check.status, 0, `node --check ${file}: ${check.stderr}`);
  }
  const pkg = JSON.parse(fs.readFileSync(path.join(web, 'package.json'), 'utf8'));
  assert.deepEqual(pkg.dependencies || {}, {}, 'no new dependencies');
  assert.deepEqual(pkg.devDependencies || {}, {}, 'no new devDependencies');
});

// CONTROL-grep mutation (integrations.test.js TN-1..6 pattern): the marker must
// occur exactly once in the fixture copy before it is replaced. Tracked files
// are never written — the fixture copies server.js first.
function mutate(source, marker, replacement, label) {
  assert.equal(source.split(marker).length - 1, 1, `${label}: CONTROL-grep must find exactly one marker occurrence`);
  return source.replace(marker, replacement);
}

// SEC-024 (F-06) TN-7: delete the SEC-002 realpath guard (server.js:4481–4483)
// in the fixture copy — the symlink-out 403 probe must redden while the
// symlink-in probe stays green. The mutation swaps the realpath resolution for
// a pass-through binding so the copy keeps serving; everything else is
// untouched, which is what makes the two probe outcomes attributable to the
// guard alone.
test('SEC-024 TN-7 control: deleting the realpath guard reddens the symlink-out 403 probe while the symlink-in probe stays green', async (t) => {
  const app = fixture(t);
  const realpathGuard = 'const realFull = await fsp.realpath(full);\n    const realDir = await fsp.realpath(dir);\n    if (realFull !== realDir && !realFull.startsWith(realDir + path.sep)) { res.writeHead(403); res.end(); return; }';
  fs.writeFileSync(app.serverFile, mutate(fs.readFileSync(app.serverFile, 'utf8'), realpathGuard, 'const realFull = full;', 'SEC-024 TN-7'));
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const runDir = path.join(app.root, 'runs', 'ns-sec024');
  fs.mkdirSync(runDir, { recursive: true });
  fs.writeFileSync(path.join(runDir, 'evidence.txt'), 'inside-run');
  const secret = path.join(app.root, 'outside-secret.txt');
  fs.writeFileSync(secret, 'outside');
  fs.symlinkSync(secret, path.join(runDir, 'leak.txt'));
  fs.symlinkSync('evidence.txt', path.join(runDir, 'inside-link.txt'));

  const leak = await getAsset(app, auth, 'ns-sec024', 'leak.txt');
  assert.notEqual(leak.status, 403, 'SEC-024 TN-7 must redden: the symlink out of the run dir is no longer refused');
  assert.equal(leak.status, 200, 'the red state: the escape serves');
  assert.equal(await leak.text(), 'outside', 'the outside file leaks through the planted symlink');
  const inside = await getAsset(app, auth, 'ns-sec024', 'inside-link.txt');
  assert.equal(inside.status, 200, 'neighbor: the symlink inside the run dir keeps working');
  assert.equal(await inside.text(), 'inside-run');
  assert.equal((await getAsset(app, auth, 'ns-sec024', '..%2F..%2Foutside-secret.txt')).status, 403, 'neighbor: the lexical traversal check still refuses');
});

// SEC-024 (F-06) FP-7: the same probes through the production guard — the
// symlink-in probe (assets.test.js:179) is named and still green: the realpath
// containment is not a ban on in-tree symlinks.
test('SEC-024 FP-7: symlink-inside the run dir stays 200 under the production guard', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const runDir = path.join(app.root, 'runs', 'ns-sec024');
  fs.mkdirSync(runDir, { recursive: true });
  fs.writeFileSync(path.join(runDir, 'evidence.txt'), 'inside-run');
  const secret = path.join(app.root, 'outside-secret.txt');
  fs.writeFileSync(secret, 'outside');
  fs.symlinkSync(secret, path.join(runDir, 'leak.txt'));
  fs.symlinkSync('evidence.txt', path.join(runDir, 'inside-link.txt'));

  const inside = await getAsset(app, auth, 'ns-sec024', 'inside-link.txt');
  assert.equal(inside.status, 200, 'FP-7: the in-tree symlink serves — the guard is not a ban on symlinks');
  assert.equal(await inside.text(), 'inside-run');
  assert.equal((await getAsset(app, auth, 'ns-sec024', 'leak.txt')).status, 403, 'neighbor: the escape is still refused');
});
