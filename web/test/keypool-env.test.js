'use strict';

// SEC-025a acceptance tests at the web-console boundary: shared-reader key
// status on /api/custom-providers and /api/keys, BIN child-env provenance
// (pool-backed scalars suppressed, env-only kept), empty/quarantine retain
// env, and the untouched MCP / third-party CLI children keep their env.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { once } = require('node:events');
const { randomBytes, randomUUID, scryptSync } = require('node:crypto');
const { test } = require('node:test');

const web = path.resolve(__dirname, '..');
// Captured before any test stubs globalThis.fetch (probe stubs below pass
// loopback traffic through to the real server fetch).
const realFetch = globalThis.fetch;

function fixture(t) {
  const root = fs.mkdtempSync(path.join(__dirname, '.keypool-env-'));
  const configDir = path.join(root, '.neurosploit');
  const serverFile = path.join(root, 'web', 'server.js');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  fs.mkdirSync(path.join(root, 'agents_md', 'vulns'), { recursive: true });
  for (const file of ['server.js', 'keypool.js', 'keypool-schema.js', 'keypool-store.js', 'keypool-health.js', 'public/index.html', 'public/login.html']) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }
  fs.mkdirSync(configDir, { mode: 0o700 });
  const admin = { username: randomUUID(), password: randomBytes(32).toString('base64url') };
  const salt = randomBytes(16);
  fs.writeFileSync(path.join(configDir, 'auth-users.json'), JSON.stringify([{
    username: admin.username, role: 'admin', sessionVersion: randomUUID(),
    password: `${salt.toString('hex')}:${scryptSync(admin.password, salt, 64).toString('hex')}`,
  }]), { mode: 0o600 });

  // The fake BIN answers `key detect` by writing its own env to $DUMP_FILE (so
  // a test can read exactly what the child saw) and printing a valid, empty
  // DetectOutcome as the one JSON line the route parses. The detect response no
  // longer carries the env — SEC-025c sanitizes it to the DetectOutcome shape —
  // so the child env is read back from the dump file, not the HTTP body.
  const fakeBin = path.join(root, 'fake-neurosploit');
  fs.writeFileSync(fakeBin, `#!${process.execPath}\n` +
    `const fs = require('fs');\n` +
    `if (process.env.DUMP_FILE) fs.writeFileSync(process.env.DUMP_FILE, JSON.stringify(process.env));\n` +
    `process.stdout.write(JSON.stringify({ detected: [], note: '', contacted: [], candidates: [], rejected: [] }));\n`,
  { mode: 0o755 });

  const env = {
    NS_JWT_SECRET: randomBytes(32).toString('base64url'),
    NS_DEFAULT_USER: undefined, NS_DEFAULT_PASSWORD: undefined,
    NEUROSPLOIT_WEB_HOST: undefined, NEUROSPLOIT_WEB_AUTH: undefined,
    NEUROSPLOIT_WEB_TRUSTED_HOSTS: undefined, NEUROSPLOIT_WEB_TRUST_LOOPBACK_PROXY: undefined,
    NS_PG_USER: undefined, POSTGRES_USER: undefined, DATABASE_URL: undefined,
    NEUROSPLOIT_BIN: fakeBin, PATH: '',
    GROQ_API_KEY: undefined, GEMINI_API_KEY: undefined, GOOGLE_API_KEY: undefined,
    NEUROSPLOIT_CUSTOM_ACME_API_KEY: undefined, XAI_API_KEY: undefined, DUMP_FILE: undefined,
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
  async function start() {
    delete require.cache[serverFile];
    server = require(serverFile).startServer({ port: 0 });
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
  async function login() {
    const response = await request('/api/auth/login', { method: 'POST', body: admin });
    assert.equal(response.status, 200);
    const { token } = await response.json();
    return { headers: { Authorization: `Bearer ${token}` } };
  }
  const keypool = require(path.join(root, 'web', 'keypool.js'));
  return { root, configDir, keypool, output, setEnv, start, request, login };
}

test('key_set on /api/custom-providers and /api/keys tracks 0/1/many entries, then quarantines', async (t) => {
  const app = fixture(t);
  // The legacy POST always embeds a read-only probe now; stub provider probes so
  // they resolve instantly (loopback fixture traffic keeps the real fetch).
  t.mock.method(globalThis, 'fetch', (url, opts) => {
    const u = String(url);
    if (u.startsWith('http://127.0.0.1') || u.startsWith('http://localhost')) return realFetch(url, opts);
    return Promise.resolve({ status: 200, ok: true, json: async () => ({ data: [] }) });
  });
  const registry = path.join(app.configDir, 'custom_providers.json');
  fs.writeFileSync(registry, JSON.stringify({
    acme: { base_url: 'https://acme.test/v1' },
    beta: { base_url: 'https://beta.test/v1' },
  }));
  app.keypool.addEntry(app.configDir, 'acme', 'acme-key-one-12345', null);
  app.keypool.addEntry(app.configDir, 'acme', 'acme-key-two-12345', null); // many
  app.keypool.addEntry(app.configDir, 'beta', 'beta-key-one-12345', null); // one
  app.keypool.addEntry(app.configDir, 'openai', 'sk-known-key-12345', null);
  await app.start();
  const auth = await app.login();

  const seen = async () => (await (await app.request('/api/custom-providers', { headers: auth.headers })).json());
  let byName = Object.fromEntries((await seen()).map((r) => [r.name, r]));
  assert.equal(byName.acme.key_set, true, 'many entries count as set');
  assert.equal(byName.beta.key_set, true, 'one entry counts as set');
  fs.writeFileSync(registry, JSON.stringify({
    acme: { base_url: 'https://acme.test/v1' },
    beta: { base_url: 'https://beta.test/v1' },
    gamma: { base_url: 'https://gamma.test/v1' }, // registered, zero entries
  }));
  byName = Object.fromEntries((await seen()).map((r) => [r.name, r]));
  assert.equal(byName.gamma.key_set, false, 'zero entries is not set');

  const rows = async () => (await (await app.request('/api/keys', { headers: auth.headers })).json());
  let rowOf = Object.fromEntries((await rows()).map((r) => [r.provider, r]));
  assert.equal(rowOf.acme.set, true, 'registered custom providers with a pool join /api/keys');
  assert.equal(rowOf.beta.set, true);
  assert.equal(rowOf.gamma, undefined, 'registered custom providers without a pool stay out');
  assert.equal(rowOf.openai.set, true);

  // Legacy POST semantics: append (never replace), duplicate rejected, clear on empty.
  const post = (body) => app.request('/api/keys', { method: 'POST', body: { verify: false, ...body }, headers: auth.headers });
  assert.equal((await post({ provider: 'openai', key: 'sk-second-key-12345' })).status, 200);
  const dup = await post({ provider: 'openai', key: 'sk-second-key-12345' });
  assert.equal(dup.status, 409, 'a duplicate secret is rejected with 409 and changes nothing');
  assert.equal((await app.request('/api/keys/openai', { method: 'DELETE', headers: auth.headers })).status, 200);
  rowOf = Object.fromEntries((await rows()).map((r) => [r.provider, r]));
  assert.equal(rowOf.openai.set, false, 'DELETE clears the whole pool');
  assert.equal(rowOf.acme.set, true, 'clearing one provider never drops another');

  // Quarantine: unparseable bytes report nothing set, warn, and are preserved.
  fs.writeFileSync(path.join(app.configDir, 'keys.json'), 'not json{{{');
  byName = Object.fromEntries((await seen()).map((r) => [r.name, r]));
  assert.equal(byName.acme.key_set, false);
  assert.equal(byName.beta.key_set, false);
  rowOf = Object.fromEntries((await rows()).map((r) => [r.provider, r]));
  assert.equal(rowOf.acme, undefined);
  assert.equal(rowOf.openai.set, false);
  assert.ok(fs.readdirSync(app.configDir).some((f) => f.startsWith('keys.json.corrupt-')), 'quarantined bytes preserved');
  assert.ok(app.output.some((l) => l.includes('quarantined')), 'the quarantine warns');
});

test('BIN spawns suppress pool-backed scalars and keep env-only providers', async (t) => {
  const app = fixture(t);
  app.keypool.addEntry(app.configDir, 'groq', 'gsk-key-one-123456', null);
  app.keypool.addEntry(app.configDir, 'groq', 'gsk-key-two-123456', null);
  app.keypool.addEntry(app.configDir, 'gemini', 'AIza-key-one-12345', null);
  app.keypool.addEntry(app.configDir, 'acme', 'acme-key-one-12345', null);
  app.keypool.addEntry(app.configDir, 'acme', 'acme-key-two-12345', null);
  app.setEnv({
    GROQ_API_KEY: 'stale-groq-scalar', GEMINI_API_KEY: 'stale-gemini-scalar',
    GOOGLE_API_KEY: 'stale-google-alias', NEUROSPLOIT_CUSTOM_ACME_API_KEY: 'stale-custom-scalar',
    XAI_API_KEY: 'env-only-xai-key',
    DUMP_FILE: path.join(app.root, 'bin-env.json'),
  });
  await app.start();
  const auth = await app.login();
  await (await app.request('/api/keys/detect', {
    method: 'POST', body: { key: 'sk-probe-12345' }, headers: auth.headers,
  })).json();
  const dump = JSON.parse(fs.readFileSync(path.join(app.root, 'bin-env.json'), 'utf8'));
  assert.equal('GROQ_API_KEY' in dump, false, 'built-in scalar suppressed by the pool');
  assert.equal('GEMINI_API_KEY' in dump, false);
  assert.equal('GOOGLE_API_KEY' in dump, false, 'the gemini alias is suppressed with the pool');
  assert.equal('NEUROSPLOIT_CUSTOM_ACME_API_KEY' in dump, false, 'the custom derivation is suppressed too');
  assert.equal(dump.XAI_API_KEY, 'env-only-xai-key', 'env-only providers pass through — direct CLI env-wins');
  // Key two is reachable: the child resolves through the pool, not a scalar.
  const state = app.keypool.readKeyPool(app.configDir);
  const groq = app.keypool.poolEntries(state.file, 'groq');
  assert.equal(groq.length, 2);
  assert.equal(groq[1].key, 'gsk-key-two-123456');
});

test('empty pools and a quarantine retain the inherited env', async (t) => {
  const app = fixture(t);
  app.setEnv({ GROQ_API_KEY: 'inherited-groq', DUMP_FILE: path.join(app.root, 'bin-env.json') });
  await app.start();
  const auth = await app.login();
  const detect = async () => {
    await app.request('/api/keys/detect', {
      method: 'POST', body: { key: 'sk-probe-12345' }, headers: auth.headers,
    }).then((r) => r.json());
    return JSON.parse(fs.readFileSync(path.join(app.root, 'bin-env.json'), 'utf8'));
  };
  let dump = await detect();
  assert.equal(dump.GROQ_API_KEY, 'inherited-groq', 'no pool at all keeps the env');
  fs.writeFileSync(path.join(app.configDir, 'keys.json'), 'not json{{{');
  dump = await detect();
  assert.equal(dump.GROQ_API_KEY, 'inherited-groq', 'a quarantined pool keeps the env');
  assert.ok(app.output.some((l) => l.includes('quarantined')), 'the quarantine warns');
  assert.ok(fs.readdirSync(app.configDir).some((f) => f.startsWith('keys.json.corrupt-')));
});

test('MCP probe and lead-generation children keep the configured env', async (t) => {
  const app = fixture(t);
  const fakebin = path.join(app.root, 'fakebin');
  fs.mkdirSync(fakebin);
  const claudeDump = path.join(app.root, 'claude-env.json');
  fs.writeFileSync(path.join(fakebin, 'claude'), `#!${process.execPath}
const fs = require('fs');
fs.writeFileSync(process.env.DUMP_FILE, JSON.stringify(process.env));
process.stdout.write(['# Custom Lead X', '## User Prompt', 'go', '## System Prompt', 'you'].join('\\n'));
`, { mode: 0o755 });
  const mcpDump = path.join(app.root, 'mcp-env.json');
  const fakeMcp = path.join(app.root, 'fake-mcp');
  fs.writeFileSync(fakeMcp, `#!${process.execPath}
const fs = require('fs');
fs.writeFileSync(process.env.DUMP_FILE, JSON.stringify(process.env));
let buf = '';
process.stdin.on('data', (d) => {
  buf += d;
  let i;
  while ((i = buf.indexOf('\\n')) >= 0) {
    const line = buf.slice(0, i); buf = buf.slice(i + 1);
    let msg; try { msg = JSON.parse(line); } catch { continue; }
    if (msg.id === 1) process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: 1, result: {} }) + '\\n');
    if (msg.id === 2) process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: 2, result: { tools: [] } }) + '\\n');
  }
});
`, { mode: 0o755 });
  fs.writeFileSync(path.join(app.root, 'mcp.servers.json'), JSON.stringify({
    mcpServers: { fake: { command: fakeMcp, args: [], env: { DUMP_FILE: mcpDump, MCP_MARK: 'configured-value' } } },
  }));
  // A pool exists for groq — it must NOT reach these third-party children.
  app.keypool.addEntry(app.configDir, 'groq', 'gsk-key-one-123456', null);
  app.setEnv({ PATH: fakebin, DUMP_FILE: claudeDump, GROQ_API_KEY: 'stale-groq-scalar' });
  await app.start();
  const auth = await app.login();

  const lead = await app.request('/api/leads/generate', {
    method: 'POST', body: { description: 'test lead' }, headers: auth.headers,
  });
  assert.equal(lead.status, 200);
  const claudeEnv = JSON.parse(fs.readFileSync(claudeDump, 'utf8'));
  assert.equal(claudeEnv.GROQ_API_KEY, 'stale-groq-scalar', 'claude lead-gen keeps the configured env');

  const probe = await app.request('/api/operator/mcp/probe', {
    method: 'POST', body: { name: 'fake' }, headers: auth.headers,
  });
  assert.equal(probe.status, 200);
  assert.equal((await probe.json()).ok, true);
  const mcpEnv = JSON.parse(fs.readFileSync(mcpDump, 'utf8'));
  assert.equal(mcpEnv.MCP_MARK, 'configured-value', 'MCP stdio children keep the configured env');
  assert.equal(mcpEnv.GROQ_API_KEY, 'stale-groq-scalar', 'MCP stdio children keep the existing env policy');
});
