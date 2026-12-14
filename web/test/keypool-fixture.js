'use strict';

// Shared SEC-025c console fixture: a tmp repo root with the copied server +
// keypool modules, admin/operator/viewer accounts, an env-scrubbed process,
// and helpers to drive the in-process server. Not a test file — the runner
// globs `*.test.js`.

const assert = require('node:assert/strict');
const { randomBytes, randomUUID, scryptSync } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');

const web = path.resolve(__dirname, '..');
// Captured before any test stubs globalThis.fetch (probe tests stub it; the
// fixture's own requests must keep hitting the real server).
const realFetch = globalThis.fetch;

const COPY_FILES = ['server.js', 'keypool.js', 'keypool-schema.js', 'keypool-store.js', 'keypool-health.js', 'public/index.html', 'public/login.html'];

function storedUser(username, role, password) {
  const salt = randomBytes(16);
  return {
    username, role, sessionVersion: randomUUID(),
    password: `${salt.toString('hex')}:${scryptSync(password, salt, 64).toString('hex')}`,
  };
}

function fixture(t, { fakeBin = null, extraEnv = {} } = {}) {
  const root = fs.mkdtempSync(path.join(__dirname, '.keypool-console-'));
  const configDir = path.join(root, '.neurosploit');
  const serverFile = path.join(root, 'web', 'server.js');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  fs.mkdirSync(path.join(root, 'agents_md', 'vulns'), { recursive: true });
  for (const file of COPY_FILES) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }
  fs.mkdirSync(configDir, { mode: 0o700 });
  const accounts = {
    admin: { username: randomUUID(), password: randomBytes(32).toString('base64url') },
    operator: { username: randomUUID(), password: randomBytes(32).toString('base64url') },
    viewer: { username: randomUUID(), password: randomBytes(32).toString('base64url') },
  };
  fs.writeFileSync(path.join(configDir, 'auth-users.json'), JSON.stringify([
    storedUser(accounts.admin.username, 'admin', accounts.admin.password),
    storedUser(accounts.operator.username, 'operator', accounts.operator.password),
    storedUser(accounts.viewer.username, 'viewer', accounts.viewer.password),
  ]), { mode: 0o600 });

  const env = {
    NS_JWT_SECRET: randomBytes(32).toString('base64url'),
    NS_DEFAULT_USER: undefined, NS_DEFAULT_PASSWORD: undefined,
    NEUROSPLOIT_WEB_HOST: undefined, NEUROSPLOIT_WEB_AUTH: undefined,
    NEUROSPLOIT_WEB_TRUSTED_HOSTS: undefined, NEUROSPLOIT_WEB_TRUST_LOOPBACK_PROXY: undefined,
    NS_PG_USER: undefined, POSTGRES_USER: undefined, DATABASE_URL: undefined,
    NEUROSPLOIT_BIN: fakeBin || undefined, PATH: '',
    GROQ_API_KEY: undefined, GEMINI_API_KEY: undefined, GOOGLE_API_KEY: undefined,
    XAI_API_KEY: undefined, OPENAI_API_KEY: undefined, ANTHROPIC_API_KEY: undefined,
    DUMP_FILE: undefined,
    ...extraEnv,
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
    return realFetch(`http://127.0.0.1:${port}${route}`, {
      method, headers: { ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(15000),
    });
  }
  async function login(account = accounts.admin) {
    const response = await request('/api/auth/login', { method: 'POST', body: account });
    assert.equal(response.status, 200);
    const { token, role } = await response.json();
    return { role, headers: { Authorization: `Bearer ${token}` } };
  }
  const keypool = require(path.join(root, 'web', 'keypool.js'));
  return {
    root, configDir, keypool, accounts, output, setEnv, start, request, login,
    keysFile: path.join(configDir, 'keys.json'),
    healthFile: path.join(configDir, 'keypool-health.json'),
  };
}

// A fetch stub for the server's provider probes: loopback traffic (the
// fixture's own requests) keeps the real fetch, everything else is scripted.
// The scripted branch returns a promise — the probe chain calls `.finally()` on
// the fetch result, so a bare object would throw before the probe could read it.
function stubProbes(t, respond) {
  t.mock.method(globalThis, 'fetch', (url, opts) => {
    const u = String(url);
    if (u.startsWith('http://127.0.0.1') || u.startsWith('http://localhost')) return realFetch(url, opts);
    return Promise.resolve().then(() => respond(u, opts));
  });
}

// The scripted probe answers the probe mapping understands.
const probeReply = {
  ok: () => ({ status: 200, ok: true, json: async () => ({ data: [] }) }),
  rejected: () => ({ status: 401, ok: false, json: async () => ({ error: 'CANARY-RAW-UPSTREAM-BODY' }) }),
  forbidden: () => ({ status: 403, ok: false, json: async () => ({ error: 'CANARY-RAW-UPSTREAM-BODY' }) }),
  ratelimited: () => ({ status: 429, ok: false, json: async () => ({ error: 'CANARY-RAW-UPSTREAM-BODY' }) }),
  serverError: () => ({ status: 500, ok: false, json: async () => ({ error: 'CANARY-RAW-UPSTREAM-BODY' }) }),
  malformed: () => ({ status: 200, ok: true, json: async () => { throw new SyntaxError('CANARY-RAW-UPSTREAM-BODY'); } }),
  network: () => Promise.reject(new TypeError('CANARY-RAW-UPSTREAM-BODY fetch failed')),
};

module.exports = { fixture, stubProbes, probeReply, realFetch, web };
