'use strict';

// SEC-010 acceptance — execution boundary at the web edge: FN-10 (validateLaunch
// executionMode/acceptUnfenced gate — live HTTP 400s plus executable fixture
// mutants that must run and fail as specified) and FP-8 web contracts (legacy
// argv byte-unchanged without the new fields, scoped/yolo flag emission on the
// REPL, one-shot and mobile paths, sanitize/resume round-trip).

const assert = require('node:assert/strict');
const { randomBytes, randomUUID, scryptSync } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const web = path.resolve(__dirname, '..');
const randomValue = () => randomBytes(32).toString('base64url');

const FIXTURE_FILES = ['server.js', 'keypool.js', 'keypool-schema.js', 'keypool-store.js', 'keypool-health.js', 'public/index.html', 'public/login.html'];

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

function fixture(t) {
  const root = fs.mkdtempSync(path.join(__dirname, '.execution-mode-'));
  const serverFile = path.join(root, 'web', 'server.js');
  const configDir = path.join(root, '.neurosploit');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of FIXTURE_FILES) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }
  // 7 launch identities: the launch rate limit is 6/min per username and a
  // single fixture makes several launches.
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
  return { root, configDir, serverFile, accounts, recordDir, output, start, request };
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

function unitMod(t) {
  const app = fixture(t);
  delete require.cache[app.serverFile];
  return { app, mod: require(app.serverFile) };
}

function expect400Exact(fn, msg) {
  assert.throws(fn, (err) => {
    assert.equal(err.status, 400, `expected 400, got ${err.status}: ${err.message}`);
    assert.equal(err.message, msg);
    return true;
  });
}

async function expect400ExactHttp(response, msg) {
  const out = await response.json();
  assert.equal(response.status, 400, `expected 400, got ${response.status}: ${JSON.stringify(out)}`);
  assert.equal(out.error, msg);
  return out;
}

// The fixture BIN's records, oldest first. The server probes the binary with
// `--version` at module load (binaryVersion, server.js:429) — that record is
// not a launch and is filtered out here.
function readRecords(recordDir) {
  return fs.readdirSync(recordDir)
    .filter((f) => f.endsWith('.args'))
    .map((f) => {
      const p = path.join(recordDir, f);
      return {
        at: fs.statSync(p).mtimeMs,
        args: fs.readFileSync(p, 'utf8').split('\n').filter((l) => l.startsWith('A:')).map((l) => l.slice(2)),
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
// neurosploit-rs/app/src/main.rs) ∪ {--scope-file} (SEC-023) ∪ the SEC-010
// pair. The REPL is spawned with NO subcommand, so an argv token outside this
// set makes clap abort and silently kills the engagement.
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

// FN-10 executable fixture mutant (house convention for web controls): copy
// the 7-file fixture set into a `.sec010-` temp dir, apply a REAL string
// mutation to the fixture server.js, require the mutated file (fresh path =
// cache-busted) and call its exported validateLaunch directly — the mutant must
// actually execute; an in-memory string replacement alone is never accepted as
// the web control. t.after drops the require.cache entries and the temp tree.
function mutantMod(t, needle, replacement) {
  const root = fs.mkdtempSync(path.join(__dirname, '.sec010-'));
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of FIXTURE_FILES) fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  const copied = FIXTURE_FILES.filter((f) => f.endsWith('.js')).map((f) => path.join(root, 'web', f));
  const serverFile = path.join(root, 'web', 'server.js');
  const orig = fs.readFileSync(serverFile, 'utf8');
  assert.equal(orig.split(needle).length - 1, 1, `mutation target must appear exactly once: ${needle}`);
  const mutated = orig.replace(needle, replacement);
  assert.notEqual(mutated, orig, 'the mutation must change the module');
  assert.equal(mutated.split('function validateLaunch(').length - 1, 1, 'neighbor validateLaunch must survive the mutation');
  fs.writeFileSync(serverFile, mutated);
  delete require.cache[serverFile];
  const mod = require(serverFile);
  t.after(() => {
    for (const f of copied) delete require.cache[f];
    fs.rmSync(root, { recursive: true, force: true });
  });
  assert.equal(typeof mod.validateLaunch, 'function');
  return mod;
}

// ---------------------------------------------------------------------------
// FN-10 — the launch gate on the seam itself: valid shapes pass, every invalid
// shape is an exact field-named 400. If any branch were dropped the
// corresponding case below would stop throwing (see the mutant tests for the
// executed proof).
// ---------------------------------------------------------------------------

test('FN-10 table: validateLaunch accepts absent/scoped/acked-yolo and refuses the rest with exact 400s', (t) => {
  const { mod } = unitMod(t);
  const base = () => ({ mode: 'run', target: 'https://t.example' });
  mod.validateLaunch(base());
  mod.validateLaunch({ ...base(), executionMode: 'scoped' });
  mod.validateLaunch({ ...base(), executionMode: 'yolo', acceptUnfenced: true });
  for (const bad of ['isolated', 'bogus', 7]) {
    expect400Exact(() => mod.validateLaunch({ ...base(), executionMode: bad }), 'executionMode: must be one of scoped, yolo');
  }
  // yolo needs a REAL boolean acknowledgement — absent, false and string acks
  // are all refusals (a string ack trips the boolean check first).
  for (const ack of [undefined, false, 'true', 'yes']) {
    const body = { ...base(), executionMode: 'yolo' };
    if (ack !== undefined) body.acceptUnfenced = ack;
    const msg = typeof ack === 'string' ? 'acceptUnfenced: must be a boolean' : 'executionMode: yolo requires acceptUnfenced: true';
    expect400Exact(() => mod.validateLaunch(body), msg);
  }
  expect400Exact(() => mod.validateLaunch({ ...base(), acceptUnfenced: 'yes' }), 'acceptUnfenced: must be a boolean');
});

// ---------------------------------------------------------------------------
// FN-10 — the same gate at the live HTTP boundary: field-named 400 and the
// recording BIN is never invoked (validateLaunch runs before either launch
// path — server.js:4899).
// ---------------------------------------------------------------------------

test('FN-10 live: unacknowledged yolo and bad enums are 400 at the HTTP boundary and the binary is never invoked', async (t) => {
  const app = fixture(t);
  await app.start();
  const launch = launcher(app);
  const refused = [
    [{ executionMode: 'yolo' }, 'executionMode: yolo requires acceptUnfenced: true'],
    [{ executionMode: 'yolo', acceptUnfenced: false }, 'executionMode: yolo requires acceptUnfenced: true'],
    [{ executionMode: 'yolo', acceptUnfenced: 'true' }, 'acceptUnfenced: must be a boolean'],
    [{ executionMode: 'yolo', acceptUnfenced: 'yes' }, 'acceptUnfenced: must be a boolean'],
    [{ executionMode: 'isolated' }, 'executionMode: must be one of scoped, yolo'],
    [{ executionMode: 'bogus' }, 'executionMode: must be one of scoped, yolo'],
    [{ executionMode: 7 }, 'executionMode: must be one of scoped, yolo'],
  ];
  let i = 0;
  for (const [extra, msg] of refused) {
    await expect400ExactHttp(await launch({ mode: 'run', target: `https://fn10-${i++}.example`, ...extra }), msg);
  }
  assert.equal(readRecords(app.recordDir).length, 0, 'the recording BIN must never be invoked');
});

// ---------------------------------------------------------------------------
// FN-10 — executable fixture mutants. Each mutant removes ONE live gate from
// the executed module and the hole must open (no throw) while the unmutated
// module refuses with the exact message — if the gate regressed to the mutant
// in production, an unacknowledged yolo launch (or a bogus mode) would proceed.
// ---------------------------------------------------------------------------

test('FN-10 executable mutants: dropping either gate opens the hole on the required mutated module', (t) => {
  const app = fixture(t);
  delete require.cache[app.serverFile];
  const origMod = require(app.serverFile);
  const yoloBody = () => ({ mode: 'run', target: 'https://t.example', executionMode: 'yolo' });
  const bogusBody = () => ({ mode: 'run', target: 'https://t.example', executionMode: 'bogus' });

  // Mutant 1 — the yolo acknowledgement gate replaced by a constant false.
  const ackGate = `body.executionMode === 'yolo' && body.acceptUnfenced !== true`;
  const m1 = mutantMod(t, ackGate, `false && body.executionMode === 'yolo'`);
  assert.doesNotThrow(() => m1.validateLaunch(yoloBody()), 'mutant must let unacknowledged yolo through');
  expect400Exact(() => origMod.validateLaunch(yoloBody()), 'executionMode: yolo requires acceptUnfenced: true');

  // Mutant 2 — the scoped/yolo enum gate replaced by a constant false.
  const enumGate = `!['scoped', 'yolo'].includes(body.executionMode)`;
  const m2 = mutantMod(t, enumGate, 'false');
  assert.doesNotThrow(() => m2.validateLaunch(bogusBody()), 'mutant must let a bogus executionMode through');
  expect400Exact(() => origMod.validateLaunch(bogusBody()), 'executionMode: must be one of scoped, yolo');
});

// ---------------------------------------------------------------------------
// FP-8 — legacy contract: without the new fields the emitted argv arrays are
// byte-unchanged, so pre-SEC-010 launches and resumes behave identically.
// ---------------------------------------------------------------------------

test('FP-8 legacy: buildArgs and authArgs without the new fields are byte-unchanged', (t) => {
  const { mod } = unitMod(t);
  assert.deepEqual(mod.buildArgs({ mode: 'run', target: 'https://t.example' }),
    ['run', 'https://t.example', '--reactive', '--worker-tools', '--checkpoints', 'record', '--agent-tools', '--verbose']);
  assert.deepEqual(mod.buildArgs({ mode: 'run', target: 'https://t.example', votes: 3, subscription: true }),
    ['run', 'https://t.example', '--vote-n', '3', '--subscription', '--reactive', '--worker-tools', '--checkpoints', 'record', '--agent-tools', '--verbose']);
  assert.deepEqual(mod.authArgs({}), []);
  assert.deepEqual(mod.authArgs({ scopePath: '/tmp/legacy.scope.yaml' }), ['--scope-file', '/tmp/legacy.scope.yaml']);
});

// ---------------------------------------------------------------------------
// FP-8 — emission: scoped emits exactly its flag, yolo emits the pair in
// --execution-mode yolo + --accept-unfenced order on the REPL argv path, the
// one-shot run path and the mobile early-return path.
// ---------------------------------------------------------------------------

test('FP-8 emission: scoped emits one flag, yolo emits the pair in order on REPL, one-shot and mobile paths', (t) => {
  const { mod } = unitMod(t);
  // REPL spawn path (authArgs → spawn argv).
  assert.deepEqual(mod.authArgs({ executionMode: 'scoped' }), ['--execution-mode', 'scoped']);
  assert.deepEqual(mod.authArgs({ executionMode: 'yolo', acceptUnfenced: true }), ['--execution-mode', 'yolo', '--accept-unfenced']);
  // One-shot run path (buildArgs): the pair rides right after [mode], before
  // the positional, exactly once each.
  const run = mod.buildArgs({ mode: 'run', target: 'https://t.example', executionMode: 'yolo', acceptUnfenced: true });
  assert.deepEqual(run.slice(0, 4), ['run', '--execution-mode', 'yolo', '--accept-unfenced']);
  assert.equal(run.filter((a) => a === '--execution-mode').length, 1);
  assert.equal(run.filter((a) => a === '--accept-unfenced').length, 1);
  const scopedRun = mod.buildArgs({ mode: 'run', target: 'https://t.example', executionMode: 'scoped' });
  assert.deepEqual(scopedRun.slice(0, 3), ['run', '--execution-mode', 'scoped']);
  assert.ok(!scopedRun.includes('--accept-unfenced'), 'no ack flag without yolo');
  // Mobile early-return path carries the pair before the artifact position.
  assert.deepEqual(
    mod.buildArgs({ mode: 'mobile', artifactPath: '/tmp/a.apk', platform: 'android', executionMode: 'yolo', acceptUnfenced: true }),
    ['mobile', '--execution-mode', 'yolo', '--accept-unfenced', '/tmp/a.apk', '--platform', 'android', '--agent-tools', '--verbose']);
  // Both flags are clap globals, valid on the no-subcommand REPL spawn too.
  for (const flag of ['--execution-mode', '--accept-unfenced']) assert.ok(GLOBAL_FLAGS.has(flag));
});

// ---------------------------------------------------------------------------
// FP-8 — sanitize → authArgs round-trip: a resumed job re-emits the pair, and
// a string acknowledgement can never persist into the stored launch.
// ---------------------------------------------------------------------------

test('FP-8 round-trip: sanitizeLaunch keeps the pair (never a string ack) and authArgs reproduces it', (t) => {
  const { mod } = unitMod(t);
  const body = {
    mode: 'run', target: 'https://yolo.example', name: 'yolo-roundtrip',
    executionMode: 'yolo', acceptUnfenced: true,
    decisionBackend: 'laya', intercept: 'burp',
    scope: { hard: ['yolo.example'], allowDestructive: true },
  };
  const launch = mod.sanitizeLaunch(body);
  assert.equal(launch.executionMode, 'yolo');
  assert.equal(launch.acceptUnfenced, true);
  const p = '/tmp/yolo.scope.yaml';
  assert.deepEqual(mod.authArgs({ ...launch, scopePath: p }), mod.authArgs({ ...body, scopePath: p }));
  assert.deepEqual(mod.authArgs({ ...launch, scopePath: p }),
    ['--scope-file', p, '--decision-backend', 'laya', '--intercept', 'burp', '--execution-mode', 'yolo', '--accept-unfenced']);
  // Only a real boolean acknowledgement survives sanitization.
  assert.equal(mod.sanitizeLaunch({ mode: 'run', target: 't', executionMode: 'yolo', acceptUnfenced: 'yes' }).acceptUnfenced, undefined);
  assert.equal(mod.sanitizeLaunch({ mode: 'run', target: 't', executionMode: 'yolo', acceptUnfenced: false }).acceptUnfenced, undefined);
});

// ---------------------------------------------------------------------------
// FP-8 — live launch argv: default records neither flag, yolo records the pair
// (order + global-flag containment), scoped records only its flag, and mode
// 'yolo' remains an unsupported launch MODE (never confused with executionMode).
// ---------------------------------------------------------------------------

test('FP-8 HTTP: default launch records neither flag, yolo records the pair; mode yolo stays unsupported', async (t) => {
  const app = fixture(t);
  await app.start();
  const launch = launcher(app);

  await expect400ExactHttp(await launch({ mode: 'yolo', target: 'https://mode.example' }), 'unsupported mode');
  assert.equal(readRecords(app.recordDir).length, 0, 'the recording BIN must never be invoked');

  let res = await launch({ mode: 'run', target: 'https://default.example', subscription: true });
  assert.equal(res.status, 200, JSON.stringify(await res.json()));
  const rec1 = await waitFor(() => readRecords(app.recordDir)[0]);
  assert.ok(!rec1.args.includes('--execution-mode') && !rec1.args.includes('--accept-unfenced'),
    `default argv must carry neither flag: ${JSON.stringify(rec1.args)}`);

  res = await launch({ mode: 'run', target: 'https://yolo.example', subscription: true, executionMode: 'yolo', acceptUnfenced: true });
  assert.equal(res.status, 200, JSON.stringify(await res.json()));
  const rec2 = await waitFor(() => readRecords(app.recordDir)[1]);
  assert.ok(hasPair(rec2.args, '--execution-mode', 'yolo'), `argv must carry --execution-mode yolo: ${JSON.stringify(rec2.args)}`);
  assert.ok(rec2.args.includes('--accept-unfenced'), `argv must carry --accept-unfenced: ${JSON.stringify(rec2.args)}`);
  assert.ok(rec2.args.indexOf('--execution-mode') < rec2.args.indexOf('--accept-unfenced'), 'the pair must be in order');
  for (const tok of rec2.args) {
    if (tok.startsWith('--')) assert.ok(GLOBAL_FLAGS.has(tok), `argv token outside the global flag set: ${tok}`);
  }

  res = await launch({ mode: 'run', target: 'https://scoped.example', subscription: true, executionMode: 'scoped' });
  assert.equal(res.status, 200, JSON.stringify(await res.json()));
  const rec3 = await waitFor(() => readRecords(app.recordDir)[2]);
  assert.ok(hasPair(rec3.args, '--execution-mode', 'scoped'), `argv must carry --execution-mode scoped: ${JSON.stringify(rec3.args)}`);
  assert.ok(!rec3.args.includes('--accept-unfenced'), `scoped argv must not carry the ack: ${JSON.stringify(rec3.args)}`);
});

// ---------------------------------------------------------------------------
// FP-8 — resume round-trip over HTTP (SEC-023 A-RESUME-1 recipe): a seeded
// interrupted yolo job relaunches through relaunchJobViaRepl with its original
// acknowledgement riding the recorded REPL argv.
// ---------------------------------------------------------------------------

test('FP-8 resume: a seeded interrupted yolo job relaunches with its acknowledgement', async (t) => {
  const app = fixture(t);
  const id = randomUUID();
  const launchBody = {
    mode: 'run', target: 'https://yolo-resume.example', subscription: true,
    models: ['anthropic:claude-opus-4-8'], name: 'yolo-resume',
    executionMode: 'yolo', acceptUnfenced: true,
  };
  fs.mkdirSync(path.join(app.configDir, 'web-jobs'), { recursive: true });
  fs.writeFileSync(path.join(app.configDir, 'web-jobs', `${id}.json`), JSON.stringify({
    id, interactive: true, done: false, target: launchBody.target, name: launchBody.name,
    launch: launchBody, feedTail: [], savedAt: Date.now(), startedAt: Date.now(),
  }));
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const res = await app.request(`/api/exploit/${id}/resume`, { method: 'POST', headers: auth.headers });
  assert.equal(res.status, 200, JSON.stringify(await res.json()));
  const rec = await waitFor(() => readRecords(app.recordDir)[0]);
  assert.ok(hasPair(rec.args, '--execution-mode', 'yolo'), `resumed argv must carry --execution-mode yolo: ${JSON.stringify(rec.args)}`);
  assert.ok(rec.args.includes('--accept-unfenced'), `resumed argv must carry --accept-unfenced: ${JSON.stringify(rec.args)}`);
  assert.ok(rec.args.indexOf('--execution-mode') < rec.args.indexOf('--accept-unfenced'), 'the pair must be in order');
  for (const tok of rec.args) {
    if (tok.startsWith('--')) assert.ok(GLOBAL_FLAGS.has(tok), `argv token outside the global flag set: ${tok}`);
  }
});
