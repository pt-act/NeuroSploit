'use strict';

// SEC-013a (H6) — integration URL allowlist owner suite (SEC-016 assertion 9).
// Covers the parse-time scheme/host policy, post-resolve private-address
// refusal, the validateIntegration {resolve, fetchFn} injections, the 400 /
// no-persist HTTP contract, and the mandatory true-negative controls TN-1..TN-6
// (mutation controls applied to a mkdtemp fixture copy only, CONTROL-grep
// counted before replacement).

const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const { fixture } = require('./keypool-fixture.js');

const web = path.resolve(__dirname, '..');
const COPY_FILES = ['server.js', 'keypool.js', 'keypool-schema.js', 'keypool-store.js', 'keypool-health.js'];

const MARKERS = {
  tn1: "await integrationUrlAllowed('gitlab', url, { resolve: resolveHost })",
  tn2: "await integrationUrlAllowed('jira', base, { resolve: resolveHost })",
  tn3: 'return host === entry.host || host.endsWith(suffix);',
  tn4: 'if (!bytes) return true;',
  tn5: "u.protocol !== 'https:'",
  tn6: 'isAllowedIntegrationUrl,',
};

function mutate(source, marker, replacement, label) {
  assert.equal(source.split(marker).length - 1, 1, `${label}: CONTROL-grep must find exactly one marker occurrence`);
  return source.replace(marker, replacement);
}

// A mkdtemp fixture copy of the web tree with an optional source mutation.
// The real web/server.js is never written to.
function loadCopy(t, edit = (s) => s) {
  const root = fs.mkdtempSync(path.join(__dirname, '.integrations-'));
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of COPY_FILES) fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  const serverFile = path.join(root, 'web', 'server.js');
  fs.writeFileSync(serverFile, edit(fs.readFileSync(serverFile, 'utf8')));
  const env = {
    NS_JWT_SECRET: randomBytes(32).toString('base64url'),
    NS_PG_USER: undefined, POSTGRES_USER: undefined, DATABASE_URL: undefined,
    NEUROSPLOIT_INTEGRATION_HOSTS: undefined,
  };
  const previous = Object.fromEntries(Object.keys(env).map((key) => [key, process.env[key]]));
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  const mod = require(serverFile);
  t.after(() => {
    delete require.cache[serverFile];
    fs.rmSync(root, { recursive: true, force: true });
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  return { mod, root, serverFile };
}

function countingFetch(reply) {
  const calls = [];
  const fetchFn = async (url, opts = {}) => {
    calls.push({ url, opts });
    return typeof reply === 'function' ? reply(url) : reply;
  };
  return { calls, fetchFn };
}

const publicResolve = async () => ['93.184.216.34'];

// Transport mock for route-level tests: node:http/node:https request counters
// plus a scripted dns.lookup. The fixture's own requests keep hitting the real
// server (keypool-fixture captures the real fetch), so a counter hit can only
// come from the validation fetch.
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

test('A9 seam export: the four names are exported and isAllowedIntegrationUrl enforces the policy surface', async (t) => {
  const { mod } = loadCopy(t);
  assert.equal(typeof mod.isAllowedIntegrationUrl, 'function');
  assert.equal(typeof mod.integrationUrlAllowed, 'function');
  assert.equal(typeof mod.isPrivateAddress, 'function');
  assert.equal(typeof mod.validateIntegration, 'function');
  // The exact SEC-016 A9 probe input must be refused by the seam.
  assert.equal(mod.isAllowedIntegrationUrl('http://169.254.169.254'), false);
  assert.equal(mod.isAllowedIntegrationUrl('https://gitlab.com'), true);
});

test('FP-1 predicate matrix: allowlisted hosts pass, including the host-only port form', async (t) => {
  const { mod } = loadCopy(t);
  const A = mod.isAllowedIntegrationUrl;
  assert.equal(A('https://gitlab.com'), true);
  assert.equal(A('https://sub.gitlab.com'), true);
  assert.equal(A('https://org.atlassian.net'), true);
  assert.equal(A('https://gitlab.com:8443'), true);
  assert.equal(A('https://gitlab.com/'), true);
  assert.equal(A('https://GITLAB.COM'), true);
  assert.equal(A('https://gitlab.com.'), true, 'one trailing dot is stripped');
  assert.equal(A('https://org.atlassian.net', { provider: 'jira' }), true);
  assert.equal(A('https://org.atlassian.net', { provider: 'gitlab' }), false, 'provider scoping');
  assert.equal(A('https://gitlab.com', { provider: 'jira' }), false, 'provider scoping');
});

test('predicate matrix: parse-time refusals — scheme, userinfo, IP literals, unlisted and suffix-evil hosts, unparseable', async (t) => {
  const { mod } = loadCopy(t);
  const A = mod.isAllowedIntegrationUrl;
  assert.equal(A('http://gitlab.com'), false);
  assert.equal(A('http://169.254.169.254'), false);
  assert.equal(A('ftp://gitlab.com'), false);
  assert.equal(A('https://gitlab.com.evil.example'), false);
  assert.equal(A('https://evil.example'), false);
  assert.equal(A('https://evilgitlab.com'), false);
  assert.equal(A('https://atlassian.net'), false, '*.atlassian.net is wildcard-only');
  assert.equal(A('https://user:pass@gitlab.com'), false);
  assert.equal(A('https://user@gitlab.com'), false);
  assert.equal(A('https://127.0.0.1'), false);
  assert.equal(A('https://169.254.169.254'), false);
  assert.equal(A('https://[::1]'), false);
  assert.equal(A('https://[::ffff:127.0.0.1]'), false);
  assert.equal(A('https://2130706433'), false, 'WHATWG-normalized IP literal');
  assert.equal(A('https://gitlab.com:8443/ok'), true);
  assert.equal(A('not a url'), false);
  assert.equal(A(''), false);
  assert.equal(A(null), false);
  assert.equal(A('gitlab.com'), false, 'no scheme is not a parseable absolute URL');
});

test('FP-2 operator entry: NEUROSPLOIT_INTEGRATION_HOSTS host-only entry matches any port', async (t) => {
  const { mod } = loadCopy(t);
  process.env.NEUROSPLOIT_INTEGRATION_HOSTS = 'gitlab.corp.example';
  t.after(() => { delete process.env.NEUROSPLOIT_INTEGRATION_HOSTS; });
  assert.equal(mod.isAllowedIntegrationUrl('https://gitlab.corp.example'), true);
  assert.equal(mod.isAllowedIntegrationUrl('https://gitlab.corp.example:8443'), true);
  assert.equal(mod.isAllowedIntegrationUrl('https://gitlab.corp.example', { provider: 'jira' }), true, 'operator entries apply to both providers');
  assert.equal(mod.isAllowedIntegrationUrl('https://sub.gitlab.corp.example'), true);
  assert.equal(mod.isAllowedIntegrationUrl('https://gitlab.corp.example.evil.example'), false);
});

test('isPrivateAddress matrix: the private set matches and malformed input fails closed', async (t) => {
  const { mod } = loadCopy(t);
  const P = mod.isPrivateAddress;
  for (const ip of [
    '127.0.0.1', '127.255.255.254', '::1',
    '169.254.0.0', '169.254.169.254', 'fe80::1', 'febf::1',
    '10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1',
    '100.64.0.1', '100.127.255.255',
    '0.0.0.0', '0.1.2.3', '::',
    'fc00::1', 'fd12:3456::1',
    '224.0.0.1', '239.255.255.255', 'ff00::1', 'ff02::1',
    '240.0.0.1', '255.255.255.255',
    '::ffff:127.0.0.1', '::ffff:169.254.169.254', '::ffff:a9fe:a9fe',
  ]) {
    assert.equal(P(ip), true, `${ip} must be private`);
  }
  for (const ip of ['8.8.8.8', '93.184.216.34', '172.32.0.1', '100.63.255.255', '100.128.0.1', '223.255.255.255', 'fe7f::1', 'fec0::1', '2001:4860:4860::8888']) {
    assert.equal(P(ip), false, `${ip} must not be private`);
  }
  // TN-4 baseline: unparseable input is a refusal (never a bare false pass).
  for (const bad of ['garbage', '', '999.1.1.1', '1.2.3', '1.2.3.4.5', 'fe80::1%eth0', '::ffff:999.1.1.1', null, undefined, 42, {}]) {
    assert.equal(P(bad), true, `${String(bad)} is unparseable and must fail closed`);
  }
});

test('post-resolve gate: injected resolve — public passes; private, empty, thrown and malformed refuse', async (t) => {
  const { mod } = loadCopy(t);
  const ok = await mod.integrationUrlAllowed('gitlab', 'https://gitlab.com', { resolve: async () => ['93.184.216.34'] });
  assert.deepEqual(ok, { ok: true });
  for (const resolve of [
    async () => ['127.0.0.1'],
    async () => ['169.254.169.254'],
    async () => [{ address: '10.0.0.1', family: 4 }],
    async () => ['93.184.216.34', '::1'],
    async () => [],
    async () => { throw new Error('ENOTFOUND'); },
    async () => ['not-an-ip'],
  ]) {
    const r = await mod.integrationUrlAllowed('gitlab', 'https://gitlab.com', { resolve });
    assert.equal(r.ok, false);
    assert.equal(typeof r.reason, 'string');
    assert.ok(r.reason.length > 0);
  }
  // Parse-time refusal is hermetic: the resolver is never consulted.
  const seen = [];
  const r = await mod.integrationUrlAllowed('gitlab', 'http://169.254.169.254', { resolve: async (host) => { seen.push(host); return ['93.184.216.34']; } });
  assert.equal(r.ok, false);
  assert.equal(seen.length, 0);
});

test('refuse-pre-fetch: gitlab validation refuses before any fetchFn call (code url-not-allowed, zero-fetch counter)', async (t) => {
  const { mod } = loadCopy(t);
  const { calls, fetchFn } = countingFetch({ status: 200, body: '{}' });
  const resolved = [];
  const resolve = async (host) => { resolved.push(host); return ['93.184.216.34']; };
  for (const url of ['http://169.254.169.254', 'https://gitlab.com.evil.example', 'https://127.0.0.1']) {
    const r = await mod.validateIntegration('gitlab', { token: 't', url }, { resolve, fetchFn });
    assert.equal(r.ok, false);
    assert.equal(r.code, 'url-not-allowed');
  }
  assert.equal(calls.length, 0, 'refusal must happen before any fetch');
  assert.equal(resolved.length, 0, 'parse-time refusal must not even resolve');
});

test('refuse-pre-fetch: jira validation refuses before any fetchFn call (code url-not-allowed, zero-fetch counter)', async (t) => {
  const { mod } = loadCopy(t);
  const { calls, fetchFn } = countingFetch({ status: 200, body: '{}' });
  const resolve = async () => ['93.184.216.34'];
  for (const domain of ['http://169.254.169.254', 'org.atlassian.net.evil.example']) {
    const r = await mod.validateIntegration('jira', { domain, email: 'e@x.example', token: 't' }, { resolve, fetchFn });
    assert.equal(r.ok, false);
    assert.equal(r.code, 'url-not-allowed');
  }
  assert.equal(calls.length, 0, 'refusal must happen before any fetch');
});

test('allow with injected fetchFn: gitlab validates; jira domain-only normalizes to https and validates', async (t) => {
  const { mod } = loadCopy(t);
  const gitlabFetch = countingFetch({ status: 200, body: '{"username":"op"}' });
  const g = await mod.validateIntegration('gitlab', { token: 't', url: 'https://gitlab.com' }, { resolve: publicResolve, fetchFn: gitlabFetch.fetchFn });
  assert.equal(g.ok, true);
  assert.equal(gitlabFetch.calls.length, 1);
  assert.equal(gitlabFetch.calls[0].url, 'https://gitlab.com/api/v4/user');

  const jiraFetch = countingFetch({ status: 200, body: '{"displayName":"Op"}' });
  const j = await mod.validateIntegration('jira', { domain: 'org.atlassian.net', email: 'e@x.example', token: 't' }, { resolve: publicResolve, fetchFn: jiraFetch.fetchFn });
  assert.equal(j.ok, true);
  assert.equal(jiraFetch.calls.length, 1);
  assert.equal(jiraFetch.calls[0].url, 'https://org.atlassian.net/rest/api/3/myself', 'domain-only input is normalized to https://');

  const postResolveRefusal = await mod.validateIntegration('gitlab', { token: 't', url: 'https://gitlab.com' }, {
    resolve: async () => ['169.254.169.254'],
    fetchFn: gitlabFetch.fetchFn,
  });
  assert.equal(postResolveRefusal.ok, false);
  assert.equal(postResolveRefusal.code, 'url-not-allowed');
  assert.equal(gitlabFetch.calls.length, 1, 'post-resolve refusal must not fetch');
});

test('FP-3 HTTP allow: PUT gitlab with https://gitlab.com → 200, validation.ok true (no real network)', async (t) => {
  const app = fixture(t);
  await app.start();
  const { headers } = await app.login();
  const counts = mockTransport(t);
  const response = await app.request('/api/config/integrations/gitlab', {
    method: 'PUT',
    body: { config: { token: 't', url: 'https://gitlab.com' } },
    headers,
  });
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.validation.ok, true);
  assert.equal(counts.https, 1);
  assert.equal(counts.http, 0);
  assert.equal(counts.dns, 1);
});

test('HTTP contract refuse: PUT gitlab with http://169.254.169.254 → 400, config unchanged, zero fetches', async (t) => {
  const app = fixture(t);
  await app.start();
  const { headers } = await app.login();
  const counts = mockTransport(t);
  const configPath = path.join(app.configDir, 'integrations.json');
  const before = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : null;
  const response = await app.request('/api/config/integrations/gitlab', {
    method: 'PUT',
    body: { config: { token: 't', url: 'http://169.254.169.254' } },
    headers,
  });
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: 'integration URL not allowed' });
  const after = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : null;
  assert.equal(after, before, 'config must not be persisted on refusal');
  assert.equal(counts.http + counts.https + counts.dns, 0, 'zero fetch calls, zero resolutions');
});

test('FP-4 HTTP: PUT jira domain-only form → 200, validation.ok true; private form → 400', async (t) => {
  const app = fixture(t);
  await app.start();
  const { headers } = await app.login();
  const counts = mockTransport(t, { body: '{"displayName":"Op"}' });
  const allow = await app.request('/api/config/integrations/jira', {
    method: 'PUT',
    body: { config: { domain: 'org.atlassian.net', email: 'e@x.example', token: 't' } },
    headers,
  });
  assert.equal(allow.status, 200);
  assert.equal((await allow.json()).validation.ok, true);
  const configPath = path.join(app.configDir, 'integrations.json');
  const before = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : null;
  const refuse = await app.request('/api/config/integrations/jira', {
    method: 'PUT',
    body: { config: { domain: 'http://169.254.169.254', email: 'e@x.example', token: 't' } },
    headers,
  });
  assert.equal(refuse.status, 400);
  assert.deepEqual(await refuse.json(), { error: 'integration URL not allowed' });
  const after = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : null;
  assert.equal(after, before, 'the refused jira form must not overwrite the stored config');
  assert.equal(counts.https, 1, 'exactly one fetch — the allow-direction one');
});

test('TN-1 control: removing the gitlab gate call reddens the refuse-pre-fetch criterion', async (t) => {
  const { mod } = loadCopy(t, (src) => mutate(src, MARKERS.tn1, '{ ok: true }', 'TN-1'));
  const { calls, fetchFn } = countingFetch({ status: 200, body: '{}' });
  const resolve = async () => ['93.184.216.34'];
  const jira = await mod.validateIntegration('jira', { domain: 'http://169.254.169.254', email: 'e@x.example', token: 't' }, { resolve, fetchFn });
  assert.equal(jira.code, 'url-not-allowed', 'neighbor: the jira gate still refuses pre-fetch');
  assert.equal(calls.length, 0);
  await mod.validateIntegration('gitlab', { token: 't', url: 'http://169.254.169.254' }, { resolve, fetchFn });
  assert.ok(calls.length > 0, 'TN-1 must redden: the fetch reached the injected fetchFn');
  assert.ok(calls[0].url.startsWith('http://169.254.169.254'));
});

test('TN-2 control: removing the jira gate call reddens the refuse-pre-fetch criterion', async (t) => {
  const { mod } = loadCopy(t, (src) => mutate(src, MARKERS.tn2, '{ ok: true }', 'TN-2'));
  const { calls, fetchFn } = countingFetch({ status: 200, body: '{}' });
  const resolve = async () => ['93.184.216.34'];
  const gitlab = await mod.validateIntegration('gitlab', { token: 't', url: 'http://169.254.169.254' }, { resolve, fetchFn });
  assert.equal(gitlab.code, 'url-not-allowed', 'neighbor: the gitlab gate still refuses pre-fetch');
  assert.equal(calls.length, 0);
  await mod.validateIntegration('jira', { domain: 'http://169.254.169.254', email: 'e@x.example', token: 't' }, { resolve, fetchFn });
  assert.ok(calls.length > 0, 'TN-2 must redden: the fetch reached the injected fetchFn');
  assert.ok(calls[0].url.startsWith('http://169.254.169.254'));
});

test('TN-3 control: dropping the dot-anchor reddens the suffix-evil refusal criterion', async (t) => {
  const { mod } = loadCopy(t, (src) => mutate(src, MARKERS.tn3, 'return host.includes(entry.host);', 'TN-3'));
  assert.equal(mod.isAllowedIntegrationUrl('https://gitlab.com.evil.example'), true, 'TN-3 must redden: substring match accepts the evil suffix');
  assert.equal(mod.isAllowedIntegrationUrl('http://gitlab.com'), false, 'neighbor: the scheme check still refuses');
  assert.equal(mod.isAllowedIntegrationUrl('https://evil.example'), false, 'neighbor: unlisted hosts still refuse');
});

test('TN-4 control: failing open on malformed input reddens the predicate matrix criterion', async (t) => {
  const { mod } = loadCopy(t, (src) => mutate(src, MARKERS.tn4, 'if (!bytes) return false;', 'TN-4'));
  assert.equal(mod.isPrivateAddress('garbage'), false, 'TN-4 must redden: malformed input now fails open');
  assert.equal(mod.isPrivateAddress('127.0.0.1'), true, 'neighbor: the private set still catches loopback');
});

test('TN-5 control: removing the scheme check reddens the http-refusal criterion', async (t) => {
  const { mod } = loadCopy(t, (src) => mutate(src, MARKERS.tn5, 'false', 'TN-5'));
  assert.equal(mod.isAllowedIntegrationUrl('http://gitlab.com'), true, 'TN-5 must redden: http now passes the predicate');
  assert.equal(mod.isAllowedIntegrationUrl('https://gitlab.com.evil.example'), false, 'neighbor: the host allowlist still refuses');
});

test('TN-6 control: stubbing the exported seam reddens the A9 probe criterion', async (t) => {
  const { mod } = loadCopy(t, (src) => mutate(src, MARKERS.tn6, 'isAllowedIntegrationUrl: () => true,', 'TN-6'));
  assert.equal(typeof mod.isAllowedIntegrationUrl, 'function', 'neighbor: the A9 activation check still sees a function');
  assert.equal(mod.isAllowedIntegrationUrl('http://169.254.169.254'), true, 'TN-6 must redden: the stub seam lies about the A9 probe URL');
  const { calls, fetchFn } = countingFetch({ status: 200, body: '{}' });
  const r = await mod.validateIntegration('gitlab', { token: 't', url: 'http://169.254.169.254' }, { resolve: publicResolve, fetchFn });
  assert.equal(r.code, 'url-not-allowed', 'neighbor: the real surface still refuses');
  assert.equal(calls.length, 0);
});

// ---- SEC-024 (F-05) — vault/capability hardening: masking seam tests ----

const WEBHOOK_VALUE = 'https://hooks.slack.com/services/T0/B0/CANARYWEBHOOKVALUE0123456789';

test('SEC-024 C8a: slack webhook masking over HTTP — bodies never carry the value, the stored config round-trips through restoreSentinels unchanged', async (t) => {
  const app = fixture(t);
  await app.start();
  const { headers } = await app.login();
  const counts = mockTransport(t); // any validation fetch would land on these counters
  const configPath = path.join(app.configDir, 'integrations.json');

  const put = await app.request('/api/config/integrations/slack', {
    method: 'PUT',
    body: { config: { webhook: WEBHOOK_VALUE, channel: '#alerts' } },
    headers,
  });
  assert.equal(put.status, 200);
  const putText = await put.text();
  assert.ok(!putText.includes(WEBHOOK_VALUE), 'C8a: the PUT response must not contain the webhook value');
  assert.ok(putText.includes('__masked__'), 'C8a: the webhook comes back as a masked sentinel');
  assert.ok(putText.includes('…6789'), 'C8a: the sentinel previews only the last 4 characters');

  const getList = await app.request('/api/config/integrations', { headers });
  assert.equal(getList.status, 200);
  const getText = await getList.text();
  assert.ok(!getText.includes(WEBHOOK_VALUE), 'C8a: the GET list must not contain the webhook value');
  const listed = JSON.parse(getText).find((i) => i.id === 'slack');
  assert.equal(listed.config.webhook.__masked__, true);
  assert.equal(listed.config.webhook.preview, '…6789');
  assert.equal(listed.config.channel, '#alerts', 'non-secret keys stay readable');

  // Masking is display-side: the vault on disk keeps the real value.
  const stored = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  assert.equal(stored.find((i) => i.id === 'slack').config.webhook, WEBHOOK_VALUE, 'the stored config keeps the real value');

  // Sentinel round-trip: PUTting the masked entry back keeps the stored secret —
  // restoreSentinels substitutes the stored value for the sentinel, so the value
  // survives a save-without-retyping cycle without ever crossing the wire.
  const put2 = await app.request('/api/config/integrations/slack', {
    method: 'PUT', body: { config: listed.config }, headers,
  });
  assert.equal(put2.status, 200);
  const put2Text = await put2.text();
  assert.ok(!put2Text.includes(WEBHOOK_VALUE), 'the round-trip response is masked too');
  const after = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  assert.equal(after.find((i) => i.id === 'slack').config.webhook, WEBHOOK_VALUE, 'restoreSentinels kept the stored value');
  assert.equal(counts.http + counts.https + counts.dns, 0, 'hermetic: slack validation without a bot token never fetches');
});

test('SEC-024 C8b: stored-key coverage matrix — every console form key is matched by SECRET_KEY_RE or declared non-secret', async (t) => {
  const { mod } = loadCopy(t);
  assert.equal(typeof mod.maskSecrets, 'function', 'the masking seam is exported');
  assert.ok(mod.SECRET_KEY_RE instanceof RegExp, 'the secret-key regex is exported');
  // The eight providers' form keys (app.js:6947–6989), exactly the spec's set.
  const secretKeys = ['token', 'pat', 'apitoken', 'webhook', 'accesskey', 'secretkey', 'clientsecret'];
  const nonSecretKeys = ['url', 'project', 'email', 'channel', 'port', 'transport', 'region', 'profile', 'rolearn', 'serviceaccount', 'tenantid', 'clientid', 'subscriptionid'];
  assert.equal(secretKeys.length + nonSecretKeys.length, 20, 'the stored-key set is exactly these 20');
  for (const k of secretKeys) {
    assert.equal(mod.SECRET_KEY_RE.test(k), true, `${k} must be masked by the production regex`);
  }
  for (const k of nonSecretKeys) {
    assert.equal(mod.SECRET_KEY_RE.test(k), false, `${k} is declared non-secret and must not match`);
  }
});

test('SEC-024 TN-6 control: deleting `webhook` from SECRET_KEY_RE reddens the C8a webhook masking criterion', async (t) => {
  const app = fixture(t);
  const serverFile = path.join(app.root, 'web', 'server.js');
  fs.writeFileSync(serverFile, mutate(
    fs.readFileSync(serverFile, 'utf8'),
    '|access[-_]?key|webhook)/i',
    '|access[-_]?key)/i',
    'SEC-024 TN-6',
  ));
  await app.start();
  const { headers } = await app.login();
  const put = await app.request('/api/config/integrations/slack', {
    method: 'PUT',
    body: { config: { webhook: WEBHOOK_VALUE, secretkey: 'SUPER-SECRET-KEY-VALUE' } },
    headers,
  });
  assert.equal(put.status, 200);
  const text = await put.text();
  assert.ok(text.includes(WEBHOOK_VALUE), 'SEC-024 TN-6 must redden: the webhook value is returned unmasked');
  assert.ok(!text.includes('SUPER-SECRET-KEY-VALUE'), 'neighbor: the secretkey is still masked');
});

test('SEC-024 FP-6: a non-secret integration key (project) PUT → value round-trips unmasked', async (t) => {
  const app = fixture(t);
  await app.start();
  const { headers } = await app.login();
  const put = await app.request('/api/config/integrations/slack', {
    method: 'PUT',
    body: { config: { project: 'proj-value', tenantid: 'tenant-42' } },
    headers,
  });
  assert.equal(put.status, 200);
  const text = await put.text();
  assert.ok(text.includes('proj-value'), 'FP-6: the non-secret value round-trips unmasked');
  assert.ok(text.includes('tenant-42'), 'FP-6: the other declared non-secret key too');
  const getList = await app.request('/api/config/integrations', { headers });
  const listed = JSON.parse(await getList.text()).find((i) => i.id === 'slack');
  assert.equal(listed.config.project, 'proj-value', 'FP-6: the GET list shows it plain as well');
});
