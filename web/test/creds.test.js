'use strict';

// SEC-008 acceptance (C6) — the web console's half of the vault-slot secrets
// protocol: generated credential files are 0600 in a 0700 temp dir, cleanup
// removes exactly the three generated names, a job with no creds materializes
// nothing, and a user-supplied creds path is never touched (FP-6). TN-10 pins
// the write mode against regression.

const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const web = path.resolve(__dirname, '..');
const randomValue = () => randomBytes(32).toString('base64url');

function fixture(t, mutateServer) {
  const root = fs.mkdtempSync(path.join(__dirname, '.creds-'));
  const serverFile = path.join(root, 'web', 'server.js');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of ['keypool.js', 'keypool-schema.js', 'keypool-store.js', 'keypool-health.js', 'public/index.html', 'public/login.html']) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }
  let source = fs.readFileSync(path.join(web, 'server.js'), 'utf8');
  if (mutateServer) source = mutateServer(source);
  fs.writeFileSync(serverFile, source);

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
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  t.after(() => {
    delete require.cache[serverFile];
    fs.rmSync(root, { recursive: true, force: true });
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  return { root, serverFile, mod: require(serverFile) };
}

test('C6a: materializeCreds writes a 0600 YAML file in a 0700 temp dir', async (t) => {
  const { mod } = fixture(t);
  const dir = mod.tempMaterialDir();
  assert.equal(fs.statSync(dir).mode & 0o077, 0, 'the temp dir is 0700');
  const id = randomUUID();
  const file = await mod.materializeCreds({
    auth: 'X-Api-Key: sk-web-123',
    roles: [{ name: 'admin', header: 'Authorization: Bearer web-role-456' }],
  }, id);
  assert.equal(path.basename(file), `${id}.creds.yaml`);
  assert.equal(path.dirname(file), dir);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600, 'the creds file is 0600');
  const yaml = fs.readFileSync(file, 'utf8');
  assert.match(yaml, /^header: "X-Api-Key: sk-web-123"$/m, 'the YAML carries the auth header');
  assert.match(yaml, /^admin:$/m, 'the YAML carries the role name');
  assert.match(yaml, /^ {2}header: "Authorization: Bearer web-role-456"$/m, 'the YAML carries the role header');
});

test('C6b: cleanupJobTemp removes exactly the three generated names', async (t) => {
  const { mod } = fixture(t);
  const dir = mod.tempMaterialDir();
  const id = randomUUID();
  const generated = [`${id}.creds.yaml`, `${id}.collection.json`, `${id}.scope.yaml`];
  for (const name of generated) fs.writeFileSync(path.join(dir, name), 'x');
  const keep = ['other-job.creds.yaml', 'keep.me', `${id}.extra.yaml`];
  for (const name of keep) fs.writeFileSync(path.join(dir, name), 'x');
  await mod.cleanupJobTemp(id);
  for (const name of generated) assert.ok(!fs.existsSync(path.join(dir, name)), `${name} removed`);
  for (const name of keep) assert.ok(fs.existsSync(path.join(dir, name)), `${name} must survive`);
});

test('C6c: a job with no creds materializes nothing', async (t) => {
  const { mod } = fixture(t);
  const id = randomUUID();
  assert.equal(await mod.materializeCreds({}, id), undefined, 'no creds → no file');
  assert.equal(await mod.materializeCreds({ roles: [] }, id), undefined, 'no roles → no file');
  assert.ok(!fs.existsSync(path.join(mod.tempMaterialDir(), `${id}.creds.yaml`)), 'nothing was created');
});

test('FP-6: a user-supplied creds path is never materialized or removed', async (t) => {
  const { root, mod } = fixture(t);
  fs.writeFileSync(path.join(root, 'user-creds.yaml'), 'x: 1\n');
  const id = randomUUID();
  const resolved = await mod.materializeCreds({ creds: 'user-creds.yaml' }, id);
  assert.equal(resolved, fs.realpathSync(path.join(root, 'user-creds.yaml')), 'the explicit file wins, verbatim');
  assert.ok(!fs.existsSync(path.join(mod.tempMaterialDir(), `${id}.creds.yaml`)), 'no generated copy');
  await mod.cleanupJobTemp(id);
  assert.ok(fs.existsSync(path.join(root, 'user-creds.yaml')), 'the user file is never touched');
});

test('TN-10: the 0600 mode assertion reddens against a mutated fixture copy', async (t) => {
  // Production green: the write mode is 0600.
  const { mod } = fixture(t);
  const file = await mod.materializeCreds({ auth: 'X-Api-Key: tn10' }, randomUUID());
  assert.equal(fs.statSync(file).mode & 0o777, 0o600, 'TN-10 must redden: the creds file is 0600');

  // Mutation control: the same assertion bites on a fixture copy whose write
  // mode was flipped to 0644 — exactly the regression TN-10 pins.
  const marker = 'await fsp.writeFile(file, buildCredsYaml(body), { mode: 0o600 });';
  const source = fs.readFileSync(path.join(web, 'server.js'), 'utf8');
  assert.equal(source.split(marker).length - 1, 1, 'CONTROL-grep: the materializeCreds write must appear exactly once');
  const mutated = source.replace(marker, 'await fsp.writeFile(file, buildCredsYaml(body), { mode: 0o644 });');
  assert.equal(mutated.split(marker).length - 1, 0, 'the mutation must drop the 0600 mode');

  const { mod: mutated_mod } = fixture(t, (s) => s.replace(marker, 'await fsp.writeFile(file, buildCredsYaml(body), { mode: 0o644 });'));
  const red = await mutated_mod.materializeCreds({ auth: 'X-Api-Key: tn10' }, randomUUID());
  assert.equal(fs.statSync(red).mode & 0o777, 0o644, 'the mutated copy shows the red state the assertion catches');
});
