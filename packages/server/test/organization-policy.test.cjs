const { test } = require('node:test');
const assert = require('node:assert/strict');
const { fixture } = require('./identity-fixture.cjs');
const { parseIdentity } = require('../src/common/config/identity');
const {
  SessionService,
} = require('../src/modules/Auth/commands/Session.service');
const {
  ServiceAccounts,
} = require('../src/modules/Auth/organization/ServiceAccounts');
const { resetPolicy } = require('../src/modules/Auth/organization/resetPolicy');
const {
  emptySettings,
} = require('../src/modules/Auth/organization/IdentitySettings.service');
const ctx = {
  provider: 'example',
  issuer: 'https://id.example.org',
  groups: ['books', 'finance'],
};
async function prepare(t) {
  const f = await fixture(t);
  const policy = {
    ...emptySettings(),
    mode: 'synchronize',
    revision: 'one',
    rules: [
      { provider: 'example', value: 'finance', roleId: 3 },
      { provider: 'example', value: 'books', roleId: 2 },
    ],
  };
  await f
    .db('organization_policies')
    .insert({ tenantId: 7, settings: JSON.stringify(policy), revision: 'one' });
  return f;
}
test('manual memberships are untouched and synchronized roles use rule order', async (t) => {
  const { db, local, members, user } = await prepare(t);
  await members.reconcile(user, ctx);
  assert.equal((await local('users').first()).roleId, 2);
  await db('user_tenants').update({ managedByProvider: 'example' });
  await members.reconcile(user, ctx);
  assert.equal((await local('users').first()).roleId, 3);
  await members.reconcile(user, { ...ctx, groups: [] });
  assert.equal((await db('user_tenants').first()).suspensionReason, 'provider');
  await members.reconcile(user, ctx);
  assert.equal((await db('user_tenants').first()).suspendedAt, null);
  await db('user_tenants').update({
    suspendedAt: new Date(),
    suspensionReason: 'manual',
  });
  await members.reconcile(user, ctx);
  assert.equal((await db('user_tenants').first()).suspensionReason, 'manual');
});
test('provisioning is idempotent and skips nonmatching claims', async (t) => {
  const { db, local, members, user } = await prepare(t);
  await db('user_tenants').del();
  await local('users').del();
  await members.reconcile(user, { ...ctx, groups: ['Finance'] });
  assert.equal((await db('user_tenants')).length, 0);
  await members.reconcile(user, ctx);
  await members.reconcile(user, ctx);
  assert.equal((await db('user_tenants').first()).managedByProvider, 'example');
  assert.equal((await local('users')).length, 1);
});
test('managed roles cannot become administrator roles', async (t) => {
  const { db, local, members, user } = await prepare(t);
  await db('user_tenants').update({ managedByProvider: 'example' });
  await local('roles').where({ id: 3 }).update({ slug: 'admin' });
  await assert.rejects(members.reconcile(user, ctx));
  assert.equal((await local('users').first()).roleId, 2);
});
test('configuration rejects missing secrets, ambiguous audiences and login token reuse', () => {
  const login = {
    id: 'example',
    name: 'Test',
    issuer: ctx.issuer,
    clientId: 'web',
    clientSecretEnv: 'TEST',
  };
  const api = {
    id: 'api',
    issuer: ctx.issuer,
    audience: 'api',
    identityType: 'user',
    identityProvider: 'example',
    requiredScopes: ['books'],
  };
  const config = { version: 1, oidcProviders: [login], apiProviders: [api] };
  const env = { TEST: 'secret' };
  assert.throws(() => parseIdentity(config, {}));
  assert.throws(() =>
    parseIdentity(
      { ...config, apiProviders: [api, { ...api, id: 'another' }] },
      env,
    ),
  );
  assert.throws(() =>
    parseIdentity(
      { ...config, apiProviders: [{ ...api, audience: 'web' }] },
      env,
    ),
  );
  assert.equal(parseIdentity(config, env).apiProviders.length, 1);
});
test('session rotation consumes the old cookie and logout invalidates the session', async (t) => {
  const { settings, cls, db } = await fixture(t);
  let cookie;
  cls.set('sessionResponse', {
    cookie: (name, value) => (cookie = name + '=' + value),
    setHeader() {},
  });
  settings.config = { get: () => '' };
  const sessions = new SessionService(
    settings,
    { sign: () => 'token' },
    { renew: (c) => c },
    { reconcile: async () => {} },
  );
  const id = await sessions.create(42, { provider: 'password' }, false);
  const req = () => ({ headers: { cookie, 'x-session-id': id } });
  const first = req();
  assert.deepEqual(await sessions.rotate(first), { accessToken: 'token' });
  await assert.rejects(sessions.rotate(first));
  assert.equal((await sessions.verify(id, 42)).provider, 'password');
  await sessions.rotate(req(), true);
  assert.equal((await db('auth_sessions')).length, 0);
});
test('service identities have no interactive credential and archiving revokes keys', async (t) => {
  const { settings, db, local } = await fixture(t);
  settings.registry = {
    apiProviders: [
      { id: 'jobs', issuer: ctx.issuer, identityType: 'service_account' },
    ],
  };
  const accounts = new ServiceAccounts(settings, { get: () => null });
  await db.schema.createTable('api_keys', (t) => {
    t.integer('tenantId');
    t.integer('userId');
    t.dateTime('revokedAt');
  });
  const { id } = await accounts.create(7, {
    name: 'Reports',
    roleId: 2,
    provider: 'jobs',
    subject: 'export',
  });
  const user = await db('users').where({ id }).first();
  assert.equal(user.identityType, 'service_account');
  assert.equal(user.email, null);
  await db('api_keys').insert({ tenantId: 7, userId: id });
  await accounts.change(7, id, 'archive');
  assert.ok((await db('users').where({ id }).first()).deletedAt);
  assert.ok((await db('api_keys').first()).revokedAt);
  assert.equal((await db('service_bindings')).length, 0);
  assert.equal(
    (await local('users').where({ systemUserId: id }).first()).active,
    0,
  );
  await assert.rejects(accounts.change(7, id, 'enable'));
});
test('recovery verifies ownership and preserves mapping rules', async (t) => {
  const { db } = await prepare(t);
  await db('organization_methods').insert({ tenantId: 7, provider: 'example' });
  await assert.rejects(resetPolicy(db, 7, 42));
  await db('user_tenants').update({ role: 'owner' });
  await resetPolicy(db, 7, 42);
  assert.equal((await db('organization_methods')).length, 0);
  assert.equal(
    JSON.parse((await db('organization_policies').first()).settings).rules
      .length,
    2,
  );
});
