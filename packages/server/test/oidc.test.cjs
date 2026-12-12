const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, generateKeyPairSync } = require('node:crypto');
const { SignJWT } = require('jose');
const { JwtService } = require('@nestjs/jwt');
const { OidcService } = require('../src/modules/Auth/commands/Oidc.service');

const { fixture } = require('./identity-fixture.cjs');
const {
  emptySettings,
  IdentitySettingsService,
} = require('../src/modules/Auth/organization/IdentitySettings.service');
const config = {
  id: 'org',
  scopes: ['openid', 'email', 'profile'],
  allowRegistration: true,
  claims: {
    email: 'email',
    firstName: 'given_name',
    lastName: 'family_name',
    groups: 'groups',
  },
  revision: 'v1',
  enabled: true,
  issuer: 'https://id.example.org',
  redirectUri: 'https://books.example.org/auth/login',
  clientId: 'bigcapital',
  clientSecret: 'test-secret',
};

test('OIDC authorization code flow with signed ID tokens', async (t) => {
  const { issuer, redirectUri, clientId } = config;
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  const jwt = new JwtService({ secret: 'test-signing-key' });
  const { db, users } = await fixture(t);
  let invalidSignature = false;
  const settings = {
    provider: () => config,
    db,
    config: { get: () => redirectUri },
  };
  const service = new OidcService(
    settings,
    jwt,
    {
      signUpWithIdentity: () => {
        throw Error('Disabled for test');
      },
    },
    {},
    users,
  );
  let cookie,
    params,
    claims,
    exchanges = 0;
  const res = {
    cookie(name, value, options) {
      assert.equal(options.httpOnly, true);
      assert.equal(options.secure, true);
      cookie = name + '=' + value;
    },
    clearCookie() {},
    redirect(url) {
      params = new URL(url).searchParams;
    },
  };

  // Exercise openid-client itself, replacing only the provider's HTTP endpoints.
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    switch (new URL(url).pathname) {
      case '/.well-known/openid-configuration':
        return Response.json({
          issuer,
          authorization_endpoint: issuer + '/authorize',
          token_endpoint: issuer + '/token',
          jwks_uri: issuer + '/keys',
        });
      case '/keys':
        return Response.json({ keys: [publicKey.export({ format: 'jwk' })] });
      case '/token': {
        exchanges++;
        const body = new URLSearchParams(options.body);
        assert.equal(body.get('redirect_uri'), redirectUri);
        const challenge = createHash('sha256')
          .update(body.get('code_verifier'))
          .digest('base64url');
        assert.equal(challenge, params.get('code_challenge'));
        const token = await new SignJWT(claims)
          .setProtectedHeader({ alg: 'RS256' })
          .setIssuedAt()
          .setExpirationTime('5m')
          .sign(privateKey);
        return Response.json({
          token_type: 'Bearer',
          access_token: 'unused',
          id_token: invalidSignature
            ? token.slice(0, -10) + 'AAAAAAAAAA'
            : token,
        });
      }
      default:
        throw new Error('Unexpected request');
    }
  });

  async function login(overrides = {}, state, browserCookie) {
    await service.start(res, 'org');
    assert.equal(params.get('code_challenge_method'), 'S256');
    assert.equal(params.get('redirect_uri'), redirectUri);
    claims = {
      iss: issuer,
      aud: clientId,
      sub: 'Subject',
      nonce: params.get('nonce'),
      email: 'Me@example.org',
      email_verified: true,
      ...overrides,
    };
    const query = new URLSearchParams({
      code: 'test',
      state: state ?? params.get('state'),
    });
    return service.authenticate(
      { headers: { cookie: browserCookie ?? cookie } },
      res,
      query.toString(),
    );
  }

  const failure = /OpenID Connect sign-in failed/;
  await assert.rejects(login({}, 'wrong'), failure);
  await assert.rejects(login({}, undefined, ''), failure);
  assert.equal(exchanges, 0);
  for (const invalid of [
    { nonce: 'wrong' },
    { aud: 'other' },
    { iss: 'https://other.example.org' },
    { email_verified: false },
    { email_verified: 'true' },
    { email: 'unknown@example.org' },
  ]) {
    await assert.rejects(login(invalid), failure);
  }
  invalidSignature = true;
  await assert.rejects(login(), failure);
  invalidSignature = false;
  await assert.rejects(login(), failure);
  assert.equal((await db('external_identities')).length, 0);
  await db('external_identities').insert({
    provider: 'org',
    identityKey: require('../src/modules/Auth/OidcIdentity').oidcIdentityKey(
      issuer,
      'Subject',
    ),
    userId: 42,
  });
  await db('users').update({ active: false });
  await assert.rejects(login(), failure);
  await db('users').update({ active: true, verified: false });
  await assert.rejects(login(), failure);
  await db('users').update({ verified: true });

  assert.equal((await login()).user.id, 42);
  assert.match(
    (await db('external_identities').first()).identityKey,
    /^[a-f0-9]{64}$/,
  );
  assert.equal((await login()).user.id, 42);
  await assert.rejects(login({ sub: 'subject' }), failure);
});
test('delegated and machine tokens share an issuer, never an audience or binding', async (t) => {
  const { db, settings } = await fixture(t);
  const { createLocalJWKSet, generateKeyPair, exportJWK } = require('jose');
  const {
    OidcApiService,
  } = require('../src/modules/Auth/commands/OidcApi.service');
  const { oidcIdentityKey } = require('../src/modules/Auth/OidcIdentity');
  const { issuer } = config;
  const common = { issuer, requiredScopes: ['books'] };
  settings.registry = {
    oidcProviders: [config],
    apiProviders: [
      {
        ...common,
        id: 'jobs',
        identityType: 'service_account',
        audience: 'jobs',
      },
      {
        ...common,
        id: 'users',
        identityType: 'user',
        audience: 'users',
        identityProvider: 'org',
      },
    ],
  };
  settings.provider = () => config;
  const api = new OidcApiService(settings, db, {
    hasAnyEnrolled: async () => false,
  });
  const pair = await generateKeyPair('RS256');
  const jwks = createLocalJWKSet({ keys: [await exportJWK(pair.publicKey)] });
  api.loadKeys = async () => jwks;
  const identityKey = oidcIdentityKey(issuer, 'worker');
  await db('external_identities').insert({
    identityKey,
    provider: 'org',
    userId: 42,
  });
  await db('users').insert({
    id: 43,
    identityType: 'service_account',
    active: true,
    verified: true,
  });
  await db('user_tenants').insert({ tenantId: 7, userId: 43, role: 'member' });
  await db('service_bindings').insert({
    tenantId: 7,
    userId: 43,
    provider: 'jobs',
    subject: 'worker',
    identityKey,
  });
  const token = (aud, scope = 'books', typ = 'JWT') =>
    new SignJWT({ scope })
      .setSubject('worker')
      .setIssuer(issuer)
      .setAudience(aud)
      .setIssuedAt()
      .setExpirationTime('5m')
      .setProtectedHeader({ alg: 'RS256', typ })
      .sign(pair.privateKey);
  const delegated = await token('users'),
    machine = await token('jobs');
  assert.equal((await api.authenticate(delegated, 'org')).userId, 42);
  assert.equal((await api.authenticate(machine, 'org')).userId, 43);
  assert.equal(
    (await api.authenticate(await token('jobs', 'books', 'at+jwt'), 'org'))
      .userId,
    43,
  );
  assert.equal(api.handles('bc_test'), false);
  assert.equal(
    api.handles(new JwtService({ secret: 'test' }).sign({ iss: 'bigcapital' })),
    false,
  );
  for (const invalid of [
    await token('bigcapital'),
    await token(['jobs', 'users']),
    await token(['jobs', 'bigcapital']),
    await token('users', 'other'),
    await token('users', 'books', 'id_token'),
  ])
    await assert.rejects(api.authenticate(invalid, 'org'));
  await assert.rejects(api.authenticate(machine, 'other'));
  await db('user_tenants')
    .where({ userId: 42 })
    .update({ suspendedAt: new Date() });
  await assert.rejects(api.authenticate(delegated, 'org'));
  await db('users').where({ id: 43 }).update({ deletedAt: new Date() });
  await assert.rejects(api.authenticate(machine, 'org'));
});
