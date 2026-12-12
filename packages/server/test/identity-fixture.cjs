// Keep organization authentication tests self-contained on Node 22.16+.
// Adapt node:sqlite's statement API to Knex's synchronous SQLite dialect.
const { DatabaseSync } = require('node:sqlite');
const Knex = require('knex');
const { knexSnakeCaseMappers } = require('objection');
const Dialect = require('knex/lib/dialects/better-sqlite3');
const migration = require('../src/database/system/migrations/20261211000002_organization_identity');
const { SystemUser } = require('../src/modules/System/models/SystemUser');
const {
  OrganizationMembersService,
} = require('../src/modules/Auth/organization/OrganizationMembers.service');

class MemoryClient extends Dialect {
  _driver() {
    return class extends DatabaseSync {
      prepare(sql) {
        const stmt = super.prepare(sql);
        return {
          reader: stmt.columns().length > 0,
          all: (args) => stmt.all(...args).map((row) => ({ ...row })),
          run: (args) => stmt.run(...args),
        };
      }
    };
  }
}

exports.fixture = async function fixture(t) {
  const create = () =>
    Knex({
      client: MemoryClient,
      useNullAsDefault: true,
      connection: { filename: ':memory:' },
      ...knexSnakeCaseMappers({ upperCase: true }),
    });
  const db = create(),
    local = create();
  t.after(async () => {
    await db.destroy();
    await local.destroy();
  });
  await db.schema.createTable('tenants', (table) => {
    table.increments();
    table.string('organizationId');
    table.boolean('isInactive').defaultTo(false);
    table.boolean('isDeleting').defaultTo(false);
  });
  await db.schema.createTable('users', (table) => {
    table.increments();
    table.dateTime('deletedAt');
    table.integer('tenantId');
    for (const name of [
      'email',
      'firstName',
      'lastName',
      'verifyToken',
      'inviteAcceptedAt',
    ])
      table.string(name);
    table.boolean('active');
    table.boolean('verified');
  });
  await db.schema.createTable('user_tenants', (table) => {
    table.increments();
    table.integer('userId');
    table.integer('tenantId');
    table.string('role');
    table.unique(['userId', 'tenantId']);
  });
  await db.schema.createTable('auth_two_factor_challenges', (table) =>
    table.increments(),
  );
  await migration.up(db);
  await require('../src/database/system/migrations/20261212000001_global_identity').up(
    db,
  );
  await local.schema.createTable('roles', (table) => {
    table.increments();
    table.string('name');
    table.string('slug');
  });
  await local.schema.createTable('users', (table) => {
    table.increments();
    table.integer('systemUserId');
    table.integer('roleId');
    for (const name of ['email', 'firstName', 'lastName', 'inviteAcceptedAt'])
      table.string(name);
    table.boolean('active');
  });
  await local('roles').insert(
    ['admin', 'staff', 'reader'].map((slug) => ({ slug, name: slug })),
  );
  const tenant = {
    id: 7,
    organizationId: 'org',
    isActive: true,
    isReady: true,
  };
  await db('tenants').insert({ id: 7, organizationId: 'org' });
  await db('tenant_identity_settings').insert({
    tenantId: 7,
    revision: 'v1',
    settings: '{}',
  });
  const user = {
    id: 42,
    active: true,
    verified: true,
    email: 'me@example.org',
  };
  await db('users').insert(user);
  await db('user_tenants').insert({ userId: 42, tenantId: 7, role: 'member' });
  await local('users').insert({
    email: user.email,
    active: true,
    roleId: 2,
    systemUserId: 42,
  });
  const cls = new Map();
  const settings = { db, tenantDb: () => local, cls };
  const members = new OrganizationMembersService(settings);
  return {
    db,
    local,
    tenant,
    cls,
    members,
    settings,
    user,
    users: SystemUser.bindKnex(db),
  };
};
