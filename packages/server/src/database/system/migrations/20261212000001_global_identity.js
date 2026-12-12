exports.up = async (db) => {
  await db.schema.alterTable('users', (t) =>
    t.string('identity_type', 16).notNullable().defaultTo('user'),
  );
  await db.schema.alterTable('user_tenants', (t) => {
    t.string('managed_by_provider', 64);
    t.dateTime('suspended_at');
    t.string('suspension_reason', 16);
  });
  const user = (t) =>
    t
      .integer('user_id')
      .unsigned()
      .notNullable()
      .references('users.id')
      .onDelete('CASCADE');
  const tenant = (t) =>
    t
      .bigInteger('tenant_id')
      .unsigned()
      .notNullable()
      .references('tenants.id')
      .onDelete('CASCADE');
  await db.schema.createTable('external_identities', (t) => {
    t.string('identity_key', 64).primary();
    t.string('provider', 64).notNullable();
    user(t);
    t.unique(['user_id', 'provider']);
  });
  await db.schema.createTable('organization_policies', (t) => {
    tenant(t).primary();
    t.string('revision', 36).notNullable();
    t.text('settings').notNullable();
  });
  await db.schema.createTable('organization_methods', (t) => {
    tenant(t);
    t.string('provider', 64).notNullable();
    t.primary(['tenant_id', 'provider']);
  });
  // Never promote organization-controlled providers to global trust.
  for (const row of await db('tenant_identity_settings').where({
    ssoOnly: true,
  }))
    await db('organization_methods').insert({
      tenantId: row.tenantId,
      provider: '!retired',
    });
  await db.schema.createTable('auth_sessions', (t) => {
    t.string('id', 36).primary();
    user(t);
    t.string('token_hash', 64).unique().notNullable();
    t.dateTime('expires_at').index().notNullable();
    t.text('context', 'mediumtext').notNullable();
  });
  await db.schema.createTable('service_bindings', (t) => {
    t.bigInteger('tenant_id').unsigned().notNullable();
    t.integer('user_id').unsigned().notNullable();
    t.string('identity_key', 64).notNullable();
    t.string('provider', 64).notNullable();
    t.string('subject', 255).notNullable();
    t.primary(['tenant_id', 'identity_key']);
    t.foreign(['user_id', 'tenant_id'])
      .references(['user_id', 'tenant_id'])
      .inTable('user_tenants')
      .onDelete('CASCADE');
  });
  await db('auth_two_factor_challenges')
    .whereNotNull('organization_scope')
    .del();
};
exports.down = async (db) => {
  if (
    (await db('users').where({ identityType: 'service_account' }).first()) ||
    (await db('user_tenants').whereNotNull('managedByProvider').first()) ||
    (await db('organization_policies').first())
  )
    throw new Error(
      'Migrate managed identities and policies before downgrading.',
    );
  for (const name of [
    'service_bindings',
    'auth_sessions',
    'organization_methods',
    'organization_policies',
    'external_identities',
  ])
    await db.schema.dropTable(name);
  await db.schema.alterTable('user_tenants', (t) =>
    t.dropColumns('managed_by_provider', 'suspended_at', 'suspension_reason'),
  );
  await db.schema.alterTable('users', (t) => t.dropColumn('identity_type'));
};
