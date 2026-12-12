exports.up = async (knex) => {
  await knex.schema.createTable('tenant_identity_settings', (table) => {
    table
      .bigInteger('tenant_id')
      .unsigned()
      .primary()
      .references('tenants.id')
      .onDelete('CASCADE');
    table.string('revision', 36).notNullable();
    table.boolean('managed_roles').notNullable().defaultTo(false);
    table.boolean('sso_only').notNullable().defaultTo(false);
    table.text('settings', 'mediumtext').notNullable();
  });
  await knex.schema.createTable('tenant_oidc_links', (table) => {
    table.bigInteger('tenant_id').unsigned().notNullable();
    table.integer('user_id').unsigned().notNullable();
    table.string('identity_key', 64).notNullable();
    table.primary(['tenant_id', 'identity_key']);
    table.unique(['user_id', 'tenant_id']);
    table
      .foreign(['user_id', 'tenant_id'])
      .references(['user_id', 'tenant_id'])
      .inTable('user_tenants')
      .onDelete('CASCADE');
  });
  await knex.schema.alterTable('auth_two_factor_challenges', (table) => {
    table.text('organization_scope').nullable();
  });
};

exports.down = async (knex) => {
  await knex('auth_two_factor_challenges')
    .whereNotNull('organization_scope')
    .del();
  await knex.schema.alterTable('auth_two_factor_challenges', (table) =>
    table.dropColumn('organization_scope'),
  );
  await knex.schema.dropTable('tenant_oidc_links');
  await knex.schema.dropTable('tenant_identity_settings');
};
