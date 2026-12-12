import type { Knex } from 'knex';
import { randomUUID } from 'node:crypto';
export async function resetPolicy(
  db: Knex,
  tenantId: number,
  ownerId?: number,
) {
  await db.transaction(async (trx) => {
    await trx('tenants').where({ id: tenantId }).forUpdate().first();
    if (
      ownerId !== undefined &&
      !(await trx('user_tenants')
        .where({ tenantId, userId: ownerId, role: 'owner' })
        .whereNull('suspendedAt')
        .forUpdate()
        .first())
    )
      throw Error('Ownership required');
    const row = await trx('organization_policies').where({ tenantId }).first();
    if (row) {
      const revision = randomUUID();
      const settings = {
        ...JSON.parse(row.settings),
        revision,
        allowedProviders: [],
        requireLocalMfa: false,
      };
      await trx('organization_policies')
        .where({ tenantId })
        .update({ revision, settings: JSON.stringify(settings) });
    }
    await trx('organization_methods').where({ tenantId }).del();
  });
}
