import { ClsServiceManager } from 'nestjs-cls';
import { Model } from 'objection';
import { BaseModel } from '@/models/Model';
import { TenantModel } from './TenantModel';

export type UserTenantRole = 'owner' | 'member';

export class UserTenant extends BaseModel {
  public suspendedAt?: Date;
  public managedByProvider?: string;
  public userId: number;
  public tenantId: number;
  public role: UserTenantRole;
  public tenant: TenantModel;

  static get tableName() {
    return 'user_tenants';
  }

  // Shared by interactive sign-in and the workspace selector, including totals.
  static get modifiers() {
    return {
      allowLocalSignin(query) {
        const cls = ClsServiceManager.getClsService();
        const method = cls.get('authProvider') || 'legacy';
        const methods = () =>
          query.knex()('organization_methods').select('tenantId');
        query
          .whereNull('suspendedAt')
          .where((q) =>
            q
              .whereNotIn('tenantId', methods())
              .orWhereIn('tenantId', methods().where({ provider: method })),
          );
        if (!cls.get('localMfa'))
          query.whereNotIn(
            'tenantId',
            query
              .knex()('organization_policies')
              .select('tenantId')
              .whereRaw("JSON_EXTRACT(SETTINGS, '$.requireLocalMfa') = 'true'"),
          );
      },
    };
  }

  static get relationMappings() {
    const { SystemUser } = require('./SystemUser');
    const { TenantModel } = require('./TenantModel');

    return {
      user: {
        relation: Model.BelongsToOneRelation,
        modelClass: SystemUser,
        join: { from: 'user_tenants.userId', to: 'users.id' },
      },
      tenant: {
        relation: Model.BelongsToOneRelation,
        modelClass: TenantModel,
        join: { from: 'user_tenants.tenantId', to: 'tenants.id' },
      },
    };
  }
}
