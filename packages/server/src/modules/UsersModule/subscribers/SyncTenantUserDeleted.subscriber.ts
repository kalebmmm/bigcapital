import { TenancyContext } from '@/modules/Tenancy/TenancyContext.service';
import { events } from '@/common/events/events';
import { SystemUser } from '@/modules/System/models/SystemUser';
import { Inject, Injectable } from '@nestjs/common';
import { OnEvent } from '@nestjs/event-emitter';
import { Knex } from 'knex';
import { ITenantUserDeletedPayload } from '../Users.types';
import { UserInvite } from '../models/InviteUser.model';
import { SystemKnexConnection } from '@/modules/System/SystemDB/SystemDB.constants';

@Injectable()
export class SyncTenantUserDeleteSubscriber {
  constructor(
    private readonly tenancy: TenancyContext,
    @Inject(SystemUser.name)
    private readonly systemUserModel: typeof SystemUser,

    @Inject(UserInvite.name)
    private readonly userInviteModel: typeof UserInvite,

    @Inject(SystemKnexConnection)
    private readonly systemKnex: Knex,
  ) {}

  /**
   * Deletes the system user once tenant user be deleted.
   * The pending invite tokens are revoked in the same transaction so a
   * removed invitee can never accept their invitation afterwards.
   * @param {ITenantUserDeletedPayload} payload -
   */
  @OnEvent(events.tenantUser.onDeleted)
  async syncSystemUserOnceUserDeleted({
    tenantUser,
  }: ITenantUserDeletedPayload) {
    const systemUserId = tenantUser.systemUserId;

    if (!systemUserId) {
      return;
    }
    const tenant = await this.tenancy.getTenant();
    await this.systemKnex.transaction(async (trx) => {
      // Revoke all pending invite tokens of the deleted user.
      await this.userInviteModel
        .query(trx)
        .where('userId', systemUserId)
        .where('tenantId', tenant.id)
        .delete();

      const keys = { userId: systemUserId, tenantId: tenant.id };
      await trx('users').where({ id: systemUserId }).forUpdate().first();
      await trx('api_keys').where(keys).update({ revokedAt: new Date() });
      await trx('user_tenants').where(keys).del();
      if (await trx('user_tenants').where({ userId: systemUserId }).first())
        return;
      // Only an unshared system account may be removed.
      await this.systemUserModel.query(trx).where('id', systemUserId).delete();
    });
  }
}
