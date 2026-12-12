import { TenancyContext } from '@/modules/Tenancy/TenancyContext.service';
import { Knex } from 'knex';
import { SystemKnexConnection } from '@/modules/System/SystemDB/SystemDB.constants';
import { Inject, Injectable } from '@nestjs/common';
import {
  ITenantUserActivatedPayload,
  ITenantUserEditedPayload,
  ITenantUserInactivatedPayload,
} from '../Users.types';
import { OnEvent } from '@nestjs/event-emitter';
import { SystemUser } from '@/modules/System/models/SystemUser';
import { events } from '@/common/events/events';

@Injectable()
export class SyncTenantUserMutateSubscriber {
  constructor(
    private readonly tenancy: TenancyContext,
    @Inject(SystemKnexConnection) private readonly db: Knex,
    @Inject(SystemUser.name)
    private readonly systemUserModel: typeof SystemUser,
  ) {}

  /**
   * @param {ITenantUserEditedPayload} payload
   */
  @OnEvent(events.tenantUser.onEdited)
  async syncSystemUserOnceEdited({ tenantUser }: ITenantUserEditedPayload) {
    if ((await this.tenancy.getSystemUser()).id !== tenantUser.systemUserId)
      return;
    await this.systemUserModel
      .query()
      .where('id', tenantUser.systemUserId)
      .patch({
        firstName: tenantUser.firstName,
        lastName: tenantUser.lastName,
        email: tenantUser.email,
      });
  }

  /**
   * Syncs activate system user.
   * @param {ITenantUserInactivatedPayload} payload -
   */
  @OnEvent(events.tenantUser.onActivated)
  async syncSystemUserOnceActivated({
    tenantUser,
  }: ITenantUserInactivatedPayload) {
    const tenant = await this.tenancy.getTenant();
    const keys = { tenantId: tenant.id, userId: tenantUser.systemUserId };
    const member = await this.db('user_tenants').where(keys).first();
    if (member?.suspensionReason === 'manual')
      await this.db('user_tenants')
        .where({ ...keys, suspensionReason: 'manual' })
        .update(
          member.managedByProvider
            ? { suspensionReason: 'provider' }
            : { suspensionReason: null, suspendedAt: null },
        );
  }

  /**
   * Syncs inactivate system user.
   * @param {ITenantUserActivatedPayload} payload -
   */
  @OnEvent(events.tenantUser.onInactivated)
  async syncSystemUserOnceInactivated({
    tenantUser,
  }: ITenantUserActivatedPayload) {
    const tenant = await this.tenancy.getTenant();
    await this.db('user_tenants')
      .where({ tenantId: tenant.id, userId: tenantUser.systemUserId })
      .update({ suspensionReason: 'manual', suspendedAt: new Date() });
  }
}
