import { Injectable, UnauthorizedException } from '@nestjs/common';
import { SystemUser } from '@/modules/System/models/SystemUser';
import { purgeUserAbility } from '@/modules/Roles/TenantAbilities';
import { IdentitySettingsDto, LoginContext } from './IdentitySettings.dto';
import { IdentitySettingsService, SETTINGS } from './IdentitySettings.service';

export function mappedRole(policy: IdentitySettingsDto, ctx: LoginContext) {
  return policy.rules.find(
    (r) => r.provider === ctx.provider && ctx.groups?.includes(r.value),
  )?.roleId;
}

@Injectable()
export class OrganizationMembersService {
  constructor(private readonly identity: IdentitySettingsService) {}
  // A provider can only update memberships it created in synchronize mode.
  async reconcile(user: SystemUser, ctx: LoginContext) {
    if (!ctx.issuer) return;
    const { db, cls, tenantDb } = this.identity;
    const original = cls.get('organizationId');
    const rows = await db(SETTINGS + ' as p')
      .join('tenants as t', 'p.tenantId', 't.id')
      .where({ 't.isInactive': false, 't.isDeleting': false })
      .select('p.*', 't.organizationId');
    try {
      for (const row of rows) {
        const policy: IdentitySettingsDto = JSON.parse(row.settings);
        const { tenantId, organizationId } = row;
        const roleId = mappedRole(policy, ctx);
        if (!roleId && policy.mode !== 'synchronize') continue;
        if (
          policy.mode === 'manual' ||
          (policy.requireLocalMfa && !ctx.localMfa)
        )
          continue;
        await db.transaction(async (trx) => {
          const locked = await trx(SETTINGS)
            .where({ tenantId })
            .forUpdate()
            .first();
          if (locked?.revision !== row.revision)
            throw new UnauthorizedException();
          const keys = { tenantId, userId: user.id };
          const membership = await trx('user_tenants')
            .where(keys)
            .forUpdate()
            .first();
          if (
            membership &&
            (membership.role !== 'member' ||
              membership.managedByProvider !== ctx.provider ||
              membership.suspensionReason === 'manual' ||
              policy.mode !== 'synchronize')
          )
            return;
          if (!roleId) {
            if (membership && !membership.suspendedAt)
              await trx('user_tenants')
                .where(keys)
                .update({
                  suspendedAt: new Date(),
                  suspensionReason: 'provider',
                });
            return;
          }
          cls.set('organizationId', organizationId);
          const local = tenantDb();
          const role = await local('roles').where({ id: roleId }).first();
          if (!role || role.slug === 'admin') throw new UnauthorizedException();
          const systemUserId = user.id;
          if (!membership) {
            if (
              await local('users')
                .where({ systemUserId })
                .orWhere({ email: user.email })
                .first()
            )
              return;
            await trx('user_tenants').insert({
              ...keys,
              role: 'member',
              managedByProvider:
                policy.mode === 'synchronize' ? ctx.provider : null,
            });
            await local('users').insert({
              systemUserId,
              roleId,
              email: user.email,
              firstName: user.firstName,
              lastName: user.lastName,
              active: true,
              inviteAcceptedAt: new Date(),
            });
          } else {
            const member = await local('users as u')
              .join('roles as r', 'r.id', 'u.roleId')
              .where({ 'u.systemUserId': systemUserId, 'u.active': true })
              .select('u.id', 'u.roleId', 'r.slug')
              .first();
            if (!member || member.slug === 'admin') return;
            if (member.roleId !== roleId)
              await local('users')
                .where({ id: member.id, roleId: member.roleId, active: true })
                .update({ roleId });
            if (membership.suspensionReason === 'provider')
              await trx('user_tenants')
                .where(keys)
                .update({ suspendedAt: null, suspensionReason: null });
          }
          purgeUserAbility(organizationId, user.id);
        });
      }
    } finally {
      cls.set('organizationId', original);
    }
  }
}
