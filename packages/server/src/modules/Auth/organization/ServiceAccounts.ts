import {
  BadRequestException,
  Injectable,
  NotFoundException,
  Logger,
} from '@nestjs/common';
import { ModuleRef } from '@nestjs/core';
import { IdentitySettingsService } from './IdentitySettings.service';
import { ServiceAccountDto } from './IdentitySettings.dto';
import { oidcIdentityKey } from '../OidcIdentity';
import { AuditLogService } from '@/modules/EE/AuditLogs/AuditLog.service';

@Injectable()
export class ServiceAccounts {
  constructor(
    private readonly settings: IdentitySettingsService,
    private readonly modules: ModuleRef,
  ) {}
  async record(action: string, subjectId: number) {
    let log: AuditLogService;
    try {
      log = this.modules.get(AuditLogService, { strict: false });
    } catch {
      return;
    }
    try {
      await log?.record({ subject: 'identity', action, subjectId });
    } catch {
      Logger.warn('Could not record identity event', ServiceAccounts.name);
    }
  }
  private query(tenantId: number) {
    return this.settings
      .db('users')
      .where({ tenantId, identityType: 'service_account' })
      .whereNull('deletedAt');
  }
  async find(tenantId: number, id: number) {
    const service = await this.query(tenantId).where({ id }).first();
    if (!service) throw new NotFoundException();
    return service;
  }
  async list(tenantId: number) {
    const users = await this.query(tenantId).select(
      'id',
      'firstName',
      'active',
    );
    const roles = await this.settings
      .tenantDb()('users as u')
      .join('roles as r', 'r.id', 'u.roleId')
      .whereIn(
        'u.systemUserId',
        users.map((u) => u.id),
      )
      .select('u.systemUserId', 'r.name');
    const bindings = await this.settings
      .db('service_bindings')
      .where({ tenantId })
      .select('provider', 'subject', 'userId');
    return users.map((u) => ({
      id: u.id,
      name: u.firstName,
      active: !!u.active,
      role: roles.find((r) => r.systemUserId === u.id)?.name,
      binding: bindings.find((b) => b.userId === u.id),
    }));
  }
  async create(tenantId: number, dto: ServiceAccountDto) {
    const { db, tenantDb, registry } = this.settings;
    const { name, roleId, provider, subject } = dto;
    const p = registry.apiProviders.find(
      (p) => p.id === provider && p.identityType === 'service_account',
    );
    if (
      !name.trim() ||
      !!provider !== !!subject ||
      (provider && !p) ||
      !(await tenantDb()('roles').where({ id: roleId }).first())
    )
      throw new BadRequestException();
    const id = await db.transaction(async (trx) => {
      const profile = {
        firstName: name,
        active: true,
        inviteAcceptedAt: new Date(),
      };
      const [userId] = await trx('users').insert({
        ...profile,
        tenantId,
        identityType: 'service_account',
        verified: true,
      });
      await trx('user_tenants').insert({ tenantId, userId, role: 'member' });
      if (p)
        await trx('service_bindings').insert({
          tenantId,
          userId,
          provider,
          subject,
          identityKey: oidcIdentityKey(p.issuer, subject),
        });
      await tenantDb()('users').insert({
        ...profile,
        systemUserId: userId,
        roleId,
      });
      return userId;
    });
    await this.record('service.created', id);
    return { id };
  }
  async change(tenantId: number, id: number, action: string) {
    if (!['disable', 'enable', 'archive'].includes(action))
      throw new BadRequestException();
    await this.find(tenantId, id);
    const { db, tenantDb } = this.settings;
    const active = action === 'enable';
    await db.transaction(async (trx) => {
      if (
        !(await this.query(tenantId)
          .transacting(trx)
          .where({ id })
          .update({
            active,
            ...(action === 'archive' ? { deletedAt: new Date() } : {}),
          }))
      )
        throw new NotFoundException();
      if (!active)
        await trx('api_keys')
          .where({ tenantId, userId: id })
          .whereNull('revokedAt')
          .update({ revokedAt: new Date() });
      if (action === 'archive')
        await trx('service_bindings').where({ tenantId, userId: id }).del();
      await tenantDb()('users').where({ systemUserId: id }).update({ active });
    });
    await this.record('service.' + action, id);
  }
}
