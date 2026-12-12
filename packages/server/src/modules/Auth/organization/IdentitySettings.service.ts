import { randomUUID } from 'node:crypto';
import {
  Injectable,
  Inject,
  BadRequestException,
  ForbiddenException,
  ConflictException,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { ClsService } from 'nestjs-cls';
import { Knex } from 'knex';
import { IdentityConfig } from '@/common/config/identity';
import { SystemKnexConnection } from '@/modules/System/SystemDB/SystemDB.constants';
import { TENANCY_DB_CONNECTION } from '@/modules/Tenancy/TenancyDB/TenancyDB.constants';
import { IdentitySettingsDto } from './IdentitySettings.dto';

export const SETTINGS = 'organization_policies';
export const LINKS = 'external_identities';
export const emptySettings = (): IdentitySettingsDto => ({
  revision: '',
  allowedProviders: [],
  requireLocalMfa: false,
  mode: 'manual',
  rules: [],
});

@Injectable()
export class IdentitySettingsService {
  constructor(
    @Inject(SystemKnexConnection) readonly db: Knex,
    @Inject(TENANCY_DB_CONNECTION) readonly tenantDb: () => Knex,
    readonly config: ConfigService,
    readonly cls: ClsService,
  ) {}
  get registry() {
    return this.config.get<IdentityConfig>('identity');
  }
  provider(id: string) {
    const p = this.registry.oidcProviders.find((p) => p.id === id);
    if (!p) throw new UnauthorizedException();
    return p;
  }
  async owner(tenantId: number) {
    const owner = await this.db('user_tenants')
      .where({ tenantId, userId: this.cls.get('userId'), role: 'owner' })
      .whereNull('suspendedAt')
      .first();
    if (!owner || this.cls.get('scopedTenantId') || this.cls.get('apiKey'))
      throw new ForbiddenException();
  }
  async get(tenantId: number) {
    await this.owner(tenantId);
    const row = await this.db(SETTINGS).where({ tenantId }).first();
    const settings: IdentitySettingsDto = row
      ? JSON.parse(row.settings)
      : emptySettings();
    const serviceRoles = await this.tenantDb()('roles').select(
      'id',
      'name',
      'slug',
    );
    const roles = serviceRoles.filter((r) => r.slug !== 'admin');
    return {
      ...settings,
      roles,
      serviceRoles,
      methods: [
        'password',
        'passkey',
        ...(this.config.get('google.enabled') ? ['google'] : []),
        ...this.registry.oidcProviders.map((p) => p.id),
      ],
      machines: this.registry.apiProviders
        .filter((p) => p.identityType === 'service_account')
        .map((p) => p.id),
    };
  }
  async save(tenantId: number, input: IdentitySettingsDto) {
    const current = await this.get(tenantId);
    const { allowedProviders, requireLocalMfa, mode, rules } = input;
    if (
      allowedProviders.some((id) => !current.methods.includes(id)) ||
      rules.some(
        (rule) =>
          !current.roles.some((r) => r.id === rule.roleId) ||
          !this.registry.oidcProviders.some((p) => p.id === rule.provider) ||
          (allowedProviders.length &&
            !allowedProviders.includes(rule.provider)),
      ) ||
      new Set(rules.map((r) => JSON.stringify([r.provider, r.value]))).size !==
        rules.length
    )
      throw new BadRequestException(
        'Invalid provider, role or duplicate mapping.',
      );
    const revision = randomUUID();
    await this.db.transaction(async (trx) => {
      await trx('tenants').where({ id: tenantId }).forUpdate().first();
      const row = await trx(SETTINGS).where({ tenantId }).first();
      if ((row?.revision ?? '') !== input.revision)
        throw new ConflictException();
      const settings = JSON.stringify({
        revision,
        allowedProviders,
        requireLocalMfa,
        mode,
        rules,
      });
      await trx(SETTINGS)
        .insert({ tenantId, revision, settings })
        .onConflict('tenantId')
        .merge({ revision, settings });
      await trx('organization_methods').where({ tenantId }).del();
      if (allowedProviders.length)
        await trx('organization_methods').insert(
          allowedProviders.map((provider) => ({ tenantId, provider })),
        );
    });
    return this.get(tenantId);
  }
}
