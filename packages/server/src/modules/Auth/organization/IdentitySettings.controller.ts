import {
  Controller,
  Get,
  Put,
  Post,
  Body,
  Param,
  ParseIntPipe,
  UseGuards,
  ForbiddenException,
  Res,
  Delete,
  Header,
  NotFoundException,
} from '@nestjs/common';
import { ApiOkResponse, ApiTags } from '@nestjs/swagger';
import type { Response } from 'express';
import { TenancyContext } from '@/modules/Tenancy/TenancyContext.service';
import { TenantAgnosticRoute } from '@/modules/Tenancy/TenancyGlobal.guard';
import { AuthorizationGuard } from '@/modules/Roles/Authorization.guard';
import { PermissionGuard } from '@/modules/Roles/Permission.guard';
import { RequirePermission } from '@/modules/Roles/RequirePermission.decorator';
import { AllowOrganizationSession } from '../OrganizationSession.decorator';
import { RejectApiKeyGuard } from '../two-factor/RejectApiKey.guard';
import { GenerateApiKey } from '../commands/GenerateApiKey.service';
import { OidcService } from '../commands/Oidc.service';
import { IdentitySettingsService, LINKS } from './IdentitySettings.service';
import {
  IdentitySettingsDto,
  IdentitySettingsResponse,
  ServiceAccountDto,
} from './IdentitySettings.dto';
import { ServiceAccounts } from './ServiceAccounts';

@Controller('organization/identity')
@ApiTags('Organization')
@AllowOrganizationSession(false)
@UseGuards(RejectApiKeyGuard, AuthorizationGuard, PermissionGuard)
@RequirePermission('manage', 'all')
export class IdentitySettingsController {
  constructor(
    private readonly settings: IdentitySettingsService,
    private readonly tenancy: TenancyContext,
    private readonly accounts: ServiceAccounts,
    private readonly keys: GenerateApiKey,
  ) {}
  @Get()
  @ApiOkResponse({ type: IdentitySettingsResponse })
  async get() {
    return this.settings.get((await this.tenancy.getTenant()).id);
  }
  @Put()
  @ApiOkResponse({ type: IdentitySettingsResponse })
  async save(@Body() body: IdentitySettingsDto) {
    const tenantId = (await this.tenancy.getTenant()).id;
    const result = await this.settings.save(tenantId, body);
    await this.accounts.record('policy.updated', tenantId);
    return result;
  }
  @Get('services')
  async list() {
    return this.accounts.list(await this.tenant());
  }
  @Post('services')
  async create(@Body() dto: ServiceAccountDto) {
    return this.accounts.create(await this.tenant(), dto);
  }
  @Post('services/:id/key')
  @Header('Cache-Control', 'no-store')
  async key(@Param('id', ParseIntPipe) id: number) {
    const service = await this.accounts.find(await this.tenant(), id);
    if (!service.active) throw new ForbiddenException();
    const key = await this.keys.generate(service.firstName, id);
    await this.accounts.record('service.key_created', id);
    return key;
  }
  @Post('services/:id/:action')
  async change(
    @Param('id', ParseIntPipe) id: number,
    @Param('action') action: string,
  ) {
    return this.accounts.change(await this.tenant(), id, action);
  }
  @Get('managed')
  async managed() {
    const tenantId = await this.tenant();
    return this.settings
      .db('user_tenants as m')
      .join('users as u', 'm.userId', 'u.id')
      .where({ 'm.tenantId': tenantId })
      .whereNotNull('m.managedByProvider')
      .select('u.id', 'u.email', 'm.managedByProvider', 'm.suspensionReason');
  }
  @Post('managed/:id/:action')
  async membership(
    @Param('id', ParseIntPipe) userId: number,
    @Param('action') action: string,
  ) {
    const tenantId = await this.tenant();
    if (!['manual', 'suspend', 'resume'].includes(action))
      throw new NotFoundException();
    const query = this.settings
      .db('user_tenants')
      .where({ userId, tenantId, role: 'member' })
      .whereNotNull('managedByProvider');
    if (action === 'resume') query.where({ suspensionReason: 'manual' });
    if (action === 'manual') query.whereNull('suspendedAt');
    if (
      !(await query.update(
        action === 'manual'
          ? { managedByProvider: null }
          : action === 'resume'
            ? { suspendedAt: new Date(), suspensionReason: 'provider' }
            : { suspendedAt: new Date(), suspensionReason: 'manual' },
      ))
    )
      throw new ForbiddenException();
    await this.accounts.record('membership.' + action, userId);
  }
  private async tenant() {
    const id = (await this.tenancy.getTenant()).id;
    await this.settings.owner(id);
    return id;
  }
}

@ApiTags('Auth')
@Controller('auth/connections')
@TenantAgnosticRoute()
@UseGuards(RejectApiKeyGuard)
export class ConnectionsController {
  constructor(
    private readonly settings: IdentitySettingsService,
    private readonly oidc: OidcService,
  ) {}
  private current() {
    const { cls } = this.settings;
    if (!cls.get('sessionId') || cls.get('scopedTenantId'))
      throw new ForbiddenException();
    return cls.get<number>('userId');
  }
  @Get()
  async list() {
    const userId = this.current();
    const links = await this.settings
      .db(LINKS)
      .where({ userId })
      .select('provider');
    return this.settings.registry.oidcProviders.map(({ id, name }) => ({
      id,
      name,
      linked: links.some((row) => row.provider === id),
    }));
  }
  private recent() {
    const id = this.current();
    if (!(this.settings.cls.get<number>('authTime') > Date.now() - 600000))
      throw new ForbiddenException('Sign in again to change linked accounts.');
    return id;
  }
  @Post(':provider')
  @Header('Cache-Control', 'no-store')
  connect(
    @Param('provider') provider: string,
    @Res({ passthrough: true }) res: Response,
  ) {
    this.recent();
    return this.oidc.start(res, provider, this.settings.cls.get('sessionId'));
  }
  @Delete(':provider')
  async unlink(@Param('provider') provider: string) {
    const userId = this.recent();
    const { db, cls } = this.settings;
    const current = cls.get('authProvider');
    if (current === provider)
      throw new ForbiddenException(
        'Sign in with another method before disconnecting this provider.',
      );
    await db.transaction(async (trx) => {
      await trx('users').where({ id: userId }).forUpdate().first();
      if (
        !['password', 'passkey', 'google'].includes(current) &&
        !(await trx(LINKS).where({ userId, provider: current }).first())
      )
        throw new ForbiddenException();
      await trx(LINKS).where({ userId, provider }).del();
      await trx('auth_sessions')
        .where({ userId })
        .whereNot({ id: cls.get('sessionId') })
        .del();
    });
  }
}
