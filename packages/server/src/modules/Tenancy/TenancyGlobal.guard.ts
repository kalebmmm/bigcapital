import {
  Injectable,
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  UnauthorizedException,
  SetMetadata,
  Inject,
} from '@nestjs/common';
import { Knex } from 'knex';
import { TENANCY_DB_CONNECTION } from './TenancyDB/TenancyDB.constants';
import { SystemKnexConnection } from '../System/SystemDB/SystemDB.constants';
import { Reflector } from '@nestjs/core';
import { ClsService } from 'nestjs-cls';
import { ORGANIZATION_SESSION_ALLOWED } from '../Auth/OrganizationSession.decorator';
import { IS_PUBLIC_ROUTE } from '../Auth/Auth.constants';
import { getAuthApiKey } from '../Auth/Auth.utils';
import { UserTenant } from '../System/models/UserTenant.model';
import { TenantModel } from '../System/models/TenantModel';

export const IS_TENANT_AGNOSTIC = 'IS_TENANT_AGNOSTIC';

export const TenantAgnosticRoute = () => SetMetadata(IS_TENANT_AGNOSTIC, true);

@Injectable()
export class TenancyGlobalGuard implements CanActivate {
  constructor(
    @Inject(UserTenant.name)
    private readonly userTenantModel: typeof UserTenant,

    @Inject(TenantModel.name)
    private readonly tenantModel: typeof TenantModel,

    private readonly reflector: Reflector,
    private readonly clsService: ClsService,
    @Inject(SystemKnexConnection) private readonly db: Knex,
    @Inject(TENANCY_DB_CONNECTION) private readonly tenantDb: () => Knex,
  ) {}

  /**
   * Validates the organization ID in the request headers and enforces
   * that the authenticated user is a member of the requested organization.
   */
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest();
    let organizationId = request.headers['organization-id'];
    const authorization = request.headers['authorization']?.trim();
    const isAuthApiKey = !!getAuthApiKey(authorization || '');

    const isPublic = this.reflector.getAllAndOverride<boolean>(
      IS_PUBLIC_ROUTE,
      [context.getHandler(), context.getClass()],
    );
    const isTenantAgnostic = this.reflector.getAllAndOverride<boolean>(
      IS_TENANT_AGNOSTIC,
      [context.getHandler(), context.getClass()],
    );

    if (isPublic) {
      return true;
    }
    const scopedOrganizationId = isAuthApiKey
      ? this.clsService.get<string>('organizationId')
      : request.user?.scopedOrganizationId;
    if (scopedOrganizationId) {
      const allowed =
        this.reflector.getAllAndOverride<boolean>(
          ORGANIZATION_SESSION_ALLOWED,
          [context.getHandler(), context.getClass()],
        ) ?? !isTenantAgnostic;
      if (
        !allowed ||
        (organizationId && organizationId !== scopedOrganizationId)
      ) {
        throw new ForbiddenException(
          'This session is restricted to its sign-in organization.',
        );
      }
      organizationId = scopedOrganizationId;
      this.clsService.set('organizationId', organizationId);
    } else if (isTenantAgnostic) {
      return true;
    }
    if (!organizationId) {
      throw new UnauthorizedException('Organization ID is required.');
    }
    // Validate that the authenticated user is a member of the requested organization.
    const userId = this.clsService.get<number>('userId');

    const tenant = await this.tenantModel.query().findOne({ organizationId });
    if (!tenant || (scopedOrganizationId && !tenant.isActive)) {
      throw new UnauthorizedException('Organization not found.');
    }

    const membership = await this.userTenantModel
      .query()
      .findOne({ userId, tenantId: tenant.id });

    if (!membership) {
      throw new UnauthorizedException(
        'You do not have access to this organization.',
      );
    }

    if (membership.suspendedAt)
      throw new ForbiddenException('Membership suspended.');
    let machine = request.user?.machine === true;
    if (isAuthApiKey) {
      const user = await this.db('users')
        .where({ id: userId, active: true })
        .whereNull('deletedAt')
        .first();
      if (!user) throw new UnauthorizedException();
      machine = user.identityType === 'service_account';
    }
    if (!machine && !isAuthApiKey) {
      const methods = await this.db('organization_methods')
        .where({ tenantId: tenant.id })
        .select('provider');
      const policy = await this.db('organization_policies')
        .where({ tenantId: tenant.id })
        .first();
      if (
        (methods.length &&
          !methods.some(
            (row) => row.provider === this.clsService.get('authProvider'),
          )) ||
        (policy &&
          JSON.parse(policy.settings).requireLocalMfa &&
          !this.clsService.get('localMfa'))
      )
        throw new ForbiddenException(
          'Sign in with an allowed method for this workspace.',
        );
    }
    if (membership.managedByProvider || scopedOrganizationId)
      this.clsService.set('managedRoles', true);
    if (scopedOrganizationId || membership.managedByProvider) {
      const member = await this.tenantDb()('users')
        .where({ systemUserId: userId, active: true })
        .first('id');
      if (!member) throw new UnauthorizedException('Inactive membership.');
    }
    if (scopedOrganizationId) this.clsService.set('scopedTenantId', tenant.id);
    return true;
  }
}
