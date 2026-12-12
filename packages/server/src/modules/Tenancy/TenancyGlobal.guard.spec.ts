import {
  ExecutionContext,
  ForbiddenException,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { ClsService } from 'nestjs-cls';
import { ORGANIZATION_SESSION_ALLOWED } from '../Auth/OrganizationSession.decorator';
import { TenantModel } from '../System/models/TenantModel';
import { UserTenant } from '../System/models/UserTenant.model';
import { IS_TENANT_AGNOSTIC, TenancyGlobalGuard } from './TenancyGlobal.guard';

describe('organization-scoped sessions', () => {
  const membership = jest.fn();
  const tenant = jest.fn();
  const cls = { get: () => 7, set: jest.fn() };
  const policy = jest.fn();
  const handler = () => {};
  const guard = new TenancyGlobalGuard(
    { query: () => ({ findOne: membership }) } as unknown as typeof UserTenant,
    { query: () => ({ findOne: tenant }) } as unknown as typeof TenantModel,
    new Reflector(),
    cls as unknown as ClsService,
    (() => ({
      where: () => ({ select: async () => [{ provider: 7 }], first: policy }),
    })) as any,
    (() => () => ({ where: () => ({ first: membership }) })) as any,
  );
  const check = (organizationId?: string, scoped = true) =>
    guard.canActivate({
      switchToHttp: () => ({
        getRequest: () => ({
          headers: { 'organization-id': organizationId },
          user: scoped
            ? {
                sub: '7',
                scopedOrganizationId: 'org-a',
                identityRevision: 'rev',
              }
            : { sub: '7' },
        }),
      }),
      getHandler: () => handler,
      getClass: () => Object,
    } as unknown as ExecutionContext);

  beforeEach(() => {
    jest.resetAllMocks();
    Reflect.deleteMetadata(ORGANIZATION_SESSION_ALLOWED, handler);
    Reflect.deleteMetadata(IS_TENANT_AGNOSTIC, handler);
    policy.mockResolvedValue(undefined);
    tenant.mockResolvedValue({ id: 2, isActive: true });
    membership.mockResolvedValue({ id: 3 });
  });

  it('uses only the organization in the organization claim', async () => {
    await expect(check('org-b')).rejects.toThrow(ForbiddenException);
    expect(tenant).not.toHaveBeenCalled();
    await expect(check('org-a')).resolves.toBe(true);
    expect(tenant).toHaveBeenCalledWith({ organizationId: 'org-a' });
    expect(membership).toHaveBeenCalledWith({ userId: 7, tenantId: 2 });
  });

  it('requires explicit opt-in for account-wide routes and rechecks membership', async () => {
    Reflect.defineMetadata(IS_TENANT_AGNOSTIC, true, handler);
    await expect(check()).rejects.toThrow(ForbiddenException);
    Reflect.defineMetadata(ORGANIZATION_SESSION_ALLOWED, true, handler);
    await expect(check()).resolves.toBe(true);
    expect(cls.set).toHaveBeenCalledWith('scopedTenantId', 2);
    membership.mockResolvedValue(undefined);
    await expect(check()).rejects.toThrow(UnauthorizedException);
  });

  it('admits a matching configured provider', async () => {
    await expect(check('org-a', false)).resolves.toBe(true);
  });
  it('enforces suspension and required local MFA even for owners', async () => {
    membership.mockResolvedValue({ role: 'owner', suspendedAt: new Date() });
    await expect(check('org-a')).rejects.toThrow(ForbiddenException);
    membership.mockResolvedValue({ role: 'owner' });
    policy.mockResolvedValue({ settings: '{"requireLocalMfa":true}' });
    cls.get = () => 0;
    await expect(check('org-a', false)).rejects.toThrow(ForbiddenException);
    cls.get = () => 7;
  });
  it('blocks actions that mint account credentials or affect other workspaces', async () => {
    Reflect.defineMetadata(ORGANIZATION_SESSION_ALLOWED, false, handler);
    await expect(check('org-a')).rejects.toThrow(ForbiddenException);
  });
});
