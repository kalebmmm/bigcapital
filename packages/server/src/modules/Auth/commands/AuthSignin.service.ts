import { LoginContext } from '../organization/IdentitySettings.dto';
import { SessionService } from './Session.service';
import { OrganizationMembersService } from '../organization/OrganizationMembers.service';
import { ClsService } from 'nestjs-cls';
import { Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import { EventEmitter2 } from '@nestjs/event-emitter';
import { JwtService } from '@nestjs/jwt';
import { SystemUser } from '@/modules/System/models/SystemUser';
import { TenantModel } from '@/modules/System/models/TenantModel';
import { UserTenant } from '@/modules/System/models/UserTenant.model';
import { ModelObject } from 'objection';
import { events } from '@/common/events/events';
import {
  AuthSigninMethod,
  IAuthSignedInEventPayload,
  JwtPayload,
} from '../Auth.interfaces';
import { JWT_ISSUER, JWT_AUDIENCE } from '../Auth.constants';
import { InvalidEmailPasswordException } from '../exceptions/InvalidEmailPassword.exception';
import { UserNotFoundException } from '../exceptions/UserNotFound.exception';
import { UserInactiveException } from '../exceptions/UserInactive.exception';
import { NoActiveWorkspaceException } from '../exceptions/NoActiveWorkspace.exception';
import { AuthSigninResponseDto } from '../dtos/AuthSigninResponse.dto';

@Injectable()
export class AuthSigninService {
  constructor(
    @Inject(SystemUser.name)
    private readonly systemUserModel: typeof SystemUser,

    @Inject(TenantModel.name)
    private readonly tenantModel: typeof TenantModel,

    @Inject(UserTenant.name)
    private readonly userTenantModel: typeof UserTenant,

    private readonly jwtService: JwtService,
    private readonly clsService: ClsService,
    private readonly eventEmitter: EventEmitter2,
    private readonly sessions: SessionService,
    private readonly members: OrganizationMembersService,
  ) {}

  /**
   * Validates the given email and password.
   * @param {string} email - Signin email address.
   * @param {string} password - Signin password.
   * @returns {Promise<ModelObject<SystemUser>>}
   */
  async signin(
    email: string,
    password: string,
  ): Promise<ModelObject<SystemUser>> {
    let user: SystemUser;

    try {
      user = await this.systemUserModel
        .query()
        .findOne({ email })
        .throwIfNotFound();
    } catch (_err) {
      throw new InvalidEmailPasswordException(email);
    }
    // Accounts created through Google (or pending invites) may not have a
    // password set yet, in which case password sign-in is not available.
    if (!user.password || !(await user.checkPassword(password))) {
      throw new InvalidEmailPasswordException(email);
    }
    this.assertUserIsActive(user);
    return user;
  }

  /**
   * Verifies the given jwt payload.
   * @param {JwtPayload} payload
   * @returns {Promise<any>}
   */
  async verifyPayload(payload: JwtPayload): Promise<any> {
    if (payload.iss !== JWT_ISSUER || payload.aud !== JWT_AUDIENCE) {
      throw new UnauthorizedException('Invalid token claims.');
    }
    let user: SystemUser;
    try {
      user = await this.systemUserModel
        .query()
        .findOne({ id: Number(payload.sub) })
        .throwIfNotFound();
    } catch (_error) {
      throw new UserNotFoundException(String(payload.sub));
    }
    this.assertUserIsActive(user);
    if (payload.sid) {
      const ctx = await this.sessions.verify(payload.sid, user.id);
      this.clsService.set('authProvider', ctx.provider);
      this.clsService.set('localMfa', ctx.localMfa);
      this.clsService.set('trustedMfa', ctx.trustedMfa);
      this.clsService.set('sessionId', payload.sid);
      this.clsService.set('authTime', ctx.authTime);
    } else if ((payload as any).scopedOrganizationId)
      throw new UnauthorizedException();
    this.clsService.set('userId', user.id);
    return payload;
  }

  /**
   * Resolves which tenant a user should sign in to:
   *  1. Their explicit default workspace (`defaultTenantId`).
   *  2. Their initial/legacy workspace (`tenantId`).
   *  3. The first active workspace they have a membership in.
   * Returns null when the user has no active workspace available.
   */
  async resolveSigninTenant(user: SystemUser): Promise<TenantModel | null> {
    if (user.defaultTenantId) {
      const tenant = await this.tryGetActiveTenantForUser(
        user.id,
        user.defaultTenantId,
      );
      if (tenant) return tenant;
    }
    if (user.tenantId) {
      const tenant = await this.tryGetActiveTenantForUser(
        user.id,
        user.tenantId,
      );
      if (tenant) return tenant;
    }
    const memberships = await this.userTenantModel
      .query()
      .modify('allowLocalSignin')
      .where('userId', user.id)
      .withGraphFetched('tenant')
      .orderBy('id', 'asc');

    const active = memberships.find((m) => m.tenant?.isActive);
    return active?.tenant ?? null;
  }

  /**
   * Returns the tenant only when the user is a member and the tenant is active.
   */
  private async tryGetActiveTenantForUser(
    userId: number,
    tenantId: number,
  ): Promise<TenantModel | null> {
    const query = this.userTenantModel.query();
    query.modify('allowLocalSignin');
    const membership = await query
      .where({ userId, tenantId })
      .withGraphFetched('tenant')
      .first();

    if (!membership?.tenant?.isActive) return null;
    return membership.tenant;
  }

  /**
   * Builds the sign-in response of the given user: their workspace and a token.
   * @throws {UnauthorizedException} when the user has no active workspace.
   */
  async issueSigninResponse(
    user: SystemUser,
    rememberMe = false,
    method: AuthSigninMethod = 'password',
    scope?: LoginContext,
  ): Promise<AuthSigninResponseDto> {
    this.assertUserIsActive(user);
    if (scope?.recoveryTenant) {
      if (!['two_factor', 'mfa'].includes(method))
        throw new UnauthorizedException();
      return this.sessions.recover(scope.recoveryTenant, user.id);
    }
    const ctx: LoginContext = {
      ...scope,
      provider:
        scope?.provider ??
        (method === 'google' || method === 'passkey' ? method : 'password'),
      authTime: Date.now(),
      localMfa: [
        'two_factor',
        'two_factor_setup',
        'mfa',
        'mfa_setup',
        'passkey',
      ].includes(method),
    };
    this.clsService.set('authProvider', ctx.provider);
    this.clsService.set('localMfa', ctx.localMfa);
    if (ctx.issuer) await this.members.reconcile(user, ctx);
    const tenant = await this.resolveSigninTenant(user);

    if (!tenant) {
      throw new NoActiveWorkspaceException();
    }
    const sid = await this.sessions.create(user.id, ctx, rememberMe);
    // Triggers `onSignIn` event.
    await this.eventEmitter.emitAsync(events.auth.signIn, {
      user,
      tenant,
      method,
    } as IAuthSignedInEventPayload);

    return {
      accessToken: this.signToken(user, sid, ctx),
      organizationId: tenant.organizationId,
      tenantId: tenant.id,
      userId: user.id,
    };
  }

  async needsLocalMfa(userId: number) {
    return this.sessions.needsLocalMfa(userId);
  }
  async preliminaryTenant(user: SystemUser, scope?: LoginContext) {
    this.clsService.set('authProvider', scope?.provider ?? 'password');
    this.clsService.set('localMfa', true);
    return (
      (await this.resolveSigninTenant(user)) ??
      (user.tenantId ? this.tenantModel.query().findById(user.tenantId) : null)
    );
  }
  private assertUserIsActive(user: ModelObject<SystemUser>): void {
    if (
      !user.active ||
      user.identityType === 'service_account' ||
      user.deletedAt
    ) {
      throw new UserInactiveException();
    }
  }

  signToken(user: SystemUser, sid: string, ctx: LoginContext): string {
    return this.jwtService.sign(
      {
        sub: String(user.id),
        sid,
        provider: ctx.provider,
        authTime: ctx.authTime,
      },
      { expiresIn: '15m', issuer: JWT_ISSUER, audience: JWT_AUDIENCE },
    );
  }
}
