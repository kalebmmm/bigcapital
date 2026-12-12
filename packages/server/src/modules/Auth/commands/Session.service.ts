import { createHash, randomBytes, randomUUID } from 'node:crypto';
import {
  CallHandler,
  ExecutionContext,
  Injectable,
  NestInterceptor,
  UnauthorizedException,
} from '@nestjs/common';
import { ClsService } from 'nestjs-cls';
import type { Response, Request } from 'express';
import { JwtService } from '@nestjs/jwt';
import { JWT_AUDIENCE, JWT_ISSUER } from '../Auth.constants';
import { readRawCookie } from '../strategies/GoogleOAuthState.store';
import { LoginContext } from '../organization/IdentitySettings.dto';
import {
  IdentitySettingsService,
  LINKS,
} from '../organization/IdentitySettings.service';
import { oidcIdentityKey } from '../OidcIdentity';
import { OidcService } from './Oidc.service';
import { OrganizationMembersService } from '../organization/OrganizationMembers.service';
import { SystemUser } from '@/modules/System/models/SystemUser';

import { resetPolicy } from '../organization/resetPolicy';
const COOKIE = 'bc_refresh';
const path = '/api/auth/session';
const hash = (value: string) =>
  createHash('sha256').update(value).digest('hex');

@Injectable()
export class SessionResponse implements NestInterceptor {
  constructor(private readonly cls: ClsService) {}
  intercept(ctx: ExecutionContext, next: CallHandler) {
    this.cls.set('sessionResponse', ctx.switchToHttp().getResponse());
    return next.handle();
  }
}

@Injectable()
export class SessionService {
  constructor(
    private readonly settings: IdentitySettingsService,
    private readonly jwt: JwtService,
    private readonly oidc: OidcService,
    private readonly members: OrganizationMembersService,
  ) {}
  private cookie(value: string, expires: Date) {
    const res = this.settings.cls.get<Response>('sessionResponse');
    res.cookie(COOKIE, value, {
      path,
      expires,
      secure: this.settings.config
        .get<string>('app.baseUrl')
        ?.startsWith('https:'),
      httpOnly: true,
      sameSite: 'strict',
    });
    res.setHeader('Cache-Control', 'no-store');
  }
  async recoveryTenant(userId: number, organizationId: string) {
    const row = await this.settings
      .db('tenants as t')
      .join('user_tenants as m', 't.id', 'm.tenantId')
      .where({
        'm.userId': userId,
        'm.role': 'owner',
        't.organizationId': organizationId,
      })
      .whereNull('m.suspendedAt')
      .select('t.id', 't.organizationId')
      .first();
    if (!row || row.organizationId !== organizationId)
      throw new UnauthorizedException();
    return row;
  }
  async recover(tenantId: number, userId: number) {
    await resetPolicy(this.settings.db, tenantId, userId);
    return { policyReset: true };
  }
  async needsLocalMfa(userId: number) {
    const rows = await this.settings
      .db('organization_policies as p')
      .join('user_tenants as m', 'm.tenantId', 'p.tenantId')
      .where({ 'm.userId': userId })
      .whereNull('m.suspendedAt')
      .select('p.settings');
    return rows.some((row) => JSON.parse(row.settings).requireLocalMfa);
  }
  async create(userId: number, context: LoginContext, remember: boolean) {
    const id = randomUUID(),
      token = randomBytes(48).toString('hex');
    const expiresAt = new Date(Date.now() + 86400000 * (remember ? 30 : 1));
    const db = this.settings.db;
    await db('auth_sessions').where('expiresAt', '<', new Date()).del();
    await db('auth_sessions').insert({
      id,
      userId,
      tokenHash: hash(token),
      expiresAt,
      context: JSON.stringify(context),
    });
    this.cookie(token, expiresAt);
    return id;
  }
  async verify(id: string, userId: number) {
    const row = await this.settings
      .db('auth_sessions')
      .where({ id, userId })
      .where('expiresAt', '>', new Date())
      .first();
    if (!row) throw new UnauthorizedException();
    const ctx: LoginContext = JSON.parse(row.context);
    if (ctx.issuer) {
      const p = this.settings.provider(ctx.provider);
      if (
        p.issuer !== ctx.issuer ||
        (ctx.trustedMfa && !p.trustMfa) ||
        !(await this.settings
          .db(LINKS)
          .where({
            userId,
            identityKey: oidcIdentityKey(ctx.issuer, ctx.subject),
          })
          .first())
      )
        throw new UnauthorizedException();
    }
    return ctx;
  }
  async rotate(req: Request, logout = false) {
    const cookie = readRawCookie(req, COOKIE);
    if (!cookie || !req.headers['x-session-id'])
      throw new UnauthorizedException();
    const db = this.settings.db;
    const id = req.headers['x-session-id'];
    if (typeof id !== 'string') throw new UnauthorizedException();
    const where = { id, tokenHash: hash(cookie) };
    const row = await db('auth_sessions')
      .where(where)
      .where('expiresAt', '>', new Date())
      .first();
    if (!row) throw new UnauthorizedException();
    if (logout) {
      await db('auth_sessions').where(where).del();
      this.cookie('', new Date(0));
      return;
    }
    const user = (await db('users')
      .where({ id: row.userId, identityType: 'user', active: true })
      .whereNull('deletedAt')
      .first()) as SystemUser;
    if (!user) throw new UnauthorizedException();
    const token = randomBytes(48).toString('hex');
    // Consume before contacting the issuer so concurrent refreshes cannot reuse a grant.
    if (
      !(await db('auth_sessions')
        .where(where)
        .update({ tokenHash: hash(token) }))
    )
      throw new UnauthorizedException();
    try {
      const ctx = await this.oidc.renew(await this.verify(id, user.id));
      await this.members.reconcile(user, ctx);
      await db('auth_sessions')
        .where({ id })
        .update({ context: JSON.stringify(ctx) });
      this.cookie(token, new Date(row.expiresAt));
      return {
        accessToken: this.jwt.sign(
          {
            sub: String(user.id),
            sid: id,
            provider: ctx.provider,
            authTime: ctx.authTime,
          },
          { expiresIn: '15m', issuer: JWT_ISSUER, audience: JWT_AUDIENCE },
        ),
      };
    } catch {
      await db('auth_sessions').where({ id }).del();
      throw new UnauthorizedException('Sign in again.');
    }
  }
}
