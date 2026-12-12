import { Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import type { Request, Response } from 'express';
import { IdentitySettingsService } from '../organization/IdentitySettings.service';
import { AuthSignupService } from './AuthSignup.service';
import { TwoFactorCryptoService } from '../two-factor/TwoFactorCrypto.service';
import { SystemUser } from '@/modules/System/models/SystemUser';
import { Inject } from '@nestjs/common';
import { isEmail } from 'class-validator';
import { oidcIdentityKey } from '../OidcIdentity';
import { LoginProvider } from '@/common/config/identity';
import { LINKS } from '../organization/IdentitySettings.service';
import { LoginContext } from '../organization/IdentitySettings.dto';
import { providerFetch, providerUrl } from '../organization/ProviderHttp';
import { readRawCookie } from '../strategies/GoogleOAuthState.store';

const COOKIE = 'bc_oidc';
const PATH = '/api/auth/oidc';
const AUDIENCE = 'bigcapital:oidc';
const TTL = 600;

interface Transaction {
  providerId: string;
  issuer: string;
  clientId: string;
  linkSession?: string;
  state: string;
  nonce: string;
  verifier: string;
}

@Injectable()
export class OidcService {
  constructor(
    private readonly settings: IdentitySettingsService,
    private readonly jwt: JwtService,
    private readonly signup: AuthSignupService,
    private readonly crypto: TwoFactorCryptoService,
    @Inject(SystemUser.name) private readonly users: typeof SystemUser,
  ) {}

  async provider({ issuer, clientId, clientSecret }: LoginProvider) {
    const client = await import('openid-client');
    const provider = await client.discovery(
      new URL(issuer),
      clientId,
      clientSecret,
      client.ClientSecretBasic(clientSecret),
      {
        [client.customFetch]: providerFetch,
        execute: [client.enableNonRepudiationChecks],
        timeout: 10,
      },
    );
    const metadata = provider.serverMetadata();
    if (metadata.issuer !== issuer) throw new UnauthorizedException();
    providerUrl(metadata.authorization_endpoint);
    providerUrl(metadata.token_endpoint);
    providerUrl(metadata.jwks_uri);
    return provider;
  }

  private redirectUri() {
    const url = new URL(this.settings.config.get('app.baseUrl'));
    if (
      url.protocol !== 'https:' &&
      !(
        url.protocol === 'http:' &&
        ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
      )
    )
      throw new UnauthorizedException();
    return url.origin + '/auth/login';
  }
  async start(res: Response, providerId: string, linkSession?: string) {
    try {
      const config = this.settings.provider(providerId);
      const client = await import('openid-client');
      const provider = await this.provider(config);
      const transaction: Transaction = {
        providerId,
        issuer: config.issuer,
        clientId: config.clientId,
        linkSession,
        state: 'oidc.' + client.randomState(),
        nonce: client.randomNonce(),
        verifier: client.randomPKCECodeVerifier(),
      };
      const url = client.buildAuthorizationUrl(provider, {
        redirect_uri: this.redirectUri(),
        scope: config.scopes.join(' '),
        response_type: 'code',
        state: transaction.state,
        nonce: transaction.nonce,
        code_challenge: await client.calculatePKCECodeChallenge(
          transaction.verifier,
        ),
        code_challenge_method: 'S256',
      });
      const cookie = this.jwt.sign(transaction, {
        audience: AUDIENCE,
        expiresIn: TTL,
      });
      res.cookie(COOKIE, cookie, {
        httpOnly: true,
        secure: this.redirectUri().startsWith('https:'),
        sameSite: 'lax',
        path: PATH,
        maxAge: TTL * 1000,
      });
      if (linkSession) return { url: url.href };
      res.redirect(url.href);
    } catch {
      res.clearCookie(COOKIE, { path: PATH });
      if (linkSession) throw new UnauthorizedException();
      res.redirect('/auth/login?error=oidc');
    }
  }

  async authenticate(req: Request, res: Response, query: string) {
    res.clearCookie(COOKIE, { path: PATH });
    try {
      const transaction = this.jwt.verify<Transaction>(
        readRawCookie(req, COOKIE),
        {
          audience: AUDIENCE,
        },
      );
      const config = this.settings.provider(transaction.providerId);
      if (
        config.issuer !== transaction.issuer ||
        config.clientId !== transaction.clientId
      )
        throw new UnauthorizedException();
      const callback = new URL(this.redirectUri());
      callback.search = query;
      if (
        !transaction.state ||
        !transaction.verifier ||
        !transaction.nonce ||
        callback.searchParams.get('state') !== transaction.state ||
        !callback.searchParams.has('code') ||
        callback.searchParams.has('error')
      ) {
        throw new UnauthorizedException();
      }
      const client = await import('openid-client');
      const tokens = await client.authorizationCodeGrant(
        await this.provider(config),
        callback,
        {
          expectedState: transaction.state,
          expectedNonce: transaction.nonce,
          pkceCodeVerifier: transaction.verifier,
          idTokenExpected: true,
        },
      );
      const claims = tokens.claims();
      const scope = this.context(config, claims, tokens.refresh_token);
      const identityKey = oidcIdentityKey(config.issuer, scope.subject);
      const db = this.settings.db;
      const link = await db(LINKS).where({ identityKey }).first();
      let user: SystemUser;
      if (transaction.linkSession) {
        const session = await db('auth_sessions')
          .where({ id: transaction.linkSession })
          .where('expiresAt', '>', new Date())
          .first();
        if (!session || link) throw new UnauthorizedException();
        const prior: LoginContext = JSON.parse(session.context);
        if (!prior.authTime || Date.now() - prior.authTime > 600000)
          throw new UnauthorizedException();
        user = await this.users.query().findById(session.userId);
        if (!user?.active || !user.verified || user.identityType !== 'user')
          throw new UnauthorizedException();
        await db(LINKS).insert({
          identityKey,
          userId: user.id,
          provider: config.id,
        });
        return { linked: true as const, user, scope };
      }
      if (link) {
        if (link.provider !== config.id) throw new UnauthorizedException();
        user = await this.users.query().findById(link.userId);
      } else {
        const email = claim(claims, config.claims.email);
        if (
          !config.allowRegistration ||
          typeof email !== 'string' ||
          !isEmail(email) ||
          claims.email_verified !== true ||
          (await db('users').where({ email }).first())
        )
          throw new UnauthorizedException();
        const name = (path: string) => {
          const value = claim(claims, path);
          return typeof value === 'string' ? value.slice(0, 100) : '';
        };
        user = await this.signup.signUpWithIdentity({
          email: email.toLowerCase(),
          firstName: name(config.claims.firstName),
          lastName: name(config.claims.lastName),
        });
        await db(LINKS).insert({
          identityKey,
          userId: user.id,
          provider: config.id,
        });
      }
      if (
        !user?.active ||
        !user.verified ||
        user.identityType !== 'user' ||
        user.deletedAt
      )
        throw new UnauthorizedException();
      return { user, scope, linked: false as const };
    } catch {
      // Do not expose provider responses, tokens or account existence.
      throw new UnauthorizedException('OpenID Connect sign-in failed.');
    }
  }

  context(
    p: LoginProvider,
    claims: Record<string, unknown>,
    refresh?: string,
  ): LoginContext {
    if (
      typeof claims?.sub !== 'string' ||
      !claims.sub ||
      claims.iss !== p.issuer
    )
      throw new UnauthorizedException();
    const raw = claim(claims, p.claims.groups);
    const groups = (Array.isArray(raw) ? raw : [raw]).filter(
      (v): v is string => typeof v === 'string',
    );
    return {
      provider: p.id,
      issuer: p.issuer,
      subject: claims.sub,
      groups,
      trustedMfa:
        p.trustMfa &&
        ((Array.isArray(claims.amr) && claims.amr.includes('mfa')) ||
          (typeof claims.acr === 'string' && p.mfaAcr.includes(claims.acr))),
      refresh: refresh ? this.crypto.encrypt(refresh) : undefined,
    };
  }
  async renew(ctx: LoginContext) {
    if (!ctx.issuer) return ctx;
    const p = this.settings.provider(ctx.provider);
    if (p.issuer !== ctx.issuer || !ctx.refresh)
      throw new UnauthorizedException();
    const client = await import('openid-client');
    const config = await this.provider(p);
    const tokens = await client.refreshTokenGrant(
      config,
      this.crypto.decrypt(ctx.refresh),
    );
    const claims = tokens.claims();
    if (!claims || claims.sub !== ctx.subject)
      throw new UnauthorizedException();
    const next = this.context(p, claims, tokens.refresh_token);
    if (ctx.trustedMfa && !next.trustedMfa) throw new UnauthorizedException();
    return { ...ctx, ...next, refresh: next.refresh ?? ctx.refresh };
  }
}
export function claim(data: unknown, path: string): unknown {
  let current = data;
  for (const part of path.split('.')) {
    if (
      !current ||
      typeof current !== 'object' ||
      !Object.prototype.hasOwnProperty.call(current, part)
    )
      return;
    current = current[part];
  }
  return current;
}
