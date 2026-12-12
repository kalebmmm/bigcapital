import { Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import {
  createRemoteJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  jwtVerify,
} from 'jose';
import { Knex } from 'knex';
import { SystemKnexConnection } from '@/modules/System/SystemDB/SystemDB.constants';
import { MfaMethodRegistry } from '../two-factor/methods/MfaMethodRegistry.service';
import { oidcIdentityKey } from '../OidcIdentity';
import {
  IdentitySettingsService,
  LINKS,
  SETTINGS,
} from '../organization/IdentitySettings.service';
import { ApiProvider } from '@/common/config/identity';
import { mappedRole } from '../organization/OrganizationMembers.service';
import { claim } from './Oidc.service';
import { JWT_ISSUER } from '../Auth.constants';
import {
  providerUrl,
  providerFetch,
  jwksAgent,
} from '../organization/ProviderHttp';

@Injectable()
export class OidcApiService {
  constructor(
    private readonly settings: IdentitySettingsService,
    @Inject(SystemKnexConnection) private readonly db: Knex,
    private readonly mfa: MfaMethodRegistry,
  ) {}

  private readonly cache = new Map<
    string,
    Promise<ReturnType<typeof createRemoteJWKSet>>
  >();

  async loadKeys({ issuer, jwksUri }: ApiProvider) {
    let uri = jwksUri;
    if (!uri) {
      const response = await providerFetch(
        issuer.replace(/\/$/, '') + '/.well-known/openid-configuration',
      );
      if (!response.ok) throw new UnauthorizedException();
      const metadata = await response.json();
      if (metadata.issuer !== issuer || typeof metadata.jwks_uri !== 'string')
        throw new UnauthorizedException();
      uri = metadata.jwks_uri;
    }
    return createRemoteJWKSet(providerUrl(uri), { agent: jwksAgent });
  }

  private keys(key: string, provider: ApiProvider) {
    if (!this.cache.has(key)) {
      if (this.cache.size >= 256)
        this.cache.delete(this.cache.keys().next().value);
      this.cache.set(
        key,
        this.loadKeys(provider).catch((error) => {
          this.cache.delete(key);
          throw error;
        }),
      );
    }
    return this.cache.get(key);
  }

  // Unverified data may select only a configured verifier.
  handles(token: string) {
    try {
      return !!token && decodeJwt(token).iss !== JWT_ISSUER;
    } catch {
      return false;
    }
  }
  async authenticate(token: string, organizationId: string) {
    if (!organizationId || typeof organizationId !== 'string')
      throw new UnauthorizedException();
    const { iss, aud } = decodeJwt(token);
    const audiences = Array.isArray(aud) ? aud : [aud];
    const matches = this.settings.registry.apiProviders.filter(
      (p) => p.issuer === iss && audiences.includes(p.audience),
    );
    if (
      matches.length !== 1 ||
      this.settings.registry.oidcProviders.some(
        (p) => p.issuer === iss && audiences.includes(p.clientId),
      )
    )
      throw new UnauthorizedException();
    const provider = matches[0];
    const { issuer, audience, identityType } = provider;
    const typ = decodeProtectedHeader(token).typ;
    if (
      typ !== undefined &&
      !['jwt', 'at+jwt', 'application/at+jwt'].includes(typ.toLowerCase())
    )
      throw new UnauthorizedException();
    const { payload } = await jwtVerify(
      token,
      await this.keys(provider.id, provider),
      {
        issuer,
        audience,
        algorithms: ['RS256', 'PS256', 'ES256'],
        requiredClaims: ['sub', 'iat', 'exp', 'scope'],
      },
    );
    if (
      typeof payload.sub !== 'string' ||
      !payload.sub ||
      payload.cnf !== undefined ||
      typeof payload.scope !== 'string' ||
      payload.iat > Math.floor(Date.now() / 1000) ||
      payload.exp <= payload.iat
    )
      throw new UnauthorizedException();
    const scopes = payload.scope.split(' ');
    if (!provider.requiredScopes.every((s) => scopes.includes(s)))
      throw new UnauthorizedException();
    const tenant = await this.db('tenants').where({ organizationId }).first();
    if (!tenant || tenant.organizationId !== organizationId)
      throw new UnauthorizedException();
    const tenantId = tenant.id;
    const machine = identityType === 'service_account';
    const identityKey = oidcIdentityKey(issuer, payload.sub);
    const binding = machine
      ? await this.db('service_bindings')
          .where({ tenantId, provider: provider.id, identityKey })
          .first()
      : await this.db(LINKS)
          .where({ provider: provider.identityProvider, identityKey })
          .first();
    if (!binding) throw new UnauthorizedException();
    const userId = binding.userId;
    const member = await this.db('users as u')
      .join('user_tenants as m', 'm.userId', 'u.id')
      .where({
        'u.id': userId,
        'm.tenantId': tenantId,
        'u.active': true,
        'u.verified': true,
        'u.identityType': identityType,
      })
      .whereNull('m.suspendedAt')
      .whereNull('u.deletedAt')
      .select('m.managedByProvider')
      .first();
    if (!member) throw new UnauthorizedException();
    let trustedMfa = false;
    if (!machine) {
      const p = this.settings.provider(provider.identityProvider);
      trustedMfa =
        p.trustMfa &&
        ((Array.isArray(payload.amr) && payload.amr.includes('mfa')) ||
          (typeof payload.acr === 'string' && p.mfaAcr.includes(payload.acr)));
      if (!trustedMfa && (await this.mfa.hasAnyEnrolled(userId)))
        throw new UnauthorizedException();
      if (member.managedByProvider) {
        if (member.managedByProvider !== p.id)
          throw new UnauthorizedException();
        const row = await this.db(SETTINGS).where({ tenantId }).first();
        const raw = claim(payload, p.claims.groups);
        const roleId =
          row &&
          mappedRole(JSON.parse(row.settings), {
            provider: p.id,
            groups: Array.isArray(raw)
              ? raw
              : typeof raw === 'string'
                ? [raw]
                : [],
          });
        if (!roleId) throw new UnauthorizedException();
        this.settings.cls.set('organizationId', organizationId);
        if (
          !(await this.settings
            .tenantDb()('users')
            .where({ systemUserId: userId, active: true, roleId })
            .first())
        )
          throw new UnauthorizedException();
      }
    }
    return {
      userId,
      scopedOrganizationId: organizationId,
      provider: provider.identityProvider,
      machine,
      trustedMfa,
    };
  }
}
