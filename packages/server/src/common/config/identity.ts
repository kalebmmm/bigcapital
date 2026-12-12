import { registerAs } from '@nestjs/config';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { z } from 'zod';
import { providerUrl } from '@/modules/Auth/organization/ProviderHttp';

const id = z.string().regex(/^[a-z][a-z0-9_-]{0,63}$/);
const value = z.string().min(1).max(512);
const endpoint = value.refine((v) => {
  try {
    return !providerUrl(v).search && v.trim() === v;
  } catch {
    return false;
  }
});
const path = value.regex(/^[\w-]+(\.[\w-]+)*$/);
const scopes = z.array(value.regex(/^\S+$/)).min(1);
export const identitySchema = z
  .object({
    $schema: z.string().optional(),
    version: z.literal(1),
    oidcProviders: z
      .array(
        z
          .object({
            id,
            name: value,
            issuer: endpoint,
            clientId: value,
            clientSecretEnv: value.regex(/^[A-Z_][A-Z0-9_]*$/),
            scopes: scopes.default(['openid', 'email', 'profile']),
            allowRegistration: z.boolean().default(false),
            trustMfa: z.boolean().default(false),
            mfaAcr: z.array(value).default([]),
            claims: z
              .object({
                email: path.default('email'),
                firstName: path.default('given_name'),
                lastName: path.default('family_name'),
                groups: path.default('groups'),
              })
              .strict()
              .default({}),
          })
          .strict(),
      )
      .default([]),
    apiProviders: z
      .array(
        z
          .object({
            id,
            issuer: endpoint,
            audience: value,
            jwksUri: value.optional(),
            requiredScopes: scopes,
            identityType: z.enum(['user', 'service_account']),
            identityProvider: id.optional(),
          })
          .strict(),
      )
      .default([]),
  })
  .strict();

export function parseIdentity(input: unknown, env = process.env) {
  const { oidcProviders, apiProviders } = identitySchema.parse(input);
  const ids = new Set(['password', 'google', 'passkey']);
  for (const p of [...oidcProviders, ...apiProviders]) {
    if (ids.has(p.id))
      throw Error('Duplicate or reserved identity provider ID: ' + p.id);
    ids.add(p.id);
  }
  for (const p of oidcProviders) {
    if (
      !p.scopes.includes('openid') ||
      !env[p.clientSecretEnv]?.trim() ||
      oidcProviders.some((o) => o !== p && o.issuer === p.issuer)
    )
      throw Error('Check issuer, scopes and client secret for ' + p.id);
  }
  for (const p of apiProviders) {
    if (p.jwksUri) providerUrl(p.jwksUri);
    if (
      apiProviders.some(
        (o) => o !== p && o.issuer === p.issuer && o.audience === p.audience,
      ) ||
      oidcProviders.some(
        (o) => o.issuer === p.issuer && o.clientId === p.audience,
      ) ||
      (p.identityType === 'user'
        ? !oidcProviders.some(
            (o) => o.id === p.identityProvider && o.issuer === p.issuer,
          )
        : !!p.identityProvider)
    )
      throw Error(
        'Ambiguous audience or invalid identity provider for ' + p.id,
      );
  }
  return {
    oidcProviders: oidcProviders.map((p) => ({
      ...p,
      clientSecret: env[p.clientSecretEnv],
    })),
    apiProviders,
  };
}
export type IdentityConfig = ReturnType<typeof parseIdentity>;
export type LoginProvider = IdentityConfig['oidcProviders'][number];
export type ApiProvider = IdentityConfig['apiProviders'][number];

export default registerAs('identity', () => {
  const file = process.env.OIDC_CONFIG_FILE;
  return parseIdentity(
    file
      ? JSON.parse(
          readFileSync(
            resolve(__dirname, '../../../../..', file),
            'utf8',
          ).replace(/^\uFEFF/, ''),
        )
      : { version: 1 },
  );
});
