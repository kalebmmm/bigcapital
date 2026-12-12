# Identity providers and workspace access

Bigcapital accounts can belong to multiple workspaces. An installation publishes the
same sign-in buttons to everyone. Each workspace separately controls access,
group mappings and service accounts. No email or workspace lookup is needed on
the public login page.

## Deployment

Use Node 22.16+ and the repository's root `.env`. Build before running migrations.

```sh
pnpm install --frozen-lockfile
pnpm run build:server
pnpm run system:migrate:latest
pnpm run build:webapp
```

Set `BASE_URL` to the public web origin. Serve the web app and `/api` through the
same HTTPS origin. Local browser development allows HTTP on localhost. For a new
deployment copy [identity.example.json](../identity.example.json) to a read-only
file and set the following in the server environment.

```dotenv
BASE_URL=https://books.example.com
OIDC_CONFIG_FILE=/config/identity.json
COMPANY_CLIENT_SECRET=replace-with-your-provider-secret
```

Relative paths resolve from the repository root. No configuration file means no
external providers. Use the [JSON Schema](identity.schema.json) for editor support.
The server also checks ID uniqueness, issuer references, audiences, scopes and
secret availability on startup. Restart all instances after changes. All instances
need the same signing and encryption keys. The existing encryption service uses
`TWO_FACTOR_ENCRYPTION_KEY` or derives a key from `APP_JWT_SECRET`.

Choose immutable, lowercase provider IDs. Never repoint an ID to another trust
domain. Add the new provider under a new ID, migrate links and policies, then
remove the old provider. The operator is responsible for this migration. Provider
endpoints must be public HTTPS addresses. Loopback, private IPs and redirects for
server-side discovery and key retrieval are blocked.

The earlier experimental per-workspace OIDC settings and links are not trusted
globally. The migration preserves those records for migration review. Previously
SSO-only workspaces remain restricted until the operator resets the policy.
Configure new providers and explicitly reconnect accounts. Review and retire
old provider credentials at the issuer.

## Interactive sign-in

Register a confidential client with authorization code flow, PKCE S256 and
HTTP Basic client authentication. Register the exact callback
`https://books.example.com/auth/login`. Grant the requested scopes. Remove
unsupported example scopes. Include the mapped attributes and groups in signed
ID tokens, including refreshed ID tokens. The default scopes are `openid email
profile`. The issuer must support discovery. A provider must supply stable
subjects. Claim paths support nested object keys separated by dots.

New users need `allowRegistration: true` and a verified email claim
(`email_verified` must be boolean true). Bigcapital also enforces normal signup
restrictions and creates the initial workspace through its registration service.
Only configure an email mapping that the issuer verifies. A matching email never
links an existing account automatically.

Existing users sign in first, open **Preferences → Security → Connected accounts**
and select **Connect** within ten minutes of signing in. Complete the provider
flow in the same browser. To disconnect, sign in using a different method.
Legacy Google-specific configuration is deprecated and still works. For migration,
enable generic OIDC alongside Google, link from the signed-in account, test login
in a separate browser, and update workspace policies before removing the old
configuration.

With `trustMfa: true`, a verified `amr` containing `mfa` or an explicitly allowed
`acr` value in `mfaAcr` can satisfy MFA. Trust is off by default. A workspace can
require local MFA independently. Passkey sign-in counts as local MFA.
The local MFA challenge may be requested at account sign-in if any active
workspace requires it.

## Sessions

Interactive JWTs expire after 15 minutes. A server session lasts up to one day,
or 30 days with Remember Me. The web client renews on demand before expiry.
The server stores a hash of the rotating refresh cookie. The cookie is HttpOnly,
SameSite Strict and restricted to `/api/auth/session`. External refresh tokens
are encrypted server-side. API clients using interactive login must retain
cookies and send the JWT's `sid` as `x-session-id` to
`POST /api/auth/session/refresh` or `POST /api/auth/session/logout`. Replace
the cookie and access token after each refresh. Serialize refreshes per session.

OIDC renewal requires an external refresh grant and a fresh signed ID token
for the same subject. Configure offline access and consent if the provider
requires them. Missing refresh credentials, failed renewal or loss of trusted
MFA evidence requires another login. The app does not poll idle users or query
UserInfo. Freshness of external group data depends on the issuer. A missing
group claim counts as no matching groups.

## Organization authentication

Owners with administrator permissions open **Preferences → General → Organization
authentication**. Use an interactive session. Keep a working recovery method
before restricting sign-in.

- An empty allowed-methods list enables all available interactive methods.
  A nonempty list also restricts the owner. Delegated JWTs use the linked
  sign-in provider. Service identities and API keys have independent access.
- **Manual** leaves memberships alone. **Provision** creates a membership on
  first match and leaves subsequent role management to the workspace.
  **Synchronize** manages only memberships that provider created in this mode.
- Rules compare exact group strings in order. The first match wins. Claims
  cannot assign ownership or administrator roles. A missing match suspends
  a synchronized membership. The next successful matching sign-in or refresh
  restores provider-suspended access. Administrative suspension takes precedence.
- Choose **Switch to manual** before manually changing a synchronized role.
  Review managed memberships before switching modes or removing a provider.
  Provisioning writes to separate system and workspace databases. Inspect both
  records if a database failure interrupts provisioning.

### Recovery

An owner with a password and previously enrolled local MFA can send their normal
sign-in body to `POST /api/auth/recovery/{organizationId}`, then complete the
returned challenge through `POST /api/auth/signin/mfa/verify`. This resets
the workspace's method restrictions and local MFA override without issuing a
financial session. It preserves role mappings. The separate existing workspace
two-factor policy remains in force. Sign in again and restore the desired policy.

An operator with server access can also run this command from `packages/server`
after the build and migration.

```sh
node dist/cli.js auth:reset-organization-policy --organization WORKSPACE_ID
```

## API automation

Give each API provider a dedicated audience. Issuers can be shared across
providers with distinct audiences. Configure the issuer to issue each audience
only to its intended grant type and clients. API tokens must include a signed
`iss`, `sub`, `aud`, `iat`, `exp` and space-separated `scope` with every
configured scope. Supported algorithms are RS256, PS256 and ES256. Ordinary JWTs,
tokens without a type header and `at+jwt` are supported. Ambiguous audiences,
web client audiences and proof-bound tokens are rejected. Discovery supplies
the signing keys unless an explicit HTTPS `jwksUri` is configured.

- **Delegated users** authenticate with the external authorization server.
  A linked issuer and subject must match the web identity. Pairwise subjects
  that differ across clients cannot resolve the same link. Synchronized users
  must present matching role claims. A role change requires interactive
  synchronization. Delegated JWTs cannot satisfy a local-only MFA policy.
- **Machine clients** obtain tokens using their own external credentials.
  Create a workspace service account with a role, select a machine provider
  and bind the token subject. Service accounts can also use generated API keys.
  Generating an API key displays the secret once. Disabling revokes keys.
  Archiving soft-deletes the account, removes bindings and preserves attribution.
  Workspace owners remain responsible for owner-only actions.
- **Personal API keys** remain available for simple automation. API scopes gate
  authentication. They do not narrow the mapped role's permissions. Choose a
  least-privileged role. Use short access-token lifetimes since provider logout
  does not immediately invalidate a self-contained token.

```sh
curl https://books.example.com/api/accounts \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "organization-id: $ORGANIZATION_ID"
```

Use `pnpm --filter @bigcapital/server run test:oidc` for the signed-token and
database fixtures. Also run the Auth, Tenancy, Roles, UsersModule and Workspaces
Jest suites. Verify discovery, callback, MFA, refresh and cross-workspace denials
against your issuer before deployment.

The organization-scoped API guard adapts shared authentication work in
[Bigcapital PR #1755](https://github.com/bigcapitalhq/bigcapital/pull/1755).
