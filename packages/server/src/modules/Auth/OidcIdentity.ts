import { createHash } from 'node:crypto';

export function oidcIdentityKey(issuer: string, subject: string) {
  return createHash('sha256')
    .update(JSON.stringify([issuer, subject]))
    .digest('hex');
}
