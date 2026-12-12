import { lookup } from 'node:dns';
import { Agent as HttpsAgent } from 'node:https';
import { isIP, type LookupFunction } from 'node:net';
import { Agent } from 'undici';
import * as ipaddr from 'ipaddr.js';

// Deployment operators supply these URLs. Check at connect time as well
// as on input so a DNS change cannot redirect server requests to local hosts.
function publicAddress(address: string) {
  return ipaddr.process(address).range() === 'unicast';
}

export function providerUrl(value: string) {
  const url = new URL(value);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.hash ||
    (isIP(host) && !publicAddress(host))
  )
    throw new Error('Invalid provider URL');
  return url;
}

const publicLookup: LookupFunction = (host, options, done) => {
  lookup(host, { ...options, all: true }, (error, addresses) => {
    if (
      error ||
      !addresses?.length ||
      !addresses.every((a) => publicAddress(a.address))
    ) {
      return done(error || new Error('Private provider address'), []);
    }
    if (options.all) return done(null, addresses);
    // Node also calls the single-address overload when autoSelectFamily is disabled.
    Reflect.apply(done, undefined, [
      null,
      addresses[0].address,
      addresses[0].family,
    ]);
  });
};
const dispatcher = new Agent({
  connect: { lookup: publicLookup },
  maxResponseSize: 1024 * 1024,
});
export const jwksAgent = new HttpsAgent({ lookup: publicLookup });

export async function providerFetch(url: string | URL, init: RequestInit = {}) {
  const options = {
    ...init,
    dispatcher,
    redirect: 'error' as const,
    signal: init.signal ?? AbortSignal.timeout(10000),
  };
  return fetch(providerUrl(String(url)), options);
}
