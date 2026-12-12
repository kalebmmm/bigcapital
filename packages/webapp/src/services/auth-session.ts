import { store } from '@/store/create-store';
import { setAuthToken } from '@/store/authentication/authentication.actions';
import { getCookie, removeCookie, setCookie } from '@/utils';

/**
 * Cookies that belong to the authenticated session. The locale cookie is
 * intentionally excluded: it is a user preference, not an auth credential.
 */
const AUTH_COOKIE_NAMES = [
  'token',
  'authenticated_user_id',
  'organization_id',
  'tenant_id',
] as const;

let isHandlingUnauthorized = false;

/**
 * Retrieves the authentication token currently used by API requests.
 */
export function getAuthToken(): string | null {
  return store.getState().authentication.token || getCookie('token', null);
}

/**
 * Removes the auth cookies of the current session.
 */
export function clearAuthSessionCookies(): void {
  const sid = claims(getAuthToken())?.sid;
  if (sid)
    void fetch('/api/auth/session/logout', {
      method: 'POST',
      headers: { 'x-session-id': sid },
      keepalive: true,
    }).catch(() => {});
  AUTH_COOKIE_NAMES.forEach((name) => removeCookie(name));
}

/**
 * Handles an unauthorized (401) API response by cleaning up the expired
 * session and taking the user back to the login page.
 *
 * The handler only runs when a token is present: a 401 without a token
 * (e.g. a failed sign-in on the auth pages) must not touch the session.
 * The module-level flag keeps parallel 401s from clearing/redirecting more
 * than once.
 */
export function handleUnauthorized(): void {
  if (isHandlingUnauthorized || !getAuthToken()) {
    return;
  }
  isHandlingUnauthorized = true;

  clearAuthSessionCookies();
  window.location.assign('/auth/login');
}

function claims(
  token?: string | null,
): { sid?: string; exp: number } | undefined {
  try {
    return JSON.parse(
      atob(token!.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')),
    );
  } catch {
    return undefined;
  }
}
let refreshing: Promise<string> | undefined;
export async function freshToken(token: string) {
  const session = claims(token);
  if (!session?.sid || session.exp * 1000 > Date.now() + 30000) return token;
  const sid = session.sid;
  const refresh = async () => {
    const current = getCookie('token');
    const latest = claims(current);
    if (latest?.sid !== sid) throw Error('Session changed');
    let next = current;
    if (latest.exp * 1000 <= Date.now() + 30000) {
      const result = await fetch('/api/auth/session/refresh', {
        method: 'POST',
        headers: { 'x-session-id': sid },
      });
      if (!result.ok) {
        if (result.status === 401) handleUnauthorized();
        throw Error('Session refresh failed');
      }
      next = (await result.json()).access_token;
      if (claims(next)?.sid !== sid || claims(getCookie('token'))?.sid !== sid)
        throw Error('Session changed');
      setCookie('token', next, 30);
    }
    store.dispatch(setAuthToken(next));
    return next;
  };
  if (!refreshing)
    refreshing = (
      navigator.locks
        ? navigator.locks.request('bc-session', refresh)
        : refresh()
    ).finally(() => {
      refreshing = undefined;
    });
  const value = await refreshing;
  if (claims(value)?.sid !== sid) throw Error('Session changed');
  return value;
}
