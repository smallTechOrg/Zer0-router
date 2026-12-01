/**
 * "Sign in with Google" through Zer0 (the identity hub), OIDC authorization code + PKCE.
 *
 * The gateway does the protocol work: POST /auth/zer0/start returns Zer0's authorization URL
 * plus a sealed flow (state, nonce and PKCE verifier, encrypted by the gateway). The browser
 * keeps the sealed flow in sessionStorage for the round trip; Zer0 redirects back to
 * /auth/zer0/callback (this dashboard), which hands code + state + flow to the NextAuth
 * credentials provider below. Its authorize() calls the gateway's /auth/zer0/exchange
 * server-side, which redeems the code with the client secret, verifies the ID token and
 * returns router0's own session (same shape as /auth/login).
 */

export const IDENTITY_PROVIDER_ID = 'zer0';
export const CALLBACK_PATH = '/auth/zer0/callback';
const FLOW_KEY = 'router0.signin.flow';

export interface AuthConfig {
  google_sign_in: boolean;
  legacy_login: boolean;
}

/** Which sign-in methods the gateway offers. Falls back to password login if unreachable. */
export async function fetchAuthConfig(): Promise<AuthConfig> {
  try {
    const res = await fetch('/go/auth/config', { cache: 'no-store' });
    if (!res.ok) throw new Error(String(res.status));
    return (await res.json()) as AuthConfig;
  } catch {
    return { google_sign_in: false, legacy_login: true };
  }
}

/** Starts the Zer0 sign-in and navigates away to Zer0. Throws with a user-facing message. */
export async function startGoogleSignIn(): Promise<void> {
  const res = await fetch('/go/auth/zer0/start', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.authorization_url || !data.flow) {
    throw new Error(data?.error?.message || 'Sign in with Google is unavailable right now');
  }
  try {
    sessionStorage.setItem(FLOW_KEY, data.flow);
  } catch {
    throw new Error('Your browser blocked session storage, which sign-in needs');
  }
  window.location.assign(data.authorization_url);
}

/** Returns and forgets the sealed flow saved by startGoogleSignIn. */
export function takeFlow(): string | null {
  try {
    const f = sessionStorage.getItem(FLOW_KEY);
    sessionStorage.removeItem(FLOW_KEY);
    return f;
  } catch {
    return null;
  }
}

/** Server side (NextAuth authorize): exchange code + state + flow at the gateway for a router0 session. */
export async function exchangeAtGateway(routerBase: string, code: string, state: string, flow: string) {
  const res = await fetch(`${routerBase}/auth/zer0/exchange`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code, state, flow }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data?.error?.message || 'Sign-in failed');
  }
  return data;
}
