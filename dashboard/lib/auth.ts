import type { NextAuthOptions } from 'next-auth';
import CredentialsProvider from 'next-auth/providers/credentials';
import { IDENTITY_PROVIDER_ID, exchangeAtGateway } from './identity';

const ROUTER_BASE = process.env.ROUTER_BASE_URL || 'http://localhost:8080';

async function refreshAccessToken(refreshToken: string) {
  try {
    const res = await fetch(`${ROUTER_BASE}/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: `refresh_token=${refreshToken}` },
    });
    if (!res.ok) return null;
    const data = await res.json();
    return data.access_token as string;
  } catch {
    return null;
  }
}

// Maps the gateway's sign-in response (/auth/zer0/exchange) to the NextAuth user.
function sessionUser(data: any) {
  return {
    id: data.user.id,
    email: data.user.email,
    name: data.user.email,
    role: data.user.role,
    accessToken: data.access_token,
    refreshToken: data.refresh_token,
    // store expiry so jwt callback knows when to refresh (23h to refresh 1h before actual expiry)
    accessTokenExpires: Date.now() + 23 * 60 * 60 * 1000,
  };
}

export const authOptions: NextAuthOptions = {
  providers: [
    // Sign in with Google via Zer0 (the only sign-in): the callback page passes code, state and the sealed flow;
    // the gateway redeems the code and returns router0's own session (lib/identity.ts).
    CredentialsProvider({
      id: IDENTITY_PROVIDER_ID,
      name: 'Google',
      credentials: {
        code: { label: 'code', type: 'text' },
        state: { label: 'state', type: 'text' },
        flow: { label: 'flow', type: 'text' },
      },
      async authorize(credentials) {
        if (!credentials?.code || !credentials?.state || !credentials?.flow) return null;
        // Errors propagate as the signIn() result's error message.
        const data = await exchangeAtGateway(ROUTER_BASE, credentials.code, credentials.state, credentials.flow);
        return sessionUser(data);
      },
    }),
  ],
  pages: { signIn: '/auth/login' },
  session: { strategy: 'jwt' },
  callbacks: {
    async jwt({ token, user }: any) {
      // Initial sign-in: persist tokens from authorize()
      if (user) {
        token.accessToken = user.accessToken;
        token.refreshToken = user.refreshToken;
        token.accessTokenExpires = user.accessTokenExpires;
        token.role = user.role;
        token.userId = user.id;
        return token;
      }

      // Token still valid — return as-is
      if (Date.now() < token.accessTokenExpires) {
        return token;
      }

      // Access token expired — try to refresh
      if (token.refreshToken) {
        const newAccessToken = await refreshAccessToken(token.refreshToken);
        if (newAccessToken) {
          token.accessToken = newAccessToken;
          token.accessTokenExpires = Date.now() + 23 * 60 * 60 * 1000;
          return token;
        }
      }

      // Refresh failed — mark as expired so session returns null and middleware redirects to login
      token.error = 'RefreshAccessTokenError';
      return token;
    },
    session({ session, token }: any) {
      session.accessToken = token.accessToken;
      session.user.role = token.role;
      session.user.id = token.userId;
      session.error = token.error;
      return session;
    },
  },
};
