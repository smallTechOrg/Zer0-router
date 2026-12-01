'use client';
import { signIn } from 'next-auth/react';
import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { AuthConfig, fetchAuthConfig, startGoogleSignIn } from '@/lib/identity';

export default function LoginPage() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [cfg, setCfg] = useState<AuthConfig | null>(null);
  const [googleLoading, setGoogleLoading] = useState(false);
  const router = useRouter();

  useEffect(() => {
    fetchAuthConfig().then(setCfg);
  }, []);

  async function handleGoogle() {
    setGoogleLoading(true);
    setError('');
    try {
      await startGoogleSignIn(); // navigates away on success
    } catch (e: any) {
      setError(e?.message || 'Sign in with Google failed');
      setGoogleLoading(false);
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError('');
    const result = await signIn('credentials', { email, password, redirect: false });
    setLoading(false);
    if (result?.ok) {
      router.push('/dashboard');
    } else {
      setError('Invalid email or password');
    }
  }

  return (
    <div className="min-h-screen bg-neutral-950 flex items-center justify-center px-4">
      <div className="w-full max-w-md">
        <div className="mb-8 text-center">
          <span className="text-3xl font-bold tracking-tight text-white">
            router<span className="text-indigo-400">0</span>
          </span>
          <p className="mt-2 text-sm text-neutral-400">Sign in to your dashboard</p>
        </div>
        <div className="rounded-xl border border-neutral-800 bg-neutral-900 p-8 shadow-xl">
          {!cfg && <p className="text-center text-sm text-neutral-500">Loading…</p>}
          {cfg && error && (
            <div className="mb-5 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-300">
              {error}
            </div>
          )}
          {cfg?.google_sign_in && (
            <button
              type="button" onClick={handleGoogle} disabled={googleLoading}
              className="flex w-full items-center justify-center gap-3 rounded-lg border border-neutral-700 bg-white px-4 py-2.5 text-sm font-semibold text-neutral-900 hover:bg-neutral-100 disabled:opacity-50 transition-colors"
            >
              <svg aria-hidden="true" width="18" height="18" viewBox="0 0 48 48">
                <path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z"/>
                <path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/>
                <path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/>
                <path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z"/>
              </svg>
              {googleLoading ? 'Redirecting…' : 'Sign in with Google'}
            </button>
          )}
          {cfg?.google_sign_in && cfg.legacy_login && (
            <div className="my-6 flex items-center gap-3 text-xs text-neutral-500">
              <span className="h-px flex-1 bg-neutral-800" />or with a password<span className="h-px flex-1 bg-neutral-800" />
            </div>
          )}
          {cfg?.legacy_login && (
          <form className="space-y-5" onSubmit={handleSubmit}>
            <div>
              <label htmlFor="email" className="block text-sm font-medium text-neutral-300 mb-1.5">Email address</label>
              <input
                id="email" type="email" autoComplete="email" value={email}
                onChange={e => setEmail(e.target.value)} required
                className="w-full rounded-lg border border-neutral-700 bg-neutral-800 px-3.5 py-2.5 text-sm text-neutral-100 placeholder-neutral-500 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
              />
            </div>
            <div>
              <label htmlFor="password" className="block text-sm font-medium text-neutral-300 mb-1.5">Password</label>
              <input
                id="password" type="password" autoComplete="current-password" value={password}
                onChange={e => setPassword(e.target.value)} required
                className="w-full rounded-lg border border-neutral-700 bg-neutral-800 px-3.5 py-2.5 text-sm text-neutral-100 placeholder-neutral-500 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
              />
            </div>
            <button
              type="submit" disabled={loading}
              className="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50 transition-colors"
            >
              {loading ? 'Signing in…' : 'Sign in'}
            </button>
          </form>
          )}
          {cfg?.legacy_login && (
          <p className="mt-6 text-center text-sm text-neutral-500">
            Need an account?{' '}
            <a href="/auth/register" className="text-indigo-400 hover:text-indigo-300 font-medium">
              Register with an invite
            </a>
          </p>
          )}
        </div>
      </div>
    </div>
  );
}
