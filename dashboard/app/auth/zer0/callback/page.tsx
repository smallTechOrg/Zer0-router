'use client';
// Redirect target after "Sign in with Google" (see lib/identity.ts). Hands code, state and the
// sealed flow to the NextAuth credentials provider, which exchanges them at the gateway.
import { signIn } from 'next-auth/react';
import { useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { IDENTITY_PROVIDER_ID, takeFlow } from '@/lib/identity';

export default function SignInCallbackPage() {
  const [error, setError] = useState('');
  const router = useRouter();
  const ran = useRef(false);

  useEffect(() => {
    if (ran.current) return; // the code is single-use; guard against double effects in dev
    ran.current = true;
    const q = new URLSearchParams(window.location.search);
    const code = q.get('code');
    const state = q.get('state');
    const flow = takeFlow();
    if (q.get('error')) {
      setError(q.get('error_description') || 'Sign-in was cancelled or refused.');
      return;
    }
    if (!code || !state || !flow) {
      setError('Sign-in expired or was started in another tab. Please try again.');
      return;
    }
    signIn(IDENTITY_PROVIDER_ID, { code, state, flow, redirect: false }).then(res => {
      if (res?.ok && !res.error) {
        router.replace('/dashboard');
      } else {
        setError(res?.error && res.error !== 'CredentialsSignin' ? res.error : 'Sign-in failed. Please try again.');
      }
    });
  }, [router]);

  return (
    <div className="min-h-screen bg-neutral-950 flex items-center justify-center px-4">
      <div className="w-full max-w-md text-center">
        <span className="text-3xl font-bold tracking-tight text-white">
          router<span className="text-indigo-400">0</span>
        </span>
        <div className="mt-8 rounded-xl border border-neutral-800 bg-neutral-900 p-8 shadow-xl">
          {error ? (
            <>
              <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-300">{error}</div>
              <a href="/auth/login" className="mt-6 inline-block text-sm font-medium text-indigo-400 hover:text-indigo-300">
                Back to sign in
              </a>
            </>
          ) : (
            <p className="text-sm text-neutral-400">Signing you in…</p>
          )}
        </div>
      </div>
    </div>
  );
}
