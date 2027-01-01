'use client';

import React, { Suspense, useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import Shell from '@/components/layout/Shell';
import { Shield, LogIn, UserPlus, AlertCircle, CheckCircle2 } from 'lucide-react';
import { ApiError, getLastSignedInEmail, loginUser, registerOrganization } from '@/lib/api';
import { useAuth } from '@/components/auth/AuthProvider';

function LoginContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { authenticate, sessionExpired } = useAuth();
  const [mode, setMode] = useState<'login' | 'register'>(
    searchParams.get('mode') === 'register' ? 'register' : 'login'
  );
  const [email, setEmail] = useState('');
  const [rememberedEmail, setRememberedEmail] = useState<string | null>(null);
  const isExpiredRedirect = sessionExpired || searchParams.get('reason') === 'expired';

  useEffect(() => {
    let active = true;
    Promise.resolve().then(() => {
      if (!active) return;
      const saved = getLastSignedInEmail();
      if (saved) {
        setRememberedEmail(saved);
        setEmail((prev) => (prev ? prev : saved));
      }
    });
    return () => {
      active = false;
    };
  }, []);
  const [password, setPassword] = useState('');
  const [orgName, setOrgName] = useState('');
  const [fullName, setFullName] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [errorStatus, setErrorStatus] = useState<number | undefined>();
  const [success, setSuccess] = useState<string | null>(null);

  function getPostAuthDestination(): string {
    const requested = searchParams.get('next');
    if (requested?.startsWith('/') && !requested.startsWith('//') && !requested.startsWith('/login')) {
      return requested;
    }
    return '/dashboard';
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setErrorStatus(undefined);
    setSuccess(null);
    setLoading(true);
    try {
      if (mode === 'login') {
        const res = await loginUser(email.trim(), password);
        authenticate(res.user);
        setSuccess(`Signed in as ${res.user.email} (${res.user.role})`);
      } else {
        const res = await registerOrganization({
          organization_name: orgName.trim(),
          email: email.trim(),
          full_name: fullName.trim(),
          password,
        });
        authenticate(res.user);
        setSuccess(`Registered organization ${res.user.organization_name || res.user.org_id}`);
      }
      setTimeout(() => {
        router.replace(getPostAuthDestination());
      }, 400);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
      setErrorStatus(err instanceof ApiError ? err.status : undefined);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="max-w-lg mx-auto mt-8 card-cream p-7">
      <div className="flex items-center gap-3 mb-5">
        <div className="w-10 h-10 rounded-lg bg-[#111111] flex items-center justify-center border border-[#333333]">
          <Shield className="w-5 h-5 text-[#B89A5A]" />
        </div>
        <div>
          <h1 className="text-xl font-bold text-[#141414]">Organization Access</h1>
          <p className="text-xs text-[#6B6558]">
            Sign in or register an organization workspace for asset, scan, SBOM, and finding operations.
          </p>
        </div>
      </div>

      <div className="flex gap-2 mb-6 bg-[#F0EAE0] p-1 rounded-lg border border-[#E5E0D4]">
        <button
          type="button"
          onClick={() => {
            setMode('login');
            setError(null);
            setErrorStatus(undefined);
          }}
          className={`flex-1 flex items-center justify-center gap-1.5 py-2 rounded-md text-xs font-semibold transition-all ${
            mode === 'login'
              ? 'bg-[#111111] text-[#F7F4EC] shadow-xs'
              : 'text-[#524C40] hover:text-[#141414]'
          }`}
        >
          <LogIn className="w-3.5 h-3.5" />
          Sign In
        </button>
        <button
          type="button"
          onClick={() => {
            setMode('register');
            setError(null);
            setErrorStatus(undefined);
          }}
          className={`flex-1 flex items-center justify-center gap-1.5 py-2 rounded-md text-xs font-semibold transition-all ${
            mode === 'register'
              ? 'bg-[#111111] text-[#F7F4EC] shadow-xs'
              : 'text-[#524C40] hover:text-[#141414]'
          }`}
        >
          <UserPlus className="w-3.5 h-3.5" />
          Register Organization
        </button>
      </div>

      {isExpiredRedirect && mode === 'login' && !error && (
        <div
          role="status"
          className="mb-4 p-3 rounded-lg border bg-[#FFFBEB] border-[#FDE68A] text-xs text-[#92400E] flex items-start gap-2"
        >
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>
            Your session expired{rememberedEmail ? ` for ${rememberedEmail}` : ''}. Sign in below to reload your existing organization workspace and persisted data.
          </span>
        </div>
      )}

      {mode === 'register' && (
        <div className="mb-4 p-3 rounded-lg border bg-[#F4EFE2] border-[#DFD7C5] text-xs text-[#524C40]">
          Creating a new organization starts an empty workspace. To access previously registered assets, scans, SBOMs, or reports, switch to <strong>Sign In</strong>.
        </div>
      )}

      {error && (
        <div
          role="alert"
          className={`mb-4 p-3 rounded-lg border text-xs flex items-start gap-2 ${
            errorStatus === 429
              ? 'bg-[#FFFBEB] border-[#FDE68A] text-[#92400E]'
              : 'bg-[#FEF2F2] border-[#FECACA] text-[#991B1B]'
          }`}
        >
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {success && (
        <div className="mb-4 p-3 rounded-lg bg-[#F0FDF4] border border-[#BBF7D0] text-xs text-[#166534] flex items-start gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{success}</span>
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4">
        {mode === 'register' && (
          <>
            <div>
              <label htmlFor="login-org-name" className="block text-xs font-semibold text-[#141414] mb-1">
                Organization Name
              </label>
              <input
                id="login-org-name"
                name="organization_name"
                type="text"
                autoComplete="organization"
                required
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                placeholder="e.g. Acme FinTech Security"
                className="w-full px-3 py-2 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-[#141414]"
              />
            </div>
            <div>
              <label htmlFor="login-full-name" className="block text-xs font-semibold text-[#141414] mb-1">
                Administrator Full Name
              </label>
              <input
                id="login-full-name"
                name="full_name"
                type="text"
                autoComplete="name"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="e.g. Jane Doe"
                className="w-full px-3 py-2 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-[#141414]"
              />
            </div>
          </>
        )}

        <div>
          <label htmlFor="login-email" className="block text-xs font-semibold text-[#141414] mb-1">
            Work Email
          </label>
          <input
            id="login-email"
            name="email"
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="analyst@organization.com"
            className="w-full px-3 py-2 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-[#141414]"
          />
        </div>

        <div>
          <label htmlFor="login-password" className="block text-xs font-semibold text-[#141414] mb-1">
            Password {mode === 'register' && '(minimum 8 characters)'}
          </label>
          <input
            id="login-password"
            name="password"
            type="password"
            autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
            required
            minLength={mode === 'register' ? 8 : 1}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="••••••••••••"
            className="w-full px-3 py-2 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-[#141414]"
          />
        </div>

        <button
          type="submit"
          disabled={loading}
          className="w-full py-2.5 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold text-xs border border-[#333333] hover:bg-[#282828] disabled:opacity-50 transition-all"
        >
          {loading
            ? 'Authenticating...'
            : mode === 'login'
              ? 'Sign In to Organization'
              : 'Create Organization & Admin Account'}
        </button>
      </form>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Shell>
      <Suspense fallback={<div className="p-8 text-xs text-[#6B6558]">Loading organization access...</div>}>
        <LoginContent />
      </Suspense>
    </Shell>
  );
}
