'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useAuth } from '@/components/auth/AuthProvider';
import { Search, CheckCircle2, AlertCircle, LogIn, LogOut, UserCheck, Menu } from 'lucide-react';

export default function Header({ onMenuToggle }: { onMenuToggle?: () => void }) {
  const router = useRouter();
  const { apiStatus, authStatus, refreshSession, signOut, user } = useAuth();

  function handleSignOut() {
    signOut();
    router.replace('/login');
  }

  return (
    <header className="h-16 border-b border-[#E5E0D4] bg-[#FFFFFF]/95 backdrop-blur-md px-2.5 sm:px-4 md:px-6 flex items-center justify-between gap-1.5 sm:gap-2 sticky top-0 z-30 shadow-xs">
      <div className="flex items-center gap-1.5 sm:gap-3 min-w-0">
        {onMenuToggle && (
          <button
            type="button"
            onClick={onMenuToggle}
            aria-label="Toggle navigation menu"
            className="md:hidden shrink-0 p-1.5 sm:p-2 rounded-lg border border-[#E5E0D4] bg-[#F7F4EC] text-[#111111] hover:bg-[#EAE3D2]"
          >
            <Menu className="w-4 h-4" />
          </button>
        )}
        <Link href="/" className="flex items-center gap-1.5 sm:gap-3 group shrink-0">
        <div className="w-8 h-8 sm:w-9 sm:h-9 shrink-0 rounded-lg bg-[#F4EFE2] border border-[#E5D7B5] flex items-center justify-center text-[#8A6D2B] font-serif font-bold text-sm sm:text-lg shadow-xs group-hover:border-[#B89A5A] transition-colors">
          CS
        </div>
        <div className="shrink-0">
          <h1 className="text-[11px] sm:text-sm font-bold tracking-tight sm:tracking-wider text-[#111111] uppercase font-mono-code flex items-center gap-2 whitespace-nowrap">
            CYBERSEV-AI
            <span className="hidden sm:inline-flex text-[10px] px-2 py-0.5 rounded badge-gold font-normal tracking-normal">
              ENTERPRISE
            </span>
          </h1>
          <p className="hidden sm:block text-[11px] text-[#5E5A52] truncate">AI Cybersecurity Decision Intelligence</p>
        </div>
      </Link>
      </div>

      <div className="flex items-center gap-1 sm:gap-3 min-w-0 shrink-0">
        {user ? (
          <div className="flex items-center gap-1 sm:gap-2 px-1.5 sm:px-3 py-1 sm:py-1.5 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] text-xs min-w-0">
            <UserCheck className="w-3.5 h-3.5 text-[#8A6D2B] shrink-0" />
            <span
              className="font-semibold text-[#111111] max-w-[54px] min-[420px]:max-w-[78px] sm:max-w-[120px] truncate"
              title={user.organization_name || user.org_id}
            >
              {user.organization_name || user.org_id}
            </span>
            <span className="hidden md:inline text-[#7D7565] max-w-[120px] truncate">{user.email}</span>
            <span className="hidden sm:inline-flex px-1.5 py-0.5 rounded bg-[#EAE3D2] text-[#524C40] font-mono-code text-[10px]">
              {user.role}
            </span>
            <button
              type="button"
              onClick={handleSignOut}
              title="Sign out"
              aria-label="Sign out"
              className="ml-0.5 sm:ml-1 text-[#7D7565] hover:text-[#991B1B] shrink-0"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        ) : authStatus === 'unauthenticated' ? (
          <Link
            href="/login"
            aria-label="Sign in or register an organization"
            className="flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-[#111111] font-semibold text-xs hover:bg-[#EAE3D2] transition-all whitespace-nowrap"
          >
            <LogIn className="w-3.5 h-3.5 text-[#8A6D2B]" />
            <span>Sign In / Register</span>
          </Link>
        ) : (
          <div className="flex items-center gap-1.5">
            <span className="hidden sm:inline text-[11px] text-[#6B6558]" role="status">
              {authStatus === 'checking' ? 'Checking session…' : 'Session check delayed'}
            </span>
            {authStatus === 'unavailable' && (
              <button
                type="button"
                onClick={() => void refreshSession()}
                className="px-2 py-1.5 rounded border border-[#D4CBB8] bg-[#F7F4EC] text-[11px] font-semibold"
              >
                Retry
              </button>
            )}
            <Link
              href="/login"
              aria-label="Sign in or register an organization"
              className="px-2 py-1.5 rounded border border-[#D4CBB8] bg-[#F7F4EC] text-[11px] font-semibold whitespace-nowrap"
            >
              Sign In / Register
            </Link>
          </div>
        )}

        {/* Primary Action Button */}
        <Link
          href="/analyze"
          className="flex items-center gap-1.5 sm:gap-2 px-2.5 sm:px-3.5 py-1.5 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold text-xs border border-[#333333] hover:bg-[#282828] transition-all shadow-xs whitespace-nowrap"
        >
          <Search className="w-3.5 h-3.5 text-[#B89A5A] shrink-0" />
          <span>Analyze<span className="hidden sm:inline"> CVE</span></span>
        </Link>

        {/* API Health Status */}
        <div className="hidden lg:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] text-xs whitespace-nowrap">
          {apiStatus === 'ONLINE' ? (
            <>
              <CheckCircle2 className="w-3.5 h-3.5 text-[#18794E]" />
              <span className="text-[#18794E] font-mono-code font-bold">API ONLINE</span>
            </>
          ) : apiStatus === 'DEGRADED' ? (
            <>
              <AlertCircle className="w-3.5 h-3.5 text-[#B7791F]" />
              <span className="text-[#92400E] font-mono-code font-bold">API DEGRADED</span>
            </>
          ) : (
            <>
              <AlertCircle className="w-3.5 h-3.5 text-[#B42318]" />
              <span className="text-[#B42318] font-mono-code font-bold">API OFFLINE</span>
            </>
          )}
        </div>
      </div>
    </header>
  );
}

