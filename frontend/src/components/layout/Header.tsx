'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { fetchHealth, fetchCurrentUser, clearAuthToken, getAuthToken } from '@/lib/api';
import { UserProfile } from '@/types/api';
import { Search, CheckCircle2, AlertCircle, LogIn, LogOut, UserCheck, Menu } from 'lucide-react';

export default function Header({ onMenuToggle }: { onMenuToggle?: () => void }) {
  const router = useRouter();
  const [apiStatus, setApiStatus] = useState<'ONLINE' | 'DEGRADED' | 'OFFLINE'>('ONLINE');
  const [user, setUser] = useState<UserProfile | null>(null);

  useEffect(() => {
    async function checkHealth() {
      try {
        const data = await fetchHealth();
        if (data.status === 'healthy') {
          setApiStatus('ONLINE');
        } else {
          setApiStatus('DEGRADED');
        }
      } catch {
        setApiStatus('OFFLINE');
      }
    }

    async function loadUser() {
      if (!getAuthToken()) {
        setUser(null);
        return;
      }
      try {
        const u = await fetchCurrentUser();
        setUser(u);
      } catch {
        setUser(null);
      }
    }

    checkHealth();
    loadUser();
    const interval = setInterval(checkHealth, 15000);
    return () => clearInterval(interval);
  }, []);

  function handleSignOut() {
    clearAuthToken();
    setUser(null);
    router.push('/login');
  }

  return (
    <header className="h-16 border-b border-[#E5E0D4] bg-[#FFFFFF]/95 backdrop-blur-md px-4 md:px-6 flex items-center justify-between sticky top-0 z-30 shadow-xs">
      <div className="flex items-center gap-3">
        {onMenuToggle && (
          <button
            type="button"
            onClick={onMenuToggle}
            aria-label="Toggle navigation menu"
            className="md:hidden p-2 rounded-lg border border-[#E5E0D4] bg-[#F7F4EC] text-[#111111] hover:bg-[#EAE3D2]"
          >
            <Menu className="w-4 h-4" />
          </button>
        )}
        <Link href="/" className="flex items-center gap-3 group">
        <div className="w-9 h-9 rounded-lg bg-[#F4EFE2] border border-[#E5D7B5] flex items-center justify-center text-[#8A6D2B] font-serif font-bold text-lg shadow-xs group-hover:border-[#B89A5A] transition-colors">
          CS
        </div>
        <div>
          <h1 className="text-sm font-bold tracking-wider text-[#111111] uppercase font-mono-code flex items-center gap-2">
            CYBERSEV-AI
            <span className="text-[10px] px-2 py-0.5 rounded badge-gold font-normal tracking-normal">
              ENTERPRISE
            </span>
          </h1>
          <p className="text-[11px] text-[#5E5A52]">AI Cybersecurity Decision Intelligence</p>
        </div>
      </Link>
      </div>

      <div className="flex items-center gap-3">
        {user ? (
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] text-xs">
            <UserCheck className="w-3.5 h-3.5 text-[#8A6D2B]" />
            <span className="font-semibold text-[#111111] max-w-[140px] truncate">{user.email}</span>
            <span className="px-1.5 py-0.5 rounded bg-[#EAE3D2] text-[#524C40] font-mono-code text-[10px]">
              {user.role}
            </span>
            <button
              type="button"
              onClick={handleSignOut}
              title="Sign out"
              className="ml-1 text-[#7D7565] hover:text-[#991B1B]"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        ) : (
          <Link
            href="/login"
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-[#111111] font-semibold text-xs hover:bg-[#EAE3D2] transition-all"
          >
            <LogIn className="w-3.5 h-3.5 text-[#8A6D2B]" />
            <span>Sign In</span>
          </Link>
        )}

        {/* Primary Action Button */}
        <Link
          href="/analyze"
          className="flex items-center gap-2 px-3.5 py-1.5 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold text-xs border border-[#333333] hover:bg-[#282828] transition-all shadow-xs"
        >
          <Search className="w-3.5 h-3.5 text-[#B89A5A]" />
          <span>Analyze CVE</span>
        </Link>

        {/* API Health Status */}
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] text-xs">
          {apiStatus === 'ONLINE' ? (
            <>
              <CheckCircle2 className="w-3.5 h-3.5 text-[#18794E]" />
              <span className="text-[#18794E] font-mono-code font-bold">API ONLINE</span>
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

