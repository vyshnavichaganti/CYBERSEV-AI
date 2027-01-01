'use client';

import React, { useState } from 'react';
import { useEffect } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import Header from './Header';
import Sidebar from './Sidebar';
import BreadcrumbsBar from './BreadcrumbsBar';
import { useAuth } from '@/components/auth/AuthProvider';

export default function Shell({ children }: { children: React.ReactNode }) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const pathname = usePathname() || '/';
  const router = useRouter();
  const { authStatus, sessionExpired, refreshSession } = useAuth();
  // Intentionally treat only '/' and '/login' as public routes.
  // '/health' renders Administrator & Developer Telemetry (/ready DB dialect/latency, cache counts,
  // and /metrics/json runtime counters) and therefore remains gated behind organization authentication;
  // anonymous visitors retain public liveness visibility via the Header API status badge (/api/v1/health).
  const isPublicRoute = pathname === '/' || pathname === '/login';

  useEffect(() => {
    if (!isPublicRoute && authStatus === 'unauthenticated') {
      const requestedPath = `${pathname}${window.location.search}`;
      const expiredParam = sessionExpired ? 'reason=expired&' : '';
      router.replace(`/login?${expiredParam}next=${encodeURIComponent(requestedPath)}`);
    }
  }, [authStatus, isPublicRoute, pathname, router, sessionExpired]);

  if (!isPublicRoute && authStatus !== 'authenticated') {
    return (
      <div className="min-h-screen bg-[#F7F4EC] text-[#111111]">
        <Header />
        <main className="max-w-3xl mx-auto p-6 sm:p-10">
          <section className="card-cream p-6 sm:p-8 text-center space-y-3" role="status" aria-live="polite">
            <h1 className="text-lg font-bold">
              {authStatus === 'checking'
                ? 'Verifying your organization session'
                : authStatus === 'unavailable'
                  ? 'Session could not be verified'
                  : 'Redirecting to Organization Access'}
            </h1>
            <p className="text-sm text-[#5E5A52]">
              {authStatus === 'unavailable'
                ? 'Your saved session has not been cleared. Retry verification when the API is reachable, or sign in again.'
                : 'Workspace data remains protected until your organization session is verified.'}
            </p>
            {authStatus === 'unavailable' && (
              <div className="flex flex-wrap justify-center gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => void refreshSession()}
                  className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-sm font-semibold"
                >
                  Retry verification
                </button>
                <Link
                  href="/login"
                  className="px-4 py-2 rounded-lg border border-[#D4CBB8] bg-white text-sm font-semibold"
                >
                  Sign In / Register
                </Link>
              </div>
            )}
          </section>
        </main>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex flex-col bg-[#F7F4EC] text-[#111111]">
      <Header onMenuToggle={() => setMobileMenuOpen((v) => !v)} />
      <div className="flex flex-1 min-w-0 overflow-hidden">
        <Sidebar mobileOpen={mobileMenuOpen} onClose={() => setMobileMenuOpen(false)} />
        <main className="flex-1 min-w-0 overflow-y-auto p-4 sm:p-6 md:p-8">
          <div className="max-w-7xl mx-auto">
            <BreadcrumbsBar />
            <div className="space-y-8">{children}</div>
          </div>
        </main>
      </div>
    </div>
  );
}
