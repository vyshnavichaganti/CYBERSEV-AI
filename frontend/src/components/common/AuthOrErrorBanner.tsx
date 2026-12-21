'use client';

import React from 'react';
import Link from 'next/link';
import { Lock, AlertCircle, ShieldOff, WifiOff } from 'lucide-react';

export function AuthOrErrorBanner({
  error,
  status,
  onRetry,
}: {
  error: string;
  status?: number;
  onRetry?: () => void;
}) {
  if (status === 401 || error.toLowerCase().includes('authentication required')) {
    return (
      <div className="card-cream p-6 border-[#D4B56A] flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <Lock className="w-5 h-5 text-[#8A6D2B] shrink-0 mt-0.5" />
          <div>
            <h3 className="text-sm font-bold text-[#141414]">Authentication Required</h3>
            <p className="text-xs text-[#5E5A52] mt-0.5">
              Sign in with your organization credentials to access protected assets, scans, SBOMs, analytics, and findings.
            </p>
          </div>
        </div>
        <Link
          href="/login"
          className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold hover:bg-[#282828] transition-all shrink-0"
        >
          Sign In / Register Org
        </Link>
      </div>
    );
  }

  if (status === 403) {
    return (
      <div className="p-4 rounded-lg bg-[#FFFBEB] border border-[#FDE68A] text-xs text-[#92400E] flex items-center justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <ShieldOff className="w-4 h-4 shrink-0 mt-0.5 text-[#B45309]" />
          <div>
            <div className="font-bold">Insufficient Role Permissions (HTTP 403)</div>
            <div className="mt-0.5">{error}</div>
          </div>
        </div>
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="px-3 py-1 rounded bg-white border border-[#FDE68A] font-semibold hover:bg-[#FEF3C7] shrink-0"
          >
            Retry
          </button>
        )}
      </div>
    );
  }

  if (status === 0 || status === 504) {
    return (
      <div className="p-4 rounded-lg bg-[#FEF2F2] border border-[#FECACA] text-xs text-[#991B1B] flex items-center justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <WifiOff className="w-4 h-4 shrink-0 mt-0.5" />
          <div>
            <div className="font-bold">
              {status === 504 ? 'Backend API Request Timed Out' : 'Backend API Unreachable'}
            </div>
            <div className="mt-0.5">{error}</div>
          </div>
        </div>
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="px-3 py-1 rounded bg-white border border-[#FECACA] font-semibold hover:bg-[#FEE2E2] shrink-0"
          >
            Retry
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="p-4 rounded-lg bg-[#FEF2F2] border border-[#FECACA] text-xs text-[#991B1B] flex items-center justify-between gap-3">
      <div className="flex items-start gap-2">
        <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
        <span>{error}</span>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="px-3 py-1 rounded bg-white border border-[#FECACA] font-semibold hover:bg-[#FEE2E2] shrink-0"
        >
          Retry
        </button>
      )}
    </div>
  );
}
