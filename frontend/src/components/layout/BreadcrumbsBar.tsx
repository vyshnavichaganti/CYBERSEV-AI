'use client';

import React from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { ArrowLeft, ChevronRight, Home } from 'lucide-react';

const SEGMENT_LABELS: Record<string, string> = {
  dashboard: 'Dashboard',
  analytics: 'Posture Analytics',
  remediation: 'Remediation Desk',
  assets: 'Asset Management',
  scans: 'Scanner Ingestion',
  sbom: 'SBOM & Components',
  findings: 'Normalized Findings',
  notifications: 'Notifications',
  reports: 'Reports & Exports',
  schedules: 'Report Schedules',
  analyze: 'ML Severity Analysis',
  queue: 'Policy Prioritization Queue',
  decisions: 'Decision History',
  intelligence: 'Threat Intelligence',
  audit: 'Audit Logs & Integrity',
  health: 'System Health',
  login: 'Organization Access',
};

export default function BreadcrumbsBar() {
  const pathname = usePathname() || '/';
  const router = useRouter();

  const segments = pathname.split('/').filter(Boolean);
  if (segments.length === 0) {
    return null;
  }

  const parentHref =
    segments.length > 1 ? `/${segments.slice(0, -1).join('/')}` : '/';

  const handleBack = () => {
    if (typeof window !== 'undefined' && window.history.length > 1) {
      router.back();
    } else {
      router.push(parentHref);
    }
  };

  return (
    <div className="mb-5 flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#E5E0D4] text-xs">
      <nav aria-label="Breadcrumb" className="flex items-center flex-wrap gap-1.5 font-mono-code text-[#6B6558]">
        <Link
          href="/"
          className="inline-flex items-center gap-1 hover:text-[#111111] transition-colors"
        >
          <Home className="w-3.5 h-3.5 text-[#8A6D2B]" />
          <span>Home</span>
        </Link>
        {segments.map((seg, idx) => {
          const href = `/${segments.slice(0, idx + 1).join('/')}`;
          const isLast = idx === segments.length - 1;
          const decoded = decodeURIComponent(seg);
          let label = SEGMENT_LABELS[seg] || decoded;
          if (idx > 0 && segments[idx - 1] === 'analytics' && seg === 'remediation') {
            label = 'Remediation Analytics';
          }
          return (
            <React.Fragment key={href}>
              <ChevronRight className="w-3.5 h-3.5 text-[#B4ABA0]" />
              {isLast ? (
                <span className="font-bold text-[#141414] truncate max-w-[260px]" title={label}>
                  {label}
                </span>
              ) : (
                <Link href={href} className="hover:text-[#111111] transition-colors">
                  {label}
                </Link>
              )}
            </React.Fragment>
          );
        })}
      </nav>

      <button
        type="button"
        onClick={handleBack}
        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#FFFFFF] border border-[#E5E0D4] text-[11px] font-mono-code font-semibold text-[#332E24] hover:bg-[#F4EFE2] transition-colors"
      >
        <ArrowLeft className="w-3.5 h-3.5 text-[#8A6D2B]" />
        <span>Back</span>
      </button>
    </div>
  );
}
