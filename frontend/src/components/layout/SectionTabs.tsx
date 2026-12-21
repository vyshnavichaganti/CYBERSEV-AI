'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';

export type WorkspaceGroup =
  | 'scanning'
  | 'analysis'
  | 'findings'
  | 'remediation'
  | 'analytics'
  | 'system';

const GROUP_TABS: Record<WorkspaceGroup, Array<{ href: string; label: string }>> = {
  scanning: [
    { href: '/scans', label: 'Scanner Ingestion (Trivy / Grype)' },
    { href: '/sbom', label: 'SBOM & Components (CycloneDX / SPDX)' },
  ],
  analysis: [
    { href: '/analyze', label: 'Analyze CVE Advisory' },
    { href: '/decisions', label: 'Decision History' },
  ],
  findings: [
    { href: '/findings', label: 'Normalized Findings' },
    { href: '/queue', label: 'Policy Queue' },
    { href: '/intelligence', label: 'Threat Intelligence' },
  ],
  remediation: [
    { href: '/remediation', label: 'Remediation Desk' },
    { href: '/notifications', label: 'Notifications' },
  ],
  analytics: [
    { href: '/analytics', label: 'Posture Analytics' },
    { href: '/analytics/remediation', label: 'Remediation & SLA' },
    { href: '/reports', label: 'Reports & Exports' },
    { href: '/reports/schedules', label: 'Report Schedules' },
  ],
  system: [
    { href: '/health', label: 'System Health' },
    { href: '/audit', label: 'Audit Logs & Integrity' },
  ],
};

export default function SectionTabs({ group }: { group: WorkspaceGroup }) {
  const pathname = usePathname() || '/';
  const tabs = GROUP_TABS[group];
  const bestMatch =
    tabs
      .filter((t) => pathname === t.href || pathname.startsWith(`${t.href}/`))
      .sort((a, b) => b.href.length - a.href.length)[0]?.href || '';

  return (
    <div
      role="navigation"
      aria-label="Workspace section tabs"
      className="flex flex-wrap items-center gap-2 pb-3 border-b border-[#E5E0D4]"
    >
      {tabs.map((tab) => {
        const active = tab.href === bestMatch;
        return (
          <Link
            key={tab.href}
            href={tab.href}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-mono-code font-semibold transition-colors border ${
              active
                ? 'bg-[#111111] text-[#F7F4EC] border-[#B89A5A] shadow-xs'
                : 'bg-[#FFFFFF] text-[#5E5A52] border-[#E5E0D4] hover:text-[#111111] hover:bg-[#F7F4EC]'
            }`}
          >
            {tab.label}
          </Link>
        );
      })}
    </div>
  );
}
