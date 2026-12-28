'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  LayoutDashboard,
  HardDrive,
  Upload,
  Search,
  AlertTriangle,
  ClipboardCheck,
  PieChart,
  Server,
  Shield,
  type LucideIcon,
} from 'lucide-react';

type NavigationItem = {
  href: string;
  label: string;
  icon: LucideIcon;
  prefixes: string[];
  highlight?: boolean;
};

const ORGANIZATION_ACCESS_ITEM: NavigationItem = {
  href: '/login',
  label: 'Organization Access',
  icon: Shield,
  prefixes: ['/login'],
};

const NAV_ITEMS: NavigationItem[] = [
  {
    href: '/dashboard',
    label: 'Dashboard',
    icon: LayoutDashboard,
    prefixes: ['/dashboard'],
    highlight: true,
  },
  {
    href: '/assets',
    label: 'Asset Management',
    icon: HardDrive,
    prefixes: ['/assets'],
  },
  {
    href: '/scans',
    label: 'Scanning & SBOM',
    icon: Upload,
    prefixes: ['/scans', '/sbom'],
  },
  {
    href: '/analyze',
    label: 'ML Severity Analysis',
    icon: Search,
    prefixes: ['/analyze', '/decisions'],
  },
  {
    href: '/findings',
    label: 'Findings & Prioritization',
    icon: AlertTriangle,
    prefixes: ['/findings', '/queue', '/intelligence'],
  },
  {
    href: '/remediation',
    label: 'Remediation',
    icon: ClipboardCheck,
    prefixes: ['/remediation', '/notifications'],
  },
  {
    href: '/analytics',
    label: 'Analytics & Reports',
    icon: PieChart,
    prefixes: ['/analytics', '/reports'],
  },
  {
    href: '/health',
    label: 'Audit & System Health',
    icon: Server,
    prefixes: ['/health', '/audit'],
  },
];

export default function Sidebar({
  mobileOpen = false,
  onClose,
}: {
  mobileOpen?: boolean;
  onClose?: () => void;
}) {
  const pathname = usePathname() || '/';
  const isOrganizationAccessRoute =
    pathname === '/login' || pathname.startsWith('/login/');
  const navItems = isOrganizationAccessRoute
    ? [ORGANIZATION_ACCESS_ITEM, ...NAV_ITEMS]
    : NAV_ITEMS;
  const bestMatchHref =
    navItems.filter((item) =>
      item.prefixes.some((p) => pathname === p || pathname.startsWith(`${p}/`))
    )[0]?.href || '';

  const renderLinks = (closeOnClick = false) => (
    <nav className="space-y-1.5" aria-label="Primary Workspace Navigation">
      {navItems.map((item) => {
        const Icon = item.icon;
        const isActive = item.href === bestMatchHref;

        if (item.highlight) {
          return (
            <Link
              key={item.href}
              href={item.href}
              aria-current={isActive ? 'page' : undefined}
              onClick={closeOnClick ? onClose : undefined}
              className={`flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-xs font-bold transition-all ${
                isActive
                  ? 'bg-[#111111] text-[#F7F4EC] border border-[#B89A5A] shadow-xs'
                  : 'text-[#5E5A52] hover:text-[#111111] hover:bg-[#F7F4EC]'
              }`}
            >
              <Icon className="w-4 h-4 text-[#B89A5A] shrink-0" />
              <span>{item.label}</span>
            </Link>
          );
        }

        return (
          <Link
            key={item.href}
            href={item.href}
            aria-current={isActive ? 'page' : undefined}
            onClick={closeOnClick ? onClose : undefined}
            className={`flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-xs font-medium transition-all ${
              isActive
                ? 'bg-[#F4EFE2] text-[#111111] border border-[#E5D7B5] shadow-xs font-semibold'
                : 'text-[#5E5A52] hover:text-[#111111] hover:bg-[#F7F4EC]'
            }`}
          >
            <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-[#8A6D2B]' : 'text-[#8C867A]'}`} />
            <span>{item.label}</span>
          </Link>
        );
      })}
    </nav>
  );

  return (
    <>
      <aside className="w-64 border-r border-[#E5E0D4] bg-[#FFFFFF] flex-col justify-between hidden md:flex shrink-0">
        <div className="p-4 space-y-5">
          <div className="px-3 py-1.5 text-[11px] font-semibold text-[#8A6D2B] tracking-widest uppercase font-mono-code border-b border-[#F0ECE1] pb-2">
            Security Workspace
          </div>
          {renderLinks(false)}
        </div>

        <div className="p-4 border-t border-[#E5E0D4] bg-[#F7F4EC]">
          <div className="p-3.5 rounded-lg bg-[#FFFFFF] border border-[#E5E0D4] text-xs text-[#5E5A52] space-y-1.5 shadow-xs">
            <div className="flex items-center justify-between font-mono-code font-semibold">
              <span className="text-[#111111]">ML Core</span>
              <span className="text-[#18794E] text-[10px] bg-emerald-50 px-1.5 py-0.5 rounded border border-emerald-200">
                t=0 ISOLATED
              </span>
            </div>
            <p className="text-[11px] text-[#5E5A52] leading-relaxed font-sans">
              Advisory ML severity + NVD, EPSS, KEV, and asset context.
            </p>
          </div>
        </div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 md:hidden flex">
          <div
            className="fixed inset-0 bg-black/40"
            onClick={onClose}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-72 max-w-[85vw] bg-[#FFFFFF] border-r border-[#E5E0D4] h-full overflow-y-auto p-4 space-y-4">
            <div className="flex items-center justify-between border-b border-[#F0ECE1] pb-2">
              <span className="text-[11px] font-semibold text-[#8A6D2B] tracking-widest uppercase font-mono-code">
                Security Workspace
              </span>
              <button
                type="button"
                onClick={onClose}
                className="px-2 py-1 rounded text-xs font-mono-code text-[#5E5A52] hover:text-[#111111]"
              >
                Close
              </button>
            </div>
            {renderLinks(true)}
          </aside>
        </div>
      )}
    </>
  );
}
