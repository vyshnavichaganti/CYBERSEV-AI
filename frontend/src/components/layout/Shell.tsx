'use client';

import React, { useState } from 'react';
import Header from './Header';
import Sidebar from './Sidebar';
import BreadcrumbsBar from './BreadcrumbsBar';

export default function Shell({ children }: { children: React.ReactNode }) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  return (
    <div className="min-h-screen flex flex-col bg-[#F7F4EC] text-[#111111]">
      <Header onMenuToggle={() => setMobileMenuOpen((v) => !v)} />
      <div className="flex flex-1 overflow-hidden">
        <Sidebar mobileOpen={mobileMenuOpen} onClose={() => setMobileMenuOpen(false)} />
        <main className="flex-1 overflow-y-auto p-6 md:p-8">
          <div className="max-w-7xl mx-auto">
            <BreadcrumbsBar />
            <div className="space-y-8">{children}</div>
          </div>
        </main>
      </div>
    </div>
  );
}
