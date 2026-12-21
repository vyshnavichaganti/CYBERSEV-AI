'use client';

import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import { LayoutDashboard, Search, Sparkles, Cpu, Scale, AlertOctagon } from 'lucide-react';

export default function HomePage() {
  return (
    <Shell>
      <div className="space-y-8 max-w-6xl mx-auto">
        {/* 1. HERO SECTION */}
        <div className="card-cream p-8 md:p-10 space-y-5 border-l-4 border-l-[#B89A5A]">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full badge-gold text-xs font-mono-code">
            <Sparkles className="w-3.5 h-3.5 text-[#8A6D2B]" />
            Cyber Threat Severity Prediction Using Machine Learning
          </div>

          <div className="space-y-2.5 max-w-3xl">
            <h1 className="text-4xl md:text-5xl font-extrabold tracking-tight text-[#111111] font-mono-code">
              CYBERSEV-AI
            </h1>
            <p className="text-lg md:text-xl font-serif text-[#8A6D2B]">
              Vulnerability Management &amp; Contextual Risk Prioritization Platform
            </p>
            <p className="text-sm text-[#5E5A52] leading-relaxed font-sans">
              Combines disclosure-time (t=0) ML severity classification, linear token explainability, NVD/EPSS/KEV enrichment, asset exposure context, and verified remediation workflows.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <Link
              href="/dashboard"
              className="px-5 py-3 rounded-lg bg-[#111111] hover:bg-[#282828] text-[#F7F4EC] font-mono-code font-bold text-xs uppercase tracking-wider transition-all shadow-sm flex items-center gap-2"
            >
              <LayoutDashboard className="w-4 h-4 text-[#B89A5A]" />
              <span>Open Security Dashboard</span>
            </Link>

            <Link
              href="/analyze"
              className="px-5 py-3 rounded-lg bg-[#FFFFFF] hover:bg-[#F4EFE2] text-[#111111] border border-[#E5E0D4] font-mono-code font-semibold text-xs transition-all flex items-center gap-2"
            >
              <Search className="w-4 h-4 text-[#8A6D2B]" />
              <span>Analyze CVE Advisory</span>
            </Link>
          </div>
        </div>

        {/* 2. CORE PLATFORM CAPABILITIES */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="card-cream p-5 space-y-2.5">
            <div className="w-8 h-8 rounded-lg bg-[#F4EFE2] border border-[#E5D7B5] flex items-center justify-center text-[#8A6D2B]">
              <Cpu className="w-4 h-4" />
            </div>
            <div className="text-sm font-bold font-mono-code text-[#111111]">1. t=0 ML Severity</div>
            <p className="text-xs text-[#5E5A52] leading-relaxed font-sans">
              Class-Weighted Logistic Regression predicts severity strictly from initial advisory text and CPE metadata without CVSS/EPSS leakage.
            </p>
          </div>

          <div className="card-cream p-5 space-y-2.5">
            <div className="w-8 h-8 rounded-lg bg-[#F4EFE2] border border-[#E5D7B5] flex items-center justify-center text-[#8A6D2B]">
              <Sparkles className="w-4 h-4" />
            </div>
            <div className="text-sm font-bold font-mono-code text-[#111111]">2. Token XAI</div>
            <p className="text-xs text-[#5E5A52] leading-relaxed font-sans">
              Analytical feature weights expose supporting and mitigating n-gram tokens behind every severity prediction.
            </p>
          </div>

          <div className="card-cream p-5 space-y-2.5">
            <div className="w-8 h-8 rounded-lg bg-[#F4EFE2] border border-[#E5D7B5] flex items-center justify-center text-[#8A6D2B]">
              <Scale className="w-4 h-4" />
            </div>
            <div className="text-sm font-bold font-mono-code text-[#111111]">3. Contextual Risk</div>
            <p className="text-xs text-[#5E5A52] leading-relaxed font-sans">
              Combines ML severity with FIRST EPSS, CISA KEV status, and organizational asset criticality across configurable policies.
            </p>
          </div>

          <div className="card-cream p-5 space-y-2.5">
            <div className="w-8 h-8 rounded-lg bg-[#F4EFE2] border border-[#E5D7B5] flex items-center justify-center text-[#8A6D2B]">
              <AlertOctagon className="w-4 h-4" />
            </div>
            <div className="text-sm font-bold font-mono-code text-[#111111]">4. Verified Remediation</div>
            <p className="text-xs text-[#5E5A52] leading-relaxed font-sans">
              Tracks Trivy, Grype, CycloneDX, and SPDX findings through SLA enforcement, evidence review, and closure verification.
            </p>
          </div>
        </div>

        {/* 3. FROZEN OFFLINE BENCHMARK EVIDENCE */}
        <div className="card-cream p-6 space-y-3 border-t-2 border-t-[#E5E0D4]">
          <div className="text-xs font-mono-code font-semibold text-[#5E5A52] uppercase tracking-wider">
            System Evidence (Frozen Offline Capstone Evaluation)
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-1">
              <div className="text-2xl font-extrabold font-mono-code text-[#111111]">11,451</div>
              <div className="text-[11px] text-[#5E5A52] font-mono-code">Usable NVD CVSS v3.1 CVEs</div>
            </div>

            <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-1">
              <div className="text-2xl font-extrabold font-mono-code text-[#111111]">0.4842</div>
              <div className="text-[11px] text-[#5E5A52] font-mono-code">Test Macro F1 (N=5,634)</div>
            </div>

            <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-1">
              <div className="text-2xl font-extrabold font-mono-code text-[#18794E]">0.4253</div>
              <div className="text-[11px] text-[#5E5A52] font-mono-code">Ordinal MAE</div>
            </div>

            <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-1">
              <div className="text-2xl font-extrabold font-mono-code text-[#8A6D2B]">0.6234</div>
              <div className="text-[11px] text-[#5E5A52] font-mono-code">Holdout Accuracy</div>
            </div>
          </div>
        </div>
      </div>
    </Shell>
  );
}
