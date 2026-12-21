'use client';

import { useState } from 'react';
import { X, Copy, Check, ShieldAlert, Lock } from 'lucide-react';
import { getSeverityBadgeBg, getRiskBandColor, getSsvcPriorityColor } from '@/lib/utils';

interface CveDrawerData {
  cve_id: string;
  cpe_vendor: string;
  cpe_product: string;
  severity: string;
  confidence: number;
  risk_band: string;
  risk_score: number;
  priority: string;
  description: string;
  epss: number | null | undefined;
  is_kev: boolean;
}

export default function CveDetailDrawer({ cveData, onClose }: { cveData: CveDrawerData; onClose: () => void }) {
  const [copied, setCopied] = useState(false);

  const handleCopyJson = () => {
    navigator.clipboard.writeText(JSON.stringify(cveData, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm animate-in fade-in duration-200">
      <div className="w-full max-w-2xl bg-slate-950 border-l border-slate-800 h-full overflow-y-auto p-6 space-y-6 flex flex-col justify-between shadow-2xl">
        <div className="space-y-6">
          {/* Header */}
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-cyan-950/60 border border-cyan-500/30 text-cyan-400">
                <ShieldAlert className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold font-mono-code text-slate-100 flex items-center gap-2">
                  {cveData.cve_id}
                </h2>
                <p className="text-xs text-slate-400">
                  Vendor: <span className="text-slate-200 font-mono-code">{cveData.cpe_vendor}</span> | Product: <span className="text-slate-200 font-mono-code">{cveData.cpe_product}</span>
                </p>
              </div>
            </div>
            <button
              onClick={onClose}
              className="p-1.5 rounded-lg hover:bg-slate-900 text-slate-400 hover:text-slate-100 transition-colors"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          {/* Severity & Action Hero Badges */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="soc-card p-3 text-center">
              <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">AI Severity</div>
              <span className={`px-2.5 py-1 rounded text-xs font-bold font-mono-code ${getSeverityBadgeBg(cveData.severity)}`}>
                {cveData.severity}
              </span>
            </div>
            <div className="soc-card p-3 text-center">
              <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">Confidence</div>
              <div className="text-sm font-bold font-mono-code text-slate-100">
                {(cveData.confidence * 100).toFixed(1)}%
              </div>
            </div>
            <div className="soc-card p-3 text-center">
              <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">Risk Score</div>
              <span className={`px-2.5 py-0.5 rounded border text-xs font-mono-code font-bold ${getRiskBandColor(cveData.risk_band)}`}>
                {cveData.risk_score.toFixed(1)}
              </span>
            </div>
            <div className="soc-card p-3 text-center">
              <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">SSVC Priority</div>
              <span className={`px-2.5 py-0.5 rounded border text-xs font-mono-code font-bold ${getSsvcPriorityColor(cveData.priority)}`}>
                {cveData.priority}
              </span>
            </div>
          </div>

          {/* Advisory Description */}
          <div className="soc-card p-4 space-y-2">
            <div className="text-xs font-semibold text-slate-400 uppercase tracking-wider font-mono-code">
              Vulnerability Description (Disclosure Time t=0)
            </div>
            <p className="text-xs text-slate-300 leading-relaxed font-sans bg-slate-950 p-3 rounded-lg border border-slate-800/60">
              &ldquo;{cveData.description}&rdquo;
            </p>
          </div>

          {/* Exploitation Intelligence */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="soc-card p-4 space-y-1">
              <div className="text-[10px] font-semibold text-slate-400 uppercase tracking-wider font-mono-code">
                FIRST EPSS Exploitation Likelihood
              </div>
              <div className="text-xl font-bold font-mono-code text-cyan-400">
                {cveData.epss !== null && cveData.epss !== undefined
                  ? `${(cveData.epss * 100).toFixed(2)}%`
                  : 'Unavailable'}
              </div>
              <p className="text-[10px] text-slate-500">Empirical 30-day exploitation probability signal.</p>
            </div>
            <div className="soc-card p-4 space-y-1">
              <div className="text-[10px] font-semibold text-slate-400 uppercase tracking-wider font-mono-code">
                CISA KEV Exploitation Status
              </div>
              <div className="pt-1">
                {cveData.is_kev ? (
                  <span className="px-2.5 py-1 rounded bg-rose-500/20 text-rose-400 border border-rose-500/30 text-xs font-mono-code font-bold">
                    LISTED IN CISA KEV
                  </span>
                ) : (
                  <span className="px-2.5 py-1 rounded bg-slate-800 text-slate-400 text-xs font-mono-code">
                    UNLISTED IN KEV
                  </span>
                )}
              </div>
              <p className="text-[10px] text-slate-500 mt-1">Known Exploited Vulnerabilities catalog signal.</p>
            </div>
          </div>

          {/* Tamper-Evident Audit Digest Info */}
          <div className="soc-card p-4 space-y-2 border-cyan-900/40">
            <div className="flex items-center justify-between text-xs text-cyan-400 font-mono-code font-semibold">
              <span className="flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5" />
                Integrity Digest Interface (Simulated PQC Placeholder)
              </span>
              <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-950 border border-amber-500/30 text-amber-300">
                DEMO PREVIEW
              </span>
            </div>
            <p className="text-[11px] text-slate-400 font-mono-code break-all">
              Use the Analyze CVE Advisory workspace for live SHA-256 + keyed SHA-512 verification tags.
            </p>
          </div>
        </div>

        {/* Footer Actions */}
        <div className="pt-4 border-t border-slate-800 flex items-center justify-between">
          <span className="text-[11px] text-slate-500">CYBERSEV-AI Auditable Decision Object</span>
          <button
            onClick={handleCopyJson}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono-code font-medium transition-colors shadow-lg shadow-cyan-950/50"
          >
            {copied ? <Check className="w-4 h-4 text-white" /> : <Copy className="w-4 h-4" />}
            {copied ? 'Copied JSON!' : 'Copy Decision JSON'}
          </button>
        </div>
      </div>
    </div>
  );
}
