'use client';

import { getSsvcPriorityColor } from '@/lib/utils';
import { SsvcAction } from '@/types/api';
import { ShieldCheck, AlertOctagon } from 'lucide-react';

interface SsvcPanelProps {
  priority: SsvcAction;
  rationale: string;
  activeExploitationFlag: boolean;
  criticalAssetFlag: boolean;
}

export default function SsvcPanel({
  priority,
  rationale,
  activeExploitationFlag,
  criticalAssetFlag
}: SsvcPanelProps) {
  return (
    <div className="soc-card p-5 space-y-4 border-slate-800">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2 font-mono-code">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          SSVC Prioritization Layer
        </h3>
        <span className="text-[10px] text-slate-500 font-mono-code">
          CYBERSEV-AI SSVC-inspired operational layer
        </span>
      </div>

      <div className="flex flex-col sm:flex-row items-center gap-6 p-4 rounded-xl bg-slate-950 border border-slate-800">
        <div className="flex flex-col items-center justify-center p-4 rounded-lg bg-slate-900 border border-slate-800 min-w-[140px]">
          <span className="text-[10px] text-slate-500 uppercase tracking-widest font-mono-code mb-1">
            Action Decision
          </span>
          <span className={`px-4 py-1.5 rounded text-sm font-bold font-mono-code shadow-md ${getSsvcPriorityColor(priority)}`}>
            {priority}
          </span>
        </div>

        <div className="space-y-2 flex-1">
          <div className="text-xs font-semibold text-slate-300 font-mono-code">
            Recommended Operational SLA & Response Rationale
          </div>
          <p className="text-xs text-slate-400 leading-relaxed font-sans">
            &ldquo;{rationale}&rdquo;
          </p>
          <div className="flex flex-wrap gap-2 pt-1">
            {activeExploitationFlag && (
              <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-400 border border-rose-500/30 text-[10px] font-mono-code font-semibold flex items-center gap-1">
                <AlertOctagon className="w-3 h-3" />
                Active Exploitation Detected
              </span>
            )}
            {criticalAssetFlag && (
              <span className="px-2 py-0.5 rounded bg-amber-500/20 text-amber-400 border border-amber-500/30 text-[10px] font-mono-code font-semibold">
                Mission-Critical Asset
              </span>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
