'use client';

import { FeatureContribution } from '@/types/api';
import { LineChart, PlusCircle, MinusCircle } from 'lucide-react';

interface ExplainabilityPanelProps {
  supportingSignals: FeatureContribution[];
  counterSignals: FeatureContribution[];
}

export default function ExplainabilityPanel({
  supportingSignals,
  counterSignals
}: ExplainabilityPanelProps) {
  return (
    <div className="soc-card p-5 space-y-4">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2 font-mono-code">
          <LineChart className="w-4 h-4 text-cyan-400" />
          Linear Feature Attribution & Model Contribution Drivers
        </h3>
        <span className="text-[10px] text-slate-500 font-mono-code">
          Exact Linear Attributions (Contrib_j = beta_j * x_j)
        </span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Supporting Signals */}
        <div className="space-y-3 p-4 rounded-xl bg-slate-950 border border-slate-800/80">
          <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400 font-mono-code uppercase tracking-wider">
            <PlusCircle className="w-4 h-4 text-emerald-400" />
            Top Supporting Feature Signals (+Weight)
          </div>
          <div className="space-y-2">
            {supportingSignals && supportingSignals.length > 0 ? (
              supportingSignals.map((item, idx) => (
                <div key={idx} className="flex justify-between items-center text-xs p-2 rounded bg-slate-900 border border-slate-800">
                  <span className="font-mono-code text-slate-200">{item.feature}</span>
                  <span className="font-mono-code font-bold text-emerald-400">+{item.weight.toFixed(4)}</span>
                </div>
              ))
            ) : (
              <p className="text-xs text-slate-500 italic">No significant positive feature drivers found.</p>
            )}
          </div>
        </div>

        {/* Counter Signals */}
        <div className="space-y-3 p-4 rounded-xl bg-slate-950 border border-slate-800/80">
          <div className="flex items-center gap-2 text-xs font-semibold text-rose-400 font-mono-code uppercase tracking-wider">
            <MinusCircle className="w-4 h-4 text-rose-400" />
            Top Counter Feature Signals (-Weight)
          </div>
          <div className="space-y-2">
            {counterSignals && counterSignals.length > 0 ? (
              counterSignals.map((item, idx) => (
                <div key={idx} className="flex justify-between items-center text-xs p-2 rounded bg-slate-900 border border-slate-800">
                  <span className="font-mono-code text-slate-200">{item.feature}</span>
                  <span className="font-mono-code font-bold text-rose-400">{item.weight.toFixed(4)}</span>
                </div>
              ))
            ) : (
              <p className="text-xs text-slate-500 italic">No significant counter-signals found.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
