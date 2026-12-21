'use client';

import { getRiskBandColor } from '@/lib/utils';
import { RiskBand } from '@/types/api';
import { ShieldAlert } from 'lucide-react';

interface RiskGaugeProps {
  riskScore: number;
  riskBand: RiskBand;
  severityComponent: number;
  epssComponent: number | null | undefined;
  assetComponent: number;
}

export default function RiskGauge({
  riskScore,
  riskBand,
  severityComponent,
  epssComponent,
  assetComponent
}: RiskGaugeProps) {
  const displayScore = (riskScore * 100).toFixed(1);

  return (
    <div className="soc-card p-5 space-y-4">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2 font-mono-code">
          <ShieldAlert className="w-4 h-4 text-amber-400" />
          Contextual Risk Score & Aggregation Engine
        </h3>
        <span className={`px-2.5 py-0.5 rounded border text-xs font-mono-code font-bold ${getRiskBandColor(riskBand)}`}>
          {riskBand} RISK
        </span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 items-center">
        {/* Risk Score Dial Card */}
        <div className="flex flex-col items-center justify-center p-5 rounded-xl bg-slate-950 border border-slate-800 text-center">
          <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1 font-mono-code">
            Calculated Risk Score
          </div>
          <div className="text-4xl font-extrabold font-mono-code text-slate-100">
            {displayScore}
          </div>
          <div className="text-[11px] text-slate-400 mt-1 font-mono-code">
            Out of 100.0 Maximum
          </div>
        </div>

        {/* Component Weighting Breakdown */}
        <div className="md:col-span-2 space-y-3">
          <div className="text-xs font-semibold text-slate-400 font-mono-code uppercase tracking-wider">
            Auditable Scoring Component Weights
          </div>
          <div className="space-y-2 text-xs">
            <div>
              <div className="flex justify-between font-mono-code text-slate-300 mb-1">
                <span>ML Severity Weight (40%):</span>
                <span className="font-bold text-cyan-400">{(severityComponent * 40).toFixed(1)} / 40.0</span>
              </div>
              <div className="h-1.5 w-full bg-slate-950 rounded-full overflow-hidden">
                <div className="h-full bg-cyan-500 rounded-full" style={{ width: `${(severityComponent * 100).toFixed(0)}%` }} />
              </div>
            </div>

            <div>
              <div className="flex justify-between font-mono-code text-slate-300 mb-1">
                <span>EPSS Exploitation Weight (35%):</span>
                <span className="font-bold text-amber-400">
                  {epssComponent !== null && epssComponent !== undefined
                    ? `${(epssComponent * 35).toFixed(1)} / 35.0`
                    : 'Unavailable (Excluded)'}
                </span>
              </div>
              <div className="h-1.5 w-full bg-slate-950 rounded-full overflow-hidden">
                <div
                  className="h-full bg-amber-500 rounded-full"
                  style={{
                    width: `${
                      epssComponent !== null && epssComponent !== undefined
                        ? (epssComponent * 100).toFixed(0)
                        : '0'
                    }%`,
                  }}
                />
              </div>
            </div>

            <div>
              <div className="flex justify-between font-mono-code text-slate-300 mb-1">
                <span>Asset Criticality Weight (25%):</span>
                <span className="font-bold text-purple-400">{(assetComponent * 25).toFixed(1)} / 25.0</span>
              </div>
              <div className="h-1.5 w-full bg-slate-950 rounded-full overflow-hidden">
                <div className="h-full bg-purple-500 rounded-full" style={{ width: `${(assetComponent * 100).toFixed(0)}%` }} />
              </div>
            </div>
          </div>
          <p className="text-[10px] text-slate-500 italic mt-2">
            Formula: Risk = 0.40 * ML_Severity + 0.35 * EPSS_Exploitability + 0.25 * Asset_Criticality
          </p>
        </div>
      </div>
    </div>
  );
}
