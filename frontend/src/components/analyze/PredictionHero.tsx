'use client';

import { getSeverityBadgeBg } from '@/lib/utils';
import { SeverityClass } from '@/types/api';
import { Cpu } from 'lucide-react';

interface PredictionHeroProps {
  severity: SeverityClass;
  confidence: number;
  probabilities: Record<SeverityClass, number>;
}

export default function PredictionHero({ severity, confidence, probabilities }: PredictionHeroProps) {
  const classes: SeverityClass[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

  return (
    <div className="soc-card p-5 space-y-4 border-cyan-900/40 bg-gradient-to-b from-slate-900 to-slate-950">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-400 font-mono-code">
          <Cpu className="w-4 h-4 text-cyan-400" />
          AI Severity Model Prediction Output
        </div>
        <div className="text-[11px] text-slate-400 font-mono-code">
          Model: <span className="text-cyan-300">Class-Weighted Logistic Regression (t=0)</span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 items-center">
        {/* Main Severity Hero Card */}
        <div className="flex flex-col items-center justify-center p-6 rounded-xl bg-slate-950 border border-slate-800/80 text-center space-y-2">
          <span className="text-[10px] text-slate-500 uppercase tracking-widest font-mono-code">
            Predicted Base Severity
          </span>
          <div className="text-3xl font-extrabold font-mono-code tracking-wider">
            <span className={`px-4 py-1.5 rounded-lg inline-block shadow-lg ${getSeverityBadgeBg(severity)}`}>
              {severity}
            </span>
          </div>
          <div className="text-xs text-slate-400 mt-2 font-mono-code">
            Prediction Confidence: <span className="text-slate-100 font-bold">{(confidence * 100).toFixed(1)}%</span>
          </div>
        </div>

        {/* Class Probabilities Distribution */}
        <div className="space-y-3">
          <div className="text-xs font-semibold text-slate-400 font-mono-code uppercase tracking-wider">
            Predicted Class Probability Distribution
          </div>
          <div className="space-y-2">
            {classes.map((cls) => {
              const prob = probabilities ? (probabilities[cls] || 0) : 0;
              const pct = (prob * 100).toFixed(1);
              const isWinner = cls === severity;
              return (
                <div key={cls} className="space-y-1">
                  <div className="flex justify-between text-xs font-mono-code">
                    <span className={isWinner ? 'text-slate-100 font-bold' : 'text-slate-400'}>{cls}</span>
                    <span className={isWinner ? 'text-cyan-400 font-bold' : 'text-slate-400'}>{pct}%</span>
                  </div>
                  <div className="h-2 w-full bg-slate-950 rounded-full overflow-hidden border border-slate-800/50">
                    <div
                      className={`h-full rounded-full transition-all duration-500 ${
                        isWinner ? 'bg-cyan-500' : 'bg-slate-700'
                      }`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
