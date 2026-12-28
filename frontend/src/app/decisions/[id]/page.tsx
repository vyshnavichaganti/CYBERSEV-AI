'use client';

import { use, useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import { ApiError, fetchDecisionById } from '@/lib/api';
import { PersistedDecisionRecord } from '@/types/api';
import { getRiskBandColor, getSeverityBadgeBg, getSsvcPriorityColor } from '@/lib/utils';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';
import { ArrowLeft, Loader2, ShieldAlert } from 'lucide-react';

export default function DecisionDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { authStatus } = useAuth();
  const { id } = use(params);
  const decodedId = decodeURIComponent(id);

  const [decision, setDecision] = useState<PersistedDecisionRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchDecisionById(decodedId);
      setDecision(res);
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({
        msg: err instanceof Error ? err.message : `Failed to load persisted decision '${decodedId}'.`,
        status: st,
      });
      setDecision(null);
    } finally {
      setLoading(false);
    }
  }, [decodedId]);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadData();
    });
    return () => {
      active = false;
    };
  }, [authStatus, loadData]);

  return (
    <Shell>
      <div className="space-y-6">
        <div className="flex items-center justify-between flex-wrap gap-3">
          <Link
            href="/decisions"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#FFFFFF] hover:bg-[#F4EFE2] border border-[#E5E0D4] text-xs font-mono-code font-medium text-[#111111]"
          >
            <ArrowLeft className="w-4 h-4" /> Decisions Backlog
          </Link>
          <div className="flex items-center gap-2">
            <Link
              href="/analyze"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#FFFFFF] hover:bg-[#F4EFE2] border border-[#E5E0D4] text-xs font-mono-code font-medium text-[#111111]"
            >
              Re-Analyze in Interactive Studio
            </Link>
            <Link
              href="/remediation"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#111111] hover:bg-[#333333] text-xs font-mono-code font-medium text-[#F7F4EC]"
            >
              Open Remediation Desk →
            </Link>
          </div>
        </div>

        {loading ? (
          <div className="py-20 flex flex-col items-center justify-center space-y-3 bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg">
            <Loader2 className="w-6 h-6 animate-spin text-[#8A6D2B]" />
            <p className="text-xs text-[#5E5A52]">Loading persisted decision #{decodedId}...</p>
          </div>
        ) : error ? (
          <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadData} />
        ) : decision ? (
          <div className="card-cream p-6 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#E5E0D4] pb-4">
              <div>
                <div className="flex items-center gap-2 text-xs font-mono-code text-[#8A6D2B] uppercase mb-1">
                  <ShieldAlert className="w-4 h-4" />
                  Persisted Decision Record #{decision.id}
                </div>
                <h1 className="text-2xl font-bold font-mono-code text-[#111111]">
                  {decision.cve_id}
                </h1>
                <p className="text-xs text-[#5E5A52] mt-1">
                  Asset: {decision.asset_name || decision.asset_id || 'Ad-hoc target'} • Recorded{' '}
                  {new Date(decision.created_at * 1000).toLocaleString()}
                </p>
              </div>
              <span
                className={`px-3 py-1.5 rounded text-xs font-mono-code font-bold self-start ${getSsvcPriorityColor(
                  decision.priority
                )}`}
              >
                SSVC PRIORITY: {decision.priority}
              </span>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs font-mono-code">
              <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4]">
                <div className="text-[#5E5A52]">ML Severity</div>
                <div className="mt-1">
                  <span className={`px-2 py-0.5 rounded font-bold ${getSeverityBadgeBg(decision.predicted_severity)}`}>
                    {decision.predicted_severity}
                  </span>
                </div>
              </div>
              <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4]">
                <div className="text-[#5E5A52]">Model Confidence</div>
                <div className="text-lg font-bold text-[#8A6D2B] mt-1">
                  {(decision.confidence * 100).toFixed(1)}%
                </div>
              </div>
              <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4]">
                <div className="text-[#5E5A52]">Contextual Risk Score</div>
                <div className={`mt-1 px-2 py-0.5 rounded w-fit font-bold ${getRiskBandColor(decision.risk_band)}`}>
                  {(decision.risk_score * 100).toFixed(1)} / 100 ({decision.risk_band})
                </div>
              </div>
              <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4]">
                <div className="text-[#5E5A52]">Urgency & SLA Window</div>
                <div className="text-sm font-bold text-[#111111] mt-1">
                  {decision.urgency} ({decision.sla_days} days)
                </div>
              </div>
            </div>

            {decision.delayed_impact_statement && (
              <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] space-y-1 text-xs">
                <div className="font-mono-code font-bold text-[#8A6D2B] uppercase">
                  Delayed Remediation Impact
                </div>
                <p className="text-[#111111] leading-relaxed">{decision.delayed_impact_statement}</p>
              </div>
            )}
          </div>
        ) : null}
      </div>
    </Shell>
  );
}
