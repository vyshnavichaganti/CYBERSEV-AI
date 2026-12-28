'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import { ArrowRight, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { ApiError, fetchDecisions } from '@/lib/api';
import { PersistedDecisionRecord } from '@/types/api';
import { getSeverityBadgeBg, getRiskBandColor, getSsvcPriorityColor } from '@/lib/utils';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';

export default function DecisionsPage() {
  const { authStatus } = useAuth();
  const [decisions, setDecisions] = useState<PersistedDecisionRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);

  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [priorityFilter, setPriorityFilter] = useState('ALL');

  const loadDecisions = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const rows = await fetchDecisions({
        severity: severityFilter !== 'ALL' ? severityFilter : undefined,
        priority: priorityFilter !== 'ALL' ? priorityFilter : undefined,
        search: searchTerm.trim() || undefined,
        limit: 100,
      });
      setDecisions(rows);
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({
        msg: err instanceof Error ? err.message : 'Failed to load security decisions.',
        status: st,
      });
    } finally {
      setLoading(false);
    }
  }, [severityFilter, priorityFilter, searchTerm]);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadDecisions();
    });
    return () => {
      active = false;
    };
  }, [authStatus, loadDecisions]);

  return (
    <Shell>
      <div className="space-y-6">
        <SectionTabs group="analysis" />
        <div className="border-b border-[#E5E0D4] pb-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold font-mono-code text-[#111111]">
              Security Decisions Backlog
            </h2>
            <p className="text-xs text-[#5E5A52] mt-1 font-sans">
              Persisted organization vulnerability evaluations created via Analyze CVE Advisory (/api/v1/decisions).
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Link
              href="/analyze"
              className="px-3 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold hover:bg-[#282828]"
            >
              + Run Live Analysis
            </Link>
            <button
              type="button"
              onClick={loadDecisions}
              className="px-3 py-2 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#EAE3D2]"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>
          </div>
        </div>

        {/* Search & Filters */}
        <div className="card-cream p-5 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="relative md:col-span-2">
              <Search className="w-4 h-4 text-[#8C867A] absolute left-3 top-2.5" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search CVE ID, asset, or impact statement..."
                className="w-full bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg pl-9 pr-4 py-2 text-xs text-[#111111] font-mono-code focus:outline-none focus:border-[#B89A5A]"
              />
            </div>

            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="w-full bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg px-3 py-2 text-xs text-[#111111] font-mono-code"
            >
              <option value="ALL">Severity (All)</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>

            <select
              value={priorityFilter}
              onChange={(e) => setPriorityFilter(e.target.value)}
              className="w-full bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg px-3 py-2 text-xs text-[#111111] font-mono-code"
            >
              <option value="ALL">SSVC Priority (All)</option>
              <option value="ACT">ACT</option>
              <option value="ATTEND">ATTEND</option>
              <option value="TRACK*">TRACK*</option>
              <option value="TRACK">TRACK</option>
            </select>
          </div>

          <div className="flex items-center justify-end pt-1 text-xs">
            <span className="font-mono-code text-[#8A6D2B]">
              {decisions.length} persisted org decision(s)
            </span>
          </div>
        </div>

        {error && (
          <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadDecisions} />
        )}

        {/* Persisted Decision Cards */}
        {loading ? (
          <div className="card-cream p-8 text-center text-xs text-[#6B6558]">
            Loading persisted organization decision records...
          </div>
        ) : decisions.length === 0 && !error ? (
          <div className="card-cream p-10 text-center space-y-2">
            <ShieldAlert className="w-7 h-7 text-[#8A6D2B] mx-auto" />
            <div className="text-sm font-bold text-[#141414]">
              No Persisted Analysis Decisions Yet
            </div>
            <p className="text-xs text-[#5E5A52] max-w-md mx-auto">
              Every vulnerability evaluated in Analyze CVE Advisory is saved to your organization&apos;s decision backlog.
            </p>
            <Link
              href="/analyze"
              className="inline-block mt-2 px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold hover:bg-[#282828]"
            >
              Analyze a CVE Advisory →
            </Link>
          </div>
        ) : (
          <div className="space-y-4">
            {decisions.map((dec) => (
              <div key={dec.id} className="card-cream p-6 space-y-4 hover:border-[#B89A5A] transition-all">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#E5E0D4] pb-3">
                  <div className="flex items-center gap-3 flex-wrap">
                    <Link
                      href={`/decisions/${dec.id}`}
                      className="text-lg font-bold font-mono-code text-[#111111] hover:text-[#8A6D2B]"
                    >
                      {dec.cve_id}
                    </Link>
                    <span
                      className={`px-2.5 py-0.5 rounded text-xs font-mono-code ${getSeverityBadgeBg(
                        dec.predicted_severity
                      )}`}
                    >
                      {dec.predicted_severity}
                    </span>
                    <span className="text-[11px] font-mono-code text-[#6B6558]">
                      #{dec.id} • {dec.asset_name || dec.asset_id || 'Ad-hoc target'}
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    <span
                      className={`px-3 py-1 rounded text-xs font-mono-code font-bold ${getSsvcPriorityColor(
                        dec.priority
                      )}`}
                    >
                      PRIORITY: {dec.priority}
                    </span>
                    <Link
                      href={`/decisions/${dec.id}`}
                      className="px-3 py-1 rounded bg-[#111111] text-[#F7F4EC] text-xs font-mono-code font-semibold inline-flex items-center gap-1 hover:bg-[#282828]"
                    >
                      Inspect <ArrowRight className="w-3 h-3" />
                    </Link>
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs font-mono-code">
                  <div>
                    <span className="text-[#5E5A52]">Risk Score:</span>
                    <div
                      className={`font-bold text-sm ${getRiskBandColor(
                        dec.risk_band
                      )} px-2 py-0.5 rounded w-fit mt-0.5`}
                    >
                      {(dec.risk_score * 100).toFixed(1)} / 100
                    </div>
                  </div>
                  <div>
                    <span className="text-[#5E5A52]">ML Confidence:</span>
                    <div className="font-bold text-sm text-[#8A6D2B] mt-0.5">
                      {(dec.confidence * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div>
                    <span className="text-[#5E5A52]">Urgency / SLA:</span>
                    <div className="font-bold text-sm text-[#111111] mt-0.5">
                      {dec.urgency} ({dec.sla_days}d)
                    </div>
                  </div>
                  <div>
                    <span className="text-[#5E5A52]">Evaluated At:</span>
                    <div className="text-xs text-[#524C40] mt-0.5">
                      {new Date(dec.created_at * 1000).toLocaleString()}
                    </div>
                  </div>
                </div>

                {dec.delayed_impact_statement && (
                  <div className="p-3 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] text-xs text-[#111111]">
                    {dec.delayed_impact_statement}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </Shell>
  );
}
