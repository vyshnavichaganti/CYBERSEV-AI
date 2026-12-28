'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import { BarChart3, RefreshCw, Clock } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ApiError, fetchRemediationAnalytics, fetchSlaPolicies } from '@/lib/api';
import { RemediationAnalytics, SLAPolicyItem } from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';

export default function RemediationAnalyticsPage() {
  const { authStatus } = useAuth();
  const [analytics, setAnalytics] = useState<RemediationAnalytics | null>(null);
  const [policies, setPolicies] = useState<SLAPolicyItem[]>([]);
  const [severity, setSeverity] = useState('');
  const [environment, setEnvironment] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [ana, pol] = await Promise.all([
        fetchRemediationAnalytics({
          severity: severity || undefined,
          environment: environment || undefined,
          status: statusFilter || undefined,
        }),
        fetchSlaPolicies(),
      ]);
      setAnalytics(ana);
      setPolicies(pol);
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load remediation analytics.', status });
    } finally {
      setLoading(false);
    }
  }, [severity, environment, statusFilter]);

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

  const ageData = analytics?.open_findings_by_age
    ? [
        { bucket: '< 24h', count: analytics.open_findings_by_age.lt_24h || 0 },
        { bucket: '1-7d', count: analytics.open_findings_by_age['1_to_7d'] || 0 },
        { bucket: '8-30d', count: analytics.open_findings_by_age['8_to_30d'] || 0 },
        { bucket: '> 30d', count: analytics.open_findings_by_age.gt_30d || 0 },
      ]
    : [];

  return (
    <Shell>
    <div className="space-y-6">
      <SectionTabs group="analytics" />
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#141414] flex items-center gap-2.5">
            <BarChart3 className="w-6 h-6 text-[#8A6D2B]" />
            Advanced Remediation & SLA Analytics
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            Mean & median MTTR, discovery-to-assignment, SLA breach rate, verification success rate, and backlog aging from persisted timestamps.
          </p>
        </div>
        <button
          type="button"
          onClick={loadData}
          className="px-3 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#282828] self-start"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {error && <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadData} />}

      {/* Filter Bar */}
      <div className="card-cream p-4 grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <select
          value={environment}
          onChange={(e) => setEnvironment(e.target.value)}
          className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Environments</option>
          <option value="Production">Production</option>
          <option value="Staging">Staging</option>
          <option value="Testing">Testing</option>
          <option value="Development">Development</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Lifecycle Statuses</option>
          <option value="DISCOVERED">DISCOVERED</option>
          <option value="IN_PROGRESS">IN_PROGRESS</option>
          <option value="VERIFIED">VERIFIED</option>
          <option value="CLOSED">CLOSED</option>
          <option value="ACCEPTED_RISK">ACCEPTED_RISK</option>
          <option value="REOPENED">REOPENED</option>
        </select>
      </div>

      {loading && !analytics ? (
        <div className="p-8 text-center text-xs text-[#6B6558]">Computing organization analytics...</div>
      ) : analytics ? (
        <>
          {/* KPI Strip */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
            <div className="card-cream p-4">
              <div className="text-[#6B6558]">Open / Total Findings</div>
              <div className="text-2xl font-bold font-mono-code text-[#141414]">
                {analytics.total_open_findings} / {analytics.total_findings}
              </div>
              <div className="text-[10px] text-[#7D7565]">Accepted Risk: {analytics.accepted_risks_count}</div>
            </div>
            <div className="card-cream p-4">
              <div className="text-[#6B6558]">SLA Compliance / Breach Rate</div>
              <div className="text-xl font-bold font-mono-code text-[#18794E]">
                {analytics.sla_compliance_percentage !== null && analytics.sla_compliance_percentage !== undefined
                  ? `${analytics.sla_compliance_percentage.toFixed(1)}%`
                  : 'N/A'}{' '}
                /{' '}
                <span className="text-[#B42318]">
                  {analytics.sla_breach_rate_percentage !== null && analytics.sla_breach_rate_percentage !== undefined
                    ? `${analytics.sla_breach_rate_percentage.toFixed(1)}%`
                    : 'N/A'}
                </span>
              </div>
              <div className="text-[10px] text-[#7D7565]">Overdue: {analytics.overdue_findings}</div>
            </div>
            <div className="card-cream p-4">
              <div className="text-[#6B6558]">Mean / Median MTTR</div>
              <div className="text-xl font-bold font-mono-code text-[#141414]">
                {analytics.mttr_hours !== null && analytics.mttr_hours !== undefined
                  ? `${analytics.mttr_hours.toFixed(1)}h`
                  : 'N/A'}{' '}
                /{' '}
                {analytics.median_time_to_remediate_hours !== null &&
                analytics.median_time_to_remediate_hours !== undefined
                  ? `${analytics.median_time_to_remediate_hours.toFixed(1)}h`
                  : 'N/A'}
              </div>
              <div className="text-[10px] text-[#7D7565]">
                Disc→Asg:{' '}
                {analytics.avg_discovery_to_assignment_hours !== null &&
                analytics.avg_discovery_to_assignment_hours !== undefined
                  ? `${analytics.avg_discovery_to_assignment_hours.toFixed(1)}h`
                  : 'N/A'}{' '}
                | Asg→Ver:{' '}
                {analytics.avg_assignment_to_verification_hours !== null &&
                analytics.avg_assignment_to_verification_hours !== undefined
                  ? `${analytics.avg_assignment_to_verification_hours.toFixed(1)}h`
                  : 'N/A'}
              </div>
            </div>
            <div className="card-cream p-4">
              <div className="text-[#6B6558]">Verification Success / Reopened</div>
              <div className="text-xl font-bold font-mono-code text-[#141414]">
                {analytics.verification_success_rate_percentage !== null &&
                analytics.verification_success_rate_percentage !== undefined
                  ? `${analytics.verification_success_rate_percentage.toFixed(1)}%`
                  : 'N/A'}{' '}
                /{' '}
                {analytics.reopened_finding_rate_percentage !== null &&
                analytics.reopened_finding_rate_percentage !== undefined
                  ? `${analytics.reopened_finding_rate_percentage.toFixed(1)}%`
                  : 'N/A'}
              </div>
              <div className="text-[10px] text-[#7D7565]">
                Verified: {analytics.verified_fixes_count} • Reopened events: {analytics.reopened_count}
              </div>
            </div>
          </div>

          {/* Open Findings Age Chart & Status Breakdown */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
            <div className="card-cream p-5 space-y-3">
              <h2 className="text-sm font-bold text-[#141414]">Open Findings by Age</h2>
              <div className="h-52 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={ageData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5E0D4" />
                    <XAxis dataKey="bucket" tick={{ fontSize: 11 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#8A6D2B" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="card-cream p-5 space-y-2">
              <h2 className="text-sm font-bold text-[#141414] flex items-center gap-1.5">
                <Clock className="w-4 h-4 text-[#8A6D2B]" />
                Organization SLA Policy Targets & Lifecycle Breakdown
              </h2>
              <div className="grid grid-cols-2 gap-4 pt-1">
                <div className="divide-y divide-[#EAE3D2]">
                  {policies.map((p) => (
                    <div key={p.severity_tier} className="py-1.5 flex justify-between font-mono-code">
                      <span className="font-bold">{p.severity_tier}</span>
                      <span>{(p.target_seconds / 3600).toFixed(0)}h</span>
                    </div>
                  ))}
                </div>
                <div className="space-y-1 font-mono-code">
                  {Object.entries(analytics.by_status).map(([st, cnt]) => (
                    <div key={st} className="flex justify-between">
                      <span>{st}</span>
                      <span className="font-bold">{cnt}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* Risk Reduction Timeseries */}
          <div className="card-cream p-5 space-y-3 text-xs">
            <h2 className="text-sm font-bold text-[#141414]">Risk Reduction Over Time (UTC)</h2>
            {analytics.risk_reduction_timeseries.length === 0 ? (
              <div className="text-[#6B6558]">No timestamped finding history recorded yet.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono-code">
                  <thead className="bg-[#F4EFE2] border-b border-[#E5E0D4]">
                    <tr>
                      <th className="px-3 py-2">Date (UTC)</th>
                      <th className="px-3 py-2">Discovered</th>
                      <th className="px-3 py-2">Verified / Closed</th>
                      <th className="px-3 py-2">Discovered Risk Sum</th>
                      <th className="px-3 py-2">Remediated Risk Sum</th>
                      <th className="px-3 py-2">Cumulative Open Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#EAE3D2]">
                    {analytics.risk_reduction_timeseries.map((row) => (
                      <tr key={row.date}>
                        <td className="px-3 py-2">{row.date}</td>
                        <td className="px-3 py-2">{row.discovered_count}</td>
                        <td className="px-3 py-2 text-[#18794E]">{row.remediated_count}</td>
                        <td className="px-3 py-2">{row.discovered_risk_sum.toFixed(2)}</td>
                        <td className="px-3 py-2">{row.remediated_risk_sum.toFixed(2)}</td>
                        <td className="px-3 py-2 font-bold">{row.cumulative_open_risk_sum.toFixed(2)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      ) : null}
    </div>
    </Shell>
  );
}
