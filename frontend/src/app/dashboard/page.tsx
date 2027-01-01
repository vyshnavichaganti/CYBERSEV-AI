'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import {
  LayoutDashboard,
  RefreshCw,
  HardDrive,
  Flame,
  ShieldAlert,
  Clock,
  CheckCircle2,
  FileSpreadsheet,
  Activity,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ApiError, fetchSecurityPosture } from '@/lib/api';
import { SecurityPostureBundle } from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';

export default function SecurityDashboardPage() {
  const { authStatus } = useAuth();
  const [data, setData] = useState<SecurityPostureBundle | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchSecurityPosture();
      setData(res);
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load dashboard.', status: st });
    } finally {
      setLoading(false);
    }
  }, []);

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

  const ov = data?.overview;
  const sevChartData = data
    ? ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'].map((k) => ({
        tier: k,
        findings: data.severity.severity_distribution[k] || 0,
      }))
    : [];
  const hasSeverityData = sevChartData.some((item) => item.findings > 0);

  return (
    <Shell>
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#141414] flex items-center gap-2.5">
            <LayoutDashboard className="w-6 h-6 text-[#8A6D2B]" />
            Enterprise Security Posture Dashboard
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            Real organization-scoped assets, deduplicated vulnerability posture, threat intelligence, and SLA execution metrics.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            href="/analytics"
            className="px-3 py-2 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-xs font-semibold hover:bg-[#EAE3D2]"
          >
            Deep Analytics
          </Link>
          <Link
            href="/reports"
            className="px-3 py-2 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#EAE3D2]"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-[#8A6D2B]" />
            Export Reports
          </Link>
          <button
            type="button"
            onClick={loadData}
            className="px-3 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#282828]"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {error && <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadData} />}

      {loading && !data ? (
        <div className="p-8 text-center text-xs text-[#6B6558]">Computing live organization security posture...</div>
      ) : data && ov ? (
        <>
          {(ov.total_assets === 0 || ov.total_findings === 0) && (
            <section className="card-cream p-5 border-[#D4B56A] space-y-3" aria-label="Getting started">
              <h2 className="text-sm font-bold text-[#141414]">Build your organization security view</h2>
              <p className="text-xs text-[#6B6558]">
                {ov.total_assets === 0
                  ? 'No assets are registered yet. Add an asset to organize scanner and SBOM results.'
                  : 'No findings are available yet. Upload a scanner report or SBOM to calculate vulnerability posture.'}
              </p>
              <div className="flex flex-wrap gap-2">
                {ov.total_assets === 0 && (
                  <Link
                    href="/assets"
                    className="px-3 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold"
                  >
                    Register an Asset
                  </Link>
                )}
                <Link
                  href="/scans"
                  className="px-3 py-2 rounded-lg border border-[#D4CBB8] bg-white text-xs font-semibold text-[#141414]"
                >
                  Scanner & SBOM Ingestion
                </Link>
              </div>
            </section>
          )}

          {/* Primary KPI Grid */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
            <div className="card-cream p-4">
              <div className="text-[#6B6558] flex items-center gap-1"><HardDrive className="w-3.5 h-3.5" /> Active Assets</div>
              <div className="text-xl font-bold font-mono-code text-[#141414] mt-1">
                {ov.active_assets}
              </div>
              <div className="text-[10px] text-[#6B6558] mt-0.5">{ov.total_assets} registered</div>
            </div>
            <div className="card-cream p-4">
              <div className="text-[#6B6558]">Open Findings</div>
              <div className="text-xl font-bold font-mono-code text-[#141414] mt-1">
                {ov.open_findings}
              </div>
              <div className="text-[10px] text-[#6B6558] mt-0.5">{ov.total_findings} deduplicated</div>
            </div>
            <div className="card-cream p-4">
              <div className="text-[#6B6558]">Critical Open</div>
              <div className="text-xl font-bold font-mono-code text-[#B42318] mt-1">
                {ov.critical_findings}
              </div>
              <div className="text-[10px] text-[#6B6558] mt-0.5">{ov.high_risk_findings} high risk</div>
            </div>
            <div className="card-cream p-4">
              <div className="text-[#6B6558] flex items-center gap-1"><Flame className="w-3.5 h-3.5 text-[#B42318]" /> KEV Listed</div>
              <div className="text-xl font-bold font-mono-code text-[#B42318] mt-1">
                {ov.kev_listed_findings}
              </div>
              <div className="text-[10px] text-[#6B6558] mt-0.5">{ov.high_epss_findings} high EPSS</div>
            </div>
            <div className="card-cream p-4">
              <div className="text-[#6B6558] flex items-center gap-1"><Clock className="w-3.5 h-3.5 text-[#B7791F]" /> SLA Overdue</div>
              <div className="text-xl font-bold font-mono-code text-[#B7791F] mt-1">
                {ov.overdue_remediation_items}
              </div>
              <div className="text-[10px] text-[#6B6558] mt-0.5">{ov.sla_breaches} breached</div>
            </div>
            <div className="card-cream p-4">
              <div className="text-[#6B6558] flex items-center gap-1"><CheckCircle2 className="w-3.5 h-3.5 text-[#18794E]" /> Verified Fixes</div>
              <div className="text-xl font-bold font-mono-code text-[#18794E] mt-1">
                {ov.verified_fixes}
              </div>
              <div className="text-[10px] text-[#6B6558] mt-0.5">{ov.accepted_risks} accepted risks</div>
            </div>
          </div>

          {/* Charts Row */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="card-cream p-5 space-y-3">
              <h2 className="text-sm font-bold text-[#141414]">Severity Distribution (Deduplicated Findings)</h2>
              {!hasSeverityData ? (
                <div className="h-60 flex flex-col items-center justify-center gap-2 text-center text-xs text-[#6B6558]">
                  <p>No findings have been ingested, so there is no severity distribution to chart.</p>
                  <Link href="/scans" className="font-semibold text-[#8A6D2B] hover:underline">
                    Upload a scanner report or SBOM
                  </Link>
                </div>
              ) : (
                <div className="h-60 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={sevChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5E0D4" />
                    <XAxis dataKey="tier" tick={{ fontSize: 11 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Bar dataKey="findings" fill="#111111" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
                </div>
              )}
            </div>

            <div className="card-cream p-5 space-y-3">
              <h2 className="text-sm font-bold text-[#141414]">New vs Verified-Resolved Findings (UTC)</h2>
              {data.risk_trends.series.length === 0 ? (
                <div className="h-60 flex items-center justify-center text-xs text-[#6B6558]">
                  No timestamped findings recorded yet.
                </div>
              ) : (
                <div className="h-60 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={data.risk_trends.series}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#E5E0D4" />
                      <XAxis dataKey="date" tick={{ fontSize: 11 }} />
                      <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                      <Tooltip />
                      <Line type="monotone" dataKey="new_findings" stroke="#B42318" strokeWidth={2} name="New Discovered" />
                      <Line type="monotone" dataKey="resolved_findings" stroke="#18794E" strokeWidth={2} name="Verified/Closed" />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          {/* Exposure Ranking & Freshness */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
            <div className="card-cream p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold text-[#141414] flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4 text-[#8A6D2B]" />
                  Most Exposed Assets
                </h2>
                <Link href="/assets" className="text-[#8A6D2B] font-semibold hover:underline">
                  All Assets →
                </Link>
              </div>
              {data.assets.asset_exposure_ranking.length === 0 ? (
                <div className="text-[#6B6558]">No active assets registered.</div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left">
                    <thead className="bg-[#F4EFE2] border-b border-[#E5E0D4]">
                      <tr>
                        <th className="px-3 py-2">Asset</th>
                        <th className="px-3 py-2">Env</th>
                        <th className="px-3 py-2">Open (Crit / KEV)</th>
                        <th className="px-3 py-2">Exposure Index</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#EAE3D2] font-mono-code">
                      {data.assets.asset_exposure_ranking.slice(0, 6).map((a) => (
                        <tr key={a.asset_id}>
                          <td className="px-3 py-2 font-sans font-semibold text-[#141414]">{a.asset_name}</td>
                          <td className="px-3 py-2">{a.environment}</td>
                          <td className="px-3 py-2">
                            {a.open_findings} ({a.critical_open_findings} / {a.kev_open_findings})
                          </td>
                          <td className="px-3 py-2 font-bold text-[#B42318]">{a.exposure_score.toFixed(1)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="card-cream p-5 space-y-3">
              <h2 className="text-sm font-bold text-[#141414] flex items-center gap-1.5">
                <Activity className="w-4 h-4 text-[#8A6D2B]" />
                Data Freshness & Recent Remediation Activity
              </h2>
              <div className="p-3 rounded bg-[#F7F4EC] border border-[#E5E0D4] font-mono-code text-[11px] space-y-1">
                <div>Last Successful Ingestion: {ov.data_freshness.last_successful_ingestion_at ? new Date(ov.data_freshness.last_successful_ingestion_at * 1000).toLocaleString() : 'Never'}</div>
                <div>Last EPSS Sync: {ov.data_freshness.last_epss_sync_at ? new Date(ov.data_freshness.last_epss_sync_at * 1000).toLocaleString() : 'Not synced'}</div>
                <div>
                  Last CISA KEV Sync:{' '}
                  {ov.data_freshness.last_kev_sync_at
                    ? new Date(ov.data_freshness.last_kev_sync_at).toLocaleString()
                    : ov.data_freshness.kev_loaded
                      ? 'Local catalog'
                      : 'Not synced locally yet (Unavailable)'}
                </div>
                <div>Unresolved Findings / SBOM Comps: {ov.unresolved_findings} / {ov.unresolved_sbom_components}</div>
              </div>
              <ul className="space-y-1 max-h-40 overflow-y-auto font-mono-code text-[11px] text-[#524C40]">
                {ov.recent_activity.length === 0 ? (
                  <li>No recent activity events recorded.</li>
                ) : (
                  ov.recent_activity.map((act) => (
                    <li key={act.id}>
                      {new Date(act.created_at * 1000).toLocaleString()} — [{act.activity_type}] {act.summary}
                    </li>
                  ))
                )}
              </ul>
            </div>
          </div>
        </>
      ) : null}
    </div>
    </Shell>
  );
}
