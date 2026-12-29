'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import { PieChart as PieIcon, RefreshCw, ShieldAlert, Cpu, Database, Server } from 'lucide-react';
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
import {
  ApiError,
  fetchAssetsPaged,
  fetchPrioritizationAnalytics,
  fetchSbomAnalytics,
  fetchSecurityPosture,
} from '@/lib/api';
import {
  AssetRecord,
  PrioritizationAnalytics,
  SbomAnalytics,
  SecurityPostureBundle,
} from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';

export default function PostureAnalyticsPage() {
  const { authStatus } = useAuth();
  const [posture, setPosture] = useState<SecurityPostureBundle | null>(null);
  const [prio, setPrio] = useState<PrioritizationAnalytics | null>(null);
  const [sbom, setSbom] = useState<SbomAnalytics | null>(null);
  const [assetsList, setAssetsList] = useState<AssetRecord[]>([]);

  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [severity, setSeverity] = useState('');
  const [environment, setEnvironment] = useState('');
  const [assetId, setAssetId] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const startTs = startDate ? Math.floor(new Date(`${startDate}T00:00:00Z`).getTime() / 1000) : undefined;
      const endTs = endDate ? Math.floor(new Date(`${endDate}T23:59:59Z`).getTime() / 1000) : undefined;
      const filters = {
        start_ts: startTs,
        end_ts: endTs,
        severity: severity || undefined,
        environment: environment || undefined,
        asset_id: assetId || undefined,
        status: statusFilter || undefined,
      };
      const [p, pr, sb, ast] = await Promise.all([
        fetchSecurityPosture(filters),
        fetchPrioritizationAnalytics(filters),
        fetchSbomAnalytics(),
        fetchAssetsPaged({ page: 1, page_size: 100 }),
      ]);
      setPosture(p);
      setPrio(pr);
      setSbom(sb);
      setAssetsList(ast.items);
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load analytics.', status: st });
    } finally {
      setLoading(false);
    }
  }, [startDate, endDate, severity, environment, assetId, statusFilter]);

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

  const riskBandData = posture
    ? Object.entries(posture.severity.contextual_risk_distribution).map(([band, count]) => ({
        band,
        count,
      }))
    : [];

  const epssDistData = posture
    ? [
        { bucket: '>= 0.7', count: posture.threat_intelligence.epss_distribution.critical_ge_0_7 || 0 },
        { bucket: '0.4-0.7', count: posture.threat_intelligence.epss_distribution.high_0_4_to_0_7 || 0 },
        { bucket: '0.1-0.4', count: posture.threat_intelligence.epss_distribution.moderate_0_1_to_0_4 || 0 },
        { bucket: '< 0.1', count: posture.threat_intelligence.epss_distribution.low_lt_0_1 || 0 },
        { bucket: 'Unavail.', count: posture.threat_intelligence.epss_distribution.unavailable || 0 },
      ]
    : [];
  const hasRiskBandData = riskBandData.some((item) => item.count > 0);
  const hasEpssData = epssDistData.some((item) => item.count > 0);
  const intelligenceCacheStatuses = posture
    ? Object.entries(posture.threat_intelligence.upstream_feed_status)
        .filter(([key, value]) => key.endsWith('_records_by_status') && value !== null && typeof value === 'object')
        .flatMap(([key, value]) =>
          Object.entries(value as Record<string, unknown>).map(([status, count]) => ({
            feed: key.replace('_records_by_status', '').toUpperCase(),
            status,
            count,
          }))
        )
    : [];

  return (
    <Shell>
    <div className="space-y-6">
      <SectionTabs group="analytics" />
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#141414] flex items-center gap-2.5">
            <PieIcon className="w-6 h-6 text-[#8A6D2B]" />
            Security Posture, Prioritization & Intelligence Analytics
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            Interactive filterable analytics separating ML-predicted severity, CVSS scores, EPSS/KEV intelligence, and SBOM component exposure.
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
      <div className="card-cream p-4 grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
        <input
          type="date"
          aria-label="Start date"
          value={startDate}
          onChange={(e) => setStartDate(e.target.value)}
          className="px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
        />
        <input
          type="date"
          aria-label="End date"
          value={endDate}
          onChange={(e) => setEndDate(e.target.value)}
          className="px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
        />
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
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
          className="px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Environments</option>
          <option value="Production">Production</option>
          <option value="Staging">Staging</option>
          <option value="Testing">Testing</option>
          <option value="Development">Development</option>
        </select>
        <select
          value={assetId}
          onChange={(e) => setAssetId(e.target.value)}
          className="px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Assets</option>
          {assetsList.map((a) => (
            <option key={a.asset_id} value={a.asset_id}>
              {a.asset_name}
            </option>
          ))}
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Lifecycle Statuses</option>
          <option value="DISCOVERED">DISCOVERED</option>
          <option value="ASSIGNED">ASSIGNED</option>
          <option value="IN_PROGRESS">IN_PROGRESS</option>
          <option value="DEFERRED">DEFERRED</option>
          <option value="VERIFICATION_PENDING">VERIFICATION_PENDING</option>
          <option value="VERIFIED">VERIFIED</option>
          <option value="CLOSED">CLOSED</option>
          <option value="ACCEPTED_RISK">ACCEPTED_RISK</option>
          <option value="REOPENED">REOPENED</option>
          <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
        </select>
      </div>

      {loading && !posture ? (
        <div className="p-8 text-center text-xs text-[#6B6558]">Computing posture analytics...</div>
      ) : posture && prio && sbom ? (
        <>
          {/* Charts Row */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="card-cream p-5 space-y-2">
              <h2 className="text-sm font-bold text-[#141414]">Contextual Risk Distribution</h2>
              {!hasRiskBandData ? (
                <div className="h-52 flex flex-col items-center justify-center gap-2 text-center text-xs text-[#6B6558]">
                  <p>
                    {posture.severity.total_findings === 0
                      ? 'No findings match this scope yet, so contextual risk cannot be charted.'
                      : 'No findings in this scope have a calculated contextual risk score.'}
                  </p>
                  <Link href="/scans" className="font-semibold text-[#8A6D2B] hover:underline">
                    Ingest scanner or SBOM data
                  </Link>
                </div>
              ) : (
                <div className="h-52 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={riskBandData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5E0D4" />
                    <XAxis dataKey="band" tick={{ fontSize: 10 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 10 }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#8A6D2B" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
                </div>
              )}
            </div>

            <div className="card-cream p-5 space-y-2">
              <h2 className="text-sm font-bold text-[#141414]">EPSS Probability Histogram</h2>
              {!hasEpssData ? (
                <div className="h-52 flex items-center justify-center text-center text-xs text-[#6B6558]">
                  No EPSS observations are available for the current finding scope.
                </div>
              ) : (
                <div className="h-52 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={epssDistData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5E0D4" />
                    <XAxis dataKey="bucket" tick={{ fontSize: 10 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 10 }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#111111" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
                </div>
              )}
            </div>

            <div className="card-cream p-5 space-y-2">
              <h2 className="text-sm font-bold text-[#141414]">Discovery vs Resolution Trends (UTC)</h2>
              {posture.risk_trends.series.length === 0 ? (
                <div className="h-52 flex items-center justify-center text-xs text-[#6B6558]">
                  No timestamped data in range.
                </div>
              ) : (
                <div className="h-52 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={posture.risk_trends.series}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#E5E0D4" />
                      <XAxis dataKey="date" tick={{ fontSize: 10 }} />
                      <YAxis allowDecimals={false} tick={{ fontSize: 10 }} />
                      <Tooltip />
                      <Line type="monotone" dataKey="new_findings" stroke="#B42318" strokeWidth={2} name="New" />
                      <Line type="monotone" dataKey="resolved_findings" stroke="#18794E" strokeWidth={2} name="Resolved" />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          {/* Intelligence Freshness & Fix Coverage + SBOM Summary */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 text-xs">
            <div className="card-cream p-5 space-y-2">
              <h2 className="text-sm font-bold text-[#141414] flex items-center gap-1.5">
                <Cpu className="w-4 h-4 text-[#8A6D2B]" />
                Threat Intel Freshness (Honest Status)
              </h2>
              <div className="grid grid-cols-2 gap-2 font-mono-code pt-1">
                {Object.entries(posture.threat_intelligence.finding_intel_freshness).map(([k, v]) => (
                  <div key={k} className="p-2 rounded bg-[#F7F4EC] border border-[#E5E0D4]">
                    <div className="text-[10px] text-[#6B6558]">{k}</div>
                    <div className="text-lg font-bold">{v}</div>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-[#6B6558]">
                {posture.threat_intelligence.total_findings === 0
                  ? 'No findings are available to enrich. Upload scanner or SBOM data to begin.'
                  : 'Unavailable intelligence is tracked separately from zero matching exposures; cache-record statuses and freshness are listed below.'}
              </p>
              {intelligenceCacheStatuses.length > 0 ? (
                <div className="flex flex-wrap gap-1.5 text-[10px]">
                  {intelligenceCacheStatuses.map((entry) => (
                    <span
                      key={`${entry.feed}-${entry.status}`}
                      className="px-2 py-1 rounded bg-[#F7F4EC] border border-[#E5E0D4]"
                    >
                      {entry.feed}: {entry.status} ({String(entry.count)})
                    </span>
                  ))}
                </div>
              ) : (
                <p className="text-[10px] text-[#6B6558]">Threat-intelligence cache status is not available in this response.</p>
              )}
              <div className="text-[11px] text-[#524C40]">
                KEV Exposed: <strong>{posture.threat_intelligence.kev_exposure_count}</strong> (7d new:{' '}
                <strong>{posture.threat_intelligence.newly_observed_kev_7d}</strong>) • Known Fix:{' '}
                <strong>{posture.threat_intelligence.vulnerabilities_with_known_fix}</strong> / No Fix:{' '}
                <strong>{posture.threat_intelligence.vulnerabilities_without_known_fix}</strong>
              </div>
            </div>

            <div className="card-cream p-5 space-y-2">
              <h2 className="text-sm font-bold text-[#141414] flex items-center gap-1.5">
                <Server className="w-4 h-4 text-[#8A6D2B]" />
                Environment Risk & Critical Prod Assets
              </h2>
              <div className="space-y-1 font-mono-code">
                {Object.entries(posture.assets.risk_by_environment).map(([env, stats]) => (
                  <div key={env} className="flex justify-between">
                    <span>{env} ({stats.asset_count} assets)</span>
                    <span>
                      avg {stats.avg_risk_score !== null && stats.avg_risk_score !== undefined ? stats.avg_risk_score.toFixed(2) : '—'}
                    </span>
                  </div>
                ))}
              </div>
              <div className="text-[11px] text-[#524C40] pt-1">
                Critical Production Assets: <strong>{posture.assets.critical_production_assets.length}</strong> • Unmapped Open Findings: <strong>{posture.assets.unmapped_open_findings}</strong>
              </div>
            </div>

            <div className="card-cream p-5 space-y-2">
              <h2 className="text-sm font-bold text-[#141414] flex items-center gap-1.5">
                <Database className="w-4 h-4 text-[#8A6D2B]" />
                SBOM & Repeated Vulnerable Dependencies ({sbom.total_components})
              </h2>
              <div className="font-mono-code space-y-1">
                {sbom.total_components === 0 ? (
                  <div className="space-y-2 text-[#6B6558]">
                    <p>No SBOM components are available for analysis yet.</p>
                    <Link href="/sbom" className="inline-block font-semibold text-[#8A6D2B] hover:underline">
                      Ingest an SBOM
                    </Link>
                  </div>
                ) : (
                  <>
                    <div>Documents: {sbom.total_sbom_documents} | Vulnerable Comps: <strong className="text-[#B42318]">{sbom.components_with_known_cves}</strong></div>
                    <div>Clean: <strong className="text-[#18794E]">{sbom.clean_matched_components}</strong> | Unresolved: <strong className="text-[#B7791F]">{sbom.unresolved_components}</strong></div>
                  </>
                )}
                {sbom.repeated_vulnerable_dependencies.slice(0, 4).map((dep, i) => (
                  <div key={i} className="text-[11px] text-[#524C40]">
                    • {dep.ecosystem}:{dep.package_name}@{dep.version || '*'} ({dep.occurrences}x across {dep.affected_assets_count} assets)
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Prioritization Explainability Table */}
          <div className="card-cream overflow-hidden text-xs">
            <div className="px-5 py-3 border-b border-[#E5E0D4] flex items-center justify-between">
              <h2 className="text-sm font-bold text-[#141414] flex items-center gap-1.5">
                <ShieldAlert className="w-4 h-4 text-[#8A6D2B]" />
                Top Prioritized Open Findings (With Signal Explainability)
              </h2>
              <span className="text-[#6B6558]">{prio.total_open_evaluated} open evaluated</span>
            </div>
            {prio.ranked_findings.length === 0 ? (
              <div className="p-8 text-center text-[#6B6558]">No open findings match filters.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left">
                  <thead className="bg-[#F4EFE2] border-b border-[#E5E0D4]">
                    <tr>
                      <th className="px-4 py-2">#</th>
                      <th className="px-4 py-2">CVE / Package</th>
                      <th className="px-4 py-2">Asset / Env</th>
                      <th className="px-4 py-2">Contextual Risk</th>
                      <th className="px-4 py-2">CVSS / ML / EPSS / KEV</th>
                      <th className="px-4 py-2">Why Ranked Here</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#EAE3D2]">
                    {prio.ranked_findings.slice(0, 15).map((item) => (
                      <tr key={item.finding_id} className="hover:bg-[#FAF7F0]">
                        <td className="px-4 py-2.5 font-mono-code font-bold">{item.rank}</td>
                        <td className="px-4 py-2.5 font-mono-code">
                          <Link href={`/remediation/${encodeURIComponent(item.finding_id)}`} className="font-bold text-[#141414] hover:text-[#8A6D2B]">
                            {item.cve_id || item.package_name}
                          </Link>
                          <div className="text-[10px] text-[#6B6558]">{item.package_name}</div>
                        </td>
                        <td className="px-4 py-2.5">
                          {item.asset_name || 'Unmapped'} {item.environment ? `(${item.environment})` : ''}
                        </td>
                        <td className="px-4 py-2.5 font-mono-code font-bold">
                          {item.contextual_risk_score !== null && item.contextual_risk_score !== undefined
                            ? `${item.contextual_risk_score.toFixed(2)} (${item.contextual_risk_band})`
                            : 'N/A'}
                        </td>
                        <td className="px-4 py-2.5 font-mono-code text-[11px]">
                          CVSS {item.cvss_score ?? '—'} | ML {item.ml_predicted_severity ?? 'N/A'} | EPSS{' '}
                          {item.epss_score !== null && item.epss_score !== undefined ? `${(item.epss_score * 100).toFixed(1)}%` : '—'}{' '}
                          {item.is_kev ? '| KEV' : ''}
                        </td>
                        <td className="px-4 py-2.5 max-w-md text-[#413C32]">
                          {item.prioritization_explanation?.plain_language_summary || 'Evaluated by risk & SSVC tier.'}
                        </td>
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
