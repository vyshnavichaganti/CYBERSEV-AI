'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import Shell from '@/components/layout/Shell';
import {
  ArrowLeft,
  ShieldAlert,
  Flame,
  Cpu,
  Database,
  CheckCircle2,
  Wrench,
} from 'lucide-react';
import {
  ApiError,
  assignFindingAsset,
  fetchAssetsPaged,
  fetchFindingDetail,
} from '@/lib/api';
import { AssetRecord, FindingDetail } from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';
import {
  getRiskBandColor,
  getSeverityBadgeBg,
  getSsvcPriorityColor,
} from '@/lib/utils';

export default function FindingDetailPage() {
  const { authStatus } = useAuth();
  const params = useParams<{ id: string }>();
  const findingId = decodeURIComponent(params.id);

  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState('');

  const [loading, setLoading] = useState(true);
  const [savingAsset, setSavingAsset] = useState(false);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadDetail = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [d, a] = await Promise.all([
        fetchFindingDetail(findingId),
        fetchAssetsPaged({ page: 1, page_size: 100 }),
      ]);
      setDetail(d);
      setSelectedAssetId(d.asset_id || '');
      setAssets(a.items);
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load finding.', status });
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadDetail();
    });
    return () => {
      active = false;
    };
  }, [authStatus, loadDetail]);

  async function handleAssignAsset() {
    setSavingAsset(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await assignFindingAsset(findingId, selectedAssetId || null);
      setDetail(updated);
      setNotice(
        updated.asset_id
          ? `Assigned asset '${updated.asset_name || updated.asset_id}' and recalculated contextual risk.`
          : 'Unmapped finding from asset.'
      );
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Asset assignment failed.', status });
    } finally {
      setSavingAsset(false);
    }
  }

  if (loading) {
    return (
      <Shell>
        <div className="p-8 text-xs text-[#6B6558]">Loading finding analysis...</div>
      </Shell>
    );
  }

  if (error && !detail) {
    return (
      <Shell>
        <div className="space-y-4">
          <Link href="/findings" className="text-xs font-semibold text-[#8A6D2B] flex items-center gap-1">
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Findings
          </Link>
          <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadDetail} />
        </div>
      </Shell>
    );
  }

  if (!detail) return null;

  const prioExp = (detail.explanation?.prioritization_explanation || {}) as {
    plain_language_summary?: string;
    escalating_factors?: Array<{ factor: string; impact: string; weight_effect: string }>;
    mitigating_factors?: Array<{ factor: string; impact: string; weight_effect: string }>;
  };
  const mlExp = (detail.explanation?.ml_explainability || null) as {
    supporting_signals?: Array<{ feature: string; weight: number }>;
    counter_signals?: Array<{ feature: string; weight: number }>;
  } | null;
  const rec = (detail.recommendation || {}) as {
    primary_action?: { title?: string; description?: string; status?: string };
    compensating_controls?: string[];
    monitoring_guidance?: string;
    sla_statement?: string;
  };

  return (
    <Shell>
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <Link
            href="/findings"
            className="text-xs font-semibold text-[#8A6D2B] inline-flex items-center gap-1 mb-2 hover:underline"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Unified Findings
          </Link>
          <h1 className="text-2xl font-bold text-[#141414] flex flex-wrap items-center gap-2.5">
            <ShieldAlert className="w-6 h-6 text-[#8A6D2B]" />
            <span>{detail.cve_id || detail.package_name}</span>
            {detail.is_kev && (
              <span className="px-2 py-0.5 rounded bg-red-100 text-[#B42318] text-xs font-bold inline-flex items-center gap-1">
                <Flame className="w-3.5 h-3.5" />
                CISA KEV
              </span>
            )}
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">{detail.title || detail.id}</p>
        </div>

        <div className="flex flex-wrap gap-2 items-center">
          {detail.remediation_priority && (
            <span
              className={`px-3 py-1 rounded text-xs font-mono-code ${getSsvcPriorityColor(
                detail.remediation_priority
              )}`}
            >
              SSVC: {detail.remediation_priority}
            </span>
          )}
          {detail.contextual_risk_score !== null &&
            detail.contextual_risk_score !== undefined && (
              <span
                className={`px-3 py-1 rounded border text-xs font-mono-code ${getRiskBandColor(
                  detail.contextual_risk_band || 'MODERATE'
                )}`}
              >
                Risk {detail.contextual_risk_score.toFixed(2)} ({detail.contextual_risk_band})
              </span>
            )}
          <Link
            href={`/remediation/${encodeURIComponent(detail.id)}`}
            className="px-3 py-1 rounded bg-[#111111] text-[#F7F4EC] text-xs font-semibold hover:bg-[#282828]"
          >
            Manage Remediation →
          </Link>
        </div>
      </div>

      {notice && (
        <div className="p-3 rounded-lg bg-[#F0FDF4] border border-[#BBF7D0] text-xs text-[#166534] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {error && <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadDetail} />}

      {/* Distinct Signals Grid — never conflates Scanner, CVSS, ML, EPSS, or Contextual Risk */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
        <div className="card-cream p-4">
          <div className="text-[#6B6558] mb-1">Scanner Severity</div>
          <span className={`px-2 py-0.5 rounded ${getSeverityBadgeBg(detail.scanner_severity || 'UNKNOWN')}`}>
            {detail.scanner_severity || 'UNAVAILABLE'}
          </span>
          <div className="text-[10px] font-mono-code text-[#7D7565] mt-1">
            Sources: {detail.sources.join(', ')}
          </div>
        </div>

        <div className="card-cream p-4">
          <div className="text-[#6B6558] mb-1">CVSS Score</div>
          <div className="text-lg font-bold font-mono-code text-[#141414]">
            {detail.cvss_score !== null && detail.cvss_score !== undefined
              ? `${detail.cvss_score.toFixed(1)} (${detail.cvss_severity || 'N/A'})`
              : 'Unavailable'}
          </div>
          <div className="text-[10px] font-mono-code text-[#7D7565] truncate">
            {detail.cvss_vector || 'No vector recorded'}
          </div>
        </div>

        <div className="card-cream p-4">
          <div className="text-[#6B6558] mb-1">ML Severity Prediction</div>
          <div className="text-sm font-bold text-[#141414]">
            {detail.ml_predicted_severity ? (
              <span className={`px-2 py-0.5 rounded ${getSeverityBadgeBg(detail.ml_predicted_severity)}`}>
                {detail.ml_predicted_severity} ({((detail.ml_confidence || 0) * 100).toFixed(0)}%)
              </span>
            ) : (
              'Ineligible / N/A'
            )}
          </div>
          <div className="text-[10px] font-mono-code text-[#7D7565] mt-1 truncate">
            {detail.ml_eligibility}
          </div>
        </div>

        <div className="card-cream p-4">
          <div className="text-[#6B6558] mb-1">EPSS Probability</div>
          <div className="text-lg font-bold font-mono-code text-[#141414]">
            {detail.epss_score !== null && detail.epss_score !== undefined
              ? `${(detail.epss_score * 100).toFixed(2)}%`
              : 'Unavailable'}
          </div>
          <div className="text-[10px] font-mono-code text-[#7D7565]">
            {detail.epss_percentile !== null && detail.epss_percentile !== undefined
              ? `Percentile ${(detail.epss_percentile * 100).toFixed(1)}%`
              : 'No percentile'}
          </div>
        </div>

        <div className="card-cream p-4">
          <div className="text-[#6B6558] mb-1">SLA Window</div>
          <div className="text-lg font-bold font-mono-code text-[#141414]">
            {detail.sla_days !== null && detail.sla_days !== undefined ? `${detail.sla_days} days` : '—'}
          </div>
          <div className="text-[10px] font-mono-code text-[#7D7565]">
            Urgency: {detail.remediation_urgency || 'N/A'}
          </div>
        </div>
      </div>

      {/* Package, Description & Asset Mapping */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="card-cream p-5 space-y-3 text-xs">
          <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
            <Cpu className="w-4 h-4 text-[#8A6D2B]" />
            Package & Scanner Evidence
          </h2>
          <div className="grid grid-cols-2 gap-2 font-mono-code">
            <div>
              <strong>Package:</strong> {detail.package_name}
            </div>
            <div>
              <strong>Ecosystem:</strong> {detail.package_ecosystem || '—'}
            </div>
            <div>
              <strong>Installed:</strong> {detail.installed_version || '—'}
            </div>
            <div className="text-[#18794E]">
              <strong>Fixed In:</strong> {detail.fixed_version || 'None reported'}
            </div>
          </div>
          {detail.purl && (
            <div className="font-mono-code text-[11px] break-all text-[#524C40]">
              <strong>PURL:</strong> {detail.purl}
            </div>
          )}
          {detail.description && (
            <p className="text-[#413C32] leading-relaxed bg-[#F7F4EC] p-3 rounded border border-[#E5E0D4]">
              {detail.description}
            </p>
          )}
          <div className="text-[11px] font-mono-code text-[#6B6558]">
            <strong>Correlation:</strong> {detail.correlation_method} (conf:{' '}
            {(detail.correlation_confidence * 100).toFixed(0)}%)
          </div>
        </div>

        <div className="card-cream p-5 space-y-3 text-xs">
          <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
            <Database className="w-4 h-4 text-[#8A6D2B]" />
            Affected Asset & Contextual Mapping
          </h2>
          {detail.asset_summary ? (
            <div className="p-3 rounded bg-[#F7F4EC] border border-[#E5E0D4] space-y-1">
              <div className="font-bold text-[#141414]">
                {String(detail.asset_summary.asset_name)} ({String(detail.asset_summary.asset_id)})
              </div>
              <div className="text-[#524C40]">
                {String(detail.asset_summary.asset_type)} • {String(detail.asset_summary.environment)}{' '}
                • Criticality: {String(detail.asset_summary.business_criticality)}
              </div>
              <div className="text-[#524C40]">
                Internet Facing: {detail.asset_summary.internet_facing ? 'Yes' : 'No'} • Sensitive
                Data: {detail.asset_summary.contains_sensitive_data ? 'Yes' : 'No'}
              </div>
            </div>
          ) : (
            <div className="p-3 rounded bg-amber-50 border border-amber-200 text-amber-900">
              Currently unmapped to a specific organization asset. Default baseline criticality (0.50) applies until mapped.
            </div>
          )}

          <div className="pt-2 space-y-2">
            <label className="block font-semibold">Assign / Reassign Asset (recalculates risk)</label>
            <div className="flex gap-2">
              <select
                value={selectedAssetId}
                onChange={(e) => setSelectedAssetId(e.target.value)}
                className="flex-1 px-3 py-1.5 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              >
                <option value="">— Unmapped —</option>
                {assets.map((a) => (
                  <option key={a.asset_id} value={a.asset_id}>
                    {a.asset_name} ({a.environment}, {a.business_criticality})
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={handleAssignAsset}
                disabled={savingAsset}
                className="px-4 py-1.5 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold hover:bg-[#282828] disabled:opacity-50"
              >
                {savingAsset ? 'Updating...' : 'Apply Asset'}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Risk Explanation & Recommendations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
        <div className="card-cream p-5 space-y-3">
          <h2 className="text-sm font-bold text-[#141414]">
            Contextual Risk & ML Explainability
          </h2>
          {prioExp.plain_language_summary && (
            <p className="text-[#413C32]">{prioExp.plain_language_summary}</p>
          )}
          {prioExp.escalating_factors && prioExp.escalating_factors.length > 0 && (
            <div>
              <div className="font-semibold text-[#B42318] mb-1">Escalating Factors</div>
              <ul className="list-disc pl-5 space-y-1">
                {prioExp.escalating_factors.map((f, i) => (
                  <li key={i}>
                    <strong>{f.factor}</strong> ({f.weight_effect}): {f.impact}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {mlExp?.supporting_signals && mlExp.supporting_signals.length > 0 && (
            <div>
              <div className="font-semibold text-[#141414] mb-1">Top ML Text Signals</div>
              <div className="flex flex-wrap gap-1.5">
                {mlExp.supporting_signals.slice(0, 8).map((s, idx) => (
                  <span
                    key={idx}
                    className="px-2 py-0.5 rounded bg-[#F7F4EC] border border-[#D4CBB8] font-mono-code text-[11px]"
                  >
                    {s.feature} ({s.weight > 0 ? `+${s.weight.toFixed(2)}` : s.weight.toFixed(2)})
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="card-cream p-5 space-y-3">
          <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
            <Wrench className="w-4 h-4 text-[#8A6D2B]" />
            Remediation Guidance
          </h2>
          {rec.primary_action && (
            <div className="p-3 rounded bg-[#F7F4EC] border border-[#E5E0D4]">
              <div className="font-bold text-[#141414]">{rec.primary_action.title}</div>
              <p className="text-[#413C32] mt-1">{rec.primary_action.description}</p>
            </div>
          )}
          {rec.compensating_controls && rec.compensating_controls.length > 0 && (
            <div>
              <div className="font-semibold mb-1">Compensating Controls</div>
              <ul className="list-disc pl-5 space-y-1 text-[#413C32]">
                {rec.compensating_controls.map((c, idx) => (
                  <li key={idx}>{c}</li>
                ))}
              </ul>
            </div>
          )}
          {rec.sla_statement && <div className="text-[#524C40]">{rec.sla_statement}</div>}
        </div>
      </div>

      {/* Data Provenance & Freshness */}
      <div className="card-cream p-5 space-y-2 text-xs">
        <h2 className="text-sm font-bold text-[#141414]">Intelligence Provenance & Freshness</h2>
        <pre className="p-3 rounded bg-[#F7F4EC] border border-[#E5E0D4] font-mono-code text-[11px] overflow-x-auto">
          {JSON.stringify(detail.provenance, null, 2)}
        </pre>
      </div>
    </div>
    </Shell>
  );
}
