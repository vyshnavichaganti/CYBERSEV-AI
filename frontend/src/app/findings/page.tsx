'use client';

import React, { Suspense, useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import { AlertTriangle, Search, RefreshCw, ExternalLink, Flame } from 'lucide-react';
import { ApiError, fetchAssetsPaged, fetchFindings } from '@/lib/api';
import { AssetRecord, FindingRecord } from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';
import {
  getRiskBandColor,
  getSeverityBadgeBg,
  getSsvcPriorityColor,
} from '@/lib/utils';

function FindingsContent() {
  const { authStatus } = useAuth();
  const searchParams = useSearchParams();
  const initialAsset = searchParams.get('asset_id') || '';

  const [items, setItems] = useState<FindingRecord[]>([]);
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 25;

  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [assetId, setAssetId] = useState(initialAsset);
  const [scannerSource, setScannerSource] = useState('');
  const [priority, setPriority] = useState('');
  const [kevOnly, setKevOnly] = useState(false);
  const [sortBy, setSortBy] = useState('risk_desc');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);
  const loadRequestId = useRef(0);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(search), 300);
    return () => clearTimeout(timer);
  }, [search]);

  const loadData = useCallback(async () => {
    const requestId = ++loadRequestId.current;
    setLoading(true);
    setError(null);
    try {
      const [findingsRes, assetsRes] = await Promise.all([
        fetchFindings({
          search: debouncedSearch.trim() || undefined,
          severity: severity || undefined,
          asset_id: assetId || undefined,
          scanner_source: scannerSource || undefined,
          priority: priority || undefined,
          is_kev: kevOnly ? true : undefined,
          sort_by: sortBy,
          page,
          page_size: pageSize,
        }),
        fetchAssetsPaged({ page: 1, page_size: 100 }),
      ]);
      if (requestId !== loadRequestId.current) return;
      setItems(findingsRes.items);
      setTotal(findingsRes.total);
      setAssets(assetsRes.items);
    } catch (err: unknown) {
      if (requestId !== loadRequestId.current) return;
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load findings.', status });
    } finally {
      if (requestId === loadRequestId.current) setLoading(false);
    }
  }, [debouncedSearch, severity, assetId, scannerSource, priority, kevOnly, sortBy, page]);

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

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-6">
      <SectionTabs group="findings" />
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#141414] flex items-center gap-2.5">
            <AlertTriangle className="w-6 h-6 text-[#8A6D2B]" />
            Unified Normalized Findings
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            Correlated scanner & SBOM findings preserving distinct scanner severity, CVSS, ML severity, EPSS, KEV, contextual risk, and SSVC priority.
          </p>
        </div>
        <button
          type="button"
          onClick={loadData}
          className="px-3 py-2 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#EAE3D2] self-start"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {error && <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadData} />}

      {/* Filter Bar */}
      <div className="card-cream p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 items-center">
        <div className="lg:col-span-2 relative">
          <Search className="w-3.5 h-3.5 text-[#7D7565] absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search CVE, package, title..."
            className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
          />
        </div>
        <select
          value={assetId}
          onChange={(e) => {
            setAssetId(e.target.value);
            setPage(1);
          }}
          className="px-2.5 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Assets</option>
          <option value="__UNMAPPED__">Unmapped Only</option>
          {assets.map((a) => (
            <option key={a.asset_id} value={a.asset_id}>
              {a.asset_name}
            </option>
          ))}
        </select>
        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            setPage(1);
          }}
          className="px-2.5 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <select
          value={scannerSource}
          onChange={(e) => {
            setScannerSource(e.target.value);
            setPage(1);
          }}
          className="px-2.5 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Sources</option>
          <option value="Trivy">Trivy</option>
          <option value="Grype">Grype</option>
          <option value="SBOM-CycloneDX">SBOM-CycloneDX</option>
          <option value="SBOM-SPDX">SBOM-SPDX</option>
        </select>
        <div className="flex items-center justify-between gap-2">
          <select
            value={priority}
            onChange={(e) => {
              setPriority(e.target.value);
              setPage(1);
            }}
            className="px-2 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] flex-1"
          >
            <option value="">All SSVC</option>
            <option value="ACT">ACT</option>
            <option value="ATTEND">ATTEND</option>
            <option value="TRACK*">TRACK*</option>
            <option value="TRACK">TRACK</option>
          </select>
          <label className="flex items-center gap-1 text-xs font-semibold text-[#B42318] cursor-pointer whitespace-nowrap">
            <input
              type="checkbox"
              checked={kevOnly}
              onChange={(e) => {
                setKevOnly(e.target.checked);
                setPage(1);
              }}
            />
            KEV
          </label>
        </div>
      </div>

      {/* Findings Table */}
      <div className="card-cream overflow-hidden">
        <div className="px-5 py-3 border-b border-[#E5E0D4] flex flex-wrap items-center justify-between gap-2 text-xs text-[#6B6558]">
          <span>
            Showing <strong>{items.length}</strong> of <strong>{total}</strong> normalized findings
          </span>
          <div className="flex items-center gap-2">
            <span>Sort:</span>
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              className="px-2 py-1 text-xs rounded bg-[#F7F4EC] border border-[#D4CBB8]"
            >
              <option value="risk_desc">Contextual Risk (High→Low)</option>
              <option value="epss_desc">EPSS (High→Low)</option>
              <option value="last_seen_desc">Most Recently Seen</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-[#6B6558]">Loading normalized findings...</div>
        ) : items.length === 0 ? (
          <div className="p-8 sm:p-10 text-center text-xs text-[#6B6558] space-y-3">
            <div className="text-sm font-semibold text-[#141414]">
              {total === 0 &&
              !debouncedSearch.trim() &&
              !severity &&
              !assetId &&
              !scannerSource &&
              !priority &&
              !kevOnly
                ? 'No findings have been ingested yet.'
                : 'No findings match the current search and filters.'}
            </div>
            <p>
              {total === 0 &&
              !debouncedSearch.trim() &&
              !severity &&
              !assetId &&
              !scannerSource &&
              !priority &&
              !kevOnly
                ? 'Register an asset, then upload a scanner report or SBOM to populate normalized findings.'
                : 'Adjust or clear the active filters to broaden this findings view.'}
            </p>
            {total === 0 &&
            !debouncedSearch.trim() &&
            !severity &&
            !assetId &&
            !scannerSource &&
            !priority &&
            !kevOnly ? (
              <div className="flex flex-wrap justify-center gap-2">
                <Link
                  href="/assets"
                  className="px-3 py-2 rounded-lg border border-[#D4CBB8] bg-white font-semibold text-[#141414]"
                >
                  Register an Asset
                </Link>
                <Link
                  href="/scans"
                  className="px-3 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold"
                >
                  Upload Scanner Report or SBOM
                </Link>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => {
                  setSearch('');
                  setSeverity('');
                  setAssetId('');
                  setScannerSource('');
                  setPriority('');
                  setKevOnly(false);
                  setPage(1);
                }}
                className="px-3 py-2 rounded-lg border border-[#D4CBB8] bg-white font-semibold text-[#141414]"
              >
                Clear filters
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#F4EFE2] text-[#524C40] border-b border-[#E5E0D4]">
                <tr>
                  <th className="px-4 py-3 font-semibold">CVE / Finding</th>
                  <th className="px-4 py-3 font-semibold">Package & Fix</th>
                  <th className="px-4 py-3 font-semibold">Asset & Sources</th>
                  <th className="px-4 py-3 font-semibold">Scanner / CVSS / ML</th>
                  <th className="px-4 py-3 font-semibold">EPSS / KEV</th>
                  <th className="px-4 py-3 font-semibold">Contextual Risk</th>
                  <th className="px-4 py-3 font-semibold">SSVC / SLA</th>
                  <th className="px-4 py-3 font-semibold text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EAE3D2]">
                {items.map((f) => (
                  <tr key={f.id} className="hover:bg-[#FAF7F0]">
                    <td className="px-4 py-3">
                      <Link
                        href={`/findings/${encodeURIComponent(f.id)}`}
                        className="font-mono-code font-bold text-[#141414] hover:text-[#8A6D2B]"
                      >
                        {f.cve_id || f.id}
                      </Link>
                      <div className="text-[11px] text-[#6B6558] max-w-[200px] truncate">
                        {f.title || f.status}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono-code">
                      <div className="font-semibold text-[#141414]">
                        {f.package_name}@{f.installed_version || '?'}
                      </div>
                      <div className="text-[10px] text-[#18794E]">
                        {f.fixed_version ? `Fix: ${f.fixed_version}` : 'No fix listed'}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-[#141414]">
                        {f.asset_name || (
                          <span className="text-amber-700 font-semibold">Unmapped</span>
                        )}
                      </div>
                      <div className="flex flex-wrap gap-1 mt-0.5">
                        {f.sources.map((src) => (
                          <span
                            key={src}
                            className="px-1.5 py-0.2 rounded bg-[#F0EAE0] text-[10px] font-mono-code"
                          >
                            {src}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3 space-y-1">
                      <div className="flex flex-wrap gap-1 text-[10px]">
                        <span className={`px-1.5 py-0.5 rounded ${getSeverityBadgeBg(f.scanner_severity || 'UNKNOWN')}`}>
                          Scan: {f.scanner_severity || 'N/A'}
                        </span>
                        {f.cvss_score !== null && f.cvss_score !== undefined && (
                          <span className="px-1.5 py-0.5 rounded bg-stone-100 border border-stone-300 font-mono-code">
                            CVSS {f.cvss_score.toFixed(1)}
                          </span>
                        )}
                        {f.ml_predicted_severity ? (
                          <span className={`px-1.5 py-0.5 rounded ${getSeverityBadgeBg(f.ml_predicted_severity)}`}>
                            ML: {f.ml_predicted_severity}
                          </span>
                        ) : (
                          <span className="px-1.5 py-0.5 rounded bg-stone-100 text-stone-500">
                            ML: N/A
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono-code">
                      <div>
                        {f.epss_score !== null && f.epss_score !== undefined
                          ? `${(f.epss_score * 100).toFixed(2)}%`
                          : 'Unavail.'}
                      </div>
                      {f.is_kev && (
                        <span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-red-100 text-[#B42318] text-[10px] font-bold">
                          <Flame className="w-2.5 h-2.5" />
                          CISA KEV
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      {f.contextual_risk_score !== null &&
                      f.contextual_risk_score !== undefined ? (
                        <span
                          className={`px-2 py-0.5 rounded border text-[11px] font-mono-code ${getRiskBandColor(
                            f.contextual_risk_band || 'MODERATE'
                          )}`}
                        >
                          {f.contextual_risk_score.toFixed(2)} ({f.contextual_risk_band})
                        </span>
                      ) : (
                        <span className="text-[#7D7565]">Insufficient Data</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      {f.remediation_priority ? (
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-mono-code ${getSsvcPriorityColor(
                            f.remediation_priority
                          )}`}
                        >
                          {f.remediation_priority}
                        </span>
                      ) : (
                        '—'
                      )}
                      {f.sla_days !== null && f.sla_days !== undefined && (
                        <div className="text-[10px] text-[#6B6558] mt-0.5">
                          SLA: {f.sla_days}d ({f.remediation_urgency})
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Link
                        href={`/findings/${encodeURIComponent(f.id)}`}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#111111] text-[#F7F4EC] text-[11px] font-semibold hover:bg-[#282828]"
                      >
                        Detail
                        <ExternalLink className="w-3 h-3" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {totalPages > 1 && (
          <div className="px-5 py-3 border-t border-[#E5E0D4] flex justify-end gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="px-3 py-1 rounded border border-[#D4CBB8] text-xs disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => p + 1)}
              className="px-3 py-1 rounded border border-[#D4CBB8] text-xs disabled:opacity-40"
            >
              Next
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

export default function FindingsPage() {
  return (
    <Shell>
      <Suspense fallback={<div className="p-8 text-xs text-[#6B6558]">Loading findings view...</div>}>
        <FindingsContent />
      </Suspense>
    </Shell>
  );
}
