'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import { Package, Upload, RefreshCw, Search, CheckCircle2, HelpCircle, RotateCcw } from 'lucide-react';
import {
  ApiError,
  fetchAssetsPaged,
  fetchSbomComponents,
  fetchSboms,
  fetchScans,
  retryScan,
  uploadSbom,
} from '@/lib/api';
import { AssetRecord, IngestionJob, SBOMComponent, SBOMDocument } from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';

export default function SbomPage() {
  const { authStatus } = useAuth();
  const [docs, setDocs] = useState<SBOMDocument[]>([]);
  const [sbomJobs, setSbomJobs] = useState<IngestionJob[]>([]);
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [file, setFile] = useState<File | null>(null);

  const [selectedSbom, setSelectedSbom] = useState<SBOMDocument | null>(null);
  const [components, setComponents] = useState<SBOMComponent[]>([]);
  const [compTotal, setCompTotal] = useState(0);
  const [matchStatusFilter, setMatchStatusFilter] = useState('');
  const [compSearch, setCompSearch] = useState('');

  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [compLoading, setCompLoading] = useState(false);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadDocs = useCallback(async (silent = false) => {
    if (!silent) {
      setLoading(true);
      setError(null);
    }
    try {
      const [sbomRes, assetRes, jobsRes] = await Promise.all([
        fetchSboms({ page: 1, page_size: 30 }),
        fetchAssetsPaged({ page: 1, page_size: 100 }),
        fetchScans({ page: 1, page_size: 30 }),
      ]);
      setDocs(sbomRes.items);
      setAssets(assetRes.items);
      setSbomJobs(jobsRes.items.filter((j) => j.ingestion_type.startsWith('SBOM_')));
      setSelectedSbom((prev) => {
        if (prev && sbomRes.items.some((d) => d.id === prev.id)) return prev;
        return sbomRes.items.length > 0 ? sbomRes.items[0] : null;
      });
    } catch (err: unknown) {
      if (!silent) {
        const status = err instanceof ApiError ? err.status : undefined;
        setError({ msg: err instanceof Error ? err.message : 'Failed to load SBOMs.', status });
      }
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  const loadComponents = useCallback(async () => {
    if (!selectedSbom) return;
    setCompLoading(true);
    try {
      const res = await fetchSbomComponents(selectedSbom.id, {
        match_status: matchStatusFilter || undefined,
        search: compSearch.trim() || undefined,
        page: 1,
        page_size: 100,
      });
      setComponents(res.items);
      setCompTotal(res.total);
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load components.', status });
    } finally {
      setCompLoading(false);
    }
  }, [selectedSbom, matchStatusFilter, compSearch]);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadDocs();
    });
    return () => {
      active = false;
    };
  }, [authStatus, loadDocs]);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadComponents();
    });
    return () => {
      active = false;
    };
  }, [authStatus, loadComponents]);

  const hasActiveSbomJobs = sbomJobs.some((j) =>
    ['Uploaded', 'Validating', 'Processing'].includes(j.processing_status)
  );

  useEffect(() => {
    if (authStatus !== 'authenticated' || !hasActiveSbomJobs) return;
    const timer = setInterval(() => {
      void loadDocs(true);
    }, 3000);
    return () => clearInterval(timer);
  }, [authStatus, hasActiveSbomJobs, loadDocs]);

  async function handleUpload(e: React.FormEvent) {
    e.preventDefault();
    if (!file) return;
    setUploading(true);
    setError(null);
    setNotice(null);
    try {
      const job = await uploadSbom(file, selectedAssetId || undefined);
      setNotice(
        `Queued ${job.source_name} SBOM job '${job.id}' (${job.filename}, ${job.total_records} raw records). Status updates automatically.`
      );
      setFile(null);
      await loadDocs(false);
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'SBOM upload failed.', status });
    } finally {
      setUploading(false);
    }
  }

  async function handleRetrySbomJob(jobId: string) {
    setError(null);
    setNotice(null);
    try {
      const job = await retryScan(jobId);
      setNotice(`Retry queued for SBOM job '${job.id}'.`);
      await loadDocs(false);
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'SBOM retry failed.', status });
    }
  }

  return (
    <Shell>
    <div className="space-y-6">
      <SectionTabs group="scanning" />
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#141414] flex items-center gap-2.5">
            <Package className="w-6 h-6 text-[#8A6D2B]" />
            SBOM & Software Component Inventory
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            Ingest CycloneDX or SPDX JSON SBOMs, track component resolution honestly, and inspect unresolved software rationale.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadDocs(false)}
          className="px-3 py-2 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#EAE3D2] self-start"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {notice && (
        <div className="p-3 rounded-lg bg-[#F0FDF4] border border-[#BBF7D0] text-xs text-[#166534] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {error && <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={() => void loadDocs(false)} />}

      {sbomJobs.some((j) => ['Uploaded', 'Validating', 'Processing', 'Failed'].includes(j.processing_status)) && (
        <div className="card-cream p-4 space-y-2 text-xs">
          <div className="font-bold text-[#141414]">Recent SBOM Ingestion Queue</div>
          <div className="space-y-1.5">
            {sbomJobs
              .filter((j) => ['Uploaded', 'Validating', 'Processing', 'Failed'].includes(j.processing_status))
              .slice(0, 5)
              .map((j) => (
                <div key={j.id} className="flex flex-wrap items-center justify-between gap-2 p-2 rounded bg-[#F7F4EC] border border-[#E5E0D4]">
                  <div>
                    <span className="font-semibold text-[#141414]">{j.filename}</span>{' '}
                    <span className="font-mono-code text-[10px] text-[#7D7565]">({j.id})</span>
                    {j.error_summary && (
                      <div className="text-[11px] text-[#991B1B] mt-0.5">{j.error_summary}</div>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="px-2 py-0.5 rounded bg-amber-50 text-[#B7791F] border border-amber-200 font-semibold">
                      {j.processing_status}
                    </span>
                    {j.processing_status === 'Failed' && (
                      <button
                        type="button"
                        onClick={() => void handleRetrySbomJob(j.id)}
                        className="px-2.5 py-1 rounded bg-[#111111] text-[#F7F4EC] inline-flex items-center gap-1"
                      >
                        <RotateCcw className="w-3 h-3" />
                        Retry
                      </button>
                    )}
                  </div>
                </div>
              ))}
          </div>
        </div>
      )}

      {/* Upload SBOM Form */}
      <form onSubmit={handleUpload} className="card-cream p-5 space-y-4">
        <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
          <Upload className="w-4 h-4 text-[#8A6D2B]" />
          Upload CycloneDX or SPDX JSON Document
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-[11px] font-semibold mb-1">
              Associate with Asset (optional)
            </label>
            <select
              value={selectedAssetId}
              onChange={(e) => setSelectedAssetId(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
            >
              <option value="">Auto-resolve by SBOM document name</option>
              {assets.map((a) => (
                <option key={a.asset_id} value={a.asset_id}>
                  {a.asset_name} ({a.environment})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[11px] font-semibold mb-1">SBOM JSON File</label>
            <input
              type="file"
              accept=".json,application/json"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
              className="w-full text-xs file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border file:border-[#D4CBB8] file:bg-[#F7F4EC] file:text-xs file:font-semibold"
            />
          </div>
        </div>
        <div className="flex items-center justify-between">
          <span className="text-[11px] text-[#6B6558]">
            Unmatched components are explicitly flagged UNRESOLVED — never fabricated as CVEs.
          </span>
          <button
            type="submit"
            disabled={uploading || !file}
            className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold hover:bg-[#282828] disabled:opacity-50"
          >
            {uploading ? 'Parsing & Correlating...' : 'Upload SBOM'}
          </button>
        </div>
      </form>

      {/* Documents List */}
      <div className="card-cream overflow-hidden">
        <div className="px-5 py-3 border-b border-[#E5E0D4] flex items-center justify-between text-xs text-[#6B6558]">
          <span>Ingested SBOM Documents ({docs.length})</span>
          <Link href="/findings" className="font-semibold text-[#8A6D2B] hover:underline">
            View Vulnerable Findings →
          </Link>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-[#6B6558]">Loading SBOM documents...</div>
        ) : docs.length === 0 ? (
          <div className="p-10 text-center text-xs text-[#6B6558]">
            No SBOM documents uploaded yet for this organization.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#F4EFE2] text-[#524C40] border-b border-[#E5E0D4]">
                <tr>
                  <th className="px-4 py-3 font-semibold">Document</th>
                  <th className="px-4 py-3 font-semibold">Format / Spec</th>
                  <th className="px-4 py-3 font-semibold">Asset</th>
                  <th className="px-4 py-3 font-semibold">Components</th>
                  <th className="px-4 py-3 font-semibold">Vulnerable</th>
                  <th className="px-4 py-3 font-semibold">Unresolved</th>
                  <th className="px-4 py-3 font-semibold text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EAE3D2]">
                {docs.map((doc) => (
                  <tr
                    key={doc.id}
                    className={`hover:bg-[#FAF7F0] ${
                      selectedSbom?.id === doc.id ? 'bg-[#FAF5E8]' : ''
                    }`}
                  >
                    <td className="px-4 py-3">
                      <div className="font-bold text-[#141414]">
                        {doc.document_name || doc.id}
                      </div>
                      <div className="text-[10px] font-mono-code text-[#7D7565]">{doc.id}</div>
                    </td>
                    <td className="px-4 py-3 font-mono-code">
                      {doc.sbom_format} {doc.spec_version || ''}
                    </td>
                    <td className="px-4 py-3 font-mono-code text-[#524C40]">
                      {doc.asset_id || 'Unmapped'}
                    </td>
                    <td className="px-4 py-3 font-mono-code font-bold">{doc.component_count}</td>
                    <td className="px-4 py-3 font-mono-code text-[#B42318] font-bold">
                      {doc.vulnerable_component_count}
                    </td>
                    <td className="px-4 py-3 font-mono-code text-amber-800">
                      {doc.unresolved_component_count}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => setSelectedSbom(doc)}
                        className="px-3 py-1 rounded bg-[#111111] text-[#F7F4EC] text-[11px] font-semibold"
                      >
                        View Components
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Component Inventory */}
      {selectedSbom && (
        <div className="card-cream overflow-hidden">
          <div className="px-5 py-3 border-b border-[#E5E0D4] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-bold text-[#141414]">
                Components in {selectedSbom.document_name || selectedSbom.id} ({compTotal})
              </h3>
            </div>
            <div className="flex flex-wrap gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-[#7D7565] absolute left-2.5 top-2" />
                <input
                  type="text"
                  value={compSearch}
                  onChange={(e) => setCompSearch(e.target.value)}
                  placeholder="Filter name, PURL, CPE..."
                  className="pl-7 pr-3 py-1 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
                />
              </div>
              <select
                value={matchStatusFilter}
                onChange={(e) => setMatchStatusFilter(e.target.value)}
                className="px-3 py-1 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              >
                <option value="">All Match Statuses</option>
                <option value="MATCHED_VULNERABLE">MATCHED_VULNERABLE</option>
                <option value="MATCHED_CLEAN">MATCHED_CLEAN</option>
                <option value="UNRESOLVED">UNRESOLVED</option>
              </select>
            </div>
          </div>

          {compLoading ? (
            <div className="p-6 text-center text-xs text-[#6B6558]">Loading components...</div>
          ) : components.length === 0 ? (
            <div className="p-8 text-center text-xs text-[#6B6558]">
              No components match the current filter.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#F4EFE2] text-[#524C40] border-b border-[#E5E0D4]">
                  <tr>
                    <th className="px-4 py-3 font-semibold">Component</th>
                    <th className="px-4 py-3 font-semibold">Version / Ecosystem</th>
                    <th className="px-4 py-3 font-semibold">Identifiers (PURL / CPE)</th>
                    <th className="px-4 py-3 font-semibold">Match Status</th>
                    <th className="px-4 py-3 font-semibold">Resolution Rationale</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EAE3D2]">
                  {components.map((comp) => (
                    <tr key={comp.id} className="hover:bg-[#FAF7F0]">
                      <td className="px-4 py-3">
                        <div className="font-bold text-[#141414]">{comp.name}</div>
                        <div className="text-[10px] text-[#7D7565]">
                          {comp.supplier ? `Supplier: ${comp.supplier}` : ''}{' '}
                          {comp.license ? `• License: ${comp.license}` : ''}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono-code">
                        <div>{comp.version || '—'}</div>
                        <div className="text-[10px] text-[#6B6558]">{comp.ecosystem || '—'}</div>
                      </td>
                      <td className="px-4 py-3 font-mono-code text-[10px] max-w-xs truncate">
                        <div>{comp.purl || 'No PURL'}</div>
                        <div className="text-[#7D7565]">{comp.cpe || 'No CPE'}</div>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-semibold ${
                            comp.match_status === 'MATCHED_VULNERABLE'
                              ? 'bg-red-50 text-[#B42318] border border-red-200'
                              : comp.match_status === 'MATCHED_CLEAN'
                                ? 'bg-emerald-50 text-[#18794E] border border-emerald-200'
                                : 'bg-amber-50 text-[#B7791F] border border-amber-200'
                          }`}
                        >
                          {comp.match_status}
                        </span>
                        <div className="text-[10px] font-mono-code text-[#6B6558] mt-0.5">
                          {comp.match_method || 'none'} ({(comp.match_confidence * 100).toFixed(0)}%)
                        </div>
                      </td>
                      <td className="px-4 py-3 text-[#524C40] max-w-md">
                        <span className="inline-flex items-start gap-1">
                          {comp.match_status === 'UNRESOLVED' && (
                            <HelpCircle className="w-3.5 h-3.5 text-amber-700 shrink-0 mt-0.5" />
                          )}
                          <span>{comp.resolution_reason || '—'}</span>
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
    </Shell>
  );
}
