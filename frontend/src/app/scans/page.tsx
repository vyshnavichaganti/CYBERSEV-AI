'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import {
  Upload,
  RefreshCw,
  AlertTriangle,
  RotateCcw,
  FileJson,
  CheckCircle2,
  X,
} from 'lucide-react';
import {
  ApiError,
  fetchAssetsPaged,
  fetchScanErrors,
  fetchScans,
  retryScan,
  uploadGrypeScan,
  uploadTrivyScan,
} from '@/lib/api';
import { AssetRecord, IngestionErrorListResponse, IngestionJob } from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';

export default function ScansPage() {
  const { authStatus } = useAuth();
  const [jobs, setJobs] = useState<IngestionJob[]>([]);
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [scannerKind, setScannerKind] = useState<'trivy' | 'grype'>('trivy');
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);

  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [errorDrawer, setErrorDrawer] = useState<IngestionErrorListResponse | null>(null);

  const loadData = useCallback(async (silent = false) => {
    if (!silent) {
      setLoading(true);
      setError(null);
    }
    try {
      const [scansRes, assetsRes] = await Promise.all([
        fetchScans({ page: 1, page_size: 30 }),
        fetchAssetsPaged({ page: 1, page_size: 100 }),
      ]);
      setJobs(scansRes.items);
      setTotal(scansRes.total);
      setAssets(assetsRes.items);
    } catch (err: unknown) {
      if (!silent) {
        const status = err instanceof ApiError ? err.status : undefined;
        setError({ msg: err instanceof Error ? err.message : 'Failed to load scans.', status });
      }
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadData(false);
    });
    return () => {
      active = false;
    };
  }, [authStatus, loadData]);

  const hasActiveJobs = jobs.some((j) =>
    ['Uploaded', 'Validating', 'Processing'].includes(j.processing_status)
  );

  useEffect(() => {
    if (authStatus !== 'authenticated' || !hasActiveJobs) return;
    const timer = setInterval(() => {
      void loadData(true);
    }, 3000);
    return () => clearInterval(timer);
  }, [authStatus, hasActiveJobs, loadData]);

  async function handleUpload(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedFile) {
      setError({ msg: 'Please choose a .json Trivy or Grype report file.' });
      return;
    }
    setUploading(true);
    setError(null);
    setNotice(null);
    try {
      const job =
        scannerKind === 'trivy'
          ? await uploadTrivyScan(selectedFile, selectedAssetId || undefined)
          : await uploadGrypeScan(selectedFile, selectedAssetId || undefined);
      setNotice(
        `Queued ${job.source_name} ingestion job '${job.id}' (${job.filename}, ${job.total_records} raw records).`
      );
      setSelectedFile(null);
      await loadData();
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Upload failed.', status });
    } finally {
      setUploading(false);
    }
  }

  async function handleViewErrors(scanId: string) {
    try {
      const errRes = await fetchScanErrors(scanId);
      setErrorDrawer(errRes);
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load job errors.', status });
    }
  }

  async function handleRetry(scanId: string) {
    setError(null);
    setNotice(null);
    try {
      const job = await retryScan(scanId);
      setNotice(`Retry scheduled for job '${job.id}'.`);
      await loadData();
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Retry failed.', status });
    }
  }

  return (
    <Shell>
    <div className="space-y-6">
      <SectionTabs group="scanning" />
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#141414] flex items-center gap-2.5">
            <Upload className="w-6 h-6 text-[#8A6D2B]" />
            Vulnerability Scanner Ingestion
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            Upload real Trivy or Grype JSON scan reports. Findings are correlated, deduplicated, enriched with NVD/EPSS/KEV, and risk-scored.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData(false)}
          className="px-3 py-2 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#EAE3D2] self-start"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh History
        </button>
      </div>

      {notice && (
        <div className="p-3 rounded-lg bg-[#F0FDF4] border border-[#BBF7D0] text-xs text-[#166534] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {error && <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={() => void loadData(false)} />}

      {/* Upload Form */}
      <form onSubmit={handleUpload} className="card-cream p-5 space-y-4">
        <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
          <FileJson className="w-4 h-4 text-[#8A6D2B]" />
          Upload Scanner Report (.json)
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-[11px] font-semibold mb-1">Scanner Format</label>
            <select
              value={scannerKind}
              onChange={(e) => setScannerKind(e.target.value as 'trivy' | 'grype')}
              className="w-full px-3 py-2 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
            >
              <option value="trivy">Trivy JSON (Image / FS / Repo)</option>
              <option value="grype">Grype JSON (Matches & Artifact)</option>
            </select>
          </div>
          <div>
            <label className="block text-[11px] font-semibold mb-1">
              Target Asset (optional auto-matching if blank)
            </label>
            <select
              value={selectedAssetId}
              onChange={(e) => setSelectedAssetId(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
            >
              <option value="">Auto-resolve by artifact/hostname</option>
              {assets.map((a) => (
                <option key={a.asset_id} value={a.asset_id}>
                  {a.asset_name} ({a.environment})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[11px] font-semibold mb-1">Report JSON File (max 10 MB)</label>
            <input
              type="file"
              accept=".json,application/json"
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
              className="w-full text-xs file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border file:border-[#D4CBB8] file:bg-[#F7F4EC] file:text-xs file:font-semibold"
            />
          </div>
        </div>
        <div className="flex items-center justify-between pt-1">
          <span className="text-[11px] text-[#6B6558]">
            Supported: Trivy schema v2 (`Results`), Grype (`matches`, `descriptor`).
          </span>
          <button
            type="submit"
            disabled={uploading || !selectedFile}
            className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold hover:bg-[#282828] disabled:opacity-50"
          >
            {uploading ? 'Validating & Uploading...' : 'Ingest Scan Report'}
          </button>
        </div>
      </form>

      {/* Job History Table */}
      <div className="card-cream overflow-hidden">
        <div className="px-5 py-3 border-b border-[#E5E0D4] flex items-center justify-between text-xs text-[#6B6558]">
          <span>
            Ingestion History ({total} jobs)
          </span>
          <Link href="/findings" className="font-semibold text-[#8A6D2B] hover:underline">
            View Normalized Findings →
          </Link>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-[#6B6558]">Loading ingestion history...</div>
        ) : jobs.length === 0 ? (
          <div className="p-10 text-center text-xs text-[#6B6558]">
            No scanner or SBOM ingestion jobs recorded yet for this organization.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#F4EFE2] text-[#524C40] border-b border-[#E5E0D4]">
                <tr>
                  <th className="px-4 py-3 font-semibold">Job / File</th>
                  <th className="px-4 py-3 font-semibold">Source</th>
                  <th className="px-4 py-3 font-semibold">Status</th>
                  <th className="px-4 py-3 font-semibold">Counts (Acc / Dup / Rej / Unres)</th>
                  <th className="px-4 py-3 font-semibold">Duration</th>
                  <th className="px-4 py-3 font-semibold">Uploaded</th>
                  <th className="px-4 py-3 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EAE3D2]">
                {jobs.map((job) => (
                  <tr key={job.id} className="hover:bg-[#FAF7F0]">
                    <td className="px-4 py-3">
                      <div className="font-semibold text-[#141414]">{job.filename}</div>
                      <div className="text-[10px] font-mono-code text-[#7D7565]">
                        {job.id} • sha256:{job.file_hash.slice(0, 12)}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <span className="px-2 py-0.5 rounded bg-[#F0EAE0] border border-[#DFD7C5] font-mono-code text-[11px]">
                        {job.ingestion_type}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] font-semibold ${
                          job.processing_status === 'Completed'
                            ? 'bg-emerald-50 text-[#18794E] border border-emerald-200'
                            : job.processing_status === 'Failed'
                              ? 'bg-red-50 text-[#B42318] border border-red-200'
                              : 'bg-amber-50 text-[#B7791F] border border-amber-200'
                        }`}
                      >
                        {job.processing_status}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono-code">
                      {job.accepted_records} / {job.duplicate_records} / {job.rejected_records} /{' '}
                      {job.unresolved_records}
                    </td>
                    <td className="px-4 py-3 font-mono-code text-[#524C40]">
                      {job.processing_duration_ms !== null &&
                      job.processing_duration_ms !== undefined
                        ? `${job.processing_duration_ms.toFixed(0)} ms`
                        : '—'}
                    </td>
                    <td className="px-4 py-3 text-[#6B6558]">
                      {new Date(job.upload_timestamp * 1000).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                      {(job.rejected_records > 0 || job.error_summary) && (
                        <button
                          type="button"
                          onClick={() => handleViewErrors(job.id)}
                          className="px-2.5 py-1 rounded border border-[#D4CBB8] text-[11px] hover:bg-[#EAE3D2] inline-flex items-center gap-1"
                        >
                          <AlertTriangle className="w-3 h-3 text-amber-700" />
                          Errors
                        </button>
                      )}
                      {(job.processing_status === 'Failed' ||
                        job.processing_status === 'Partially Completed') && (
                        <button
                          type="button"
                          onClick={() => handleRetry(job.id)}
                          className="px-2.5 py-1 rounded bg-[#111111] text-[#F7F4EC] text-[11px] hover:bg-[#282828] inline-flex items-center gap-1"
                        >
                          <RotateCcw className="w-3 h-3" />
                          Retry
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Errors Drawer */}
      {errorDrawer && (
        <div className="card-cream p-5 border-[#FECACA] space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-[#991B1B]">
              Ingestion Diagnostics: {errorDrawer.scan_id} ({errorDrawer.rejected_records} rejected)
            </h3>
            <button
              type="button"
              onClick={() => setErrorDrawer(null)}
              className="text-[#6B6558] hover:text-[#141414]"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          {errorDrawer.error_summary && (
            <div className="p-2.5 rounded bg-[#FEF2F2] text-xs text-[#991B1B]">
              {errorDrawer.error_summary}
            </div>
          )}
          <div className="max-h-56 overflow-y-auto space-y-1.5">
            {errorDrawer.errors.map((errItem, idx) => (
              <pre
                key={idx}
                className="p-2 rounded bg-[#F7F4EC] border border-[#E5E0D4] text-[11px] font-mono-code overflow-x-auto"
              >
                {JSON.stringify(errItem, null, 2)}
              </pre>
            ))}
          </div>
        </div>
      )}
    </div>
    </Shell>
  );
}
