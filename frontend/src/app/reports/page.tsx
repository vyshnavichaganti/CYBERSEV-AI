'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import {
  FileSpreadsheet,
  Download,
  RefreshCw,
  CalendarClock,
  CheckCircle2,
  FilePlus2,
} from 'lucide-react';
import {
  ApiError,
  downloadReportBlob,
  fetchAssetsPaged,
  fetchCurrentUser,
  fetchReportCatalogue,
  fetchReportHistory,
  generateReport,
  getAuthToken,
} from '@/lib/api';
import {
  AssetRecord,
  GeneratedReportItem,
  ReportCatalogueItem,
  UserProfile,
} from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';

export default function ReportsPage() {
  const { authStatus } = useAuth();
  const [user, setUser] = useState<UserProfile | null>(null);
  const [catalogue, setCatalogue] = useState<ReportCatalogueItem[]>([]);
  const [history, setHistory] = useState<GeneratedReportItem[]>([]);
  const [assets, setAssets] = useState<AssetRecord[]>([]);

  const [selectedType, setSelectedType] = useState('EXECUTIVE_SECURITY_POSTURE');
  const [selectedFormat, setSelectedFormat] = useState('PDF');
  const [severity, setSeverity] = useState('');
  const [environment, setEnvironment] = useState('');
  const [assetId, setAssetId] = useState('');

  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      let currentUser: UserProfile | null = user;
      if (!currentUser && getAuthToken()) {
        currentUser = await fetchCurrentUser();
        setUser(currentUser);
      }
      const [cat, hist, ast] = await Promise.all([
        fetchReportCatalogue(),
        fetchReportHistory(),
        fetchAssetsPaged({ page: 1, page_size: 100 }),
      ]);
      setCatalogue(cat);
      setHistory(hist.items);
      setAssets(ast.items);
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load reports.', status: st });
    } finally {
      setLoading(false);
    }
  }, [user]);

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

  const canGenerate = user?.role === 'ADMIN' || user?.role === 'SECURITY_ANALYST';

  async function handleGenerate(e: React.FormEvent) {
    e.preventDefault();
    setGenerating(true);
    setError(null);
    setNotice(null);
    try {
      const rpt = await generateReport({
        report_type: selectedType,
        export_format: selectedFormat,
        filters: {
          severity: severity || undefined,
          environment: environment || undefined,
          asset_id: assetId || undefined,
        },
      });
      setNotice(`Generated ${rpt.export_format} report '${rpt.filename}' (${rpt.file_size_bytes} bytes).`);
      await loadData();
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Report generation failed.', status: st });
    } finally {
      setGenerating(false);
    }
  }

  async function handleDownload(reportId: string) {
    setError(null);
    try {
      const { blob, filename } = await downloadReportBlob(reportId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Report download failed.', status: st });
    }
  }

  return (
    <Shell>
    <div className="space-y-6">
      <SectionTabs group="analytics" />
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#141414] flex items-center gap-2.5">
            <FileSpreadsheet className="w-6 h-6 text-[#8A6D2B]" />
            Enterprise Reports & Exports
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            Generate organization-scoped PDF, CSV (formula-injection protected), and JSON reports from live database posture metrics.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            href="/reports/schedules"
            className="px-3 py-2 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#EAE3D2]"
          >
            <CalendarClock className="w-3.5 h-3.5 text-[#8A6D2B]" />
            Report Schedules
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

      {notice && (
        <div className="p-3 rounded-lg bg-[#F0FDF4] border border-[#BBF7D0] text-xs text-[#166534] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {error && <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadData} />}

      {/* Generate Form (ADMIN & SECURITY_ANALYST) */}
      {canGenerate && (
        <form onSubmit={handleGenerate} className="card-cream p-5 space-y-4 text-xs">
          <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
            <FilePlus2 className="w-4 h-4 text-[#8A6D2B]" />
            Generate Report
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-6 gap-3">
            <div className="md:col-span-2 min-w-0">
              <label className="block font-semibold mb-1">Report Type</label>
              <select
                value={selectedType}
                onChange={(e) => setSelectedType(e.target.value)}
                className="w-full min-w-0 px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
              >
                {catalogue
                  .filter((c) => c.min_role !== 'ADMIN' || user?.role === 'ADMIN')
                  .map((c) => (
                    <option key={c.report_type} value={c.report_type}>
                      {c.title}
                    </option>
                  ))}
              </select>
            </div>
            <div className="min-w-0">
              <label className="block font-semibold mb-1">Format</label>
              <select
                value={selectedFormat}
                onChange={(e) => setSelectedFormat(e.target.value)}
                className="w-full min-w-0 px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
              >
                <option value="PDF">PDF</option>
                <option value="CSV">CSV</option>
                <option value="JSON">JSON</option>
              </select>
            </div>
            <div className="min-w-0">
              <label className="block font-semibold mb-1">Environment Filter</label>
              <select
                value={environment}
                onChange={(e) => setEnvironment(e.target.value)}
                className="w-full min-w-0 px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
              >
                <option value="">All Environments</option>
                <option value="Production">Production</option>
                <option value="Staging">Staging</option>
                <option value="Testing">Testing</option>
                <option value="Development">Development</option>
              </select>
            </div>
            <div className="md:col-span-2 min-w-0">
              <label className="block font-semibold mb-1">Asset / Severity</label>
              <div className="grid grid-cols-2 gap-1.5 min-w-0">
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value)}
                  className="w-full min-w-0 px-2 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
                >
                  <option value="">All Sev</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
                <select
                  value={assetId}
                  onChange={(e) => setAssetId(e.target.value)}
                  className="w-full min-w-0 px-2 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
                >
                  <option value="">All Assets</option>
                  {assets.map((a) => (
                    <option key={a.asset_id} value={a.asset_id}>
                      {a.asset_name}
                    </option>
                  ))}
                </select>
              </div>
            </div>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-[11px] text-[#6B6558]">
              Artifacts are generated on demand for secure download; external email delivery is not configured.
            </span>
            <button
              type="submit"
              disabled={generating}
              className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold hover:bg-[#282828] disabled:opacity-50"
            >
              {generating ? 'Generating...' : 'Generate & Save Report'}
            </button>
          </div>
        </form>
      )}

      {/* Report History */}
      <div className="card-cream overflow-hidden text-xs">
        <div className="px-5 py-3 border-b border-[#E5E0D4] font-bold text-[#141414]">
          Generated Reports History ({history.length})
        </div>
        {loading ? (
          <div className="p-8 text-center text-[#6B6558]">Loading reports...</div>
        ) : history.length === 0 ? (
          <div className="p-10 text-center text-[#6B6558]">
            No reports have been generated for this organization yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-[#F4EFE2] border-b border-[#E5E0D4]">
                <tr>
                  <th className="px-4 py-3">Report Title / File</th>
                  <th className="px-4 py-3">Format</th>
                  <th className="px-4 py-3">Integrity (SHA-256)</th>
                  <th className="px-4 py-3">Size</th>
                  <th className="px-4 py-3">Created</th>
                  <th className="px-4 py-3 text-right">Download</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EAE3D2]">
                {history.map((r) => (
                  <tr key={r.id} className="hover:bg-[#FAF7F0]">
                    <td className="px-4 py-3">
                      <div className="font-bold text-[#141414]">{r.title}</div>
                      <div className="text-[10px] font-mono-code text-[#7D7565]">
                        {r.filename} {r.schedule_id ? `• Schedule ${r.schedule_id}` : ''}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono-code font-bold">{r.export_format}</td>
                    <td className="px-4 py-3 font-mono-code text-[11px] text-[#524C40]">
                      {r.file_hash.slice(0, 16)}...
                    </td>
                    <td className="px-4 py-3 font-mono-code">{r.file_size_bytes} B</td>
                    <td className="px-4 py-3 text-[#6B6558]">
                      {new Date(r.created_at * 1000).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => handleDownload(r.id)}
                        className="px-3 py-1 rounded bg-[#111111] text-[#F7F4EC] font-semibold inline-flex items-center gap-1 hover:bg-[#282828]"
                      >
                        <Download className="w-3 h-3 text-[#B89A5A]" />
                        Download
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
    </Shell>
  );
}
