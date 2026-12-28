'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import {
  ArrowLeft,
  CalendarClock,
  Play,
  RefreshCw,
  Trash2,
  CheckCircle2,
  History,
  Download,
  X,
} from 'lucide-react';
import {
  ApiError,
  createReportSchedule,
  deleteReportSchedule,
  downloadReportBlob,
  fetchCurrentUser,
  fetchReportCatalogue,
  fetchReportSchedules,
  fetchScheduleHistory,
  getAuthToken,
  runReportScheduleNow,
  updateReportSchedule,
} from '@/lib/api';
import {
  GeneratedReportItem,
  ReportCatalogueItem,
  ReportScheduleItem,
  UserProfile,
} from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';

export default function ReportSchedulesPage() {
  const { authStatus } = useAuth();
  const [user, setUser] = useState<UserProfile | null>(null);
  const [catalogue, setCatalogue] = useState<ReportCatalogueItem[]>([]);
  const [schedules, setSchedules] = useState<ReportScheduleItem[]>([]);

  const [name, setName] = useState('');
  const [reportType, setReportType] = useState('EXECUTIVE_SECURITY_POSTURE');
  const [exportFormat, setExportFormat] = useState('PDF');
  const [frequency, setFrequency] = useState('WEEKLY');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [selectedSchedule, setSelectedSchedule] = useState<ReportScheduleItem | null>(null);
  const [execHistory, setExecHistory] = useState<GeneratedReportItem[]>([]);
  const [histLoading, setHistLoading] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      let currentUser: UserProfile | null = user;
      if (!currentUser && getAuthToken()) {
        currentUser = await fetchCurrentUser();
        setUser(currentUser);
      }
      const [cat, scheds] = await Promise.all([
        fetchReportCatalogue(),
        fetchReportSchedules(),
      ]);
      setCatalogue(cat);
      setSchedules(scheds);
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load schedules.', status: st });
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

  const canManage = user?.role === 'ADMIN' || user?.role === 'SECURITY_ANALYST';

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const s = await createReportSchedule({
        name: name.trim(),
        report_type: reportType,
        export_format: exportFormat,
        frequency,
      });
      setNotice(`Created schedule '${s.name}' (${s.frequency}, download-only mode).`);
      setName('');
      await loadData();
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to create schedule.', status: st });
    }
  }

  async function handleToggle(s: ReportScheduleItem) {
    setError(null);
    try {
      await updateReportSchedule(s.id, { is_enabled: !s.is_enabled });
      await loadData();
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Toggle failed.', status: st });
    }
  }

  async function handleRunNow(s: ReportScheduleItem) {
    setError(null);
    setNotice(null);
    try {
      const rpt = await runReportScheduleNow(s.id);
      setNotice(`Executed '${s.name}' → generated ${rpt.filename}. Available on Reports page.`);
      await loadData();
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Execution failed.', status: st });
    }
  }

  async function handleDelete(s: ReportScheduleItem) {
    setError(null);
    try {
      await deleteReportSchedule(s.id);
      setNotice(`Removed schedule '${s.name}'.`);
      if (selectedSchedule?.id === s.id) {
        setSelectedSchedule(null);
        setExecHistory([]);
      }
      await loadData();
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Delete failed.', status: st });
    }
  }

  async function handleViewHistory(s: ReportScheduleItem) {
    setSelectedSchedule(s);
    setHistLoading(true);
    setError(null);
    try {
      const rows = await fetchScheduleHistory(s.id);
      setExecHistory(rows);
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load execution history.', status: st });
    } finally {
      setHistLoading(false);
    }
  }

  async function handleDownload(reportId: string) {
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
      setError({ msg: err instanceof Error ? err.message : 'Download failed.', status: st });
    }
  }

  return (
    <Shell>
    <div className="space-y-6">
      <SectionTabs group="analytics" />
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <Link href="/reports" className="text-xs font-semibold text-[#8A6D2B] inline-flex items-center gap-1 mb-1 hover:underline">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Reports
          </Link>
          <h1 className="text-2xl font-bold text-[#141414] flex items-center gap-2.5">
            <CalendarClock className="w-6 h-6 text-[#8A6D2B]" />
            Scheduled Report Configurations
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            Weekly, monthly, and on-demand saved report templates. Generated files are retained for authenticated download (email delivery is not configured).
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

      {notice && (
        <div className="p-3 rounded-lg bg-[#F0FDF4] border border-[#BBF7D0] text-xs text-[#166534] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {error && <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadData} />}

      {canManage && (
        <form onSubmit={handleCreate} className="card-cream p-5 space-y-4 text-xs">
          <h2 className="text-sm font-bold text-[#141414]">Create Schedule Configuration</h2>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              type="text"
              required
              minLength={2}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Schedule name (e.g. Weekly CISO Posture)"
              className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
            />
            <select
              value={reportType}
              onChange={(e) => setReportType(e.target.value)}
              className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
            >
              {catalogue
                .filter((c) => c.min_role !== 'ADMIN' || user?.role === 'ADMIN')
                .map((c) => (
                  <option key={c.report_type} value={c.report_type}>
                    {c.title}
                  </option>
                ))}
            </select>
            <select
              value={exportFormat}
              onChange={(e) => setExportFormat(e.target.value)}
              className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
            >
              <option value="PDF">PDF</option>
              <option value="CSV">CSV</option>
              <option value="JSON">JSON</option>
            </select>
            <select
              value={frequency}
              onChange={(e) => setFrequency(e.target.value)}
              className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
            >
              <option value="WEEKLY">WEEKLY</option>
              <option value="MONTHLY">MONTHLY</option>
              <option value="ON_DEMAND">ON_DEMAND</option>
            </select>
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold hover:bg-[#282828]"
            >
              Save Schedule
            </button>
          </div>
        </form>
      )}

      <div className="card-cream overflow-hidden text-xs">
        <div className="px-5 py-3 border-b border-[#E5E0D4] font-bold text-[#141414]">
          Saved Schedules ({schedules.length})
        </div>
        {loading ? (
          <div className="p-8 text-center text-[#6B6558]">Loading schedules...</div>
        ) : schedules.length === 0 ? (
          <div className="p-10 text-center text-[#6B6558]">No report schedules configured yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-[#F4EFE2] border-b border-[#E5E0D4]">
                <tr>
                  <th className="px-4 py-3">Name / Template</th>
                  <th className="px-4 py-3">Frequency / Format</th>
                  <th className="px-4 py-3">Delivery Mode</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Last Run</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EAE3D2]">
                {schedules.map((s) => (
                  <tr key={s.id} className="hover:bg-[#FAF7F0]">
                    <td className="px-4 py-3">
                      <div className="font-bold text-[#141414]">{s.name}</div>
                      <div className="text-[10px] font-mono-code text-[#7D7565]">{s.report_type}</div>
                    </td>
                    <td className="px-4 py-3 font-mono-code">
                      {s.frequency} • {s.export_format}
                    </td>
                    <td className="px-4 py-3 font-mono-code text-[11px] text-[#524C40]">
                      {s.delivery_status}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded font-semibold ${
                          s.is_enabled
                            ? 'bg-emerald-50 text-[#18794E] border border-emerald-200'
                            : 'bg-stone-200 text-stone-700'
                        }`}
                      >
                        {s.is_enabled ? 'ENABLED' : 'PAUSED'}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-[#6B6558]">
                      {s.last_run_at ? new Date(s.last_run_at * 1000).toLocaleString() : 'Never'}
                    </td>
                    <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => handleViewHistory(s)}
                        className="px-2.5 py-1 rounded border border-[#D4CBB8] font-semibold hover:bg-[#EAE3D2] inline-flex items-center gap-1"
                      >
                        <History className="w-3 h-3" />
                        History
                      </button>
                      {canManage && (
                        <>
                          <button
                            type="button"
                            onClick={() => handleRunNow(s)}
                            className="px-2.5 py-1 rounded bg-[#111111] text-[#F7F4EC] font-semibold inline-flex items-center gap-1"
                          >
                            <Play className="w-3 h-3 text-[#B89A5A]" />
                            Run Now
                          </button>
                          <button
                            type="button"
                            onClick={() => handleToggle(s)}
                            className="px-2.5 py-1 rounded border border-[#D4CBB8] font-semibold hover:bg-[#EAE3D2]"
                          >
                            {s.is_enabled ? 'Disable' : 'Enable'}
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDelete(s)}
                            className="p-1.5 rounded border border-[#FECACA] text-[#991B1B] hover:bg-[#FEF2F2]"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Scheduled Execution History Drawer */}
      {selectedSchedule && (
        <div className="card-cream p-5 border-[#B89A5A] space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-[#141414]">
              Execution History: {selectedSchedule.name}
            </h3>
            <button
              type="button"
              onClick={() => setSelectedSchedule(null)}
              className="text-[#6B6558] hover:text-[#141414]"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          {histLoading ? (
            <div className="text-[#6B6558]">Loading scheduled executions...</div>
          ) : execHistory.length === 0 ? (
            <div className="text-[#6B6558]">No executions recorded yet for this schedule.</div>
          ) : (
            <div className="divide-y divide-[#EAE3D2]">
              {execHistory.map((r) => (
                <div key={r.id} className="py-2 flex items-center justify-between gap-3 font-mono-code">
                  <div>
                    <div className="font-bold text-[#141414]">{r.filename}</div>
                    <div className="text-[10px] text-[#7D7565]">
                      {new Date(r.created_at * 1000).toLocaleString()} • {r.file_size_bytes} B • sha256:{r.file_hash.slice(0, 12)}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleDownload(r.id)}
                    className="px-3 py-1 rounded bg-[#111111] text-[#F7F4EC] font-semibold inline-flex items-center gap-1"
                  >
                    <Download className="w-3 h-3 text-[#B89A5A]" />
                    Download
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
    </Shell>
  );
}
