'use client';

import React, { Suspense, useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import {
  ClipboardCheck,
  Search,
  RefreshCw,
  Clock,
  AlertTriangle,
  ExternalLink,
  ShieldCheck,
  Flame,
} from 'lucide-react';
import {
  ApiError,
  fetchCurrentUser,
  fetchFindings,
  fetchSlaOverview,
  getAuthToken,
} from '@/lib/api';
import { FindingRecord, SLAOverview, UserProfile } from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { getRiskBandColor, getSeverityBadgeBg, getSsvcPriorityColor } from '@/lib/utils';

const LIFECYCLE_STATUSES = [
  'DISCOVERED',
  'TRIAGED',
  'ASSIGNED',
  'IN_PROGRESS',
  'FIX_SUBMITTED',
  'VERIFICATION_PENDING',
  'VERIFIED',
  'CLOSED',
  'ACCEPTED_RISK',
  'FALSE_POSITIVE',
  'REOPENED',
  'BLOCKED',
  'DEFERRED',
];

function formatRemaining(seconds?: number | null, paused?: boolean, breached?: boolean): string {
  if (paused) return 'SLA Paused';
  if (seconds === null || seconds === undefined) return 'No SLA';
  if (breached || seconds < 0) {
    const hrs = Math.abs(seconds) / 3600;
    return hrs >= 24 ? `Overdue by ${(hrs / 24).toFixed(1)}d` : `Overdue by ${hrs.toFixed(1)}h`;
  }
  const hrs = seconds / 3600;
  return hrs >= 48 ? `${(hrs / 24).toFixed(1)}d left` : `${hrs.toFixed(1)}h left`;
}

function RemediationDeskContent() {
  const [items, setItems] = useState<FindingRecord[]>([]);
  const [slaOverview, setSlaOverview] = useState<SLAOverview | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 25;

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [priorityFilter, setPriorityFilter] = useState('');
  const [assignedToMeOnly, setAssignedToMeOnly] = useState(false);
  const [overdueOnly, setOverdueOnly] = useState(false);
  const [sortBy, setSortBy] = useState('due_asc');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      let currentUser: UserProfile | null = user;
      if (!currentUser && getAuthToken()) {
        currentUser = await fetchCurrentUser();
        setUser(currentUser);
      }
      const [findingsRes, overviewRes] = await Promise.all([
        fetchFindings({
          search: search.trim() || undefined,
          status: statusFilter || undefined,
          priority: priorityFilter || undefined,
          assigned_to_user_id: assignedToMeOnly && currentUser ? currentUser.id : undefined,
          overdue_only: overdueOnly ? true : undefined,
          sort_by: sortBy,
          page,
          page_size: pageSize,
        }),
        fetchSlaOverview(),
      ]);
      setItems(findingsRes.items);
      setTotal(findingsRes.total);
      setSlaOverview(overviewRes);
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load remediation queue.', status: st });
    } finally {
      setLoading(false);
    }
  }, [user, search, statusFilter, priorityFilter, assignedToMeOnly, overdueOnly, sortBy, page]);

  useEffect(() => {
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadData();
    });
    return () => {
      active = false;
    };
  }, [loadData]);

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-6">
      <SectionTabs group="remediation" />
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#141414] flex items-center gap-2.5">
            <ClipboardCheck className="w-6 h-6 text-[#8A6D2B]" />
            Remediation Work Queue
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            Assign owners, manage SLA deadlines, submit remediation evidence, run verification checks, and track closure.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            href="/analytics/remediation"
            className="px-3 py-2 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-xs font-semibold hover:bg-[#EAE3D2]"
          >
            SLA & MTTR Analytics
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

      {/* Live SLA Summary Strip */}
      {slaOverview && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
          <div className="card-cream p-4">
            <div className="text-[#6B6558]">SLA-Tracked Findings</div>
            <div className="text-xl font-bold font-mono-code text-[#141414]">{slaOverview.total_tracked}</div>
          </div>
          <div className="card-cream p-4">
            <div className="text-[#6B6558]">SLA Compliance</div>
            <div className="text-xl font-bold font-mono-code text-[#18794E]">
              {slaOverview.compliance_percentage !== null && slaOverview.compliance_percentage !== undefined
                ? `${slaOverview.compliance_percentage.toFixed(1)}%`
                : 'N/A'}
            </div>
          </div>
          <div className="card-cream p-4">
            <div className="text-[#6B6558]">Approaching Deadline</div>
            <div className="text-xl font-bold font-mono-code text-[#B7791F]">
              {slaOverview.approaching_deadline_count}
            </div>
          </div>
          <div className="card-cream p-4">
            <div className="text-[#6B6558]">Overdue / Breached</div>
            <div className="text-xl font-bold font-mono-code text-[#B42318]">
              {slaOverview.overdue_count} / {slaOverview.breached_count}
            </div>
          </div>
          <div className="card-cream p-4">
            <div className="text-[#6B6558]">Paused (Deferred)</div>
            <div className="text-xl font-bold font-mono-code text-[#524C40]">{slaOverview.paused_count}</div>
          </div>
        </div>
      )}

      {/* Filters */}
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
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setPage(1);
          }}
          className="px-2.5 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Lifecycle Statuses</option>
          {LIFECYCLE_STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <select
          value={priorityFilter}
          onChange={(e) => {
            setPriorityFilter(e.target.value);
            setPage(1);
          }}
          className="px-2.5 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All SSVC Priorities</option>
          <option value="ACT">ACT</option>
          <option value="ATTEND">ATTEND</option>
          <option value="TRACK*">TRACK*</option>
          <option value="TRACK">TRACK</option>
        </select>
        <label className="flex items-center gap-1.5 text-xs font-medium cursor-pointer">
          <input
            type="checkbox"
            checked={assignedToMeOnly}
            onChange={(e) => {
              setAssignedToMeOnly(e.target.checked);
              setPage(1);
            }}
          />
          Assigned to Me
        </label>
        <label className="flex items-center gap-1.5 text-xs font-semibold text-[#B42318] cursor-pointer">
          <input
            type="checkbox"
            checked={overdueOnly}
            onChange={(e) => {
              setOverdueOnly(e.target.checked);
              setPage(1);
            }}
          />
          Overdue Only
        </label>
      </div>

      {/* Queue Table */}
      <div className="card-cream overflow-hidden">
        <div className="px-5 py-3 border-b border-[#E5E0D4] flex flex-wrap items-center justify-between gap-2 text-xs text-[#6B6558]">
          <span>
            Showing <strong>{items.length}</strong> of <strong>{total}</strong> remediation items
          </span>
          <div className="flex items-center gap-2">
            <span>Sort:</span>
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              className="px-2 py-1 text-xs rounded bg-[#F7F4EC] border border-[#D4CBB8]"
            >
              <option value="due_asc">SLA Due Date (Soonest)</option>
              <option value="risk_desc">Contextual Risk (High→Low)</option>
              <option value="last_seen_desc">Last Seen</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-[#6B6558]">Loading remediation work queue...</div>
        ) : items.length === 0 ? (
          <div className="p-10 text-center text-xs text-[#6B6558]">
            No remediation items match the current filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#F4EFE2] text-[#524C40] border-b border-[#E5E0D4]">
                <tr>
                  <th className="px-4 py-3 font-semibold">Finding / Package</th>
                  <th className="px-4 py-3 font-semibold">Asset</th>
                  <th className="px-4 py-3 font-semibold">Status</th>
                  <th className="px-4 py-3 font-semibold">Owner / Team</th>
                  <th className="px-4 py-3 font-semibold">Risk / Priority</th>
                  <th className="px-4 py-3 font-semibold">SLA Deadline</th>
                  <th className="px-4 py-3 font-semibold text-right">Workflow</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EAE3D2]">
                {items.map((f) => (
                  <tr key={f.id} className="hover:bg-[#FAF7F0]">
                    <td className="px-4 py-3">
                      <Link
                        href={`/remediation/${encodeURIComponent(f.id)}`}
                        className="font-mono-code font-bold text-[#141414] hover:text-[#8A6D2B] flex items-center gap-1.5"
                      >
                        <span>{f.cve_id || f.id}</span>
                        {f.is_kev && (
                          <span className="px-1 py-0.2 bg-red-100 text-[#B42318] text-[10px] rounded inline-flex items-center gap-0.5">
                            <Flame className="w-2.5 h-2.5" /> KEV
                          </span>
                        )}
                      </Link>
                      <div className="text-[11px] font-mono-code text-[#6B6558]">
                        {f.package_name}@{f.installed_version || '?'}
                      </div>
                    </td>
                    <td className="px-4 py-3">{f.asset_name || 'Unmapped'}</td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded font-mono-code text-[11px] font-semibold border ${
                          f.status === 'CLOSED' || f.status === 'VERIFIED'
                            ? 'bg-emerald-50 text-[#18794E] border-emerald-200'
                            : f.status === 'REOPENED' || f.status === 'BLOCKED'
                              ? 'bg-red-50 text-[#B42318] border-red-200'
                              : 'bg-[#F0EAE0] text-[#141414] border-[#DFD7C5]'
                        }`}
                      >
                        {f.status}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-[#141414]">
                        {f.assignee_name || <span className="text-amber-700">Unassigned</span>}
                      </div>
                      <div className="text-[10px] text-[#6B6558]">{f.owner_team || '—'}</div>
                    </td>
                    <td className="px-4 py-3 space-y-1">
                      <div className="flex flex-wrap gap-1">
                        {f.contextual_risk_band && (
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] font-mono-code ${getRiskBandColor(f.contextual_risk_band)}`}>
                            {f.contextual_risk_band}
                          </span>
                        )}
                        {f.remediation_priority && (
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono-code ${getSsvcPriorityColor(f.remediation_priority)}`}>
                            {f.remediation_priority}
                          </span>
                        )}
                        {f.remediation_priority_level && (
                          <span className={`px-1.5 py-0.5 rounded text-[10px] ${getSeverityBadgeBg(f.remediation_priority_level)}`}>
                            {f.remediation_priority_level}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono-code">
                      <div
                        className={`flex items-center gap-1 text-[11px] font-semibold ${
                          f.sla_is_overdue || f.sla_breached
                            ? 'text-[#B42318]'
                            : f.sla_is_paused
                              ? 'text-[#7D7565]'
                              : 'text-[#18794E]'
                        }`}
                      >
                        {f.sla_is_overdue || f.sla_breached ? (
                          <AlertTriangle className="w-3.5 h-3.5" />
                        ) : (
                          <Clock className="w-3.5 h-3.5" />
                        )}
                        <span>{formatRemaining(f.sla_remaining_seconds, f.sla_is_paused, f.sla_breached)}</span>
                      </div>
                      {f.sla_due_at && (
                        <div className="text-[10px] text-[#7D7565]">
                          Due {new Date(f.sla_due_at * 1000).toLocaleDateString()}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Link
                        href={`/remediation/${encodeURIComponent(f.id)}`}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#111111] text-[#F7F4EC] text-[11px] font-semibold hover:bg-[#282828]"
                      >
                        <ShieldCheck className="w-3 h-3 text-[#B89A5A]" />
                        Manage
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

export default function RemediationPage() {
  return (
    <Shell>
      <Suspense fallback={<div className="p-8 text-xs text-[#6B6558]">Loading remediation desk...</div>}>
        <RemediationDeskContent />
      </Suspense>
    </Shell>
  );
}
