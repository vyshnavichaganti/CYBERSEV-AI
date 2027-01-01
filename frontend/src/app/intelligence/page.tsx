'use client';

import { useCallback, useEffect, useState } from 'react';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import { Search, Activity, RefreshCw } from 'lucide-react';
import {
  ApiError,
  fetchThreatIntelOverview,
  fetchThreatIntelligence,
  syncKevCatalog,
} from '@/lib/api';
import { ThreatIntelOverviewResponse, ThreatIntelligenceData } from '@/types/api';
import { getSeverityBadgeBg } from '@/lib/utils';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';

export default function IntelligencePage() {
  const { authStatus, user } = useAuth();
  const isAdmin = user?.role === 'ADMIN';
  const [overview, setOverview] = useState<ThreatIntelOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);
  const [kevSyncing, setKevSyncing] = useState(false);
  const [kevSyncMessage, setKevSyncMessage] = useState<string | null>(null);
  const [kevSyncError, setKevSyncError] = useState<string | null>(null);

  const [searchTerm, setSearchTerm] = useState('');
  const [sevFilter, setSevFilter] = useState('ALL');

  // Live single-CVE probe
  const [lookupInput, setLookupInput] = useState('');
  const [forceRefresh, setForceRefresh] = useState(true);
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupResult, setLookupResult] = useState<ThreatIntelligenceData | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchThreatIntelOverview();
      setOverview(data);
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({
        msg: err instanceof Error ? err.message : 'Failed to load threat intelligence overview.',
        status: st,
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadOverview();
    });
    return () => {
      active = false;
    };
  }, [authStatus, loadOverview]);

  async function handleKevSync() {
    if (!isAdmin || kevSyncing) return;
    setKevSyncing(true);
    setKevSyncMessage(null);
    setKevSyncError(null);
    try {
      const res = await syncKevCatalog();
      const count = res.kev_summary?.total_records ?? res.kev_summary?.total_vulnerabilities ?? 0;
      if (res.synced) {
        setKevSyncMessage(`CISA KEV catalog synchronized (${count} entries loaded).`);
      } else if (res.skipped && res.reason === 'SYNC_IN_PROGRESS') {
        setKevSyncMessage('CISA KEV synchronization is already in progress on another worker.');
      } else if (res.preserved_existing_catalog) {
        setKevSyncError(
          `Sync failed (${res.error || 'UPSTREAM_UNAVAILABLE'}); retained existing catalog (${count} entries).`
        );
      } else {
        setKevSyncError(`CISA KEV synchronization failed (${res.error || 'UPSTREAM_UNAVAILABLE'}).`);
      }
      await loadOverview().catch(() => undefined);
    } catch (err: unknown) {
      setKevSyncError(err instanceof Error ? err.message : 'CISA KEV synchronization failed.');
    } finally {
      setKevSyncing(false);
    }
  }

  async function handleLiveLookup(e: React.FormEvent) {
    e.preventDefault();
    const cleaned = lookupInput.trim().toUpperCase();
    if (!cleaned) return;
    setLookupLoading(true);
    setLookupError(null);
    setLookupResult(null);
    try {
      const res = await fetchThreatIntelligence(cleaned, forceRefresh);
      setLookupResult(res);
      await loadOverview().catch(() => undefined);
    } catch (err: unknown) {
      setLookupError(err instanceof Error ? err.message : 'Threat intelligence lookup failed.');
    } finally {
      setLookupLoading(false);
    }
  }

  const records = overview?.records || [];
  const filtered = records.filter((r) => {
    const q = searchTerm.trim().toLowerCase();
    const matchesQuery =
      !q ||
      r.cve_id.toLowerCase().includes(q) ||
      (r.description && r.description.toLowerCase().includes(q)) ||
      (r.source && r.source.toLowerCase().includes(q));
    const matchesSev =
      sevFilter === 'ALL' || (r.predicted_severity || '').toUpperCase() === sevFilter;
    return matchesQuery && matchesSev;
  });

  return (
    <Shell>
      <div className="space-y-6 max-w-7xl mx-auto">
        <SectionTabs group="findings" />
        {/* Header */}
        <div className="border-b border-[#E5E0D4] pb-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono-code text-[#8A6D2B] uppercase mb-1">
              <Activity className="w-4 h-4 text-[#8A6D2B]" />
              FIRST EPSS • CISA KEV • NVD API 2.0
            </div>
            <h2 className="text-2xl font-bold font-mono-code text-[#111111]">
              Vulnerability Intelligence
            </h2>
            <p className="text-xs text-[#5E5A52] mt-1 font-sans">
              Honest feed freshness (LIVE / CACHED / STALE / UNAVAILABLE), locally cached threat intelligence records, and live CVE probe.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {isAdmin && (
              <button
                type="button"
                onClick={handleKevSync}
                disabled={kevSyncing || loading}
                className="px-4 py-2 rounded-lg border border-[#B89A5A] bg-[#F7F4EC] text-[#111111] font-mono-code font-bold text-xs hover:bg-[#EFE9DA] transition-all flex items-center gap-2 disabled:opacity-50 w-fit"
              >
                <RefreshCw className={`w-3.5 h-3.5 text-[#8A6D2B] ${kevSyncing ? 'animate-spin' : ''}`} />
                <span>{kevSyncing ? 'Syncing CISA KEV...' : 'Sync CISA KEV'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={loadOverview}
              disabled={loading || kevSyncing}
              className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] font-mono-code font-bold text-xs hover:bg-[#282828] transition-all flex items-center gap-2 disabled:opacity-50 w-fit"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-[#B89A5A] ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh Feed Status</span>
            </button>
          </div>
        </div>

        {kevSyncMessage && (
          <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs font-mono-code text-[#18794E]">
            {kevSyncMessage}
          </div>
        )}
        {kevSyncError && (
          <div className="p-3 rounded-lg bg-[#FEF2F2] border border-[#FECACA] text-xs font-mono-code text-[#991B1B]">
            {kevSyncError}
          </div>
        )}

        {error && (
          <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadOverview} />
        )}

        {/* Feed Freshness Grid */}
        {overview && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {overview.feeds.map((feed) => (
              <div key={feed.feed} className="card-cream p-5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold text-[#111111] font-mono-code">
                    {feed.feed}
                  </span>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-mono-code font-bold ${
                      feed.status === 'LIVE'
                        ? 'bg-emerald-50 text-[#18794E] border border-emerald-200'
                        : feed.status === 'CACHED'
                          ? 'bg-amber-50 text-[#B7791F] border border-amber-200'
                          : feed.status === 'STALE'
                            ? 'bg-orange-50 text-orange-800 border border-orange-200'
                            : 'bg-red-50 text-[#B42318] border border-red-200'
                    }`}
                  >
                    {feed.status}
                  </span>
                </div>
                <p className="text-[11px] text-[#5E5A52] font-mono-code">{feed.detail}</p>
                <div className="text-[10px] text-[#8A6D2B] font-mono-code">
                  Last Sync:{' '}
                  {feed.last_synced_at
                    ? new Date(feed.last_synced_at).toLocaleString()
                    : 'Not synced'}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Live CVE Probe */}
        <form onSubmit={handleLiveLookup} className="card-cream p-5 space-y-3">
          <div className="text-xs font-mono-code font-bold text-[#111111] uppercase">
            Live CVE Threat Intelligence Lookup (FIRST EPSS + CISA KEV + CWE)
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <input
              type="text"
              value={lookupInput}
              onChange={(e) => setLookupInput(e.target.value)}
              placeholder="e.g. CVE-2023-25690"
              className="flex-1 min-w-[200px] bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg px-3 py-2 text-xs font-mono-code"
              required
            />
            <label className="flex items-center gap-1.5 text-xs font-mono-code text-[#524C40] cursor-pointer">
              <input
                type="checkbox"
                checked={forceRefresh}
                onChange={(e) => setForceRefresh(e.target.checked)}
              />
              Force Live EPSS Refresh
            </label>
            <button
              type="submit"
              disabled={lookupLoading || !lookupInput.trim()}
              className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold hover:bg-[#282828] disabled:opacity-50"
            >
              {lookupLoading ? 'Querying Feeds...' : 'Query CVE'}
            </button>
          </div>
          {lookupError && (
            <div className="p-3 rounded bg-[#FEF2F2] border border-[#FECACA] text-xs text-[#991B1B]">
              {lookupError}
            </div>
          )}
          {lookupResult && (
            <div className="p-4 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4] grid grid-cols-1 md:grid-cols-3 gap-4 text-xs font-mono-code">
              <div>
                <div className="font-bold text-[#141414]">{lookupResult.cve_id}</div>
                <div className="text-[#524C40] mt-1">
                  EPSS:{' '}
                  {lookupResult.epss.epss_score !== null && lookupResult.epss.epss_score !== undefined
                    ? `${(lookupResult.epss.epss_score * 100).toFixed(2)}%`
                    : `Unavailable (${lookupResult.epss.availability_status || lookupResult.epss.status || 'UNKNOWN'})`}{' '}
                  ({lookupResult.epss.source})
                </div>
                <div className="text-[10px] text-[#7D7565]">
                  Live: {String(Boolean(lookupResult.epss.is_live_data))} • Stale:{' '}
                  {String(Boolean(lookupResult.epss.is_stale))}
                </div>
              </div>
              <div>
                <div className="font-bold text-[#141414]">
                  CISA KEV: {lookupResult.cisa_kev.is_kev ? 'KNOWN EXPLOITED' : 'Unlisted'}
                </div>
                <div className="text-[#524C40] mt-1">
                  Ransomware: {lookupResult.cisa_kev.known_ransomware_campaign_use || 'Unknown'}
                </div>
              </div>
              <div>
                <div className="font-bold text-[#141414]">
                  CWE: {lookupResult.cwe?.cwe_id || 'Unmapped'}
                </div>
                <div className="text-[#524C40] mt-1">
                  {lookupResult.cwe?.cwe_name || 'No CWE metadata in local cache'}
                </div>
              </div>
            </div>
          )}
        </form>

        {/* Cached / Organization Threat Intel Table */}
        <div className="card-cream p-6 space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#E5E0D4] pb-4">
            <div className="relative flex-1 max-w-md">
              <Search className="w-4 h-4 text-[#8C867A] absolute left-3 top-2.5" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Filter cached or org CVEs..."
                className="w-full bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg pl-9 pr-4 py-2 text-xs text-[#111111] font-mono-code focus:outline-none focus:border-[#B89A5A]"
              />
            </div>

            <select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg px-3 py-2 text-xs text-[#111111] font-mono-code"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
          </div>

          {loading && !overview ? (
            <div className="p-8 text-center text-xs text-[#6B6558]">
              Loading threat intelligence cache...
            </div>
          ) : filtered.length === 0 ? (
            <div className="p-10 text-center text-xs text-[#6B6558]">
              No cached threat intelligence records match the filter. Query a CVE above or ingest scanner findings to populate intelligence records.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono-code">
                <thead>
                  <tr className="border-b border-[#E5E0D4] text-[#5E5A52] text-[11px] uppercase tracking-wider">
                    <th className="pb-3 px-3">CVE ID</th>
                    <th className="pb-3 px-3">Severity / CVSS</th>
                    <th className="pb-3 px-3">EPSS</th>
                    <th className="pb-3 px-3">CISA KEV</th>
                    <th className="pb-3 px-3">Source</th>
                    <th className="pb-3 px-3">Freshness</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F0ECE1]">
                  {filtered.map((r) => (
                    <tr key={r.cve_id} className="hover:bg-[#F7F4EC] transition-colors">
                      <td className="py-3.5 px-3 font-bold text-[#111111]">{r.cve_id}</td>
                      <td className="py-3.5 px-3">
                        {r.predicted_severity ? (
                          <span
                            className={`px-2 py-0.5 rounded text-[11px] ${getSeverityBadgeBg(
                              r.predicted_severity
                            )}`}
                          >
                            {r.predicted_severity}
                          </span>
                        ) : (
                          '—'
                        )}
                        {r.cvss_score !== null && r.cvss_score !== undefined && (
                          <span className="ml-2 text-[11px] text-[#524C40]">
                            CVSS {r.cvss_score.toFixed(1)}
                          </span>
                        )}
                      </td>
                      <td className="py-3.5 px-3 text-[#111111]">
                        {r.epss_score !== null && r.epss_score !== undefined
                          ? `${(r.epss_score * 100).toFixed(2)}%`
                          : 'Unavail.'}
                      </td>
                      <td className="py-3.5 px-3">
                        {r.is_kev ? (
                          <span className="px-2 py-0.5 rounded bg-red-50 text-[#B42318] border border-red-200 text-[10px] font-bold">
                            KEV LISTED
                          </span>
                        ) : (
                          <span className="text-[#5E5A52] text-[10px]">Unlisted</span>
                        )}
                      </td>
                      <td className="py-3.5 px-3 text-[#524C40]">{r.source || '—'}</td>
                      <td className="py-3.5 px-3">
                        <span className="text-[10px] px-2 py-0.5 rounded bg-[#F7F4EC] border border-[#E5E0D4] text-[#524C40]">
                          {r.is_stale ? 'STALE' : r.status || 'CACHED'}
                        </span>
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
