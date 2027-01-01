'use client';

import { useCallback, useEffect, useState } from 'react';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import {
  FileText,
  ShieldCheck,
  Search,
  Lock,
  AlertCircle,
  CheckCircle2,
  RefreshCw,
} from 'lucide-react';
import { ApiError, fetchAuditLogs, verifyAuditCertificate, verifyAuditLogChain } from '@/lib/api';
import {
  AuditLogChainVerificationResponse,
  AuditLogEntry,
  VerifyAuditResponse,
} from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';

const SAMPLE_TEST_VECTOR = {
  cve_id: 'CVE-2023-25690',
  canonical_report_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  digital_signature:
    'HMAC-SHA512:v3:k1:' + '0'.repeat(128),
};

export default function AuditPage() {
  const { authStatus } = useAuth();
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);

  const [searchTerm, setSearchTerm] = useState('');
  const [actionFilter, setActionFilter] = useState('');
  const [availableActions, setAvailableActions] = useState<string[]>([]);
  const [totalLogCount, setTotalLogCount] = useState<number>(0);

  // Audit Chain Verification State
  const [verifyingChain, setVerifyingChain] = useState(false);
  const [chainError, setChainError] = useState<string | null>(null);
  const [chainResult, setChainResult] = useState<AuditLogChainVerificationResponse | null>(null);

  // Integrity Digest Verifier State
  const [hashInput, setHashInput] = useState('');
  const [sigInput, setSigInput] = useState('');
  const [cveInput, setCveInput] = useState('');
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [verifiedResult, setVerifiedResult] = useState<VerifyAuditResponse | null>(null);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchAuditLogs({
        action: actionFilter || undefined,
        limit: 100,
      });
      setLogs(data);
      const batchActions = data.map((l) => l.action).filter(Boolean);
      if (!actionFilter) {
        setAvailableActions(Array.from(new Set(batchActions)).sort());
        setTotalLogCount(data.length);
      } else {
        setAvailableActions((prev) => Array.from(new Set([...prev, ...batchActions])).sort());
      }
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({
        msg: err instanceof Error ? err.message : 'Failed to load persisted audit logs.',
        status: st,
      });
    } finally {
      setLoading(false);
    }
  }, [actionFilter]);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadLogs();
    });
    return () => {
      active = false;
    };
  }, [authStatus, loadLogs]);

  async function handleVerifyAuditChain() {
    setVerifyingChain(true);
    setChainError(null);
    try {
      const res = await verifyAuditLogChain();
      setChainResult(res);
    } catch (err: unknown) {
      setChainResult(null);
      setChainError(
        err instanceof Error
          ? err.message
          : 'Audit chain verification request failed. Please check backend connectivity.'
      );
    } finally {
      setVerifyingChain(false);
    }
  }

  async function handleVerifyDigest(e: React.FormEvent) {
    e.preventDefault();
    setVerifyError(null);
    setVerifiedResult(null);
    setVerifying(true);
    try {
      const res = await verifyAuditCertificate({
        canonical_report_hash: hashInput.trim(),
        digital_signature: sigInput.trim(),
        cve_id: cveInput.trim() || undefined,
      });
      setVerifiedResult(res);
      await loadLogs().catch(() => undefined);
    } catch (err: unknown) {
      setVerifyError(
        err instanceof Error
          ? err.message
          : 'Integrity verification request failed. Please check backend connectivity.'
      );
    } finally {
      setVerifying(false);
    }
  }

  const filteredLogs = logs.filter((entry) => {
    if (!searchTerm.trim()) return true;
    const q = searchTerm.toLowerCase();
    return (
      entry.action.toLowerCase().includes(q) ||
      entry.resource_type.toLowerCase().includes(q) ||
      (entry.resource_id && entry.resource_id.toLowerCase().includes(q)) ||
      (entry.cve_id && entry.cve_id.toLowerCase().includes(q)) ||
      (entry.asset_id && entry.asset_id.toLowerCase().includes(q))
    );
  });

  const actionOptions = availableActions.length > 0
    ? availableActions
    : Array.from(new Set(logs.map((l) => l.action))).sort();

  return (
    <Shell>
      <div className="space-y-6 max-w-7xl mx-auto">
        <SectionTabs group="system" />
        {/* Header */}
        <div className="border-b border-[#E5E0D4] pb-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono-code text-[#8A6D2B] uppercase mb-1">
              <FileText className="w-4 h-4 text-[#8A6D2B]" />
              Immutable Governance Trail & Digest Verification
            </div>
            <h2 className="text-2xl font-bold font-mono-code text-[#111111]">
              Audit Logs
            </h2>
            <p className="text-xs text-[#5E5A52] mt-1 font-sans">
              Organization-scoped immutable security and administrative audit events (ADMIN access enforced), plus RFC 8785 JCS SHA-256 and keyed HMAC-SHA512 audit certificate verification (symmetric server-managed key rotation; not native FIPS 204 ML-DSA-65).
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 self-start">
            <button
              type="button"
              onClick={handleVerifyAuditChain}
              disabled={verifyingChain}
              className="px-3.5 py-2 rounded-lg bg-[#FFFFFF] border border-[#B89A5A] text-[#111111] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#F7F4EC] disabled:opacity-50"
            >
              <ShieldCheck className="w-3.5 h-3.5 text-[#8A6D2B]" />
              {verifyingChain ? 'Verifying Audit Chain...' : 'Verify Audit Chain'}
            </button>
            <button
              type="button"
              onClick={loadLogs}
              className="px-3.5 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#282828]"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>
          </div>
        </div>

        {(chainError || chainResult) && (
          <div className="card-cream p-4 space-y-2">
            {chainError && (
              <div
                role="alert"
                className="p-3 rounded-lg bg-[#FEF2F2] border border-[#FECACA] text-xs text-[#991B1B] flex items-center gap-2 font-mono-code"
              >
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{chainError}</span>
              </div>
            )}
            {chainResult && (
              <div
                role="status"
                className={`p-4 rounded-lg border text-xs font-mono-code space-y-1.5 ${
                  chainResult.verified
                    ? 'bg-emerald-50 border-emerald-200 text-[#18794E]'
                    : 'bg-red-50 border-red-200 text-[#B42318]'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold flex items-center gap-2">
                    {chainResult.verified ? (
                      <CheckCircle2 className="w-4 h-4" />
                    ) : (
                      <AlertCircle className="w-4 h-4" />
                    )}
                    CHAIN STATUS: {chainResult.status}
                  </span>
                  <button
                    type="button"
                    onClick={() => setChainResult(null)}
                    className="text-xs text-[#5E5A52] hover:text-[#111111]"
                  >
                    [ Close ]
                  </button>
                </div>
                <div className="text-[11px] text-[#111111] flex flex-wrap gap-x-4 gap-y-1">
                  <span>
                    Records checked: <strong>{chainResult.signed_records_checked}</strong> /{' '}
                    <strong>{chainResult.total_records}</strong>
                  </span>
                  <span>
                    Legacy unsigned: <strong>{chainResult.legacy_unsigned_records}</strong>
                  </span>
                  <span>
                    Tampered IDs:{' '}
                    <strong>
                      {chainResult.tampered_record_ids.length > 0
                        ? chainResult.tampered_record_ids.join(', ')
                        : 'None'}
                    </strong>
                  </span>
                  <span>
                    Broken chain IDs:{' '}
                    <strong>
                      {chainResult.broken_chain_record_ids.length > 0
                        ? chainResult.broken_chain_record_ids.join(', ')
                        : 'None'}
                    </strong>
                  </span>
                  {chainResult.missing_key_ids.length > 0 && (
                    <span>
                      Missing keys: <strong>{chainResult.missing_key_ids.join(', ')}</strong>
                    </span>
                  )}
                </div>
                <div className="text-[11px] text-[#5E5A52]">
                  Algorithm: <strong className="text-[#111111]">{chainResult.algorithm}</strong>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Integrity Digest Verification Tool */}
        <form onSubmit={handleVerifyDigest} className="card-cream p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-bold text-[#141414] flex items-center gap-2">
                <Lock className="w-4 h-4 text-[#8A6D2B]" />
                Analysis Certificate Tamper-Evident Digest Verifier
              </h3>
              <p className="text-[11px] text-[#5E5A52] mt-0.5">
                Paste the canonical SHA-256 hash and integrity digest tag from an Analyze CVE Advisory response to verify it against the backend verification API.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setCveInput(SAMPLE_TEST_VECTOR.cve_id);
                setHashInput(SAMPLE_TEST_VECTOR.canonical_report_hash);
                setSigInput(SAMPLE_TEST_VECTOR.digital_signature);
                setVerifiedResult(null);
                setVerifyError(null);
              }}
              className="px-2.5 py-1 rounded border border-[#D4CBB8] bg-[#F7F4EC] text-[11px] font-mono-code hover:bg-[#EAE3D2] self-start"
            >
              Load Negative Tamper Test Vector
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
            <input
              type="text"
              value={cveInput}
              onChange={(e) => setCveInput(e.target.value)}
              placeholder="CVE ID (optional)"
              className="px-3 py-2 rounded-lg bg-[#FFFFFF] border border-[#E5E0D4] font-mono-code"
            />
            <input
              type="text"
              required
              value={hashInput}
              onChange={(e) => setHashInput(e.target.value)}
              placeholder="Canonical SHA-256 report hash"
              className="px-3 py-2 rounded-lg bg-[#FFFFFF] border border-[#E5E0D4] font-mono-code md:col-span-2"
            />
            <input
              type="text"
              required
              value={sigInput}
              onChange={(e) => setSigInput(e.target.value)}
              placeholder="HMAC-SHA512:v3:<key_id>:<hex> or legacy v2 signature"
              className="px-3 py-2 rounded-lg bg-[#FFFFFF] border border-[#E5E0D4] font-mono-code"
            />
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={verifying || !hashInput.trim() || !sigInput.trim()}
              className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-bold hover:bg-[#282828] disabled:opacity-50 inline-flex items-center gap-1.5"
            >
              <ShieldCheck className="w-3.5 h-3.5 text-[#B89A5A]" />
              {verifying ? 'Verifying Digest...' : 'Verify Integrity Digest'}
            </button>
          </div>

          {verifyError && (
            <div className="p-3 rounded-lg bg-[#FEF2F2] border border-[#FECACA] text-xs text-[#991B1B] flex items-center gap-2 font-mono-code">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{verifyError}</span>
            </div>
          )}

          {verifiedResult && (
            <div
              className={`p-4 rounded-lg border text-xs font-mono-code space-y-1.5 ${verifiedResult.verified
                ? 'bg-emerald-50 border-emerald-200 text-[#18794E]'
                : 'bg-red-50 border-red-200 text-[#B42318]'
                }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-bold flex items-center gap-2">
                  {verifiedResult.verified ? (
                    <CheckCircle2 className="w-4 h-4" />
                  ) : (
                    <AlertCircle className="w-4 h-4" />
                  )}
                  STATUS: {verifiedResult.status}
                </span>
                <button
                  type="button"
                  onClick={() => setVerifiedResult(null)}
                  className="text-xs text-[#5E5A52] hover:text-[#111111]"
                >
                  [ Close ]
                </button>
              </div>
              <p className="text-[#111111] font-sans">{verifiedResult.message}</p>
              <div className="text-[11px] text-[#5E5A52]">
                Mechanism: <strong className="text-[#111111]">{verifiedResult.algorithm}</strong> | Hash:{' '}
                <code className="bg-[#FFFFFF] px-1 rounded">
                  {verifiedResult.canonical_hash?.substring(0, 24)}...
                </code>
              </div>
            </div>
          )}
        </form>

        {/* Persisted Audit Log Table */}
        {error && (
          <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadLogs} />
        )}

        <div className="card-cream p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search className="w-4 h-4 text-[#8C867A] absolute left-3 top-2.5" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Filter by action, resource, CVE, or asset ID..."
                className="w-full bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg pl-9 pr-4 py-2 text-xs text-[#111111] font-mono-code focus:outline-none focus:border-[#B89A5A]"
              />
            </div>

            <select
              aria-label="Filter audit logs by action"
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              className="bg-[#FFFFFF] border border-[#E5E0D4] rounded-lg px-3 py-2 text-xs font-mono-code"
            >
              <option value="">All Actions ({totalLogCount || logs.length})</option>
              {actionOptions.map((act) => (
                <option key={act} value={act}>
                  {act}
                </option>
              ))}
            </select>
          </div>

          {loading ? (
            <div className="p-8 text-center text-xs text-[#6B6558]">Loading organization audit logs...</div>
          ) : error && logs.length === 0 ? (
            <div className="p-6 text-center text-xs text-[#6B6558]">
              Audit events could not be loaded (see status notice above).
            </div>
          ) : filteredLogs.length === 0 ? (
            <div className="p-10 text-center text-xs text-[#6B6558]">
              No persisted audit log entries match the current filter for this organization.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono-code">
                <thead>
                  <tr className="border-b border-[#E5E0D4] text-[#5E5A52] text-[11px] uppercase tracking-wider">
                    <th className="pb-3 px-3">Timestamp (UTC)</th>
                    <th className="pb-3 px-3">Action</th>
                    <th className="pb-3 px-3">Resource</th>
                    <th className="pb-3 px-3">CVE / Asset</th>
                    <th className="pb-3 px-3">Metadata</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F0ECE1]">
                  {filteredLogs.map((entry) => (
                    <tr key={entry.id} className="hover:bg-[#F7F4EC] transition-colors">
                      <td className="py-3 px-3 text-[#5E5A52] whitespace-nowrap">
                        {entry.timestamp
                          ? new Date(entry.timestamp * 1000).toISOString().replace('T', ' ').slice(0, 19)
                          : '—'}
                      </td>
                      <td className="py-3 px-3 font-bold text-[#111111]">{entry.action}</td>
                      <td className="py-3 px-3 text-[#524C40]">
                        {entry.resource_type}
                        {entry.resource_id ? ` (${entry.resource_id})` : ''}
                      </td>
                      <td className="py-3 px-3 text-[#8A6D2B]">
                        {[entry.cve_id, entry.asset_id].filter(Boolean).join(' • ') || '—'}
                      </td>
                      <td className="py-3 px-3 text-[11px] text-[#524C40] max-w-md truncate">
                        {JSON.stringify(entry.metadata)}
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
