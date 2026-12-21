'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import Shell from '@/components/layout/Shell';
import {
  ArrowLeft,
  ClipboardCheck,
  Clock,
  FileCheck2,
  MessageSquare,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  CheckCircle2,
  AlertTriangle,
  History,
} from 'lucide-react';
import {
  ApiError,
  assignFinding,
  decideRiskAcceptance,
  fetchAssignmentHistory,
  fetchCurrentUser,
  fetchFindingActivity,
  fetchFindingComments,
  fetchFindingDetail,
  fetchFindingEvidence,
  fetchFindingSlaHistory,
  fetchRemediationAssignees,
  fetchRiskAcceptances,
  fetchScans,
  fetchVerificationHistory,
  getAuthToken,
  postFindingComment,
  requestRiskAcceptance,
  submitFindingEvidence,
  transitionFinding,
  verifyFinding,
} from '@/lib/api';
import {
  AssigneeOption,
  FindingDetail,
  IngestionJob,
  RemediationActivity,
  RemediationAssignment,
  RemediationComment,
  RemediationEvidence,
  RiskAcceptanceRequestItem,
  SLAHistoryItem,
  UserProfile,
  VerificationRecordItem,
} from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';

export default function RemediationDetailPage() {
  const params = useParams<{ id: string }>();
  const findingId = decodeURIComponent(params.id);

  const [user, setUser] = useState<UserProfile | null>(null);
  const [finding, setFinding] = useState<FindingDetail | null>(null);
  const [assignees, setAssignees] = useState<AssigneeOption[]>([]);
  const [scans, setScans] = useState<IngestionJob[]>([]);
  const [assignments, setAssignments] = useState<RemediationAssignment[]>([]);
  const [activity, setActivity] = useState<RemediationActivity[]>([]);
  const [slaHistory, setSlaHistory] = useState<SLAHistoryItem[]>([]);
  const [comments, setComments] = useState<RemediationComment[]>([]);
  const [evidence, setEvidence] = useState<RemediationEvidence[]>([]);
  const [verifications, setVerifications] = useState<VerificationRecordItem[]>([]);
  const [riskAcceptances, setRiskAcceptances] = useState<RiskAcceptanceRequestItem[]>([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Assignment form
  const [assigneeId, setAssigneeId] = useState('');
  const [ownerTeam, setOwnerTeam] = useState('');
  const [priorityLevel, setPriorityLevel] = useState('HIGH');
  const [instructions, setInstructions] = useState('');

  // Lifecycle transition
  const [targetStatus, setTargetStatus] = useState('IN_PROGRESS');
  const [transitionReason, setTransitionReason] = useState('');

  // Evidence form
  const [evdExplanation, setEvdExplanation] = useState('');
  const [evdFixedVersion, setEvdFixedVersion] = useState('');
  const [evdNotes, setEvdNotes] = useState('');
  const [evdRefs, setEvdRefs] = useState('');
  const [evdFile, setEvdFile] = useState<File | null>(null);

  // Verification form
  const [verMethod, setVerMethod] = useState<'SCANNER' | 'MANUAL'>('SCANNER');
  const [verScanId, setVerScanId] = useState('');
  const [verOutcome, setVerOutcome] = useState('VERIFIED_FIXED');
  const [verNote, setVerNote] = useState('');
  const [selectedEvidenceIds, setSelectedEvidenceIds] = useState<string[]>([]);

  // Comment form
  const [commentBody, setCommentBody] = useState('');

  // Risk acceptance form
  const [raOwner, setRaOwner] = useState('');
  const [raJustification, setRaJustification] = useState('');
  const [raControls, setRaControls] = useState('');
  const [raDays, setRaDays] = useState(30);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      let currentUser: UserProfile | null = user;
      if (!currentUser && getAuthToken()) {
        currentUser = await fetchCurrentUser();
        setUser(currentUser);
      }

      const [
        fDetail,
        asgHist,
        actList,
        slaHist,
        cmtList,
        evdList,
        verList,
        raList,
        scanRes,
      ] = await Promise.all([
        fetchFindingDetail(findingId),
        fetchAssignmentHistory(findingId),
        fetchFindingActivity(findingId),
        fetchFindingSlaHistory(findingId),
        fetchFindingComments(findingId),
        fetchFindingEvidence(findingId),
        fetchVerificationHistory(findingId),
        fetchRiskAcceptances(findingId),
        fetchScans({ page: 1, page_size: 50 }),
      ]);

      setFinding(fDetail);
      setAssigneeId(fDetail.assigned_to_user_id || '');
      setOwnerTeam(fDetail.owner_team || '');
      setPriorityLevel(fDetail.remediation_priority_level || 'HIGH');
      setInstructions(fDetail.remediation_instructions || '');
      setAssignments(asgHist);
      setActivity(actList);
      setSlaHistory(slaHist);
      setComments(cmtList);
      setEvidence(evdList);
      setVerifications(verList);
      setRiskAcceptances(raList);
      setScans(scanRes.items.filter((j) => j.ingestion_type.startsWith('SCAN_') && j.processing_status !== 'Failed'));

      if (currentUser && (currentUser.role === 'ADMIN' || currentUser.role === 'SECURITY_ANALYST')) {
        const users = await fetchRemediationAssignees();
        setAssignees(users);
      }
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load remediation workspace.', status: st });
    } finally {
      setLoading(false);
    }
  }, [findingId, user]);

  useEffect(() => {
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadAll();
    });
    return () => {
      active = false;
    };
  }, [loadAll]);

  const isAdminOrAnalyst = user?.role === 'ADMIN' || user?.role === 'SECURITY_ANALYST';
  const isAdmin = user?.role === 'ADMIN';
  const canEditAsAssignee = Boolean(user && finding?.assigned_to_user_id === user.id);

  async function runAction(fn: () => Promise<unknown>, successMsg: string) {
    setError(null);
    setNotice(null);
    try {
      await fn();
      setNotice(successMsg);
      await loadAll();
    } catch (err: unknown) {
      const st = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Operation failed.', status: st });
    }
  }

  if (loading && !finding) {
    return (
      <Shell>
        <div className="p-8 text-xs text-[#6B6558]">Loading remediation workspace...</div>
      </Shell>
    );
  }

  if (error && !finding) {
    return (
      <Shell>
        <div className="space-y-4">
          <Link href="/remediation" className="text-xs font-semibold text-[#8A6D2B] inline-flex items-center gap-1">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Remediation Queue
          </Link>
          <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadAll} />
        </div>
      </Shell>
    );
  }

  if (!finding) return null;

  return (
    <Shell>
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <Link href="/remediation" className="text-xs font-semibold text-[#8A6D2B] inline-flex items-center gap-1 mb-2 hover:underline">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Remediation Queue
          </Link>
          <h1 className="text-2xl font-bold text-[#141414] flex flex-wrap items-center gap-2.5">
            <ClipboardCheck className="w-6 h-6 text-[#8A6D2B]" />
            <span>{finding.cve_id || finding.package_name}</span>
            <span className="px-2.5 py-0.5 rounded bg-[#111111] text-[#F7F4EC] font-mono-code text-xs">
              {finding.status}
            </span>
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            {finding.package_name}@{finding.installed_version || '?'} • Asset: {finding.asset_name || 'Unmapped'} • v{finding.version || 1}
          </p>
        </div>

        <Link
          href={`/findings/${encodeURIComponent(finding.id)}`}
          className="px-3 py-2 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-xs font-semibold hover:bg-[#EAE3D2] self-start"
        >
          View Intelligence & ML Detail
        </Link>
      </div>

      {notice && (
        <div className="p-3 rounded-lg bg-[#F0FDF4] border border-[#BBF7D0] text-xs text-[#166534] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {error && <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadAll} />}

      {/* SLA & Ownership Strip */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
        <div className="card-cream p-4">
          <div className="text-[#6B6558]">Assigned Owner</div>
          <div className="font-bold text-[#141414] mt-0.5">
            {finding.assignee_name || 'Unassigned'}
          </div>
          <div className="text-[11px] text-[#7D7565]">Team: {finding.owner_team || '—'}</div>
        </div>
        <div className="card-cream p-4">
          <div className="text-[#6B6558]">SLA Due Date</div>
          <div className="font-bold font-mono-code text-[#141414] mt-0.5">
            {finding.sla_due_at ? new Date(finding.sla_due_at * 1000).toLocaleString() : 'Not set'}
          </div>
          <div
            className={`text-[11px] font-semibold mt-0.5 flex items-center gap-1 ${
              finding.sla_is_overdue || finding.sla_breached ? 'text-[#B42318]' : 'text-[#18794E]'
            }`}
          >
            {finding.sla_is_overdue || finding.sla_breached ? (
              <AlertTriangle className="w-3 h-3" />
            ) : (
              <Clock className="w-3 h-3" />
            )}
            <span>
              {finding.sla_is_paused
                ? 'Paused (Deferred / Exception)'
                : finding.sla_breached || finding.sla_is_overdue
                  ? 'SLA Breached / Overdue'
                  : finding.sla_remaining_seconds !== null && finding.sla_remaining_seconds !== undefined
                    ? `${(finding.sla_remaining_seconds / 3600).toFixed(1)}h remaining`
                    : '—'}
            </span>
          </div>
        </div>
        <div className="card-cream p-4">
          <div className="text-[#6B6558]">Contextual Risk / SSVC</div>
          <div className="font-bold font-mono-code text-[#141414] mt-0.5">
            {finding.contextual_risk_score !== null && finding.contextual_risk_score !== undefined
              ? `${finding.contextual_risk_score.toFixed(2)} (${finding.contextual_risk_band})`
              : 'N/A'}
          </div>
          <div className="text-[11px] text-[#7D7565]">SSVC: {finding.remediation_priority || '—'}</div>
        </div>
        <div className="card-cream p-4">
          <div className="text-[#6B6558]">Verified / Closed At</div>
          <div className="font-mono-code text-[11px] text-[#141414] mt-0.5">
            Verified: {finding.verified_at ? new Date(finding.verified_at * 1000).toLocaleDateString() : 'Pending'}
          </div>
          <div className="font-mono-code text-[11px] text-[#7D7565]">
            Closed: {finding.closed_at ? new Date(finding.closed_at * 1000).toLocaleDateString() : 'Open'}
          </div>
        </div>
      </div>

      {/* Action Panels (RBAC Controlled) */}
      {(isAdminOrAnalyst || canEditAsAssignee) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
          {/* Assignment Form */}
          {isAdminOrAnalyst && (
            <div className="card-cream p-5 space-y-3">
              <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
                <UserCheck className="w-4 h-4 text-[#8A6D2B]" />
                Assign / Reassign Finding (Preserves SLA)
              </h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold mb-1">Assignee</label>
                  <select
                    value={assigneeId}
                    onChange={(e) => setAssigneeId(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
                  >
                    <option value="">Unassigned</option>
                    {assignees.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.full_name} ({a.role})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-semibold mb-1">Owner Team</label>
                  <input
                    type="text"
                    value={ownerTeam}
                    onChange={(e) => setOwnerTeam(e.target.value)}
                    placeholder="e.g. Platform SRE"
                    className="w-full px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
                  />
                </div>
                <div>
                  <label className="block font-semibold mb-1">Priority Level</label>
                  <select
                    value={priorityLevel}
                    onChange={(e) => setPriorityLevel(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold mb-1">Instructions</label>
                  <input
                    type="text"
                    value={instructions}
                    onChange={(e) => setInstructions(e.target.value)}
                    placeholder="Upgrade package and deploy"
                    className="w-full px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
                  />
                </div>
              </div>
              <button
                type="button"
                onClick={() =>
                  runAction(
                    () =>
                      assignFinding(finding.id, {
                        assignee_user_id: assigneeId || null,
                        owner_team: ownerTeam || null,
                        priority_level: priorityLevel,
                        instructions: instructions || null,
                        expected_version: finding.version,
                      }),
                    'Assignment saved cleanly.'
                  )
                }
                className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold hover:bg-[#282828]"
              >
                Save Assignment
              </button>
            </div>
          )}

          {/* Lifecycle Transition Form */}
          <div className="card-cream p-5 space-y-3">
            <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
              <History className="w-4 h-4 text-[#8A6D2B]" />
              Lifecycle State Transition
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block font-semibold mb-1">Target Status</label>
                <select
                  value={targetStatus}
                  onChange={(e) => setTargetStatus(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
                >
                  <option value="TRIAGED">TRIAGED</option>
                  <option value="IN_PROGRESS">IN_PROGRESS</option>
                  <option value="BLOCKED">BLOCKED</option>
                  <option value="DEFERRED">DEFERRED (Pause SLA)</option>
                  <option value="FIX_SUBMITTED">FIX_SUBMITTED</option>
                  <option value="REOPENED">REOPENED</option>
                  <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                  {isAdmin && <option value="CLOSED">CLOSED (Requires VERIFIED)</option>}
                </select>
              </div>
              <div>
                <label className="block font-semibold mb-1">Reason / Note</label>
                <input
                  type="text"
                  value={transitionReason}
                  onChange={(e) => setTransitionReason(e.target.value)}
                  placeholder="Justification for transition"
                  className="w-full px-2.5 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
                />
              </div>
            </div>
            <button
              type="button"
              onClick={() =>
                runAction(
                  () =>
                    transitionFinding(finding.id, {
                      target_status: targetStatus,
                      reason: transitionReason || undefined,
                      expected_version: finding.version,
                    }),
                  `Transitioned finding to ${targetStatus}.`
                )
              }
              className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold hover:bg-[#282828]"
            >
              Execute Transition
            </button>
          </div>
        </div>
      )}

      {/* Evidence Submission & Verification Engine */}
      {(isAdminOrAnalyst || canEditAsAssignee) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
          {/* Evidence Submission */}
          <div className="card-cream p-5 space-y-3">
            <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
              <FileCheck2 className="w-4 h-4 text-[#8A6D2B]" />
              Submit Immutable Remediation Evidence
            </h2>
            <textarea
              rows={2}
              value={evdExplanation}
              onChange={(e) => setEvdExplanation(e.target.value)}
              placeholder="Explain exact fix applied (min 10 chars)..."
              className="w-full px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
            />
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={evdFixedVersion}
                onChange={(e) => setEvdFixedVersion(e.target.value)}
                placeholder="Patched version (e.g. 2.17.1)"
                className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
              />
              <input
                type="text"
                value={evdRefs}
                onChange={(e) => setEvdRefs(e.target.value)}
                placeholder="PR / Ticket URLs (comma-separated)"
                className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <input
              type="text"
              value={evdNotes}
              onChange={(e) => setEvdNotes(e.target.value)}
              placeholder="Deployment / rollback notes (optional)"
              className="w-full px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
            />
            <input
              type="file"
              onChange={(e) => setEvdFile(e.target.files?.[0] || null)}
              className="w-full text-[11px]"
            />
            <button
              type="button"
              disabled={evdExplanation.trim().length < 10}
              onClick={() =>
                runAction(async () => {
                  await submitFindingEvidence(finding.id, {
                    explanation: evdExplanation,
                    remediation_notes: evdNotes || undefined,
                    fixed_version: evdFixedVersion || undefined,
                    reference_urls: evdRefs || undefined,
                    file: evdFile,
                  });
                  setEvdExplanation('');
                  setEvdNotes('');
                  setEvdFixedVersion('');
                  setEvdRefs('');
                  setEvdFile(null);
                }, 'Immutable evidence submitted.')
              }
              className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold hover:bg-[#282828] disabled:opacity-40"
            >
              Submit Evidence
            </button>
          </div>

          {/* Verification Engine */}
          {isAdminOrAnalyst && (
            <div className="card-cream p-5 space-y-3">
              <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-[#8A6D2B]" />
                Verification Engine
              </h2>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setVerMethod('SCANNER')}
                  className={`px-3 py-1 rounded font-semibold border ${
                    verMethod === 'SCANNER'
                      ? 'bg-[#111111] text-[#F7F4EC] border-[#111111]'
                      : 'bg-[#F7F4EC] border-[#D4CBB8]'
                  }`}
                >
                  Scanner-Based Check
                </button>
                <button
                  type="button"
                  onClick={() => setVerMethod('MANUAL')}
                  className={`px-3 py-1 rounded font-semibold border ${
                    verMethod === 'MANUAL'
                      ? 'bg-[#111111] text-[#F7F4EC] border-[#111111]'
                      : 'bg-[#F7F4EC] border-[#D4CBB8]'
                  }`}
                >
                  Manual Verifier Decision
                </button>
              </div>

              {verMethod === 'SCANNER' ? (
                <select
                  value={verScanId}
                  onChange={(e) => setVerScanId(e.target.value)}
                  className="w-full px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
                >
                  <option value="">Select completed Trivy / Grype scan...</option>
                  {scans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.source_name}: {s.filename} ({s.id})
                    </option>
                  ))}
                </select>
              ) : (
                <>
                  <select
                    value={verOutcome}
                    onChange={(e) => setVerOutcome(e.target.value)}
                    className="w-full px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
                  >
                    <option value="VERIFIED_FIXED">VERIFIED_FIXED</option>
                    <option value="STILL_VULNERABLE">STILL_VULNERABLE</option>
                    <option value="INSUFFICIENT_EVIDENCE">INSUFFICIENT_EVIDENCE</option>
                    <option value="FALSE_POSITIVE_CONFIRMED">FALSE_POSITIVE_CONFIRMED</option>
                  </select>
                  {evidence.length > 0 && (
                    <div className="space-y-1">
                      <div className="font-semibold">Evidence Reviewed:</div>
                      {evidence.map((ev) => (
                        <label key={ev.id} className="flex items-center gap-2 text-[11px]">
                          <input
                            type="checkbox"
                            checked={selectedEvidenceIds.includes(ev.id)}
                            onChange={(e) =>
                              setSelectedEvidenceIds((prev) =>
                                e.target.checked ? [...prev, ev.id] : prev.filter((x) => x !== ev.id)
                              )
                            }
                          />
                          <span>v{ev.version_number}: {ev.explanation.slice(0, 60)}</span>
                        </label>
                      ))}
                    </div>
                  )}
                </>
              )}

              <textarea
                rows={2}
                value={verNote}
                onChange={(e) => setVerNote(e.target.value)}
                placeholder="Verification findings note (min 5 chars)..."
                className="w-full px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
              />
              <button
                type="button"
                disabled={verNote.trim().length < 5 || (verMethod === 'SCANNER' && !verScanId)}
                onClick={() =>
                  runAction(async () => {
                    await verifyFinding(finding.id, {
                      method: verMethod,
                      outcome: verMethod === 'MANUAL' ? verOutcome : undefined,
                      scan_id: verMethod === 'SCANNER' ? verScanId : undefined,
                      evidence_ids: verMethod === 'MANUAL' ? selectedEvidenceIds : undefined,
                      note: verNote,
                      expected_version: finding.version,
                    });
                    setVerNote('');
                  }, 'Verification decision recorded.')
                }
                className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold hover:bg-[#282828] disabled:opacity-40"
              >
                Run / Record Verification
              </button>
            </div>
          )}
        </div>
      )}

      {/* Risk Acceptance Section */}
      <div className="card-cream p-5 space-y-4 text-xs">
        <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-[#8A6D2B]" />
          Formal Risk Acceptance & Exceptions
        </h2>

        {riskAcceptances.length > 0 && (
          <div className="space-y-2">
            {riskAcceptances.map((ra) => (
              <div key={ra.id} className="p-3 rounded bg-[#F7F4EC] border border-[#E5E0D4] space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-bold">
                    Owner: {ra.risk_owner} •{' '}
                    <span className="font-mono-code px-1.5 py-0.5 rounded bg-white border border-[#DFD7C5]">
                      {ra.status}
                    </span>
                  </div>
                  <div className="font-mono-code text-[11px] text-[#6B6558]">
                    Expires {new Date(ra.expires_at * 1000).toLocaleDateString()}
                  </div>
                </div>
                <p><strong>Justification:</strong> {ra.business_justification}</p>
                <p><strong>Compensating Controls:</strong> {ra.compensating_controls}</p>
                {ra.approval_note && (
                  <p className="text-[#524C40]"><strong>Approver Note:</strong> {ra.approval_note}</p>
                )}
                {isAdmin && ra.status === 'PENDING' && (
                  <div className="flex gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() =>
                        runAction(
                          () => decideRiskAcceptance(finding.id, ra.id, 'approve', 'Approved risk exception'),
                          'Risk acceptance approved.'
                        )
                      }
                      className="px-3 py-1 rounded bg-[#18794E] text-white font-semibold"
                    >
                      Approve Exception
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        runAction(
                          () => decideRiskAcceptance(finding.id, ra.id, 'reject', 'Exception denied'),
                          'Risk acceptance rejected.'
                        )
                      }
                      className="px-3 py-1 rounded bg-[#B42318] text-white font-semibold"
                    >
                      Reject
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {isAdminOrAnalyst && (
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3 pt-2 border-t border-[#EAE3D2]">
            <input
              type="text"
              value={raOwner}
              onChange={(e) => setRaOwner(e.target.value)}
              placeholder="Risk Owner (e.g. CISO)"
              className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
            />
            <input
              type="text"
              value={raJustification}
              onChange={(e) => setRaJustification(e.target.value)}
              placeholder="Business justification (>=10 chars)"
              className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
            />
            <input
              type="text"
              value={raControls}
              onChange={(e) => setRaControls(e.target.value)}
              placeholder="Compensating controls (WAF, ACL...)"
              className="px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
            />
            <div className="flex gap-2">
              <input
                type="number"
                min={1}
                value={raDays}
                onChange={(e) => setRaDays(Number(e.target.value))}
                className="w-20 px-2 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
                title="Duration in days"
              />
              <button
                type="button"
                disabled={!raOwner.trim() || raJustification.trim().length < 10 || raControls.trim().length < 5}
                onClick={() =>
                  runAction(async () => {
                    await requestRiskAcceptance(finding.id, {
                      risk_owner: raOwner,
                      business_justification: raJustification,
                      compensating_controls: raControls,
                      expires_at: Math.floor(Date.now() / 1000) + raDays * 86400,
                    });
                    setRaOwner('');
                    setRaJustification('');
                    setRaControls('');
                  }, 'Risk acceptance request submitted.')
                }
                className="px-3 py-1.5 rounded bg-[#111111] text-[#F7F4EC] font-semibold disabled:opacity-40 flex-1"
              >
                Request Exception
              </button>
            </div>
          </div>
        )}
      </div>

      {/* History & Comments */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
        {/* Evidence & Verifications History */}
        <div className="card-cream p-5 space-y-4">
          <h2 className="text-sm font-bold text-[#141414]">Evidence & Verification Trail</h2>
          <div>
            <div className="font-semibold mb-1.5">Evidence Versions ({evidence.length})</div>
            {evidence.length === 0 ? (
              <div className="text-[#6B6558]">No evidence submitted yet.</div>
            ) : (
              <div className="space-y-2 max-h-48 overflow-y-auto">
                {evidence.map((ev) => (
                  <div key={ev.id} className="p-2.5 rounded bg-[#F7F4EC] border border-[#E5E0D4]">
                    <div className="font-mono-code font-bold">
                      v{ev.version_number} by {ev.submitter_name || 'User'}{' '}
                      {ev.fixed_version ? `• Fixed ${ev.fixed_version}` : ''}
                    </div>
                    <p className="mt-0.5 text-[#413C32]">{ev.explanation}</p>
                    {ev.attachment_filename && (
                      <div className="text-[10px] font-mono-code text-[#6B6558] mt-1">
                        Attachment: {ev.attachment_filename} (sha256:{ev.attachment_sha256?.slice(0, 12)})
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="pt-2 border-t border-[#EAE3D2]">
            <div className="font-semibold mb-1.5">Verification Records ({verifications.length})</div>
            {verifications.length === 0 ? (
              <div className="text-[#6B6558]">No verification checks executed yet.</div>
            ) : (
              <div className="space-y-2 max-h-48 overflow-y-auto">
                {verifications.map((v) => (
                  <div key={v.id} className="p-2.5 rounded bg-[#F7F4EC] border border-[#E5E0D4]">
                    <div className="font-mono-code font-bold flex items-center justify-between">
                      <span>[{v.method}] {v.outcome}</span>
                      <span className="text-[10px] text-[#7D7565]">
                        {new Date(v.created_at * 1000).toLocaleString()}
                      </span>
                    </div>
                    <p className="mt-0.5 text-[#413C32]">{v.note}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Comments + Activity + SLA Timeline */}
        <div className="card-cream p-5 space-y-4">
          <h2 className="text-sm font-bold text-[#141414] flex items-center gap-2">
            <MessageSquare className="w-4 h-4 text-[#8A6D2B]" />
            Comments & Immutable Activity History
          </h2>

          {(isAdminOrAnalyst || canEditAsAssignee) && (
            <div className="flex gap-2">
              <input
                type="text"
                value={commentBody}
                onChange={(e) => setCommentBody(e.target.value)}
                placeholder="Add internal engineering/triage comment..."
                className="flex-1 px-3 py-1.5 rounded bg-[#F7F4EC] border border-[#D4CBB8]"
              />
              <button
                type="button"
                disabled={!commentBody.trim()}
                onClick={() =>
                  runAction(async () => {
                    await postFindingComment(finding.id, commentBody);
                    setCommentBody('');
                  }, 'Comment posted.')
                }
                className="px-3 py-1.5 rounded bg-[#111111] text-[#F7F4EC] font-semibold disabled:opacity-40"
              >
                Post
              </button>
            </div>
          )}

          {comments.length > 0 && (
            <div className="space-y-1.5 max-h-36 overflow-y-auto">
              {comments.map((c) => (
                <div key={c.id} className="p-2 rounded bg-[#F7F4EC] border border-[#E5E0D4]">
                  <span className="font-bold">{c.author_name || 'User'}:</span> {c.body}
                </div>
              ))}
            </div>
          )}

          <div className="pt-2 border-t border-[#EAE3D2]">
            <div className="font-semibold mb-1.5">
              Timeline ({activity.length} events • {assignments.length} assignments • {slaHistory.length} SLA events)
            </div>
            <ul className="space-y-1 max-h-56 overflow-y-auto font-mono-code text-[11px] text-[#524C40]">
              {activity.map((a) => (
                <li key={a.id}>
                  {new Date(a.created_at * 1000).toLocaleString()} — [{a.activity_type}] {a.summary}
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    </div>
    </Shell>
  );
}
