import json
import os
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from packaging.version import InvalidVersion, Version as PkgVersion

from fastapi import HTTPException, UploadFile
from sqlalchemy.orm import Session

from backend.app.core.auth import ROLE_ADMIN, ROLE_SECURITY_ANALYST
from backend.app.db.models import (
    AuditLogRecord,
    FindingRecord,
    IngestionJobRecord,
    NotificationRecord,
    RemediationActivityRecord,
    RemediationAssignmentRecord,
    RemediationCommentRecord,
    RemediationEvidenceRecord,
    RiskAcceptanceRequestRecord,
    SLAHistoryRecord,
    UserRecord,
    VerificationRecord,
)
from backend.app.services.audit_service import record_audit_event
from backend.app.services.object_storage import (
    StorageError,
    StorageObjectNotFoundError,
    object_storage,
)
from backend.app.services.sla_service import (
    TERMINAL_OR_EXEMPT_SLA_STATUSES,
    compute_sla_snapshot,
    create_notification_idempotent,
    effective_finding_severity,
    ensure_initial_sla_deadline,
    evaluate_org_slas_and_expiries,
    is_active_finding_status,
    is_resolved_finding_status,
    pause_finding_sla,
    resume_finding_sla,
)
from backend.app.services.upload_security import validate_and_store_evidence_attachment
from src.ingestion.grype_parser import parse_grype_report
from src.ingestion.trivy_parser import parse_trivy_report

VALID_LIFECYCLE_STATUSES: Set[str] = {
    "DISCOVERED",
    "TRIAGED",
    "ASSIGNED",
    "IN_PROGRESS",
    "FIX_SUBMITTED",
    "VERIFICATION_PENDING",
    "VERIFIED",
    "CLOSED",
    "ACCEPTED_RISK",
    "FALSE_POSITIVE",
    "REOPENED",
    "BLOCKED",
    "DEFERRED",
}

ALLOWED_TRANSITIONS: Dict[str, Set[str]] = {
    "DISCOVERED": {"TRIAGED", "ASSIGNED", "BLOCKED", "DEFERRED", "ACCEPTED_RISK", "FALSE_POSITIVE"},
    "TRIAGED": {"ASSIGNED", "IN_PROGRESS", "BLOCKED", "DEFERRED", "ACCEPTED_RISK", "FALSE_POSITIVE"},
    "ASSIGNED": {"TRIAGED", "IN_PROGRESS", "FIX_SUBMITTED", "BLOCKED", "DEFERRED", "ACCEPTED_RISK", "FALSE_POSITIVE"},
    "IN_PROGRESS": {"FIX_SUBMITTED", "VERIFICATION_PENDING", "BLOCKED", "DEFERRED", "ACCEPTED_RISK", "FALSE_POSITIVE"},
    "FIX_SUBMITTED": {"VERIFICATION_PENDING", "IN_PROGRESS", "BLOCKED", "VERIFIED", "FALSE_POSITIVE"},
    "VERIFICATION_PENDING": {"VERIFIED", "IN_PROGRESS", "REOPENED", "FALSE_POSITIVE"},
    "VERIFIED": {"CLOSED", "REOPENED"},
    "CLOSED": {"REOPENED"},
    "ACCEPTED_RISK": {"REOPENED", "TRIAGED"},
    "FALSE_POSITIVE": {"REOPENED"},
    "REOPENED": {"TRIAGED", "ASSIGNED", "IN_PROGRESS", "BLOCKED", "DEFERRED", "ACCEPTED_RISK", "FALSE_POSITIVE"},
    "BLOCKED": {"ASSIGNED", "IN_PROGRESS", "DEFERRED", "REOPENED", "ACCEPTED_RISK"},
    "DEFERRED": {"TRIAGED", "ASSIGNED", "IN_PROGRESS", "REOPENED", "ACCEPTED_RISK"},
}


def normalize_finding_status(raw_status: Optional[str]) -> str:
    s = (raw_status or "DISCOVERED").strip().upper()
    if s == "OPEN":
        return "DISCOVERED"
    return s


def _get_org_finding(db: Session, org_id: str, finding_id: str) -> FindingRecord:
    fnd = (
        db.query(FindingRecord)
        .filter(FindingRecord.id == finding_id, FindingRecord.org_id == org_id)
        .first()
    )
    if not fnd:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")
    return fnd


def _bump_finding_version(
    db: Session,
    finding: FindingRecord,
    expected_version: Optional[int] = None,
) -> int:
    current_v = finding.version or 1
    if expected_version is not None and current_v != expected_version:
        raise HTTPException(
            status_code=409,
            detail=f"Finding '{finding.id}' was modified concurrently (expected version {expected_version}, current {current_v}). Refresh and retry.",
        )
    updated = (
        db.query(FindingRecord)
        .filter(FindingRecord.id == finding.id, FindingRecord.version == current_v)
        .update({"version": current_v + 1, "updated_at": time.time()}, synchronize_session=False)
    )
    if updated == 0:
        raise HTTPException(
            status_code=409,
            detail=f"Concurrent update conflict detected for finding '{finding.id}'. Retry request.",
        )
    finding.version = current_v + 1
    return finding.version


def record_remediation_activity(
    db: Session,
    *,
    org_id: str,
    finding_id: str,
    actor_user_id: Optional[str],
    activity_type: str,
    from_status: Optional[str],
    to_status: Optional[str],
    summary: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> RemediationActivityRecord:
    act = RemediationActivityRecord(
        id=f"act-{uuid.uuid4().hex[:12]}",
        org_id=org_id,
        finding_id=finding_id,
        actor_user_id=actor_user_id,
        activity_type=activity_type,
        from_status=from_status,
        to_status=to_status,
        summary=summary,
        metadata_json=json.dumps(metadata or {}),
        created_at=time.time(),
    )
    db.add(act)
    db.flush()
    return act


def assign_or_reassign_finding(
    db: Session,
    *,
    org_id: str,
    finding_id: str,
    actor: UserRecord,
    assignee_user_id: Optional[str],
    owner_team: Optional[str] = None,
    priority_level: Optional[str] = None,
    instructions: Optional[str] = None,
    due_at: Optional[float] = None,
    sla_change_reason: Optional[str] = None,
    expected_version: Optional[int] = None,
) -> RemediationAssignmentRecord:
    finding = _get_org_finding(db, org_id, finding_id)
    _bump_finding_version(db, finding, expected_version)

    target_user: Optional[UserRecord] = None
    if assignee_user_id:
        target_user = (
            db.query(UserRecord)
            .filter(
                UserRecord.id == assignee_user_id,
                UserRecord.org_id == org_id,
                UserRecord.is_active.is_(True),
            )
            .first()
        )
        if not target_user:
            raise HTTPException(
                status_code=404,
                detail=f"Active user '{assignee_user_id}' not found in your organization.",
            )

    prev_assignee_id = finding.assigned_to_user_id
    prev_status = normalize_finding_status(finding.status)
    now_ts = time.time()

    # Deactivate prior active assignments while preserving full history
    prior_active = (
        db.query(RemediationAssignmentRecord)
        .filter(
            RemediationAssignmentRecord.org_id == org_id,
            RemediationAssignmentRecord.finding_id == finding.id,
            RemediationAssignmentRecord.is_active.is_(True),
        )
        .all()
    )
    for pa in prior_active:
        pa.is_active = False
        pa.ended_at = now_ts

    # Ensure initial SLA deadline exists, NEVER silently resetting on reassignment
    ensure_initial_sla_deadline(db, finding, actor_user_id=actor.id)

    if due_at is not None and due_at != finding.sla_due_at:
        if actor.role != ROLE_ADMIN:
            raise HTTPException(
                status_code=403,
                detail="Only organization ADMIN users may approve SLA deadline overrides.",
            )
        old_due = finding.sla_due_at
        finding.sla_due_at = float(due_at)
        db.add(
            SLAHistoryRecord(
                id=f"slah-{uuid.uuid4().hex[:12]}",
                org_id=org_id,
                finding_id=finding.id,
                event_type="DEADLINE_EXTENDED" if (old_due is None or due_at > old_due) else "DEADLINE_ADJUSTED",
                old_due_at=old_due,
                new_due_at=float(due_at),
                reason=sla_change_reason or "Admin SLA deadline update during assignment.",
                actor_user_id=actor.id,
                created_at=now_ts,
            )
        )

    finding.assigned_to_user_id = target_user.id if target_user else None
    if owner_team is not None:
        finding.owner_team = owner_team.strip() or None
    if priority_level is not None:
        prio_clean = priority_level.strip().upper()
        if prio_clean not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            raise HTTPException(status_code=422, detail="priority_level must be CRITICAL, HIGH, MEDIUM, or LOW.")
        finding.remediation_priority_level = prio_clean
    elif not finding.remediation_priority_level:
        finding.remediation_priority_level = effective_finding_severity(finding)

    if instructions is not None:
        finding.remediation_instructions = instructions.strip() or None

    new_status = prev_status
    if prev_status in ("DISCOVERED", "TRIAGED", "REOPENED") and target_user is not None:
        finding.status = "ASSIGNED"
        new_status = "ASSIGNED"

    asg = RemediationAssignmentRecord(
        id=f"asg-{uuid.uuid4().hex[:12]}",
        org_id=org_id,
        finding_id=finding.id,
        assignee_user_id=finding.assigned_to_user_id,
        assigned_by_user_id=actor.id,
        owner_team=finding.owner_team,
        priority_level=finding.remediation_priority_level,
        instructions=finding.remediation_instructions,
        due_at=finding.sla_due_at,
        is_active=True,
        created_at=now_ts,
    )
    db.add(asg)
    finding.updated_at = now_ts

    is_reassignment = prev_assignee_id is not None and prev_assignee_id != finding.assigned_to_user_id
    act_type = "REASSIGNED" if is_reassignment else "ASSIGNED"
    summary = (
        f"Assigned to {target_user.full_name if target_user else 'Unassigned'}"
        + (f" ({finding.owner_team})" if finding.owner_team else "")
    )
    record_remediation_activity(
        db,
        org_id=org_id,
        finding_id=finding.id,
        actor_user_id=actor.id,
        activity_type=act_type,
        from_status=prev_status,
        to_status=new_status,
        summary=summary,
        metadata={
            "previous_assignee_user_id": prev_assignee_id,
            "new_assignee_user_id": finding.assigned_to_user_id,
            "owner_team": finding.owner_team,
            "priority_level": finding.remediation_priority_level,
            "sla_due_at": finding.sla_due_at,
        },
    )

    if target_user:
        create_notification_idempotent(
            db,
            org_id=org_id,
            recipient_user_id=target_user.id,
            finding_id=finding.id,
            notification_type="REASSIGNMENT" if is_reassignment else "NEW_ASSIGNMENT",
            title=f"{'Reassigned' if is_reassignment else 'Assigned'} Finding: {finding.cve_id or finding.package_name}",
            message=summary,
            dedupe_key=f"asg:{asg.id}",
        )

    record_audit_event(
        db=db,
        org_id=org_id,
        user_id=actor.id,
        action=f"FINDING_{act_type}",
        resource_type="finding",
        resource_id=finding.id,
        cve_id=finding.cve_id,
        asset_id=finding.asset_id,
        metadata={
            "assignee_user_id": finding.assigned_to_user_id,
            "owner_team": finding.owner_team,
            "sla_due_at": finding.sla_due_at,
        },
        commit=False,
    )
    db.commit()
    db.refresh(asg)
    return asg


def transition_finding_lifecycle(
    db: Session,
    *,
    org_id: str,
    finding_id: str,
    actor: UserRecord,
    target_status: str,
    reason: Optional[str] = None,
    expected_version: Optional[int] = None,
) -> FindingRecord:
    finding = _get_org_finding(db, org_id, finding_id)
    current_status = normalize_finding_status(finding.status)
    target = normalize_finding_status(target_status)

    if target not in VALID_LIFECYCLE_STATUSES:
        raise HTTPException(status_code=422, detail=f"Invalid lifecycle status '{target_status}'.")
    if target == current_status:
        raise HTTPException(status_code=400, detail=f"Finding is already in status '{target}'.")

    allowed = ALLOWED_TRANSITIONS.get(current_status, set())
    if target not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid lifecycle transition from '{current_status}' to '{target}'. Allowed: {sorted(allowed)}.",
        )

    # Enforce strict verification and RBAC rules
    if target == "CLOSED":
        if actor.role != ROLE_ADMIN:
            raise HTTPException(status_code=403, detail="Only ADMIN users may close findings.")
        if current_status != "VERIFIED":
            raise HTTPException(
                status_code=400,
                detail="Finding must be VERIFIED before transitioning to CLOSED.",
            )
        has_verified = (
            db.query(VerificationRecord)
            .filter(
                VerificationRecord.org_id == org_id,
                VerificationRecord.finding_id == finding.id,
                VerificationRecord.outcome == "VERIFIED_FIXED",
            )
            .first()
        )
        if not has_verified:
            raise HTTPException(
                status_code=400,
                detail="Cannot close finding without a passing VerificationRecord (VERIFIED_FIXED).",
            )

    if target == "VERIFIED":
        has_verified = (
            db.query(VerificationRecord)
            .filter(
                VerificationRecord.org_id == org_id,
                VerificationRecord.finding_id == finding.id,
                VerificationRecord.outcome == "VERIFIED_FIXED",
            )
            .first()
        )
        if not has_verified:
            raise HTTPException(
                status_code=400,
                detail="Findings cannot be transitioned to VERIFIED without submitting a verification decision via /verify.",
            )

    if target == "ACCEPTED_RISK":
        approved_ra = (
            db.query(RiskAcceptanceRequestRecord)
            .filter(
                RiskAcceptanceRequestRecord.org_id == org_id,
                RiskAcceptanceRequestRecord.finding_id == finding.id,
                RiskAcceptanceRequestRecord.status == "APPROVED",
            )
            .first()
        )
        if not approved_ra:
            raise HTTPException(
                status_code=400,
                detail="Use the risk acceptance approval workflow before setting status to ACCEPTED_RISK.",
            )

    if target == "FALSE_POSITIVE":
        if actor.role not in (ROLE_ADMIN, ROLE_SECURITY_ANALYST):
            raise HTTPException(status_code=403, detail="Insufficient permissions to mark FALSE_POSITIVE.")
        if not reason or len(reason.strip()) < 5:
            raise HTTPException(status_code=400, detail="Marking FALSE_POSITIVE requires a justification reason.")

    # Assignees or Analysts/Admins can move through IN_PROGRESS / BLOCKED; Triage/Assign/Accept requires Analyst/Admin
    if target in ("TRIAGED", "DEFERRED", "REOPENED") and actor.role not in (ROLE_ADMIN, ROLE_SECURITY_ANALYST):
        raise HTTPException(status_code=403, detail=f"Role '{actor.role}' cannot transition finding to '{target}'.")

    _bump_finding_version(db, finding, expected_version)
    ensure_initial_sla_deadline(db, finding, actor_user_id=actor.id)

    now_ts = time.time()
    if target == "DEFERRED":
        pause_finding_sla(db, finding, actor.id, reason or "Finding deferred")
    elif current_status == "DEFERRED" and target != "DEFERRED":
        resume_finding_sla(db, finding, actor.id, reason or f"Transitioned from DEFERRED to {target}")

    if target == "CLOSED":
        finding.closed_at = now_ts
    elif target == "REOPENED":
        finding.closed_at = None
        finding.verified_at = None

    finding.status = target
    finding.updated_at = now_ts

    record_remediation_activity(
        db,
        org_id=org_id,
        finding_id=finding.id,
        actor_user_id=actor.id,
        activity_type="STATUS_CHANGED",
        from_status=current_status,
        to_status=target,
        summary=f"Status transitioned {current_status} -> {target}" + (f": {reason.strip()}" if reason else ""),
        metadata={"reason": reason},
    )

    if target == "REOPENED" and finding.assigned_to_user_id:
        create_notification_idempotent(
            db,
            org_id=org_id,
            recipient_user_id=finding.assigned_to_user_id,
            finding_id=finding.id,
            notification_type="FINDING_REOPENED",
            title=f"Finding Reopened: {finding.cve_id or finding.package_name}",
            message=reason or f"Finding reopened from {current_status}.",
            dedupe_key=f"reopen:{finding.id}:{finding.version}",
        )

    record_audit_event(
        db=db,
        org_id=org_id,
        user_id=actor.id,
        action=f"FINDING_STATUS_{target}",
        resource_type="finding",
        resource_id=finding.id,
        cve_id=finding.cve_id,
        asset_id=finding.asset_id,
        metadata={"from_status": current_status, "to_status": target, "reason": reason},
        commit=False,
    )
    db.commit()
    db.refresh(finding)
    return finding


def add_remediation_comment(
    db: Session,
    *,
    org_id: str,
    finding_id: str,
    actor: UserRecord,
    body: str,
    is_internal: bool = True,
) -> RemediationCommentRecord:
    finding = _get_org_finding(db, org_id, finding_id)
    text = body.strip()
    if not text:
        raise HTTPException(status_code=422, detail="Comment body cannot be empty.")

    now_ts = time.time()
    cmt = RemediationCommentRecord(
        id=f"cmt-{uuid.uuid4().hex[:12]}",
        org_id=org_id,
        finding_id=finding.id,
        author_user_id=actor.id,
        body=text,
        is_internal=bool(is_internal),
        created_at=now_ts,
    )
    db.add(cmt)
    record_remediation_activity(
        db,
        org_id=org_id,
        finding_id=finding.id,
        actor_user_id=actor.id,
        activity_type="COMMENT_ADDED",
        from_status=finding.status,
        to_status=finding.status,
        summary=f"Comment added by {actor.full_name}",
        metadata={"comment_id": cmt.id, "is_internal": bool(is_internal)},
    )
    record_audit_event(
        db=db,
        org_id=org_id,
        user_id=actor.id,
        action="FINDING_COMMENT_ADDED",
        resource_type="remediation_comment",
        resource_id=cmt.id,
        cve_id=finding.cve_id,
        asset_id=finding.asset_id,
        metadata={"finding_id": finding.id},
        commit=False,
    )
    db.commit()
    db.refresh(cmt)
    return cmt


async def submit_remediation_evidence(
    db: Session,
    *,
    org_id: str,
    finding_id: str,
    actor: UserRecord,
    explanation: str,
    remediation_notes: Optional[str] = None,
    fixed_version: Optional[str] = None,
    reference_urls: Optional[List[str]] = None,
    previous_evidence_id: Optional[str] = None,
    submit_for_verification: bool = True,
    attachment: Optional[UploadFile] = None,
) -> RemediationEvidenceRecord:
    finding = _get_org_finding(db, org_id, finding_id)

    # Assignee or ADMIN / SECURITY_ANALYST may submit evidence
    if actor.role not in (ROLE_ADMIN, ROLE_SECURITY_ANALYST) and finding.assigned_to_user_id != actor.id:
        raise HTTPException(
            status_code=403,
            detail="Only the assigned remediation owner, SECURITY_ANALYST, or ADMIN may submit remediation evidence.",
        )

    exp_clean = (explanation or "").strip()
    if len(exp_clean) < 10:
        raise HTTPException(status_code=422, detail="Evidence explanation must be at least 10 characters.")

    evd_id = f"evd-{uuid.uuid4().hex[:12]}"
    att_meta: Optional[Dict[str, Any]] = None
    if attachment is not None and attachment.filename:
        att_meta = await validate_and_store_evidence_attachment(
            file=attachment,
            org_id=org_id,
            evidence_id=evd_id,
        )

    prior_rows = (
        db.query(RemediationEvidenceRecord)
        .filter(
            RemediationEvidenceRecord.org_id == org_id,
            RemediationEvidenceRecord.finding_id == finding.id,
        )
        .order_by(RemediationEvidenceRecord.version_number.desc())
        .all()
    )
    next_version = (prior_rows[0].version_number + 1) if prior_rows else 1
    linked_prev_id = previous_evidence_id or (prior_rows[0].id if prior_rows else None)
    if previous_evidence_id:
        prev_exists = (
            db.query(RemediationEvidenceRecord)
            .filter(
                RemediationEvidenceRecord.id == previous_evidence_id,
                RemediationEvidenceRecord.org_id == org_id,
                RemediationEvidenceRecord.finding_id == finding.id,
            )
            .first()
        )
        if not prev_exists:
            raise HTTPException(status_code=404, detail=f"Previous evidence '{previous_evidence_id}' not found.")

    _bump_finding_version(db, finding)
    now_ts = time.time()
    evd = RemediationEvidenceRecord(
        id=evd_id,
        org_id=org_id,
        finding_id=finding.id,
        submitted_by_user_id=actor.id,
        version_number=next_version,
        previous_evidence_id=linked_prev_id,
        explanation=exp_clean,
        remediation_notes=(remediation_notes or "").strip() or None,
        fixed_version=(fixed_version or "").strip() or None,
        reference_urls_json=json.dumps([u.strip() for u in (reference_urls or []) if u and u.strip()]),
        attachment_filename=att_meta["filename"] if att_meta else None,
        attachment_mime=att_meta["content_type"] if att_meta else None,
        attachment_size_bytes=att_meta["file_size_bytes"] if att_meta else None,
        attachment_sha256=att_meta["file_hash"] if att_meta else None,
        attachment_stored_path=att_meta["stored_path"] if att_meta else None,
        is_immutable=True,
        created_at=now_ts,
    )
    db.add(evd)

    old_status = normalize_finding_status(finding.status)
    new_status = old_status
    if old_status in ("DISCOVERED", "TRIAGED", "ASSIGNED", "IN_PROGRESS", "BLOCKED", "REOPENED", "FIX_SUBMITTED"):
        new_status = "VERIFICATION_PENDING" if submit_for_verification else "FIX_SUBMITTED"
        finding.status = new_status
    finding.updated_at = now_ts

    record_remediation_activity(
        db,
        org_id=org_id,
        finding_id=finding.id,
        actor_user_id=actor.id,
        activity_type="EVIDENCE_SUBMITTED",
        from_status=old_status,
        to_status=new_status,
        summary=f"Remediation evidence v{next_version} submitted"
        + (f" (fixed version {evd.fixed_version})" if evd.fixed_version else ""),
        metadata={
            "evidence_id": evd.id,
            "version_number": next_version,
            "previous_evidence_id": linked_prev_id,
            "has_attachment": att_meta is not None,
        },
    )

    # Notify reviewers (ADMIN and SECURITY_ANALYST in org excluding actor)
    reviewers = (
        db.query(UserRecord)
        .filter(
            UserRecord.org_id == org_id,
            UserRecord.role.in_((ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
            UserRecord.is_active.is_(True),
        )
        .all()
    )
    for rev in reviewers:
        if rev.id == actor.id:
            continue
        create_notification_idempotent(
            db,
            org_id=org_id,
            recipient_user_id=rev.id,
            finding_id=finding.id,
            notification_type="EVIDENCE_REVIEW_REQUIRED",
            title=f"Verification Needed: {finding.cve_id or finding.package_name}",
            message=f"{actor.full_name} submitted remediation evidence v{next_version}.",
            dedupe_key=f"evd_review:{evd.id}:{rev.id}",
        )

    record_audit_event(
        db=db,
        org_id=org_id,
        user_id=actor.id,
        action="REMEDIATION_EVIDENCE_SUBMITTED",
        resource_type="remediation_evidence",
        resource_id=evd.id,
        cve_id=finding.cve_id,
        asset_id=finding.asset_id,
        metadata={
            "finding_id": finding.id,
            "version_number": next_version,
            "attachment_sha256": evd.attachment_sha256,
        },
        commit=False,
    )
    try:
        db.commit()
        db.refresh(evd)
    except Exception:
        db.rollback()
        if att_meta and att_meta.get("stored_path"):
            try:
                object_storage.delete_object(att_meta["stored_path"], expected_org_id=org_id)
            except Exception:
                pass
        raise
    return evd


_ECOSYSTEM_ALIASES: Dict[str, str] = {
    "pypi": "python",
    "pip": "python",
    "pipenv": "python",
    "poetry": "python",
    "python": "python",
    "maven": "java",
    "gradle": "java",
    "java": "java",
    "java-archive": "java",
    "pom": "java",
    "jar": "java",
    "war": "java",
    "gomod": "golang",
    "go": "golang",
    "go-module": "golang",
    "golang": "golang",
    "npm": "javascript",
    "yarn": "javascript",
    "pnpm": "javascript",
    "node": "javascript",
    "nodejs": "javascript",
    "node-pkg": "javascript",
    "cargo": "rust",
    "rust": "rust",
    "rust-crate": "rust",
    "rubygems": "ruby",
    "bundler": "ruby",
    "ruby": "ruby",
    "gem": "ruby",
    "nuget": "dotnet",
    "dotnet": "dotnet",
    "composer": "php",
    "php": "php",
    "apk": "alpine",
    "alpine": "alpine",
    "deb": "debian",
    "debian": "debian",
    "ubuntu": "ubuntu",
    "rpm": "rpm",
    "redhat": "rpm",
}

_GENERIC_ECOSYSTEMS: Set[str] = {"", "unknown", "os-pkg", "library", "sbom", "spdx-package", "application"}


def _normalize_ecosystem(raw_eco: Optional[str]) -> str:
    eco = (raw_eco or "").strip().lower()
    if eco in _GENERIC_ECOSYSTEMS:
        return ""
    return _ECOSYSTEM_ALIASES.get(eco, eco)


def _purl_base_identity(purl: Optional[str]) -> Optional[str]:
    if not purl or not str(purl).strip().lower().startswith("pkg:"):
        return None
    body = str(purl).strip().lower().split("?", 1)[0].split("#", 1)[0]
    if "@" in body[4:]:
        body = body.rsplit("@", 1)[0]
    return body


def _packages_match(
    f_pkg: str,
    f_purl: str,
    f_eco: str,
    r_pkg: str,
    r_purl: str,
    r_eco: str,
) -> bool:
    f_purl_base = _purl_base_identity(f_purl)
    r_purl_base = _purl_base_identity(r_purl)
    if f_purl_base and r_purl_base and f_purl_base == r_purl_base:
        return True
    if f_pkg and r_pkg and f_pkg == r_pkg:
        f_eco_norm = _normalize_ecosystem(f_eco)
        r_eco_norm = _normalize_ecosystem(r_eco)
        if f_eco_norm and r_eco_norm and f_eco_norm != r_eco_norm:
            return False
        return True
    return False


_UNSET_ASSET = object()


def _parse_version_safe(raw_ver: Optional[str]) -> Optional[PkgVersion]:
    if not raw_ver:
        return None
    s = str(raw_ver).strip()
    if not s or any(ch in s for ch in ("*", "~", "<", ">", "!", " ")):
        return None
    if re.match(r"^[vV]\d", s):
        s = s[1:]
    try:
        return PkgVersion(s)
    except InvalidVersion:
        return None


def _parse_fixed_versions(raw_fixed: Optional[str]) -> List[PkgVersion]:
    if not raw_fixed:
        return []
    parsed: List[PkgVersion] = []
    for part in re.split(r"[,;|]+", str(raw_fixed)):
        token = part.strip()
        if not token:
            continue
        if token.startswith(">=") or token.startswith("=="):
            token = token[2:].strip()
        elif token.startswith(("=",)):
            token = token[1:].strip()
        ver = _parse_version_safe(token)
        if ver is None:
            return []
        parsed.append(ver)
    return parsed


def _is_version_fixed(
    observed_raw: str,
    fixed_spec: Optional[str],
    prior_vulnerable_raw: Optional[str],
) -> Optional[bool]:
    """
    Returns True when observed version satisfies fixed_spec, False when observed is still
    equal to prior_vulnerable or strictly below the applicable branch fix version, or None
    when range/version evidence is missing or ambiguous.
    """
    obs_norm = (observed_raw or "").strip().lower()
    prior_norm = (prior_vulnerable_raw or "").strip().lower()
    if prior_norm and obs_norm == prior_norm:
        return False

    obs_v = _parse_version_safe(observed_raw)
    prior_v = _parse_version_safe(prior_vulnerable_raw)
    fixed_candidates = _parse_fixed_versions(fixed_spec)

    if fixed_spec and str(fixed_spec).strip() and not fixed_candidates:
        return None

    if obs_v is not None and fixed_candidates:
        same_minor = [
            fv
            for fv in fixed_candidates
            if obs_v.release[:2] == fv.release[:2]
        ]
        if same_minor:
            target = min(same_minor)
            return obs_v >= target
        if prior_v is not None:
            prior_branch = [
                fv
                for fv in fixed_candidates
                if prior_v.release[:2] == fv.release[:2]
            ]
            if prior_branch and obs_v.release[:2] == prior_v.release[:2]:
                return obs_v >= min(prior_branch)
        target = min(fixed_candidates)
        if prior_v is not None and obs_v <= prior_v:
            return False
        return obs_v >= target

    if obs_v is not None and prior_v is not None and obs_v <= prior_v:
        return False

    return None


def _collect_trivy_package_versions(
    payload: Optional[Dict[str, Any]],
    *,
    f_pkg: str,
    f_purl: str,
    f_eco: str,
) -> Set[str]:
    observed: Set[str] = set()
    if not isinstance(payload, dict) or not isinstance(payload.get("Results"), list):
        return observed
    for block in payload["Results"]:
        if not isinstance(block, dict):
            continue
        pkgs = block.get("Packages")
        if not isinstance(pkgs, list):
            continue
        b_eco = str(block.get("Type") or block.get("Class") or "os-pkg").strip().lower()
        for pkg in pkgs:
            if not isinstance(pkg, dict):
                continue
            p_name = str(pkg.get("Name") or "").strip().lower()
            p_ver = str(pkg.get("Version") or "").strip().lower()
            ident = pkg.get("Identifier") if isinstance(pkg.get("Identifier"), dict) else {}
            p_purl = str(ident.get("PURL") or pkg.get("PURL") or "").strip().lower()
            if p_ver and _packages_match(f_pkg, f_purl, f_eco, p_name, p_purl, b_eco):
                observed.add(p_ver)
    return observed


def _assess_scan_reliability(
    *,
    finding: FindingRecord,
    payload: Optional[Dict[str, Any]],
    parsed_meta: Optional[Dict[str, Any]],
    scan_job_status: Optional[str],
) -> tuple[bool, str]:
    if scan_job_status and scan_job_status != "Completed":
        return False, f"Scan job status is '{scan_job_status}', so absence of vulnerability records cannot establish remediation."

    if payload is None and parsed_meta is None and scan_job_status is None:
        return False, "Scan completeness cannot be verified because scan payload and parser metadata are missing."

    if parsed_meta:
        err_list = parsed_meta.get("errors") or []
        if len(err_list) > 0:
            return False, f"Scan report contained {len(err_list)} malformed/rejected record(s); cannot verify absence safely."

    if payload is not None:
        if not isinstance(payload, dict):
            return False, "Scan report root payload is not a valid JSON object."
        if "Results" not in payload and "matches" not in payload:
            return False, "Scan payload lacks recognizable Trivy 'Results' or Grype 'matches' structure."
        if "Results" in payload:
            results = payload.get("Results")
            if not isinstance(results, list) or len(results) == 0:
                return False, "Trivy report contains zero target blocks ('Results' is empty); cannot establish package coverage."
            has_structured_block = any(
                isinstance(b, dict)
                and (
                    b.get("Target")
                    or b.get("Type")
                    or b.get("Class")
                    or b.get("Vulnerabilities") is not None
                    or b.get("Packages") is not None
                )
                for b in results
            )
            if not has_structured_block:
                return False, "Trivy 'Results' blocks lack target, type, package, and vulnerability scan coverage metadata."
            explicit_types = [
                _normalize_ecosystem(b.get("Type") or b.get("Class"))
                for b in results
                if isinstance(b, dict) and (b.get("Type") or b.get("Class"))
            ]
            f_eco_norm = _normalize_ecosystem(finding.package_ecosystem)
            if explicit_types and f_eco_norm and len(explicit_types) == len([b for b in results if isinstance(b, dict)]):
                if f_eco_norm not in explicit_types:
                    return (
                        False,
                        f"Scan covered ecosystems {sorted(set(explicit_types))}, which does not include finding ecosystem '{finding.package_ecosystem}'.",
                    )
        elif "matches" in payload:
            matches = payload.get("matches")
            if not isinstance(matches, list):
                return False, "Grype report missing valid 'matches' array."
            if len(matches) == 0 and not payload.get("source") and not payload.get("descriptor"):
                return False, "Grype report with empty matches lacks source/descriptor metadata to establish complete scan coverage."

    return True, "Complete reliable scan coverage verified."


def _check_finding_against_scan_records(
    finding: FindingRecord,
    parsed_records: List[Dict[str, Any]],
    *,
    payload: Optional[Dict[str, Any]] = None,
    parsed_meta: Optional[Dict[str, Any]] = None,
    scan_job_status: Optional[str] = None,
    scan_org_id: Optional[str] = None,
    scan_asset_id: Any = _UNSET_ASSET,
) -> Dict[str, Any]:
    """
    Conservatively compares a FindingRecord against parsed records of a scanner report.
    Supports both CVE findings and non-CVE ecosystem advisories (GHSA, RUSTSEC, etc.).
    Enforces tenant/asset boundaries, normalized package/ecosystem identity, authoritative
    version/fixed-range checks, and fail-closed verification behavior.
    """
    f_cve = (finding.cve_id or "").strip().upper()
    f_adv = (getattr(finding, "advisory_id", None) or "").strip().upper()
    f_ids: Set[str] = {x for x in (f_cve, f_adv) if x}
    f_id = f_cve or f_adv
    f_pkg = (finding.package_name or "").strip().lower()
    f_eco = (finding.package_ecosystem or "").strip().lower()
    f_ver = (finding.installed_version or "").strip().lower()
    f_purl = (finding.purl or "").strip().lower()

    if scan_org_id and finding.org_id and scan_org_id != finding.org_id:
        return {
            "verification_outcome": "UNRESOLVED",
            "matched_on": "NONE",
            "scan_reliable": False,
            "resolution_reason": "Scan organization does not match finding organization; refusing cross-tenant verification.",
            "still_detected": False,
            "matching_hits": [],
            "total_scan_records_checked": len(parsed_records),
            "observed_package_versions_in_scan": [],
            "prior_vulnerable_version": finding.installed_version,
        }

    if scan_asset_id is not _UNSET_ASSET and (finding.asset_id or scan_asset_id) and finding.asset_id != scan_asset_id:
        return {
            "verification_outcome": "UNRESOLVED",
            "matched_on": "NONE",
            "scan_reliable": False,
            "resolution_reason": f"Scan asset '{scan_asset_id}' does not match finding asset '{finding.asset_id}'; refusing cross-asset verification.",
            "still_detected": False,
            "matching_hits": [],
            "total_scan_records_checked": len(parsed_records),
            "observed_package_versions_in_scan": [],
            "prior_vulnerable_version": finding.installed_version,
        }

    matching_hits: List[Dict[str, Any]] = []
    same_package_versions: Set[str] = _collect_trivy_package_versions(
        payload, f_pkg=f_pkg, f_purl=f_purl, f_eco=f_eco
    )
    matched_on = "NONE"

    for rec in parsed_records:
        r_cve = (rec.get("cve_id") or "").strip().upper()
        r_adv = (rec.get("advisory_id") or "").strip().upper()
        r_aliases = [
            str(a).strip().upper()
            for a in (rec.get("advisory_aliases") or [])
            if str(a).strip()
        ]
        r_ids: Set[str] = {x for x in ([r_cve, r_adv] + r_aliases) if x}
        r_id = r_cve or r_adv
        r_pkg = (rec.get("package_name") or "").strip().lower()
        r_eco = (rec.get("package_ecosystem") or "").strip().lower()
        r_ver = (rec.get("installed_version") or "").strip().lower()
        r_purl = (rec.get("purl") or "").strip().lower()

        if _packages_match(f_pkg, f_purl, f_eco, r_pkg, r_purl, r_eco) and r_ver:
            same_package_versions.add(r_ver)

        shared_ids = sorted(f_ids & r_ids)
        id_match = len(shared_ids) > 0
        if f_pkg or f_purl:
            pkg_match = _packages_match(f_pkg, f_purl, f_eco, r_pkg, r_purl, r_eco)
        elif f_cve and not f_adv:
            pkg_match = True
        else:
            pkg_match = False

        if id_match and pkg_match:
            if any(x.startswith("CVE-") for x in shared_ids) and f_cve:
                match_kind = "CVE"
            else:
                match_kind = "ADVISORY_PACKAGE"
            if matched_on == "NONE":
                matched_on = match_kind
            matching_hits.append(
                {
                    "cve_id": r_cve or None,
                    "advisory_id": r_adv or r_id or None,
                    "matched_identifiers": shared_ids,
                    "package_name": rec.get("package_name"),
                    "package_ecosystem": rec.get("package_ecosystem"),
                    "installed_version": rec.get("installed_version"),
                    "fixed_version": rec.get("fixed_version"),
                    "version_exact_match": bool(f_ver and r_ver and f_ver == r_ver),
                }
            )

    still_detected = len(matching_hits) > 0
    if still_detected:
        return {
            "verification_outcome": "STILL_VULNERABLE",
            "matched_on": matched_on,
            "scan_reliable": True,
            "resolution_reason": f"Advisory '{f_id}' remains actively reported in scan for package '{finding.package_name}'.",
            "still_detected": True,
            "matching_hits": matching_hits[:10],
            "total_scan_records_checked": len(parsed_records),
            "observed_package_versions_in_scan": sorted(same_package_versions),
            "prior_vulnerable_version": finding.installed_version,
        }

    # Conservative identity check: never infer fixed if CVE & advisory/package identity cannot be established
    has_reliable_identity = bool(f_cve) or (bool(f_adv) and bool(f_pkg or f_purl))
    if not has_reliable_identity:
        return {
            "verification_outcome": "UNRESOLVED",
            "matched_on": "NONE",
            "scan_reliable": False,
            "resolution_reason": (
                "Finding lacks reliable CVE or non-CVE advisory/package identity; "
                "automated scanner check returned UNRESOLVED instead of assuming remediation."
            ),
            "still_detected": False,
            "matching_hits": [],
            "total_scan_records_checked": len(parsed_records),
            "observed_package_versions_in_scan": sorted(same_package_versions),
            "prior_vulnerable_version": finding.installed_version,
        }

    # Check observed package version evidence when scan reports installed package versions
    version_evidence: Optional[str] = None
    if same_package_versions:
        fixed_evals = [
            (obs_ver, _is_version_fixed(obs_ver, finding.fixed_version, finding.installed_version))
            for obs_ver in sorted(same_package_versions)
        ]
        unpatched = [v for v, status in fixed_evals if status is False]
        if unpatched:
            return {
                "verification_outcome": "UNRESOLVED",
                "matched_on": "NONE",
                "scan_reliable": False,
                "resolution_reason": (
                    f"Package '{finding.package_name}' is still observed at unpatched/vulnerable version(s) "
                    f"{unpatched} (prior vulnerable '{finding.installed_version}', fixed '{finding.fixed_version}')."
                ),
                "still_detected": False,
                "matching_hits": [],
                "total_scan_records_checked": len(parsed_records),
                "observed_package_versions_in_scan": sorted(same_package_versions),
                "prior_vulnerable_version": finding.installed_version,
            }
        ambiguous = [v for v, status in fixed_evals if status is None]
        if ambiguous and finding.fixed_version:
            return {
                "verification_outcome": "UNRESOLVED",
                "matched_on": "NONE",
                "scan_reliable": False,
                "resolution_reason": (
                    f"Observed package version(s) {ambiguous} cannot be conclusively verified against fixed version "
                    f"range '{finding.fixed_version}'."
                ),
                "still_detected": False,
                "matching_hits": [],
                "total_scan_records_checked": len(parsed_records),
                "observed_package_versions_in_scan": sorted(same_package_versions),
                "prior_vulnerable_version": finding.installed_version,
            }
        if all(status is True for _, status in fixed_evals):
            version_evidence = "PACKAGE_INVENTORY_FIXED_VERSION_CONFIRMED"
    elif (f_pkg or f_purl) and not f_ver:
        return {
            "verification_outcome": "UNRESOLVED",
            "matched_on": "NONE",
            "scan_reliable": False,
            "resolution_reason": (
                "Finding lacks installed_version and scan provides no installed package inventory version "
                "confirming remediation; returning UNRESOLVED conservatively."
            ),
            "still_detected": False,
            "matching_hits": [],
            "total_scan_records_checked": len(parsed_records),
            "observed_package_versions_in_scan": [],
            "prior_vulnerable_version": finding.installed_version,
        }

    scan_reliable, reliability_reason = _assess_scan_reliability(
        finding=finding,
        payload=payload,
        parsed_meta=parsed_meta,
        scan_job_status=scan_job_status,
    )
    if not scan_reliable:
        return {
            "verification_outcome": "UNRESOLVED",
            "matched_on": "NONE",
            "scan_reliable": False,
            "resolution_reason": reliability_reason,
            "still_detected": False,
            "matching_hits": [],
            "total_scan_records_checked": len(parsed_records),
            "observed_package_versions_in_scan": sorted(same_package_versions),
            "prior_vulnerable_version": finding.installed_version,
        }

    return {
        "verification_outcome": "VERIFIED_FIXED",
        "matched_on": "CVE" if (f_cve and not f_adv) else ("CVE" if f_cve else "ADVISORY_PACKAGE"),
        "scan_reliable": True,
        "version_evidence": version_evidence or "ABSENT_FROM_RELIABLE_COMPLETE_SCAN",
        "resolution_reason": (
            f"Advisory '{f_id}' on package '{finding.package_name}' is absent from complete reliable scan coverage"
            + (
                f" and observed version(s) {sorted(same_package_versions)} satisfy fixed version '{finding.fixed_version}'."
                if version_evidence
                else "."
            )
        ),
        "still_detected": False,
        "matching_hits": [],
        "total_scan_records_checked": len(parsed_records),
        "observed_package_versions_in_scan": sorted(same_package_versions),
        "prior_vulnerable_version": finding.installed_version,
    }


def _apply_verification_outcome(
    db: Session,
    *,
    finding: FindingRecord,
    actor_id: Optional[str],
    method: str,
    outcome: str,
    note: str,
    scan_id: Optional[str] = None,
    evidence_ids: Optional[List[str]] = None,
    automated_details: Optional[Dict[str, Any]] = None,
    auto_transition_on_pass: bool = True,
) -> VerificationRecord:
    now_ts = time.time()
    old_status = normalize_finding_status(finding.status)
    ver = VerificationRecord(
        id=f"ver-{uuid.uuid4().hex[:12]}",
        org_id=finding.org_id,
        finding_id=finding.id,
        verified_by_user_id=actor_id,
        method=method,
        outcome=outcome,
        scan_id=scan_id,
        evidence_ids_json=json.dumps(evidence_ids or []),
        note=note,
        automated_details_json=json.dumps(automated_details) if automated_details else None,
        created_at=now_ts,
    )
    db.add(ver)

    new_status = old_status
    if outcome == "VERIFIED_FIXED":
        if auto_transition_on_pass:
            finding.status = "VERIFIED"
            finding.verified_at = now_ts
            new_status = "VERIFIED"
    elif outcome == "FALSE_POSITIVE_CONFIRMED":
        finding.status = "FALSE_POSITIVE"
        finding.verified_at = now_ts
        new_status = "FALSE_POSITIVE"
    elif outcome in ("STILL_VULNERABLE", "INSUFFICIENT_EVIDENCE"):
        new_status = "REOPENED" if old_status in ("VERIFIED", "CLOSED") else "IN_PROGRESS"
        finding.status = new_status
        finding.verified_at = None
        finding.closed_at = None
    elif outcome == "UNRESOLVED":
        if old_status in ("VERIFIED", "CLOSED"):
            new_status = "VERIFICATION_PENDING"
            finding.status = new_status
        finding.verified_at = None
        finding.closed_at = None

    finding.updated_at = now_ts

    record_remediation_activity(
        db,
        org_id=finding.org_id,
        finding_id=finding.id,
        actor_user_id=actor_id,
        activity_type="VERIFICATION_RECORDED",
        from_status=old_status,
        to_status=new_status,
        summary=f"[{method}] Verification outcome: {outcome}",
        metadata={
            "verification_id": ver.id,
            "method": method,
            "outcome": outcome,
            "scan_id": scan_id,
            "evidence_ids": evidence_ids or [],
        },
    )

    if outcome in ("STILL_VULNERABLE", "INSUFFICIENT_EVIDENCE") and finding.assigned_to_user_id:
        create_notification_idempotent(
            db,
            org_id=finding.org_id,
            recipient_user_id=finding.assigned_to_user_id,
            finding_id=finding.id,
            notification_type="VERIFICATION_FAILED",
            title=f"Verification Failed ({outcome}): {finding.cve_id or finding.package_name}",
            message=note,
            dedupe_key=f"ver_fail:{ver.id}",
        )

    record_audit_event(
        db=db,
        org_id=finding.org_id,
        user_id=actor_id,
        action=f"FINDING_VERIFICATION_{outcome}",
        resource_type="verification_record",
        resource_id=ver.id,
        cve_id=finding.cve_id,
        asset_id=finding.asset_id,
        metadata={
            "finding_id": finding.id,
            "method": method,
            "outcome": outcome,
            "scan_id": scan_id,
        },
        commit=False,
    )
    return ver


def verify_finding_remediation(
    db: Session,
    *,
    org_id: str,
    finding_id: str,
    actor: UserRecord,
    method: str,
    note: str,
    outcome: Optional[str] = None,
    scan_id: Optional[str] = None,
    evidence_ids: Optional[List[str]] = None,
    expected_version: Optional[int] = None,
) -> VerificationRecord:
    if actor.role not in (ROLE_ADMIN, ROLE_SECURITY_ANALYST):
        raise HTTPException(status_code=403, detail="Only ADMIN or SECURITY_ANALYST may submit verification decisions.")

    finding = _get_org_finding(db, org_id, finding_id)
    if expected_version is not None and (finding.version or 1) != expected_version:
        raise HTTPException(
            status_code=409,
            detail=f"Finding '{finding.id}' was modified concurrently (expected version {expected_version}, current {finding.version or 1}). Refresh and retry.",
        )
    method_clean = method.strip().upper()
    note_clean = (note or "").strip()
    if len(note_clean) < 5:
        raise HTTPException(status_code=422, detail="Verification requires an explanatory note (>= 5 chars).")

    if method_clean == "SCANNER":
        if not scan_id:
            raise HTTPException(status_code=422, detail="Scanner verification requires a completed scan_id.")
        job = (
            db.query(IngestionJobRecord)
            .filter(IngestionJobRecord.id == scan_id, IngestionJobRecord.org_id == org_id)
            .first()
        )
        if not job:
            raise HTTPException(status_code=404, detail=f"Scan job '{scan_id}' not found in your organization.")
        if job.processing_status not in ("Completed", "Partially Completed"):
            raise HTTPException(status_code=400, detail=f"Scan job '{scan_id}' is '{job.processing_status}' and cannot verify remediation.")
        if job.ingestion_type not in ("SCAN_TRIVY", "SCAN_GRYPE"):
            raise HTTPException(status_code=400, detail=f"Ingestion job '{scan_id}' is '{job.ingestion_type}', not a scanner report.")
        if (finding.asset_id or job.asset_id) and finding.asset_id != job.asset_id:
            raise HTTPException(
                status_code=400,
                detail=f"Scan '{scan_id}' belongs to asset '{job.asset_id}', not finding asset '{finding.asset_id}'.",
            )
        try:
            scan_bytes = object_storage.get_bytes(job.stored_path, expected_org_id=org_id)
        except StorageObjectNotFoundError:
            raise HTTPException(status_code=400, detail="Stored scan file is unavailable for verification inspection.")
        except StorageError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc))

        try:
            payload = json.loads(scan_bytes.decode("utf-8"))
            parsed = parse_trivy_report(payload) if job.ingestion_type == "SCAN_TRIVY" else parse_grype_report(payload)
            check = _check_finding_against_scan_records(
                finding,
                parsed["records"],
                payload=payload,
                parsed_meta=parsed,
                scan_job_status=job.processing_status,
                scan_org_id=job.org_id,
                scan_asset_id=job.asset_id,
            )
            computed_outcome = check["verification_outcome"]
        except Exception as parse_exc:
            check = {
                "verification_outcome": "UNRESOLVED",
                "matched_on": "NONE",
                "scan_reliable": False,
                "resolution_reason": f"Malformed or incomplete scan report ({parse_exc}); returning UNRESOLVED conservatively.",
                "still_detected": False,
                "matching_hits": [],
                "total_scan_records_checked": 0,
                "observed_package_versions_in_scan": [],
                "prior_vulnerable_version": finding.installed_version,
            }
            computed_outcome = "UNRESOLVED"

        if outcome and outcome.strip().upper() != computed_outcome:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Scanner evidence contradicts requested outcome '{outcome}': scan inspection found "
                    f"computed_outcome='{computed_outcome}'."
                ),
            )

        existing_scan_ver = (
            db.query(VerificationRecord)
            .filter(
                VerificationRecord.org_id == org_id,
                VerificationRecord.finding_id == finding.id,
                VerificationRecord.method == "SCANNER",
                VerificationRecord.scan_id == job.id,
                VerificationRecord.outcome == computed_outcome,
            )
            .order_by(VerificationRecord.created_at.desc())
            .first()
        )
        cur_status = normalize_finding_status(finding.status)
        if existing_scan_ver and (
            computed_outcome != "VERIFIED_FIXED"
            or cur_status in ("VERIFIED", "CLOSED")
        ):
            return existing_scan_ver

        _bump_finding_version(db, finding, expected_version)
        ver = _apply_verification_outcome(
            db,
            finding=finding,
            actor_id=actor.id,
            method="SCANNER",
            outcome=computed_outcome,
            note=note_clean,
            scan_id=job.id,
            evidence_ids=evidence_ids or [],
            automated_details=check,
            auto_transition_on_pass=(computed_outcome == "VERIFIED_FIXED"),
        )
        db.commit()
        db.refresh(ver)
        return ver

    if method_clean == "MANUAL":
        outcome_clean = (outcome or "").strip().upper()
        if outcome_clean not in (
            "VERIFIED_FIXED",
            "STILL_VULNERABLE",
            "INSUFFICIENT_EVIDENCE",
            "FALSE_POSITIVE_CONFIRMED",
        ):
            raise HTTPException(
                status_code=422,
                detail="Manual verification requires valid outcome (VERIFIED_FIXED, STILL_VULNERABLE, INSUFFICIENT_EVIDENCE, FALSE_POSITIVE_CONFIRMED).",
            )
        reviewed_ids = [eid for eid in (evidence_ids or []) if eid]
        if reviewed_ids:
            found_cnt = (
                db.query(RemediationEvidenceRecord)
                .filter(
                    RemediationEvidenceRecord.org_id == org_id,
                    RemediationEvidenceRecord.finding_id == finding.id,
                    RemediationEvidenceRecord.id.in_(reviewed_ids),
                )
                .count()
            )
            if found_cnt != len(set(reviewed_ids)):
                raise HTTPException(status_code=404, detail="One or more referenced evidence_ids do not belong to this finding.")

        if outcome_clean == "VERIFIED_FIXED" and not reviewed_ids:
            # Allow manual sign-off if a passing automated scanner verification already exists on this finding
            prior_scanner_pass = (
                db.query(VerificationRecord)
                .filter(
                    VerificationRecord.org_id == org_id,
                    VerificationRecord.finding_id == finding.id,
                    VerificationRecord.method == "SCANNER",
                    VerificationRecord.outcome == "VERIFIED_FIXED",
                )
                .first()
            )
            if not prior_scanner_pass:
                raise HTTPException(
                    status_code=400,
                    detail="Manual VERIFIED_FIXED requires referencing submitted remediation evidence_ids (or a passing scanner verification).",
                )

        cur_status = normalize_finding_status(finding.status)
        expected_done_statuses = {
            "VERIFIED_FIXED": ("VERIFIED", "CLOSED"),
            "FALSE_POSITIVE_CONFIRMED": ("FALSE_POSITIVE",),
            "STILL_VULNERABLE": ("IN_PROGRESS", "REOPENED"),
            "INSUFFICIENT_EVIDENCE": ("IN_PROGRESS", "REOPENED"),
        }.get(outcome_clean, ())
        if cur_status in expected_done_statuses:
            existing_manual = (
                db.query(VerificationRecord)
                .filter(
                    VerificationRecord.org_id == org_id,
                    VerificationRecord.finding_id == finding.id,
                    VerificationRecord.method == "MANUAL",
                    VerificationRecord.outcome == outcome_clean,
                    VerificationRecord.note == note_clean,
                )
                .order_by(VerificationRecord.created_at.desc())
                .first()
            )
            if existing_manual and json.loads(existing_manual.evidence_ids_json or "[]") == reviewed_ids:
                return existing_manual

        _bump_finding_version(db, finding, expected_version)
        ver = _apply_verification_outcome(
            db,
            finding=finding,
            actor_id=actor.id,
            method="MANUAL",
            outcome=outcome_clean,
            note=note_clean,
            evidence_ids=reviewed_ids,
            auto_transition_on_pass=True,
        )
        db.commit()
        db.refresh(ver)
        return ver

    raise HTTPException(status_code=422, detail="Verification method must be 'SCANNER' or 'MANUAL'.")


def run_automated_scanner_verification_on_ingestion(
    db: Session,
    *,
    org_id: str,
    scan_job: IngestionJobRecord,
    parsed_records: List[Dict[str, Any]],
    asset_id: Optional[str],
    parsed_payload: Optional[Dict[str, Any]] = None,
    parsed_errors: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, int]:
    """
    When a newer Trivy/Grype scan completes for a mapped asset, checks pending
    remediation findings (`FIX_SUBMITTED`, `VERIFICATION_PENDING`) on that asset to
    record real automated verification evidence (never transitioning straight to CLOSED).
    """
    if not asset_id:
        return {"checked": 0, "still_vulnerable": 0, "cleared": 0, "unresolved": 0}

    candidates = (
        db.query(FindingRecord)
        .filter(
            FindingRecord.org_id == org_id,
            FindingRecord.asset_id == asset_id,
            FindingRecord.status.in_(("FIX_SUBMITTED", "VERIFICATION_PENDING")),
        )
        .all()
    )
    checked = 0
    still_vuln = 0
    cleared = 0
    unresolved = 0
    parsed_meta = {"errors": parsed_errors or []}
    for fnd in candidates:
        res = _check_finding_against_scan_records(
            fnd,
            parsed_records,
            payload=parsed_payload,
            parsed_meta=parsed_meta,
            scan_job_status=scan_job.processing_status,
            scan_org_id=org_id,
            scan_asset_id=asset_id,
        )
        outcome = res["verification_outcome"]
        already_recorded = (
            db.query(VerificationRecord)
            .filter(
                VerificationRecord.org_id == org_id,
                VerificationRecord.finding_id == fnd.id,
                VerificationRecord.method == "SCANNER",
                VerificationRecord.scan_id == scan_job.id,
                VerificationRecord.outcome == outcome,
            )
            .first()
        )
        if already_recorded:
            continue
        checked += 1
        if outcome == "STILL_VULNERABLE":
            still_vuln += 1
            _apply_verification_outcome(
                db,
                finding=fnd,
                actor_id=scan_job.uploaded_by_user_id,
                method="SCANNER",
                outcome="STILL_VULNERABLE",
                note=f"Automated scan check ({scan_job.source_name} job {scan_job.id}) detected vulnerability still present.",
                scan_id=scan_job.id,
                automated_details=res,
                auto_transition_on_pass=False,
            )
        elif outcome == "UNRESOLVED":
            unresolved += 1
            _apply_verification_outcome(
                db,
                finding=fnd,
                actor_id=scan_job.uploaded_by_user_id,
                method="SCANNER",
                outcome="UNRESOLVED",
                note=(
                    f"Automated scan check ({scan_job.source_name} job {scan_job.id}) could not confirm remediation: "
                    f"{res.get('resolution_reason', 'insufficient identity or incomplete scan')}."
                ),
                scan_id=scan_job.id,
                automated_details=res,
                auto_transition_on_pass=False,
            )
        else:
            cleared += 1
            # Record passing automated scanner verification while awaiting verifier approval -> VERIFICATION_PENDING
            _apply_verification_outcome(
                db,
                finding=fnd,
                actor_id=scan_job.uploaded_by_user_id,
                method="SCANNER",
                outcome="VERIFIED_FIXED",
                note=f"Automated scan check ({scan_job.source_name} job {scan_job.id}) confirmed advisory/package version is no longer detected.",
                scan_id=scan_job.id,
                automated_details=res,
                auto_transition_on_pass=False,
            )
            fnd.status = "VERIFICATION_PENDING"

    if checked:
        db.commit()
    return {
        "checked": checked,
        "still_vulnerable": still_vuln,
        "cleared": cleared,
        "unresolved": unresolved,
    }


def create_risk_acceptance_request(
    db: Session,
    *,
    org_id: str,
    finding_id: str,
    actor: UserRecord,
    risk_owner: str,
    business_justification: str,
    compensating_controls: str,
    expires_at: float,
    review_date: Optional[float] = None,
    supporting_evidence: Optional[str] = None,
) -> RiskAcceptanceRequestRecord:
    if actor.role not in (ROLE_ADMIN, ROLE_SECURITY_ANALYST):
        raise HTTPException(status_code=403, detail="Only ADMIN or SECURITY_ANALYST may request risk acceptance.")

    finding = _get_org_finding(db, org_id, finding_id)
    now_ts = time.time()
    if expires_at <= now_ts:
        raise HTTPException(status_code=422, detail="Risk acceptance expiration timestamp must be in the future.")

    req = RiskAcceptanceRequestRecord(
        id=f"rskacc-{uuid.uuid4().hex[:12]}",
        org_id=org_id,
        finding_id=finding.id,
        requested_by_user_id=actor.id,
        risk_owner=risk_owner.strip(),
        business_justification=business_justification.strip(),
        compensating_controls=compensating_controls.strip(),
        supporting_evidence=(supporting_evidence or "").strip() or None,
        review_date=review_date,
        expires_at=float(expires_at),
        status="PENDING",
        created_at=now_ts,
    )
    db.add(req)
    record_remediation_activity(
        db,
        org_id=org_id,
        finding_id=finding.id,
        actor_user_id=actor.id,
        activity_type="RISK_ACCEPTANCE_REQUESTED",
        from_status=finding.status,
        to_status=finding.status,
        summary=f"Risk acceptance requested (owner: {req.risk_owner})",
        metadata={"request_id": req.id, "expires_at": req.expires_at},
    )
    record_audit_event(
        db=db,
        org_id=org_id,
        user_id=actor.id,
        action="RISK_ACCEPTANCE_REQUESTED",
        resource_type="risk_acceptance",
        resource_id=req.id,
        cve_id=finding.cve_id,
        asset_id=finding.asset_id,
        metadata={"finding_id": finding.id, "risk_owner": req.risk_owner, "expires_at": req.expires_at},
        commit=False,
    )
    db.commit()
    db.refresh(req)
    return req


def decide_risk_acceptance_request(
    db: Session,
    *,
    org_id: str,
    finding_id: str,
    request_id: str,
    actor: UserRecord,
    approved: bool,
    approval_note: Optional[str] = None,
) -> RiskAcceptanceRequestRecord:
    if actor.role != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Only ADMIN users may approve or reject risk acceptance exceptions.")

    finding = _get_org_finding(db, org_id, finding_id)
    req = (
        db.query(RiskAcceptanceRequestRecord)
        .filter(
            RiskAcceptanceRequestRecord.id == request_id,
            RiskAcceptanceRequestRecord.finding_id == finding.id,
            RiskAcceptanceRequestRecord.org_id == org_id,
        )
        .first()
    )
    if not req:
        raise HTTPException(status_code=404, detail=f"Risk acceptance request '{request_id}' not found.")
    if req.status != "PENDING":
        raise HTTPException(status_code=400, detail=f"Risk acceptance request is already '{req.status}'.")

    now_ts = time.time()
    req.approver_user_id = actor.id
    req.approval_note = (approval_note or "").strip() or None
    req.decided_at = now_ts

    old_status = normalize_finding_status(finding.status)
    if approved:
        _bump_finding_version(db, finding)
        req.status = "APPROVED"
        pause_finding_sla(db, finding, actor.id, f"Risk acceptance {req.id} approved")
        finding.status = "ACCEPTED_RISK"
        finding.updated_at = now_ts
        new_status = "ACCEPTED_RISK"
    else:
        req.status = "REJECTED"
        new_status = old_status

    record_remediation_activity(
        db,
        org_id=org_id,
        finding_id=finding.id,
        actor_user_id=actor.id,
        activity_type="RISK_ACCEPTANCE_APPROVED" if approved else "RISK_ACCEPTANCE_REJECTED",
        from_status=old_status,
        to_status=new_status,
        summary=f"Risk acceptance {req.status.lower()} by {actor.full_name}"
        + (f": {req.approval_note}" if req.approval_note else ""),
        metadata={"request_id": req.id, "expires_at": req.expires_at},
    )

    if req.requested_by_user_id and req.requested_by_user_id != actor.id:
        create_notification_idempotent(
            db,
            org_id=org_id,
            recipient_user_id=req.requested_by_user_id,
            finding_id=finding.id,
            notification_type=f"RISK_ACCEPTANCE_{req.status}",
            title=f"Risk Acceptance {req.status}: {finding.cve_id or finding.package_name}",
            message=req.approval_note or f"Request {req.id} was {req.status.lower()}.",
            dedupe_key=f"rsk_dec:{req.id}:{req.status}",
        )

    record_audit_event(
        db=db,
        org_id=org_id,
        user_id=actor.id,
        action=f"RISK_ACCEPTANCE_{req.status}",
        resource_type="risk_acceptance",
        resource_id=req.id,
        cve_id=finding.cve_id,
        asset_id=finding.asset_id,
        metadata={"finding_id": finding.id, "risk_owner": req.risk_owner, "expires_at": req.expires_at},
        commit=False,
    )
    db.commit()
    db.refresh(req)
    return req


def compute_remediation_analytics(db: Session, org_id: str) -> Dict[str, Any]:
    """
    Computes organization-scoped remediation KPIs strictly from persisted DB records.
    Never fabricates metrics; returns null averages when zero closed/verified records exist.
    """
    evaluate_org_slas_and_expiries(db, org_id)
    now_ts = time.time()

    findings = db.query(FindingRecord).filter(FindingRecord.org_id == org_id).all()
    total_findings = len(findings)

    by_status: Dict[str, int] = {}
    by_severity: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_risk_band: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0, "UNSCORED": 0}

    open_count = 0
    overdue_count = 0
    breached_count = 0
    verified_fixes_count = 0
    accepted_risks_count = 0
    false_positives_count = 0

    sla_tracked_count = 0
    sla_compliant_count = 0
    remediation_durations_hours: List[float] = []
    mttr_durations_hours: List[float] = []

    daily_buckets: Dict[str, Dict[str, float]] = {}

    def _bucket_day(ts: float) -> str:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")

    for f in findings:
        st = normalize_finding_status(f.status)
        by_status[st] = by_status.get(st, 0) + 1

        sev = effective_finding_severity(f)
        by_severity[sev] = by_severity.get(sev, 0) + 1

        rb = (f.contextual_risk_band or "UNSCORED").upper()
        if rb not in by_risk_band:
            by_risk_band[rb] = 0
        by_risk_band[rb] += 1

        if is_active_finding_status(st):
            open_count += 1
        if is_resolved_finding_status(st):
            verified_fixes_count += 1
        if st == "ACCEPTED_RISK":
            accepted_risks_count += 1
        if st == "FALSE_POSITIVE":
            false_positives_count += 1

        snap = compute_sla_snapshot(f, now_ts=now_ts)
        if snap["is_overdue"]:
            overdue_count += 1
        if snap["sla_breached"]:
            breached_count += 1

        if f.sla_due_at is not None and st not in ("ACCEPTED_RISK", "FALSE_POSITIVE"):
            sla_tracked_count += 1
            if not snap["sla_breached"] and not snap["is_overdue"]:
                sla_compliant_count += 1

        if f.closed_at is not None:
            dur_h = max(0.0, (f.closed_at - f.first_seen_at) / 3600.0)
            remediation_durations_hours.append(dur_h)

        end_ts = f.verified_at or f.closed_at
        if end_ts is not None:
            mttr_h = max(0.0, (end_ts - f.first_seen_at) / 3600.0)
            mttr_durations_hours.append(mttr_h)

        # Track real discovery vs remediation timestamps for risk-reduction chart
        disc_day = _bucket_day(f.first_seen_at)
        b_disc = daily_buckets.setdefault(
            disc_day,
            {"discovered_count": 0, "remediated_count": 0, "discovered_risk_sum": 0.0, "remediated_risk_sum": 0.0},
        )
        b_disc["discovered_count"] += 1
        b_disc["discovered_risk_sum"] += float(f.contextual_risk_score or 0.0)

        if end_ts is not None and st in ("VERIFIED", "CLOSED"):
            rem_day = _bucket_day(end_ts)
            b_rem = daily_buckets.setdefault(
                rem_day,
                {"discovered_count": 0, "remediated_count": 0, "discovered_risk_sum": 0.0, "remediated_risk_sum": 0.0},
            )
            b_rem["remediated_count"] += 1
            b_rem["remediated_risk_sum"] += float(f.contextual_risk_score or 0.0)

    reopened_count = (
        db.query(RemediationActivityRecord)
        .filter(
            RemediationActivityRecord.org_id == org_id,
            RemediationActivityRecord.to_status == "REOPENED",
        )
        .count()
    )

    sla_compliance_pct: Optional[float] = (
        round((sla_compliant_count / sla_tracked_count) * 100.0, 2)
        if sla_tracked_count > 0
        else None
    )
    avg_ttr = (
        round(sum(remediation_durations_hours) / len(remediation_durations_hours), 2)
        if remediation_durations_hours
        else None
    )
    mttr = (
        round(sum(mttr_durations_hours) / len(mttr_durations_hours), 2)
        if mttr_durations_hours
        else None
    )

    timeseries = []
    cumulative_open_risk = 0.0
    for day in sorted(daily_buckets.keys()):
        b = daily_buckets[day]
        cumulative_open_risk = max(0.0, cumulative_open_risk + b["discovered_risk_sum"] - b["remediated_risk_sum"])
        timeseries.append(
            {
                "date": day,
                "discovered_count": int(b["discovered_count"]),
                "remediated_count": int(b["remediated_count"]),
                "discovered_risk_sum": round(b["discovered_risk_sum"], 3),
                "remediated_risk_sum": round(b["remediated_risk_sum"], 3),
                "cumulative_open_risk_sum": round(cumulative_open_risk, 3),
            }
        )

    return {
        "org_id": org_id,
        "generated_at": now_ts,
        "total_findings": total_findings,
        "total_open_findings": open_count,
        "overdue_findings": overdue_count,
        "sla_breached_count": breached_count,
        "sla_tracked_count": sla_tracked_count,
        "sla_compliance_percentage": sla_compliance_pct,
        "average_time_to_remediation_hours": avg_ttr,
        "mttr_hours": mttr,
        "verified_fixes_count": verified_fixes_count,
        "reopened_count": reopened_count,
        "accepted_risks_count": accepted_risks_count,
        "false_positives_count": false_positives_count,
        "by_status": by_status,
        "by_severity": by_severity,
        "by_risk_band": by_risk_band,
        "risk_reduction_timeseries": timeseries,
        "metric_definitions": {
            "total_open_findings": "Findings whose lifecycle status is not in {CLOSED, VERIFIED, ACCEPTED_RISK, FALSE_POSITIVE}.",
            "sla_compliance_percentage": "Percentage of SLA-tracked findings (excluding ACCEPTED_RISK/FALSE_POSITIVE) not currently overdue or breached.",
            "average_time_to_remediation_hours": "Arithmetic mean of (closed_at - first_seen_at) in hours across CLOSED findings.",
            "mttr_hours": "Arithmetic mean of (COALESCE(verified_at, closed_at) - first_seen_at) in hours across VERIFIED or CLOSED findings.",
        },
    }
