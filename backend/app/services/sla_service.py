import json
import math
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from backend.app.db.models import (
    FindingRecord,
    NotificationRecord,
    RemediationActivityRecord,
    RiskAcceptanceRequestRecord,
    SLAHistoryRecord,
    SLAPolicyRecord,
    UserRecord,
)
from backend.app.services.audit_service import record_audit_event

DEFAULT_SLA_CONFIG: Dict[str, Dict[str, int]] = {
    "CRITICAL": {"target_seconds": 86400, "escalate_before_seconds": 21600},       # 24 hours
    "HIGH": {"target_seconds": 604800, "escalate_before_seconds": 86400},          # 7 days
    "MEDIUM": {"target_seconds": 2592000, "escalate_before_seconds": 259200},      # 30 days
    "LOW": {"target_seconds": 7776000, "escalate_before_seconds": 604800},         # 90 days
}

TERMINAL_OR_EXEMPT_SLA_STATUSES = {"CLOSED", "VERIFIED", "ACCEPTED_RISK", "FALSE_POSITIVE"}

ACTIVE_FINDING_STATUSES = frozenset(
    {
        "DISCOVERED",
        "TRIAGED",
        "ASSIGNED",
        "IN_PROGRESS",
        "FIX_SUBMITTED",
        "VERIFICATION_PENDING",
        "REOPENED",
        "BLOCKED",
        "DEFERRED",
    }
)
RESOLVED_FINDING_STATUSES = frozenset({"VERIFIED", "CLOSED"})
CLOSED_FINDING_STATUSES = frozenset({"CLOSED"})
EXEMPT_TERMINAL_STATUSES = frozenset({"ACCEPTED_RISK", "FALSE_POSITIVE"})
LEGACY_INACTIVE_MAPPING_STATUSES = frozenset(
    {"REMEDIATED", "MITIGATED", "RISK_ACCEPTED", "CLOSED", "VERIFIED", "FALSE_POSITIVE"}
)


def canonical_finding_status(raw_status: Optional[str]) -> str:
    """Normalizes finding status strings and maps legacy 'OPEN' to 'DISCOVERED'."""
    s = (raw_status or "DISCOVERED").strip().upper()
    if s == "OPEN":
        return "DISCOVERED"
    return s


def is_active_finding_status(raw_status: Optional[str]) -> bool:
    """True for active/open remediation states; False for VERIFIED, CLOSED, ACCEPTED_RISK, FALSE_POSITIVE."""
    st = canonical_finding_status(raw_status)
    return st not in TERMINAL_OR_EXEMPT_SLA_STATUSES


def is_resolved_finding_status(raw_status: Optional[str]) -> bool:
    """True for verified/remediated finding states (VERIFIED, CLOSED)."""
    return canonical_finding_status(raw_status) in RESOLVED_FINDING_STATUSES


def is_closed_finding_status(raw_status: Optional[str]) -> bool:
    """True strictly for formally closed findings (CLOSED)."""
    return canonical_finding_status(raw_status) in CLOSED_FINDING_STATUSES


def is_active_legacy_mapping_status(raw_status: Optional[str]) -> bool:
    """True for unresolved legacy VulnerabilityAssetMapping rows."""
    st = (raw_status or "OPEN").strip().upper()
    return st not in LEGACY_INACTIVE_MAPPING_STATUSES

VALID_SEVERITY_TIERS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def normalize_authoritative_cvss(
    raw_score: Any,
    raw_severity: Any = None,
) -> Tuple[Optional[float], Optional[str]]:
    """
    Validates published CVSS score/severity pairs without coercing corrupted or
    unsupported values into an authoritative severity tier.
    Returns (valid_score, valid_severity). CVSS 0.0 ('NONE') yields (0.0, None).
    """
    valid_score: Optional[float] = None
    if raw_score is not None:
        if isinstance(raw_score, bool):
            return None, None
        try:
            parsed = float(raw_score)
        except (TypeError, ValueError):
            return None, None
        if not math.isfinite(parsed) or parsed < 0.0 or parsed > 10.0:
            return None, None
        valid_score = round(parsed, 1)

    sev_upper: Optional[str] = None
    if isinstance(raw_severity, str) and raw_severity.strip():
        cand = raw_severity.strip().upper()
        if cand in VALID_SEVERITY_TIERS:
            sev_upper = cand
        elif cand in ("NONE", "UNKNOWN", "INFO", "INFORMATIONAL", "N/A", "INVALID", "UNSUPPORTED"):
            sev_upper = None
        else:
            # Explicit unrecognized severity label when paired with missing score is rejected
            if valid_score is None:
                return None, None

    if valid_score is not None:
        if valid_score == 0.0:
            return 0.0, None
        if sev_upper is not None:
            return valid_score, sev_upper
        if valid_score >= 9.0:
            return valid_score, "CRITICAL"
        if valid_score >= 7.0:
            return valid_score, "HIGH"
        if valid_score >= 4.0:
            return valid_score, "MEDIUM"
        return valid_score, "LOW"

    return None, sev_upper


def resolve_effective_severity_with_source(
    cvss_severity: Optional[str],
    ml_predicted_severity: Optional[str],
    scanner_severity: Optional[str],
) -> Tuple[Optional[str], str]:
    """
    Explicit severity source-of-truth precedence policy (FM-04):
      1. Published authoritative CVSS severity (CRITICAL/HIGH/MEDIUM/LOW)
      2. Frozen ML model severity prediction fallback (when published CVSS is absent)
      3. Scanner-reported severity fallback (when both CVSS and ML are absent)
      4. None ('UNAVAILABLE')
    """
    _, norm_cvss = normalize_authoritative_cvss(None, cvss_severity)
    if norm_cvss:
        return norm_cvss, "PUBLISHED_CVSS"

    if isinstance(ml_predicted_severity, str):
        ml_cand = ml_predicted_severity.strip().upper()
        if ml_cand in VALID_SEVERITY_TIERS:
            return ml_cand, "ML_PREDICTION_FALLBACK"

    if isinstance(scanner_severity, str):
        sc_cand = scanner_severity.strip().upper()
        if sc_cand in VALID_SEVERITY_TIERS:
            return sc_cand, "SCANNER_FALLBACK"

    return None, "UNAVAILABLE"


def resolve_effective_severity(
    cvss_severity: Optional[str],
    ml_predicted_severity: Optional[str],
    scanner_severity: Optional[str],
) -> Optional[str]:
    sev, _ = resolve_effective_severity_with_source(
        cvss_severity, ml_predicted_severity, scanner_severity
    )
    return sev


def effective_finding_severity(finding: FindingRecord) -> str:
    sev = resolve_effective_severity(
        finding.cvss_severity,
        finding.ml_predicted_severity,
        finding.scanner_severity,
    )
    return sev or "MEDIUM"


def resolve_policy_sla_days(
    db: Optional[Session],
    org_id: Optional[str],
    severity_tier: Optional[str],
) -> Optional[int]:
    """
    Returns integer SLA target days derived from the single organization SLA policy
    source of truth (`DEFAULT_SLA_CONFIG` or custom `SLAPolicyRecord`), matching `sla_due_at`.
    """
    if not severity_tier:
        return None
    tier = str(severity_tier).strip().upper()
    if tier not in DEFAULT_SLA_CONFIG:
        tier = "MEDIUM"
    if db is not None and org_id:
        policies = get_org_sla_policies(db, org_id)
        target_sec = policies[tier]["target_seconds"]
    else:
        target_sec = DEFAULT_SLA_CONFIG[tier]["target_seconds"]
    return max(1, int(round(float(target_sec) / 86400.0)))


def get_org_sla_policies(db: Session, org_id: str) -> Dict[str, Dict[str, Any]]:
    rows = db.query(SLAPolicyRecord).filter(SLAPolicyRecord.org_id == org_id).all()
    by_tier = {r.severity_tier: r for r in rows}
    result: Dict[str, Dict[str, Any]] = {}
    for tier, defaults in DEFAULT_SLA_CONFIG.items():
        rec = by_tier.get(tier)
        if rec:
            result[tier] = {
                "severity_tier": tier,
                "target_seconds": rec.target_seconds,
                "escalate_before_seconds": rec.escalate_before_seconds,
                "is_custom": True,
                "updated_at": rec.updated_at,
            }
        else:
            result[tier] = {
                "severity_tier": tier,
                "target_seconds": defaults["target_seconds"],
                "escalate_before_seconds": defaults["escalate_before_seconds"],
                "is_custom": False,
                "updated_at": None,
            }
    return result


def upsert_org_sla_policies(
    db: Session,
    org_id: str,
    updates: List[Dict[str, Any]],
    actor_user_id: str,
) -> Dict[str, Dict[str, Any]]:
    now_ts = time.time()
    for item in updates:
        tier = str(item["severity_tier"]).strip().upper()
        if tier not in DEFAULT_SLA_CONFIG:
            raise ValueError(f"Unsupported SLA severity_tier '{tier}'.")
        target_sec = int(item["target_seconds"])
        if target_sec < 300:
            raise ValueError("SLA target_seconds must be at least 300 seconds (5 minutes).")
        esc_sec = int(item.get("escalate_before_seconds") or DEFAULT_SLA_CONFIG[tier]["escalate_before_seconds"])
        if esc_sec < 0:
            raise ValueError("escalate_before_seconds must be non-negative.")

        existing = (
            db.query(SLAPolicyRecord)
            .filter(SLAPolicyRecord.org_id == org_id, SLAPolicyRecord.severity_tier == tier)
            .first()
        )
        if existing:
            existing.target_seconds = target_sec
            existing.escalate_before_seconds = esc_sec
            existing.updated_by_user_id = actor_user_id
            existing.updated_at = now_ts
        else:
            db.add(
                SLAPolicyRecord(
                    id=f"slapol-{uuid.uuid4().hex[:12]}",
                    org_id=org_id,
                    severity_tier=tier,
                    target_seconds=target_sec,
                    escalate_before_seconds=esc_sec,
                    updated_by_user_id=actor_user_id,
                    created_at=now_ts,
                    updated_at=now_ts,
                )
            )
    db.commit()
    return get_org_sla_policies(db, org_id)


def create_notification_idempotent(
    db: Session,
    *,
    org_id: str,
    recipient_user_id: Optional[str],
    notification_type: str,
    title: str,
    message: str,
    finding_id: Optional[str] = None,
    dedupe_key: Optional[str] = None,
) -> Optional[NotificationRecord]:
    if not recipient_user_id:
        return None
    if dedupe_key:
        existing = (
            db.query(NotificationRecord)
            .filter(
                NotificationRecord.org_id == org_id,
                NotificationRecord.recipient_user_id == recipient_user_id,
                NotificationRecord.dedupe_key == dedupe_key,
            )
            .first()
        )
        if existing:
            return existing

    rec = NotificationRecord(
        id=f"ntf-{uuid.uuid4().hex[:12]}",
        org_id=org_id,
        recipient_user_id=recipient_user_id,
        finding_id=finding_id,
        notification_type=notification_type,
        dedupe_key=dedupe_key,
        title=title[:255],
        message=message,
        is_read=False,
        created_at=time.time(),
    )
    db.add(rec)
    db.flush()
    return rec


def _notify_org_admins_or_assignee(
    db: Session,
    *,
    org_id: str,
    finding: FindingRecord,
    notification_type: str,
    title: str,
    message: str,
    dedupe_prefix: str,
) -> None:
    recipients = set()
    if finding.assigned_to_user_id:
        recipients.add(finding.assigned_to_user_id)
    admins = (
        db.query(UserRecord.id)
        .filter(UserRecord.org_id == org_id, UserRecord.role == "ADMIN", UserRecord.is_active.is_(True))
        .all()
    )
    for (uid,) in admins:
        recipients.add(uid)

    for uid in recipients:
        create_notification_idempotent(
            db,
            org_id=org_id,
            recipient_user_id=uid,
            notification_type=notification_type,
            title=title,
            message=message,
            finding_id=finding.id,
            dedupe_key=f"{dedupe_prefix}:{uid}",
        )


def ensure_initial_sla_deadline(
    db: Session,
    finding: FindingRecord,
    actor_user_id: Optional[str] = None,
) -> float:
    """
    Sets `sla_due_at` ONCE based on `first_seen_at` + org policy target window.
    Preserves existing deadlines across reassignments.
    """
    if finding.sla_due_at is not None:
        return finding.sla_due_at

    policies = get_org_sla_policies(db, finding.org_id)
    tier = effective_finding_severity(finding)
    target_sec = policies[tier]["target_seconds"]
    base_ts = finding.first_seen_at or time.time()
    due_ts = base_ts + target_sec
    finding.sla_due_at = due_ts
    finding.sla_days = max(1, int(round(float(target_sec) / 86400.0)))
    db.add(
        SLAHistoryRecord(
            id=f"slah-{uuid.uuid4().hex[:12]}",
            org_id=finding.org_id,
            finding_id=finding.id,
            event_type="DEADLINE_SET",
            old_due_at=None,
            new_due_at=due_ts,
            reason=f"Initial SLA applied for severity tier {tier} ({target_sec}s).",
            actor_user_id=actor_user_id,
            created_at=time.time(),
        )
    )
    db.flush()
    return due_ts


def recalculate_sla_on_reopen(
    db: Session,
    finding: FindingRecord,
    *,
    now_ts: Optional[float] = None,
    reason: str,
    actor_user_id: Optional[str] = None,
) -> float:
    """
    Recalculates the active SLA deadline from `now_ts` when a previously CLOSED or
    VERIFIED finding reappears, using the authoritative FM-04 severity policy while
    preserving all prior SLAHistoryRecord entries.
    """
    ts = now_ts if now_ts is not None else time.time()
    policies = get_org_sla_policies(db, finding.org_id)
    tier = effective_finding_severity(finding)
    target_sec = policies[tier]["target_seconds"]
    old_due = finding.sla_due_at
    new_due = ts + target_sec

    finding.sla_due_at = new_due
    finding.sla_days = max(1, int(round(float(target_sec) / 86400.0)))
    finding.sla_paused_at = None
    finding.sla_breached = False
    finding.remediation_priority_level = tier

    db.add(
        SLAHistoryRecord(
            id=f"slah-{uuid.uuid4().hex[:12]}",
            org_id=finding.org_id,
            finding_id=finding.id,
            event_type="SLA_RECALCULATED_ON_REOPEN",
            old_due_at=old_due,
            new_due_at=new_due,
            reason=f"{reason} (tier={tier}, window={target_sec}s)",
            actor_user_id=actor_user_id,
            created_at=ts,
        )
    )
    db.flush()
    return new_due


def pause_finding_sla(
    db: Session,
    finding: FindingRecord,
    actor_user_id: Optional[str],
    reason: str,
) -> None:
    if finding.sla_paused_at is not None:
        return
    now_ts = time.time()
    finding.sla_paused_at = now_ts
    db.add(
        SLAHistoryRecord(
            id=f"slah-{uuid.uuid4().hex[:12]}",
            org_id=finding.org_id,
            finding_id=finding.id,
            event_type="SLA_PAUSED",
            old_due_at=finding.sla_due_at,
            new_due_at=finding.sla_due_at,
            reason=reason,
            actor_user_id=actor_user_id,
            created_at=now_ts,
        )
    )


def resume_finding_sla(
    db: Session,
    finding: FindingRecord,
    actor_user_id: Optional[str],
    reason: str,
) -> None:
    if finding.sla_paused_at is None:
        return
    now_ts = time.time()
    paused_delta = max(0.0, now_ts - finding.sla_paused_at)
    finding.sla_accumulated_pause_seconds = (finding.sla_accumulated_pause_seconds or 0.0) + paused_delta
    old_due = finding.sla_due_at
    new_due = (old_due + paused_delta) if old_due is not None else None
    finding.sla_due_at = new_due
    finding.sla_paused_at = None
    if new_due is not None and new_due > now_ts:
        finding.sla_breached = False
    db.add(
        SLAHistoryRecord(
            id=f"slah-{uuid.uuid4().hex[:12]}",
            org_id=finding.org_id,
            finding_id=finding.id,
            event_type="SLA_RESUMED",
            old_due_at=old_due,
            new_due_at=new_due,
            reason=f"{reason} (extended deadline by {round(paused_delta, 1)}s pause duration)",
            actor_user_id=actor_user_id,
            created_at=now_ts,
        )
    )


def compute_sla_snapshot(finding: FindingRecord, now_ts: Optional[float] = None) -> Dict[str, Any]:
    ts = now_ts if now_ts is not None else time.time()
    due_at = finding.sla_due_at
    is_paused = finding.sla_paused_at is not None
    status = str(finding.status or "DISCOVERED").upper()
    if due_at is None:
        return {
            "due_at": None,
            "remaining_seconds": None,
            "is_overdue": False,
            "is_paused": is_paused,
            "sla_breached": bool(finding.sla_breached),
        }
    if status in TERMINAL_OR_EXEMPT_SLA_STATUSES:
        return {
            "due_at": due_at,
            "remaining_seconds": 0.0 if finding.closed_at or finding.verified_at else max(0.0, due_at - ts),
            "is_overdue": bool(finding.sla_breached),
            "is_paused": is_paused,
            "sla_breached": bool(finding.sla_breached),
        }

    ref_ts = finding.sla_paused_at if is_paused and finding.sla_paused_at is not None else ts
    remaining = due_at - ref_ts
    return {
        "due_at": due_at,
        "remaining_seconds": round(remaining, 1),
        "is_overdue": remaining < 0 and not is_paused,
        "is_paused": is_paused,
        "sla_breached": bool(finding.sla_breached) or (remaining < 0 and not is_paused),
    }


def evaluate_org_slas_and_expiries(db: Session, org_id: str, now_ts: Optional[float] = None) -> Dict[str, int]:
    """
    Evaluates open findings for SLA escalation warnings & breaches and expires stale
    risk acceptance approvals, creating idempotent notifications and audit records.
    """
    ts = now_ts if now_ts is not None else time.time()
    policies = get_org_sla_policies(db, org_id)

    breaches_detected = 0
    warnings_sent = 0
    expired_acceptances = 0

    max_esc = max(p["escalate_before_seconds"] for p in policies.values())
    open_findings = (
        db.query(FindingRecord)
        .filter(
            FindingRecord.org_id == org_id,
            ~FindingRecord.status.in_(tuple(TERMINAL_OR_EXEMPT_SLA_STATUSES)),
            FindingRecord.sla_due_at.isnot(None),
            FindingRecord.sla_paused_at.is_(None),
            or_(
                and_(FindingRecord.sla_due_at <= ts, FindingRecord.sla_breached.is_(False)),
                and_(FindingRecord.sla_due_at > ts, FindingRecord.sla_due_at <= ts + max_esc),
            ),
        )
        .all()
    )
    for fnd in open_findings:
        if fnd.sla_due_at is None or fnd.sla_paused_at is not None:
            continue
        remaining = fnd.sla_due_at - ts
        tier = effective_finding_severity(fnd)
        esc_window = policies[tier]["escalate_before_seconds"]

        if remaining <= 0 and not fnd.sla_breached:
            fnd.sla_breached = True
            breaches_detected += 1
            db.add(
                SLAHistoryRecord(
                    id=f"slah-{uuid.uuid4().hex[:12]}",
                    org_id=org_id,
                    finding_id=fnd.id,
                    event_type="SLA_BREACHED",
                    old_due_at=fnd.sla_due_at,
                    new_due_at=fnd.sla_due_at,
                    reason=f"SLA breached for {fnd.cve_id or fnd.package_name} ({tier}).",
                    actor_user_id=None,
                    created_at=ts,
                )
            )
            db.add(
                RemediationActivityRecord(
                    id=f"act-{uuid.uuid4().hex[:12]}",
                    org_id=org_id,
                    finding_id=fnd.id,
                    actor_user_id=None,
                    activity_type="SLA_BREACHED",
                    from_status=fnd.status,
                    to_status=fnd.status,
                    summary=f"SLA deadline breached ({tier}).",
                    metadata_json=json.dumps({"sla_due_at": fnd.sla_due_at}),
                    created_at=ts,
                )
            )
            _notify_org_admins_or_assignee(
                db,
                org_id=org_id,
                finding=fnd,
                notification_type="SLA_BREACH",
                title=f"SLA Breached: {fnd.cve_id or fnd.package_name}",
                message=f"Remediation SLA expired for {fnd.package_name} on asset {fnd.asset_id or 'unmapped'}.",
                dedupe_prefix=f"sla_breach:{fnd.id}:{int(fnd.sla_due_at)}",
            )
            record_audit_event(
                db=db,
                org_id=org_id,
                action="SLA_BREACHED",
                resource_type="finding",
                resource_id=fnd.id,
                cve_id=fnd.cve_id,
                asset_id=fnd.asset_id,
                metadata={"sla_due_at": fnd.sla_due_at, "severity_tier": tier},
                commit=False,
            )
        elif 0 < remaining <= esc_window:
            dedupe_prefix = f"sla_warn:{fnd.id}:{int(fnd.sla_due_at)}"
            before = db.query(NotificationRecord).filter(
                NotificationRecord.org_id == org_id,
                NotificationRecord.dedupe_key.like(f"{dedupe_prefix}:%"),
            ).first()
            if not before:
                warnings_sent += 1
                db.add(
                    SLAHistoryRecord(
                        id=f"slah-{uuid.uuid4().hex[:12]}",
                        org_id=org_id,
                        finding_id=fnd.id,
                        event_type="ESCALATION_WARNING",
                        old_due_at=fnd.sla_due_at,
                        new_due_at=fnd.sla_due_at,
                        reason=f"SLA deadline approaching ({round(remaining / 3600.0, 1)}h remaining).",
                        actor_user_id=None,
                        created_at=ts,
                    )
                )
                _notify_org_admins_or_assignee(
                    db,
                    org_id=org_id,
                    finding=fnd,
                    notification_type="SLA_APPROACHING",
                    title=f"SLA Approaching: {fnd.cve_id or fnd.package_name}",
                    message=f"Approximately {max(1, round(remaining / 3600.0, 1))}h remaining before SLA breach.",
                    dedupe_prefix=dedupe_prefix,
                )

    expired_reqs = (
        db.query(RiskAcceptanceRequestRecord)
        .filter(
            RiskAcceptanceRequestRecord.org_id == org_id,
            RiskAcceptanceRequestRecord.status == "APPROVED",
            RiskAcceptanceRequestRecord.expires_at <= ts,
        )
        .all()
    )
    for req in expired_reqs:
        req.status = "EXPIRED"
        expired_acceptances += 1
        fnd = (
            db.query(FindingRecord)
            .filter(FindingRecord.id == req.finding_id, FindingRecord.org_id == org_id)
            .first()
        )
        if fnd and fnd.status == "ACCEPTED_RISK":
            old_st = fnd.status
            fnd.status = "REOPENED"
            fnd.version = (fnd.version or 1) + 1
            fnd.updated_at = ts
            resume_finding_sla(db, fnd, actor_user_id=None, reason="Risk acceptance expired")
            db.add(
                RemediationActivityRecord(
                    id=f"act-{uuid.uuid4().hex[:12]}",
                    org_id=org_id,
                    finding_id=fnd.id,
                    actor_user_id=None,
                    activity_type="RISK_ACCEPTANCE_EXPIRED",
                    from_status=old_st,
                    to_status="REOPENED",
                    summary=f"Risk acceptance {req.id} expired; finding reopened for mandatory review.",
                    metadata_json=json.dumps({"risk_acceptance_id": req.id, "expired_at": req.expires_at}),
                    created_at=ts,
                )
            )
            _notify_org_admins_or_assignee(
                db,
                org_id=org_id,
                finding=fnd,
                notification_type="RISK_ACCEPTANCE_EXPIRED",
                title=f"Risk Acceptance Expired: {fnd.cve_id or fnd.package_name}",
                message=f"Risk acceptance exception expired and finding was reopened for review.",
                dedupe_prefix=f"risk_exp:{req.id}",
            )
            record_audit_event(
                db=db,
                org_id=org_id,
                action="RISK_ACCEPTANCE_EXPIRED",
                resource_type="risk_acceptance",
                resource_id=req.id,
                cve_id=fnd.cve_id,
                asset_id=fnd.asset_id,
                metadata={"finding_id": fnd.id, "expires_at": req.expires_at},
                commit=False,
            )

    if breaches_detected or warnings_sent or expired_acceptances:
        db.commit()

    return {
        "breaches_detected": breaches_detected,
        "warnings_sent": warnings_sent,
        "expired_acceptances": expired_acceptances,
    }
