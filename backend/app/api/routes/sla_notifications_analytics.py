import time
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.app.core.auth import ROLE_ADMIN, get_current_user, require_roles
from backend.app.db.models import FindingRecord, NotificationRecord, SLAHistoryRecord, UserRecord
from backend.app.db.session import get_db
from backend.app.schemas.remediation import (
    NotificationResponse,
    PagedNotificationResponse,
    RemediationAnalyticsResponse,
    SLAHistoryResponse,
    SLAOverviewResponse,
    SLAPolicyItem,
    SLAPolicyUpdateRequest,
)
from backend.app.services.analytics_service import (
    _normalized_filters_dict,
    get_advanced_remediation_analytics,
)
from backend.app.services.audit_service import record_audit_event
from backend.app.services.sla_service import (
    TERMINAL_OR_EXEMPT_SLA_STATUSES,
    compute_sla_snapshot,
    effective_finding_severity,
    evaluate_org_slas_and_expiries,
    get_org_sla_policies,
    upsert_org_sla_policies,
)

router = APIRouter()


@router.get("/sla/policies", response_model=List[SLAPolicyItem])
async def get_sla_policies_endpoint(
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns configured (or default) SLA remediation policies for the caller's organization."""
    pol_map = get_org_sla_policies(db, current_user.org_id)
    return [
        SLAPolicyItem(**pol_map[tier])
        for tier in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    ]


@router.put("/sla/policies", response_model=List[SLAPolicyItem])
async def update_sla_policies_endpoint(
    payload: SLAPolicyUpdateRequest,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
):
    """Updates organization-specific SLA target durations and escalation windows (ADMIN only)."""
    try:
        updated = upsert_org_sla_policies(
            db,
            org_id=current_user.org_id,
            updates=[p.model_dump() for p in payload.policies],
            actor_user_id=current_user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="SLA_POLICY_UPDATED",
        resource_type="sla_policy",
        resource_id=current_user.org_id,
        metadata={"tiers": [p.severity_tier for p in payload.policies]},
    )
    return [SLAPolicyItem(**updated[tier]) for tier in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]


@router.get("/sla/overview", response_model=SLAOverviewResponse)
async def get_sla_overview_endpoint(
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Evaluates live SLA deadlines/expiries and summarizes SLA health for the organization."""
    evaluate_org_slas_and_expiries(db, current_user.org_id)
    now_ts = time.time()
    policies = get_org_sla_policies(db, current_user.org_id)
    rows = db.query(FindingRecord).filter(FindingRecord.org_id == current_user.org_id).all()

    total_tracked = 0
    compliant_count = 0
    approaching_count = 0
    overdue_count = 0
    breached_count = 0
    paused_count = 0

    for f in rows:
        st = (f.status or "DISCOVERED").upper()
        if f.sla_due_at is None or st in ("ACCEPTED_RISK", "FALSE_POSITIVE"):
            continue
        total_tracked += 1
        snap = compute_sla_snapshot(f, now_ts=now_ts)
        if snap["is_paused"]:
            paused_count += 1
        if snap["is_overdue"]:
            overdue_count += 1
        if snap["sla_breached"]:
            breached_count += 1
        elif not snap["is_overdue"]:
            compliant_count += 1
            tier = effective_finding_severity(f)
            esc_window = policies[tier]["escalate_before_seconds"]
            if (
                st not in TERMINAL_OR_EXEMPT_SLA_STATUSES
                and not snap["is_paused"]
                and snap["remaining_seconds"] is not None
                and 0 < snap["remaining_seconds"] <= esc_window
            ):
                approaching_count += 1

    compliance_pct = (
        round((compliant_count / total_tracked) * 100.0, 2)
        if total_tracked > 0
        else None
    )
    return SLAOverviewResponse(
        org_id=current_user.org_id,
        total_tracked=total_tracked,
        compliant_count=compliant_count,
        approaching_deadline_count=approaching_count,
        overdue_count=overdue_count,
        breached_count=breached_count,
        paused_count=paused_count,
        compliance_percentage=compliance_pct,
    )


@router.get("/findings/{finding_id}/sla-history", response_model=List[SLAHistoryResponse])
async def get_finding_sla_history(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns SLA deadline assignment, pause/resume, escalation, and breach events for a finding."""
    fnd = (
        db.query(FindingRecord)
        .filter(FindingRecord.id == finding_id, FindingRecord.org_id == current_user.org_id)
        .first()
    )
    if not fnd:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")

    rows = (
        db.query(SLAHistoryRecord)
        .filter(
            SLAHistoryRecord.org_id == current_user.org_id,
            SLAHistoryRecord.finding_id == finding_id,
        )
        .order_by(SLAHistoryRecord.created_at.desc())
        .all()
    )
    return [
        SLAHistoryResponse(
            id=r.id,
            org_id=r.org_id,
            finding_id=r.finding_id,
            event_type=r.event_type,
            old_due_at=r.old_due_at,
            new_due_at=r.new_due_at,
            reason=r.reason,
            actor_user_id=r.actor_user_id,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.get("/notifications", response_model=PagedNotificationResponse)
async def list_notifications(
    unread_only: Optional[bool] = Query(False),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns persistent in-app notifications scoped strictly to the authenticated user and organization."""
    evaluate_org_slas_and_expiries(db, current_user.org_id)
    base_q = db.query(NotificationRecord).filter(
        NotificationRecord.org_id == current_user.org_id,
        NotificationRecord.recipient_user_id == current_user.id,
    )
    unread_count = base_q.filter(NotificationRecord.is_read.is_(False)).count()
    q = base_q.filter(NotificationRecord.is_read.is_(False)) if unread_only else base_q
    total = q.count()
    rows = q.order_by(NotificationRecord.created_at.desc()).limit(limit).all()
    return PagedNotificationResponse(
        items=[
            NotificationResponse(
                id=r.id,
                org_id=r.org_id,
                recipient_user_id=r.recipient_user_id,
                finding_id=r.finding_id,
                notification_type=r.notification_type,
                title=r.title,
                message=r.message,
                is_read=bool(r.is_read),
                read_at=r.read_at,
                created_at=r.created_at,
            )
            for r in rows
        ],
        total=total,
        unread_count=unread_count,
    )


@router.patch("/notifications/{notification_id}/read", response_model=NotificationResponse)
async def mark_notification_read(
    notification_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Marks a notification read if owned by the caller in the caller's organization."""
    rec = (
        db.query(NotificationRecord)
        .filter(
            NotificationRecord.id == notification_id,
            NotificationRecord.org_id == current_user.org_id,
            NotificationRecord.recipient_user_id == current_user.id,
        )
        .first()
    )
    if not rec:
        raise HTTPException(status_code=404, detail=f"Notification '{notification_id}' not found.")

    if not rec.is_read:
        rec.is_read = True
        rec.read_at = time.time()
        db.commit()
        db.refresh(rec)

    return NotificationResponse(
        id=rec.id,
        org_id=rec.org_id,
        recipient_user_id=rec.recipient_user_id,
        finding_id=rec.finding_id,
        notification_type=rec.notification_type,
        title=rec.title,
        message=rec.message,
        is_read=bool(rec.is_read),
        read_at=rec.read_at,
        created_at=rec.created_at,
    )


@router.get("/analytics/remediation", response_model=RemediationAnalyticsResponse)
async def get_remediation_analytics(
    start_ts: Optional[float] = Query(None),
    end_ts: Optional[float] = Query(None),
    severity: Optional[str] = Query(None),
    environment: Optional[str] = Query(None),
    asset_id: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    assigned_to_user_id: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns real DB-backed remediation analytics with filter support, median MTTR, SLA breach rate, and aging."""
    try:
        f_dict = _normalized_filters_dict(
            start_ts=start_ts,
            end_ts=end_ts,
            severity=severity,
            environment=environment,
            asset_id=asset_id,
            status=status_filter,
            assigned_to_user_id=assigned_to_user_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    data = get_advanced_remediation_analytics(db, current_user.org_id, f_dict)
    return RemediationAnalyticsResponse(**data)
