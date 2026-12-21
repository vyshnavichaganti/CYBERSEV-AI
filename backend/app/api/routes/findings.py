import json
import time
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.app.core.auth import ROLE_ADMIN, ROLE_SECURITY_ANALYST, get_current_user, require_roles
from backend.app.db.models import AssetRecord, FindingRecord, UserRecord
from backend.app.db.session import get_db
from backend.app.schemas.finding import (
    AssignAssetRequest,
    FindingDetailResponse,
    FindingResponse,
    PagedFindingResponse,
)
from backend.app.services.audit_service import record_audit_event
from backend.app.services.ingestion_service import recalculate_finding_context
from backend.app.services.sla_service import (
    TERMINAL_OR_EXEMPT_SLA_STATUSES,
    compute_sla_snapshot,
    evaluate_org_slas_and_expiries,
)
from src.ingestion.correlation import compute_correlation_key, merge_finding_provenance

router = APIRouter()


def _safe_json(text: Optional[str], default: Any) -> Any:
    if not text:
        return default
    try:
        return json.loads(text)
    except Exception:
        return default


def _extract_source_names(sources_raw: Any, fallback_source: str) -> List[str]:
    if not isinstance(sources_raw, list) or not sources_raw:
        return [fallback_source]
    ordered: List[str] = []
    seen = set()
    for item in sources_raw:
        name = item.get("scanner_source") if isinstance(item, dict) else str(item)
        if name and name not in seen:
            seen.add(name)
            ordered.append(name)
    return ordered or [fallback_source]


def _user_name_map(db: Session, org_id: str) -> Dict[str, str]:
    rows = db.query(UserRecord.id, UserRecord.full_name).filter(UserRecord.org_id == org_id).all()
    return {uid: name for uid, name in rows}


def _serialize_finding(
    fnd: FindingRecord,
    asset_names: Dict[str, str],
    user_names: Optional[Dict[str, str]] = None,
) -> FindingResponse:
    raw_sources = _safe_json(fnd.sources_json, [])
    sla_snap = compute_sla_snapshot(fnd)
    u_map = user_names or {}
    return FindingResponse(
        id=fnd.id,
        org_id=fnd.org_id,
        asset_id=fnd.asset_id,
        asset_name=asset_names.get(fnd.asset_id) if fnd.asset_id else None,
        cve_id=fnd.cve_id,
        advisory_id=fnd.advisory_id,
        package_name=fnd.package_name,
        package_ecosystem=fnd.package_ecosystem,
        installed_version=fnd.installed_version,
        fixed_version=fnd.fixed_version,
        purl=fnd.purl,
        cpe=fnd.cpe,
        scanner_source=fnd.scanner_source,
        sources=_extract_source_names(raw_sources, fnd.scanner_source),
        scanner_severity=fnd.scanner_severity,
        title=fnd.title,
        description=fnd.description,
        cvss_score=fnd.cvss_score,
        cvss_severity=fnd.cvss_severity,
        cvss_vector=fnd.cvss_vector,
        cwe_ids=_safe_json(fnd.cwe_ids_json, []),
        epss_score=fnd.epss_score,
        epss_percentile=fnd.epss_percentile,
        is_kev=bool(fnd.is_kev),
        ml_predicted_severity=fnd.ml_predicted_severity,
        ml_confidence=fnd.ml_confidence,
        ml_eligibility=fnd.ml_eligibility,
        contextual_risk_score=fnd.contextual_risk_score,
        contextual_risk_band=fnd.contextual_risk_band,
        remediation_priority=fnd.remediation_priority,
        remediation_urgency=fnd.remediation_urgency,
        sla_days=fnd.sla_days,
        correlation_confidence=fnd.correlation_confidence if fnd.correlation_confidence is not None else 1.0,
        correlation_method=fnd.correlation_method,
        status=fnd.status,
        scan_id=fnd.scan_id,
        assigned_to_user_id=fnd.assigned_to_user_id,
        assignee_name=u_map.get(fnd.assigned_to_user_id) if fnd.assigned_to_user_id else None,
        owner_team=fnd.owner_team,
        remediation_priority_level=fnd.remediation_priority_level,
        remediation_instructions=fnd.remediation_instructions,
        sla_due_at=sla_snap["due_at"],
        sla_remaining_seconds=sla_snap["remaining_seconds"],
        sla_is_overdue=sla_snap["is_overdue"],
        sla_is_paused=sla_snap["is_paused"],
        sla_breached=sla_snap["sla_breached"],
        verified_at=fnd.verified_at,
        closed_at=fnd.closed_at,
        version=fnd.version or 1,
        first_seen_at=fnd.first_seen_at,
        last_seen_at=fnd.last_seen_at,
        created_at=fnd.created_at,
        updated_at=fnd.updated_at,
    )


def _asset_name_map(db: Session, org_id: str) -> Dict[str, str]:
    rows = db.query(AssetRecord.asset_id, AssetRecord.asset_name).filter(AssetRecord.org_id == org_id).all()
    return {aid: name for aid, name in rows}


def _query_findings_filtered(
    db: Session,
    org_id: str,
    *,
    search: Optional[str] = None,
    severity: Optional[str] = None,
    asset_id: Optional[str] = None,
    scanner_source: Optional[str] = None,
    cve_id: Optional[str] = None,
    is_kev: Optional[bool] = None,
    priority: Optional[str] = None,
    status_filter: Optional[str] = None,
    assigned_to_user_id: Optional[str] = None,
    overdue_only: Optional[bool] = None,
    sort_by: str = "risk_desc",
    page: int = 1,
    page_size: int = 25,
) -> PagedFindingResponse:
    evaluate_org_slas_and_expiries(db, org_id)
    q = db.query(FindingRecord).filter(FindingRecord.org_id == org_id)

    if search:
        term = f"%{search.strip()}%"
        q = q.filter(
            or_(
                FindingRecord.cve_id.ilike(term),
                FindingRecord.package_name.ilike(term),
                FindingRecord.title.ilike(term),
            )
        )
    if severity:
        sev_upper = severity.strip().upper()
        q = q.filter(
            or_(
                FindingRecord.ml_predicted_severity == sev_upper,
                FindingRecord.cvss_severity == sev_upper,
                FindingRecord.scanner_severity == sev_upper,
            )
        )
    if asset_id:
        if asset_id == "__UNMAPPED__":
            q = q.filter(FindingRecord.asset_id.is_(None))
        else:
            q = q.filter(FindingRecord.asset_id == asset_id)
    if scanner_source:
        q = q.filter(FindingRecord.scanner_source == scanner_source)
    if cve_id:
        q = q.filter(FindingRecord.cve_id == cve_id.strip().upper())
    if is_kev is not None:
        q = q.filter(FindingRecord.is_kev.is_(is_kev))
    if priority:
        q = q.filter(FindingRecord.remediation_priority == priority)
    if status_filter:
        st_clean = status_filter.strip().upper()
        if st_clean in ("DISCOVERED", "OPEN"):
            q = q.filter(FindingRecord.status.in_(("DISCOVERED", "OPEN")))
        else:
            q = q.filter(FindingRecord.status == st_clean)
    if assigned_to_user_id:
        if assigned_to_user_id == "__UNASSIGNED__":
            q = q.filter(FindingRecord.assigned_to_user_id.is_(None))
        else:
            q = q.filter(FindingRecord.assigned_to_user_id == assigned_to_user_id)
    if overdue_only:
        q = q.filter(
            or_(
                FindingRecord.sla_breached.is_(True),
                (~FindingRecord.status.in_(tuple(TERMINAL_OR_EXEMPT_SLA_STATUSES)))
                & FindingRecord.sla_due_at.isnot(None)
                & (FindingRecord.sla_due_at < time.time())
                & FindingRecord.sla_paused_at.is_(None),
            )
        )

    if sort_by == "risk_asc":
        q = q.order_by(FindingRecord.contextual_risk_score.asc(), FindingRecord.last_seen_at.desc())
    elif sort_by == "epss_desc":
        q = q.order_by(FindingRecord.epss_score.desc(), FindingRecord.last_seen_at.desc())
    elif sort_by == "due_asc":
        q = q.order_by(FindingRecord.sla_due_at.asc(), FindingRecord.contextual_risk_score.desc())
    elif sort_by == "last_seen_desc":
        q = q.order_by(FindingRecord.last_seen_at.desc())
    else:
        q = q.order_by(FindingRecord.contextual_risk_score.desc(), FindingRecord.last_seen_at.desc())

    total = q.count()
    rows = q.offset((page - 1) * page_size).limit(page_size).all()
    names = _asset_name_map(db, org_id)
    u_names = _user_name_map(db, org_id)
    return PagedFindingResponse(
        items=[_serialize_finding(r, names, u_names) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/findings", response_model=PagedFindingResponse)
async def list_findings(
    search: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    asset_id: Optional[str] = Query(None),
    scanner_source: Optional[str] = Query(None),
    cve_id: Optional[str] = Query(None),
    is_kev: Optional[bool] = Query(None),
    priority: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    assigned_to_user_id: Optional[str] = Query(None),
    overdue_only: Optional[bool] = Query(None),
    sort_by: str = Query("risk_desc"),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns normalized, correlated vulnerability findings scoped to the caller's organization."""
    return _query_findings_filtered(
        db,
        current_user.org_id,
        search=search,
        severity=severity,
        asset_id=asset_id,
        scanner_source=scanner_source,
        cve_id=cve_id,
        is_kev=is_kev,
        priority=priority,
        status_filter=status_filter,
        assigned_to_user_id=assigned_to_user_id,
        overdue_only=overdue_only,
        sort_by=sort_by,
        page=page,
        page_size=page_size,
    )


@router.get("/findings/{finding_id}", response_model=FindingDetailResponse)
async def get_finding_detail(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns full contextual risk explanation, provenance, threat intelligence, and recommendations for a finding."""
    evaluate_org_slas_and_expiries(db, current_user.org_id)
    fnd = (
        db.query(FindingRecord)
        .filter(FindingRecord.id == finding_id, FindingRecord.org_id == current_user.org_id)
        .first()
    )
    if not fnd:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")

    names = _asset_name_map(db, current_user.org_id)
    u_names = _user_name_map(db, current_user.org_id)
    base = _serialize_finding(fnd, names, u_names)

    asset_summary: Optional[Dict[str, Any]] = None
    if fnd.asset_id:
        asset_rec = (
            db.query(AssetRecord)
            .filter(AssetRecord.asset_id == fnd.asset_id, AssetRecord.org_id == current_user.org_id)
            .first()
        )
        if asset_rec:
            asset_summary = {
                "asset_id": asset_rec.asset_id,
                "asset_name": asset_rec.asset_name,
                "asset_type": asset_rec.asset_type,
                "environment": asset_rec.environment,
                "business_criticality": asset_rec.business_criticality,
                "criticality": asset_rec.criticality,
                "internet_facing": bool(asset_rec.internet_facing),
                "contains_sensitive_data": bool(asset_rec.contains_sensitive_data),
                "owner_team": asset_rec.owner_team,
                "hostname": asset_rec.hostname,
            }

    provenance = _safe_json(fnd.provenance_json, {})
    provenance["source_history"] = _safe_json(fnd.sources_json, [])
    return FindingDetailResponse(
        **base.model_dump(),
        explanation=_safe_json(fnd.explanation_json, {}),
        recommendation=_safe_json(fnd.recommendation_json, {}),
        provenance=provenance,
        source_references=_safe_json(fnd.source_references_json, []),
        asset_summary=asset_summary,
    )


@router.patch("/findings/{finding_id}/assign-asset", response_model=FindingDetailResponse)
async def assign_finding_asset(
    finding_id: str,
    payload: AssignAssetRequest,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Manually maps (or unmaps) a finding to an organization asset and recalculates contextual risk & priority."""
    fnd = (
        db.query(FindingRecord)
        .filter(FindingRecord.id == finding_id, FindingRecord.org_id == current_user.org_id)
        .first()
    )
    if not fnd:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")

    asset_rec: Optional[AssetRecord] = None
    target_asset_id = payload.asset_id.strip() if payload.asset_id and payload.asset_id.strip() else None
    if target_asset_id:
        asset_rec = (
            db.query(AssetRecord)
            .filter(
                AssetRecord.asset_id == target_asset_id,
                AssetRecord.org_id == current_user.org_id,
                AssetRecord.status != "ARCHIVED",
            )
            .first()
        )
        if not asset_rec:
            raise HTTPException(
                status_code=404,
                detail=f"Asset '{target_asset_id}' not found in your organization.",
            )

    new_corr_key = compute_correlation_key(
        asset_id=target_asset_id,
        cve_id=fnd.cve_id,
        advisory_id=fnd.advisory_id or fnd.cve_id or f"NOADV:{fnd.id}",
        package_name=fnd.package_name,
        installed_version=fnd.installed_version,
    )
    colliding = (
        db.query(FindingRecord)
        .filter(
            FindingRecord.org_id == current_user.org_id,
            FindingRecord.correlation_key == new_corr_key,
            FindingRecord.id != fnd.id,
        )
        .first()
    )
    if colliding:
        merged = merge_finding_provenance(
            colliding.sources_json,
            colliding.source_references_json,
            colliding.cwe_ids_json,
            {
                "scanner_source": fnd.scanner_source,
                "references": _safe_json(fnd.source_references_json, []),
                "cwe_ids": _safe_json(fnd.cwe_ids_json, []),
            },
            fnd.scan_id or "manual-merge",
        )
        colliding.sources_json = merged["sources_json"]
        colliding.source_references_json = merged["source_references_json"]
        colliding.cwe_ids_json = merged["cwe_ids_json"]
        colliding.last_seen_at = max(colliding.last_seen_at, fnd.last_seen_at)
        colliding.updated_at = time.time()
        db.delete(fnd)
        db.flush()
        target = recalculate_finding_context(db, colliding, asset_rec)
    else:
        fnd.correlation_key = new_corr_key
        target = recalculate_finding_context(db, fnd, asset_rec)

    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="FINDING_ASSET_ASSIGNED",
        resource_type="finding",
        resource_id=target.id,
        cve_id=target.cve_id,
        asset_id=target_asset_id,
        metadata={"new_asset_id": target_asset_id},
    )
    return await get_finding_detail(target.id, db=db, current_user=current_user)


@router.get("/assets/{asset_id}/findings", response_model=PagedFindingResponse)
async def list_asset_findings(
    asset_id: str,
    search: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    priority: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Lists normalized vulnerability findings associated with a specific organization asset."""
    asset = (
        db.query(AssetRecord)
        .filter(AssetRecord.asset_id == asset_id, AssetRecord.org_id == current_user.org_id)
        .first()
    )
    if not asset:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found.")

    return _query_findings_filtered(
        db,
        current_user.org_id,
        search=search,
        severity=severity,
        asset_id=asset_id,
        priority=priority,
        status_filter=status_filter,
        page=page,
        page_size=page_size,
    )
