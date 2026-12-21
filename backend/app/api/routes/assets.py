import json
import time
import uuid
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, HTTPException, Depends, Query, Request, Response
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.core.auth import ROLE_ADMIN, get_current_user, require_roles
from backend.app.schemas.asset import (
    AssetCreateRequest,
    AssetUpdateRequest,
    AssetResponse,
    AssetDetailResponse,
    AssetHistoryEvent,
    PagedAssetResponse,
)
from backend.app.db.session import get_db
from backend.app.db.models import (
    AssetRecord,
    UserRecord,
    FindingRecord,
    VulnerabilityAssetMapping,
    IngestionJobRecord,
    SBOMDocumentRecord,
    AuditLogRecord,
)
from backend.app.services.audit_service import record_audit_event
from backend.app.services.sla_service import (
    compute_sla_snapshot,
    is_active_finding_status,
    is_active_legacy_mapping_status,
    is_closed_finding_status,
    is_resolved_finding_status,
)
from src.asset_context.asset_model import AssetContext

router = APIRouter()

BUSINESS_CRITICALITY_SCORES = {
    "Low": 0.25,
    "Medium": 0.55,
    "High": 0.80,
    "Critical": 0.95,
}


def _parse_tags(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(x).strip() for x in parsed if str(x).strip()]
    except Exception:
        pass
    return [t.strip() for t in raw.split(",") if t.strip()]


def _asset_vuln_summary(db: Session, org_id: str, asset_id: str) -> Dict[str, Any]:
    findings = (
        db.query(FindingRecord)
        .filter(FindingRecord.org_id == org_id, FindingRecord.asset_id == asset_id)
        .all()
    )
    legacy_mappings = (
        db.query(VulnerabilityAssetMapping)
        .filter(
            VulnerabilityAssetMapping.org_id == org_id,
            VulnerabilityAssetMapping.asset_id == asset_id,
        )
        .all()
    )

    now_ts = time.time()
    open_findings = [f for f in findings if is_active_finding_status(f.status)]
    resolved_findings = [f for f in findings if is_resolved_finding_status(f.status)]
    closed_findings = [f for f in findings if is_closed_finding_status(f.status)]
    overdue_findings = [f for f in findings if compute_sla_snapshot(f, now_ts=now_ts)["is_overdue"]]
    kev_findings = [f for f in findings if f.is_kev]
    risk_scores = [f.contextual_risk_score for f in findings if f.contextual_risk_score is not None]

    # Include legacy queue mappings not duplicated in findings
    finding_cves = {f.cve_id for f in findings if f.cve_id}
    extra_legacy = [m for m in legacy_mappings if m.cve_id not in finding_cves]

    total_vulns = len(findings) + len(extra_legacy)
    open_count = len(open_findings) + len(
        [m for m in extra_legacy if is_active_legacy_mapping_status(m.status)]
    )

    return {
        "vulnerability_count": total_vulns,
        "open_findings_count": open_count,
        "resolved_findings_count": len(resolved_findings),
        "closed_findings_count": len(closed_findings),
        "overdue_findings_count": len(overdue_findings),
        "kev_findings_count": len(kev_findings),
        "max_risk_score": round(max(risk_scores), 4) if risk_scores else None,
        "avg_risk_score": round(sum(risk_scores) / len(risk_scores), 4) if risk_scores else None,
    }


def _record_to_response(rec: AssetRecord, db: Optional[Session] = None) -> AssetResponse:
    raw_software = rec.affected_software or "unknown"
    software_list = (
        [s.strip() for s in raw_software.split(",") if s.strip()]
        if isinstance(raw_software, str)
        else list(raw_software)
    )
    if not software_list:
        software_list = ["unknown"]

    ctx = AssetContext(
        asset_id=rec.asset_id,
        asset_name=rec.asset_name,
        asset_type=rec.asset_type,
        environment=rec.environment,
        criticality=rec.criticality if rec.criticality is not None else 0.50,
        internet_facing=bool(rec.internet_facing),
        contains_sensitive_data=bool(rec.contains_sensitive_data),
        business_criticality=rec.business_criticality or "Medium",
        affected_software=raw_software if isinstance(raw_software, str) else ",".join(raw_software),
        owner_team=rec.owner_team or "SecOps",
        patch_available=bool(rec.patch_available),
        operating_environment=rec.operating_environment or rec.operating_system or "Linux",
        is_simulated_demo_data=bool(rec.is_demo),
    )

    summary = (
        _asset_vuln_summary(db, rec.org_id, rec.asset_id)
        if db is not None
        else {
            "vulnerability_count": 0,
            "open_findings_count": 0,
            "resolved_findings_count": 0,
            "closed_findings_count": 0,
            "overdue_findings_count": 0,
            "kev_findings_count": 0,
            "max_risk_score": None,
            "avg_risk_score": None,
        }
    )

    return AssetResponse(
        asset_id=rec.asset_id,
        org_id=rec.org_id,
        asset_name=rec.asset_name,
        asset_type=rec.asset_type,
        hostname=rec.hostname,
        ip_address=rec.ip_address,
        operating_system=rec.operating_system or rec.operating_environment,
        environment=rec.environment,
        criticality=rec.criticality if rec.criticality is not None else 0.50,
        internet_facing=bool(rec.internet_facing),
        contains_sensitive_data=bool(rec.contains_sensitive_data),
        business_criticality=rec.business_criticality or "Medium",
        affected_software=software_list,
        owner=rec.owner,
        owner_team=rec.owner_team,
        business_unit=rec.business_unit,
        location=rec.location,
        description=rec.description,
        tags=_parse_tags(rec.tags_json),
        patch_available=bool(rec.patch_available),
        operating_environment=rec.operating_environment or rec.operating_system or "Linux",
        status=rec.status or "ACTIVE",
        composite_exposure_factor=round(ctx.composite_exposure_factor, 4),
        vulnerability_count=summary["vulnerability_count"],
        open_findings_count=summary["open_findings_count"],
        resolved_findings_count=summary["resolved_findings_count"],
        closed_findings_count=summary["closed_findings_count"],
        overdue_findings_count=summary["overdue_findings_count"],
        kev_findings_count=summary["kev_findings_count"],
        max_risk_score=summary["max_risk_score"],
        avg_risk_score=summary["avg_risk_score"],
        is_simulated_demo_data=bool(rec.is_demo),
        created_at=rec.created_at,
        updated_at=rec.updated_at,
        last_discovered_at=rec.last_discovered_at,
    )


def _query_assets(
    db: Session,
    org_id: str,
    q: Optional[str],
    environment: Optional[str],
    criticality: Optional[str],
    asset_type: Optional[str],
    include_archived: bool,
    sort_by: str,
    sort_dir: str,
):
    query = db.query(AssetRecord).filter(AssetRecord.org_id == org_id)
    if not include_archived:
        query = query.filter(AssetRecord.status != "ARCHIVED")
    if environment and environment.upper() != "ALL":
        query = query.filter(AssetRecord.environment == environment)
    if criticality and criticality.upper() != "ALL":
        query = query.filter(AssetRecord.business_criticality == criticality)
    if asset_type and asset_type.upper() != "ALL":
        query = query.filter(AssetRecord.asset_type == asset_type)
    if q and q.strip():
        pattern = f"%{q.strip()}%"
        query = query.filter(
            or_(
                AssetRecord.asset_id.ilike(pattern),
                AssetRecord.asset_name.ilike(pattern),
                AssetRecord.hostname.ilike(pattern),
                AssetRecord.ip_address.ilike(pattern),
                AssetRecord.owner_team.ilike(pattern),
                AssetRecord.business_unit.ilike(pattern),
                AssetRecord.affected_software.ilike(pattern),
            )
        )

    sort_map = {
        "name": AssetRecord.asset_name,
        "criticality": AssetRecord.criticality,
        "environment": AssetRecord.environment,
        "created_at": AssetRecord.created_at,
        "updated_at": AssetRecord.updated_at,
    }
    sort_col = sort_map.get(sort_by, AssetRecord.criticality)
    query = query.order_by(sort_col.asc() if sort_dir.lower() == "asc" else sort_col.desc())
    return query


@router.get("/assets", response_model=List[AssetResponse])
def list_assets(
    response: Response,
    q: Optional[str] = Query(None, description="Search by name, ID, hostname, IP, software, or team"),
    environment: Optional[str] = Query(None),
    criticality: Optional[str] = Query(None, description="Filter by business_criticality (Low/Medium/High/Critical)"),
    asset_type: Optional[str] = Query(None),
    include_archived: bool = Query(False),
    sort_by: str = Query("criticality"),
    sort_dir: str = Query("desc"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Lists enterprise assets belonging to the authenticated user's organization."""
    query = _query_assets(
        db, current_user.org_id, q, environment, criticality, asset_type, include_archived, sort_by, sort_dir
    )
    total = query.count()
    response.headers["X-Total-Count"] = str(total)
    records = query.offset((page - 1) * page_size).limit(page_size).all()
    return [_record_to_response(r, db=db) for r in records]


@router.get("/assets/paged", response_model=PagedAssetResponse)
def list_assets_paged(
    q: Optional[str] = Query(None),
    environment: Optional[str] = Query(None),
    criticality: Optional[str] = Query(None),
    asset_type: Optional[str] = Query(None),
    include_archived: bool = Query(False),
    sort_by: str = Query("criticality"),
    sort_dir: str = Query("desc"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Paginated asset inventory response with total count."""
    query = _query_assets(
        db, current_user.org_id, q, environment, criticality, asset_type, include_archived, sort_by, sort_dir
    )
    total = query.count()
    records = query.offset((page - 1) * page_size).limit(page_size).all()
    return PagedAssetResponse(
        items=[_record_to_response(r, db=db) for r in records],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/assets/{asset_id}", response_model=AssetDetailResponse)
def get_asset(
    asset_id: str,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieves full asset profile, vulnerability summary, and recent history."""
    rec = (
        db.query(AssetRecord)
        .filter(AssetRecord.asset_id == asset_id, AssetRecord.org_id == current_user.org_id)
        .first()
    )
    if not rec:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found in inventory.")

    base = _record_to_response(rec, db=db)
    scan_count = (
        db.query(IngestionJobRecord)
        .filter(
            IngestionJobRecord.org_id == current_user.org_id,
            IngestionJobRecord.asset_id == rec.asset_id,
            IngestionJobRecord.ingestion_type.like("SCAN_%"),
        )
        .count()
    )
    sbom_count = (
        db.query(SBOMDocumentRecord)
        .filter(
            SBOMDocumentRecord.org_id == current_user.org_id,
            SBOMDocumentRecord.asset_id == rec.asset_id,
        )
        .count()
    )
    history_rows = (
        db.query(AuditLogRecord)
        .filter(
            AuditLogRecord.org_id == current_user.org_id,
            or_(
                AuditLogRecord.asset_id == rec.asset_id,
                AuditLogRecord.resource_id == rec.asset_id,
            ),
        )
        .order_by(AuditLogRecord.timestamp.desc())
        .limit(15)
        .all()
    )
    history: List[AssetHistoryEvent] = []
    for h in history_rows:
        meta = {}
        raw = h.metadata_json or h.details_json
        if raw:
            try:
                meta = json.loads(raw)
            except Exception:
                meta = {}
        history.append(
            AssetHistoryEvent(
                action=h.action or h.event_type,
                user_id=h.user_id,
                timestamp=h.timestamp or 0.0,
                metadata=meta,
            )
        )

    return AssetDetailResponse(
        **base.model_dump(),
        scan_count=scan_count,
        sbom_count=sbom_count,
        recent_history=history,
    )


def _check_org_asset_duplicates(
    db: Session,
    org_id: str,
    target_asset_id: str,
    asset_name: str,
    hostname: Optional[str],
) -> None:
    dup_name = (
        db.query(AssetRecord)
        .filter(
            AssetRecord.org_id == org_id,
            AssetRecord.asset_name == asset_name,
            AssetRecord.asset_id != target_asset_id,
            AssetRecord.status != "ARCHIVED",
        )
        .first()
    )
    if dup_name:
        raise HTTPException(
            status_code=409,
            detail=f"An active asset named '{asset_name}' already exists in this organization ({dup_name.asset_id}).",
        )
    if hostname and hostname.strip():
        dup_host = (
            db.query(AssetRecord)
            .filter(
                AssetRecord.org_id == org_id,
                AssetRecord.hostname == hostname.strip(),
                AssetRecord.asset_id != target_asset_id,
                AssetRecord.status != "ARCHIVED",
            )
            .first()
        )
        if dup_host:
            raise HTTPException(
                status_code=409,
                detail=f"An active asset with hostname '{hostname.strip()}' already exists ({dup_host.asset_id}).",
            )


@router.post("/assets", response_model=AssetResponse, status_code=201)
def create_asset(
    payload: AssetCreateRequest,
    request: Request,
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
    db: Session = Depends(get_db),
):
    """Registers a new organization-owned asset in the inventory (ADMIN only)."""
    resolved_id = (payload.asset_id or f"AST-{uuid.uuid4().hex[:10].upper()}").strip()
    existing = (
        db.query(AssetRecord)
        .filter(AssetRecord.org_id == current_user.org_id, AssetRecord.asset_id == resolved_id)
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"An asset with ID '{resolved_id}' already exists in this organization.",
        )

    _check_org_asset_duplicates(
        db,
        current_user.org_id,
        resolved_id,
        payload.asset_name.strip(),
        payload.hostname,
    )

    software_str = ", ".join(s.strip() for s in payload.affected_software if s and s.strip()) or "unknown"
    tags_str = json.dumps([t.strip() for t in payload.tags if t and t.strip()])
    crit_val = (
        payload.criticality
        if payload.criticality is not None
        else BUSINESS_CRITICALITY_SCORES.get(payload.business_criticality, 0.55)
    )
    now_ts = time.time()

    action = "ASSET_CREATE"
    rec = AssetRecord(
        asset_id=resolved_id,
        org_id=current_user.org_id,
        asset_name=payload.asset_name.strip(),
        asset_type=payload.asset_type,
        hostname=payload.hostname.strip() if payload.hostname else None,
        ip_address=payload.ip_address.strip() if payload.ip_address else None,
        operating_system=payload.operating_system or payload.operating_environment,
        environment=payload.environment,
        criticality=crit_val,
        internet_facing=payload.internet_facing,
        contains_sensitive_data=payload.contains_sensitive_data,
        business_criticality=payload.business_criticality,
        affected_software=software_str,
        owner=payload.owner,
        owner_team=payload.owner_team or "SecOps",
        business_unit=payload.business_unit,
        location=payload.location,
        description=payload.description,
        tags_json=tags_str,
        patch_available=payload.patch_available,
        operating_environment=payload.operating_system or payload.operating_environment,
        status="ACTIVE",
        is_demo=payload.is_simulated_demo_data,
        created_at=now_ts,
        updated_at=now_ts,
    )
    db.add(rec)

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=f"An asset with ID '{resolved_id}', name '{payload.asset_name.strip()}', or hostname already exists in this organization.",
        )
    db.refresh(rec)

    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action=action,
        resource_type="asset",
        resource_id=rec.asset_id,
        asset_id=rec.asset_id,
        metadata={
            "asset_name": rec.asset_name,
            "asset_type": rec.asset_type,
            "environment": rec.environment,
            "business_criticality": rec.business_criticality,
        },
        ip_address=request.client.host if request.client else None,
    )
    return _record_to_response(rec, db=db)


@router.patch("/assets/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: str,
    payload: AssetUpdateRequest,
    request: Request,
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
    db: Session = Depends(get_db),
):
    """Partially updates an organization-owned asset (ADMIN only)."""
    rec = (
        db.query(AssetRecord)
        .filter(AssetRecord.asset_id == asset_id, AssetRecord.org_id == current_user.org_id)
        .first()
    )
    if not rec:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found in inventory.")

    next_name = payload.asset_name.strip() if payload.asset_name is not None else rec.asset_name
    next_host = payload.hostname.strip() if payload.hostname is not None else rec.hostname
    _check_org_asset_duplicates(db, current_user.org_id, asset_id, next_name, next_host)

    updates = payload.model_dump(exclude_unset=True)
    if "affected_software" in updates and updates["affected_software"] is not None:
        rec.affected_software = ", ".join(s.strip() for s in updates.pop("affected_software") if s.strip()) or "unknown"
    if "tags" in updates and updates["tags"] is not None:
        rec.tags_json = json.dumps([t.strip() for t in updates.pop("tags") if t.strip()])
    if "business_criticality" in updates and "criticality" not in updates:
        rec.criticality = BUSINESS_CRITICALITY_SCORES.get(updates["business_criticality"], rec.criticality)
    if "operating_system" in updates and updates["operating_system"]:
        rec.operating_environment = updates["operating_system"]

    for field, value in updates.items():
        setattr(rec, field, value.strip() if isinstance(value, str) else value)

    rec.updated_at = time.time()
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=f"Another active asset with name '{next_name}' or hostname '{next_host}' already exists in this organization.",
        )
    db.refresh(rec)

    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="ASSET_UPDATE",
        resource_type="asset",
        resource_id=rec.asset_id,
        asset_id=rec.asset_id,
        metadata={"updated_fields": list(payload.model_dump(exclude_unset=True).keys())},
        ip_address=request.client.host if request.client else None,
    )
    return _record_to_response(rec, db=db)


@router.delete("/assets/{asset_id}")
def archive_asset(
    asset_id: str,
    request: Request,
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
    db: Session = Depends(get_db),
):
    """Safely archives an asset without destroying linked findings or audit history (ADMIN only)."""
    rec = (
        db.query(AssetRecord)
        .filter(AssetRecord.asset_id == asset_id, AssetRecord.org_id == current_user.org_id)
        .first()
    )
    if not rec:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found in inventory.")

    rec.status = "ARCHIVED"
    rec.updated_at = time.time()
    db.commit()

    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="ASSET_ARCHIVE",
        resource_type="asset",
        resource_id=rec.asset_id,
        asset_id=rec.asset_id,
        metadata={"asset_name": rec.asset_name, "status": "ARCHIVED"},
        ip_address=request.client.host if request.client else None,
    )
    return {"asset_id": rec.asset_id, "status": "ARCHIVED", "message": "Asset archived safely."}
