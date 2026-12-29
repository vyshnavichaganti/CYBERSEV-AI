import json
import os
import time
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from backend.app.core.auth import ROLE_ADMIN, ROLE_SECURITY_ANALYST, get_current_user, require_roles
from backend.app.db.models import GeneratedReportRecord, ReportScheduleRecord, UserRecord
from backend.app.db.session import get_db
from backend.app.schemas.reporting import (
    CreateScheduleRequest,
    GeneratedReportResponse,
    GenerateReportRequest,
    PagedReportHistoryResponse,
    ReportCatalogueItem,
    ReportScheduleResponse,
    UpdateScheduleRequest,
)
from backend.app.services import analytics_service
from backend.app.services.audit_service import record_audit_event
from backend.app.services.object_storage import (
    StorageError,
    StorageObjectNotFoundError,
    object_storage,
)
from backend.app.services.reporting_service import (
    ALLOWED_EXPORT_FORMATS,
    ALLOWED_FREQUENCIES,
    REPORT_CATALOGUE,
    create_report_schedule,
    generate_organization_report,
)

router = APIRouter()


def _safe_json(raw: Any, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def _serialize_report(r: GeneratedReportRecord) -> GeneratedReportResponse:
    return GeneratedReportResponse(
        id=r.id,
        org_id=r.org_id,
        schedule_id=r.schedule_id,
        generated_by_user_id=r.generated_by_user_id,
        report_type=r.report_type,
        export_format=r.export_format,
        title=r.title,
        filename=r.filename,
        file_hash=r.file_hash,
        file_size_bytes=r.file_size_bytes,
        filters=_safe_json(r.filters_json, {}),
        summary=_safe_json(r.summary_json, {}),
        data_freshness=_safe_json(r.data_freshness_json, {}),
        delivery_note=r.delivery_note,
        status=r.status,
        created_at=r.created_at,
    )


def _serialize_schedule(s: ReportScheduleRecord) -> ReportScheduleResponse:
    return ReportScheduleResponse(
        id=s.id,
        org_id=s.org_id,
        created_by_user_id=s.created_by_user_id,
        name=s.name,
        report_type=s.report_type,
        export_format=s.export_format,
        frequency=s.frequency,
        filters=_safe_json(s.filters_json, {}),
        is_enabled=bool(s.is_enabled),
        delivery_status=s.delivery_status,
        next_run_at=s.next_run_at,
        last_run_at=s.last_run_at,
        created_at=s.created_at,
        updated_at=s.updated_at,
    )


@router.get("/reports", response_model=List[ReportCatalogueItem])
async def list_report_catalogue(current_user: UserRecord = Depends(get_current_user)):
    """Returns supported report templates visible to the authenticated user."""
    _ = current_user
    return [
        ReportCatalogueItem(
            report_type=rtype,
            title=meta["title"],
            description=meta["description"],
            min_role=meta["min_role"],
        )
        for rtype, meta in REPORT_CATALOGUE.items()
    ]


@router.post("/reports/generate", response_model=GeneratedReportResponse, status_code=status.HTTP_201_CREATED)
async def generate_report_endpoint(
    payload: GenerateReportRequest,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Generates a downloadable PDF, CSV, or JSON report scoped strictly to the caller's organization."""
    try:
        f_dict = analytics_service._normalized_filters_dict(**payload.filters.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    rec = generate_organization_report(
        db,
        org_id=current_user.org_id,
        actor=current_user,
        report_type=payload.report_type,
        export_format=payload.export_format,
        filters=f_dict,
    )
    return _serialize_report(rec)


@router.get("/reports/history", response_model=PagedReportHistoryResponse)
async def list_report_history(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Lists previously generated report metadata for the caller's organization."""
    q = db.query(GeneratedReportRecord).filter(GeneratedReportRecord.org_id == current_user.org_id)
    if current_user.role != ROLE_ADMIN:
        q = q.filter(GeneratedReportRecord.report_type != "AUDIT_COMPLIANCE_ACTIVITY")
    total = q.count()
    rows = q.order_by(GeneratedReportRecord.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return PagedReportHistoryResponse(
        items=[_serialize_report(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/reports/schedules", response_model=List[ReportScheduleResponse])
async def list_schedules(
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Lists organization-scoped report schedule configurations."""
    q = db.query(ReportScheduleRecord).filter(ReportScheduleRecord.org_id == current_user.org_id)
    if current_user.role != ROLE_ADMIN:
        q = q.filter(ReportScheduleRecord.report_type != "AUDIT_COMPLIANCE_ACTIVITY")
    rows = q.order_by(ReportScheduleRecord.created_at.desc()).all()
    return [_serialize_schedule(s) for s in rows]


@router.post("/reports/schedules", response_model=ReportScheduleResponse, status_code=status.HTTP_201_CREATED)
async def create_schedule_endpoint(
    payload: CreateScheduleRequest,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Creates a persisted weekly, monthly, or on-demand report schedule."""
    try:
        f_dict = analytics_service._normalized_filters_dict(**payload.filters.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    sched = create_report_schedule(
        db,
        org_id=current_user.org_id,
        actor=current_user,
        name=payload.name,
        report_type=payload.report_type,
        export_format=payload.export_format,
        frequency=payload.frequency,
        filters=f_dict,
        is_enabled=payload.is_enabled,
    )
    return _serialize_schedule(sched)


@router.patch("/reports/schedules/{schedule_id}", response_model=ReportScheduleResponse)
async def update_schedule_endpoint(
    schedule_id: str,
    payload: UpdateScheduleRequest,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Enables, disables, or updates a scheduled report configuration."""
    sched = (
        db.query(ReportScheduleRecord)
        .filter(ReportScheduleRecord.id == schedule_id, ReportScheduleRecord.org_id == current_user.org_id)
        .first()
    )
    if not sched:
        raise HTTPException(status_code=404, detail=f"Report schedule '{schedule_id}' not found.")

    if payload.name is not None:
        sched.name = payload.name.strip()
    if payload.export_format is not None:
        fmt = payload.export_format.strip().upper()
        if fmt not in ALLOWED_EXPORT_FORMATS:
            raise HTTPException(status_code=422, detail=f"Unsupported export_format '{fmt}'.")
        sched.export_format = fmt
    if payload.frequency is not None:
        freq = payload.frequency.strip().upper()
        if freq not in ALLOWED_FREQUENCIES:
            raise HTTPException(status_code=422, detail=f"Unsupported frequency '{freq}'.")
        sched.frequency = freq
    if payload.is_enabled is not None:
        sched.is_enabled = bool(payload.is_enabled)
    if payload.filters is not None:
        sched.filters_json = json.dumps(analytics_service._normalized_filters_dict(**payload.filters.model_dump()))

    now_ts = time.time()
    sched.updated_at = now_ts
    db.commit()
    db.refresh(sched)
    return _serialize_schedule(sched)


@router.delete("/reports/schedules/{schedule_id}")
async def delete_schedule_endpoint(
    schedule_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Deletes an organization-scoped report schedule without deleting historical generated reports."""
    sched = (
        db.query(ReportScheduleRecord)
        .filter(ReportScheduleRecord.id == schedule_id, ReportScheduleRecord.org_id == current_user.org_id)
        .first()
    )
    if not sched:
        raise HTTPException(status_code=404, detail=f"Report schedule '{schedule_id}' not found.")
    db.delete(sched)
    db.commit()
    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="REPORT_SCHEDULE_DELETED",
        resource_type="report_schedule",
        resource_id=schedule_id,
    )
    return {"deleted": True, "id": schedule_id}


@router.post("/reports/schedules/{schedule_id}/run", response_model=GeneratedReportResponse, status_code=status.HTTP_201_CREATED)
async def run_schedule_now(
    schedule_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Executes a saved report schedule on demand and links the generated file to execution history."""
    sched = (
        db.query(ReportScheduleRecord)
        .filter(ReportScheduleRecord.id == schedule_id, ReportScheduleRecord.org_id == current_user.org_id)
        .first()
    )
    if not sched:
        raise HTTPException(status_code=404, detail=f"Report schedule '{schedule_id}' not found.")

    rec = generate_organization_report(
        db,
        org_id=current_user.org_id,
        actor=current_user,
        report_type=sched.report_type,
        export_format=sched.export_format,
        filters=_safe_json(sched.filters_json, {}),
        schedule_id=sched.id,
    )
    now_ts = time.time()
    sched.last_run_at = now_ts
    if sched.is_enabled and sched.frequency == "WEEKLY":
        sched.next_run_at = now_ts + 7 * 86400
    elif sched.is_enabled and sched.frequency == "MONTHLY":
        sched.next_run_at = now_ts + 30 * 86400
    db.commit()
    return _serialize_report(rec)


@router.get("/reports/schedules/{schedule_id}/history", response_model=List[GeneratedReportResponse])
async def get_schedule_execution_history(
    schedule_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Lists generated report executions belonging to a schedule in the caller's organization."""
    sched = (
        db.query(ReportScheduleRecord)
        .filter(ReportScheduleRecord.id == schedule_id, ReportScheduleRecord.org_id == current_user.org_id)
        .first()
    )
    if not sched:
        raise HTTPException(status_code=404, detail=f"Report schedule '{schedule_id}' not found.")
    rows = (
        db.query(GeneratedReportRecord)
        .filter(
            GeneratedReportRecord.org_id == current_user.org_id,
            GeneratedReportRecord.schedule_id == schedule_id,
        )
        .order_by(GeneratedReportRecord.created_at.desc())
        .all()
    )
    return [_serialize_report(r) for r in rows]


@router.get("/reports/{report_id}", response_model=GeneratedReportResponse)
async def get_report_metadata(
    report_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns metadata for a single generated report scoped to the caller's organization."""
    rec = (
        db.query(GeneratedReportRecord)
        .filter(GeneratedReportRecord.id == report_id, GeneratedReportRecord.org_id == current_user.org_id)
        .first()
    )
    if not rec:
        raise HTTPException(status_code=404, detail=f"Report '{report_id}' not found.")
    if rec.report_type == "AUDIT_COMPLIANCE_ACTIVITY" and current_user.role != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Only ADMIN users may view Audit & Compliance reports.")
    return _serialize_report(rec)


@router.get("/reports/{report_id}/download")
async def download_generated_report(
    report_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Downloads the verified report artifact bytes securely with organization isolation and audit logging."""
    rec = (
        db.query(GeneratedReportRecord)
        .filter(GeneratedReportRecord.id == report_id, GeneratedReportRecord.org_id == current_user.org_id)
        .first()
    )
    if not rec:
        raise HTTPException(status_code=404, detail=f"Report '{report_id}' not found.")
    if rec.report_type == "AUDIT_COMPLIANCE_ACTIVITY" and current_user.role != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Only ADMIN users may download Audit & Compliance reports.")
    try:
        data = object_storage.get_bytes(rec.stored_path, expected_org_id=current_user.org_id)
    except StorageObjectNotFoundError:
        raise HTTPException(status_code=404, detail="Generated report artifact is missing from storage.")
    except StorageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))

    media_types = {
        "PDF": "application/pdf",
        "CSV": "text/csv; charset=utf-8",
        "JSON": "application/json",
    }
    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="REPORT_DOWNLOADED",
        resource_type="generated_report",
        resource_id=rec.id,
        metadata={"report_type": rec.report_type, "export_format": rec.export_format},
    )
    return Response(
        content=data,
        media_type=media_types.get(rec.export_format, "application/octet-stream"),
        headers={
            "Content-Disposition": f'attachment; filename="{rec.filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.delete("/reports/{report_id}", status_code=status.HTTP_200_OK)
async def delete_generated_report(
    report_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
):
    """Deletes an organization-owned generated report artifact and its metadata record (ADMIN only)."""
    rec = (
        db.query(GeneratedReportRecord)
        .filter(GeneratedReportRecord.id == report_id, GeneratedReportRecord.org_id == current_user.org_id)
        .first()
    )
    if not rec:
        raise HTTPException(status_code=404, detail=f"Report '{report_id}' not found.")

    try:
        if rec.stored_path:
            object_storage.delete_object(rec.stored_path, expected_org_id=current_user.org_id)
    except StorageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))

    db.delete(rec)
    db.commit()
    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="REPORT_DELETED",
        resource_type="generated_report",
        resource_id=report_id,
        metadata={"deleted": True},
    )
    return {"deleted": True, "id": report_id}
