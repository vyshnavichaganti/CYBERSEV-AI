import json
import os
import time
import uuid
from typing import Any, Dict, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, Response, UploadFile, status
from sqlalchemy.orm import Session, sessionmaker

from backend.app.core.auth import ROLE_ADMIN, ROLE_SECURITY_ANALYST, get_current_user, require_roles
from backend.app.db.models import AssetRecord, IngestionJobRecord, UserRecord
from backend.app.db.session import get_db
from backend.app.schemas.ingestion import (
    IngestionErrorListResponse,
    IngestionJobResponse,
    PagedIngestionJobResponse,
)
from backend.app.services.audit_service import record_audit_event
from backend.app.services.ingestion_service import execute_sbom_ingestion_job, execute_scan_ingestion_job
from backend.app.services.object_storage import (
    StorageError,
    StorageObjectNotFoundError,
    object_storage,
)
from backend.app.services.upload_security import validate_and_store_json_upload
from src.ingestion.grype_parser import parse_grype_report
from src.ingestion.trivy_parser import parse_trivy_report

router = APIRouter()


def _serialize_job(job: IngestionJobRecord) -> IngestionJobResponse:
    meta: Dict[str, Any] = {}
    if job.metadata_json:
        try:
            meta = json.loads(job.metadata_json)
        except Exception:
            meta = {}
    return IngestionJobResponse(
        id=job.id,
        org_id=job.org_id,
        asset_id=job.asset_id,
        uploaded_by_user_id=job.uploaded_by_user_id,
        ingestion_type=job.ingestion_type,
        source_name=job.source_name,
        filename=job.filename,
        file_hash=job.file_hash,
        file_size_bytes=job.file_size_bytes,
        scan_timestamp=job.scan_timestamp,
        upload_timestamp=job.upload_timestamp,
        processing_status=job.processing_status,
        total_records=job.total_records,
        accepted_records=job.accepted_records,
        rejected_records=job.rejected_records,
        duplicate_records=job.duplicate_records,
        unresolved_records=job.unresolved_records,
        error_summary=job.error_summary,
        processing_duration_ms=job.processing_duration_ms,
        metadata=meta,
        created_at=job.created_at,
        updated_at=job.updated_at,
    )


async def _handle_scan_upload(
    scanner_kind: str,
    file: UploadFile,
    asset_id: Optional[str],
    background_tasks: BackgroundTasks,
    db: Session,
    current_user: UserRecord,
) -> IngestionJobResponse:
    target_asset_id = asset_id.strip() if asset_id and asset_id.strip() else None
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

    job_id = f"ing-{uuid.uuid4().hex[:12]}"
    payload, file_meta = await validate_and_store_json_upload(
        file=file,
        org_id=current_user.org_id,
        job_id=job_id,
    )

    try:
        parsed_preview = (
            parse_trivy_report(payload)
            if scanner_kind == "Trivy"
            else parse_grype_report(payload)
        )
    except ValueError as exc:
        stored_path = file_meta.get("stored_path")
        if stored_path:
            try:
                object_storage.delete_object(stored_path, expected_org_id=current_user.org_id)
            except Exception:
                pass
        record_audit_event(
            db=db,
            org_id=current_user.org_id,
            user_id=current_user.id,
            action="SCAN_UPLOAD_REJECTED",
            resource_type="ingestion_job",
            resource_id=job_id,
            asset_id=target_asset_id,
            metadata={
                "scanner": scanner_kind,
                "filename": file_meta.get("filename"),
                "reason": str(exc),
            },
        )
        raise HTTPException(status_code=400, detail=str(exc))

    now_ts = time.time()
    job = IngestionJobRecord(
        id=job_id,
        org_id=current_user.org_id,
        asset_id=target_asset_id,
        uploaded_by_user_id=current_user.id,
        ingestion_type=f"SCAN_{scanner_kind.upper()}",
        source_name=scanner_kind,
        filename=file_meta["filename"],
        file_hash=file_meta["file_hash"],
        file_size_bytes=file_meta["file_size_bytes"],
        stored_path=file_meta["stored_path"],
        scan_timestamp=parsed_preview.get("scan_timestamp"),
        upload_timestamp=now_ts,
        processing_status="Uploaded",
        total_records=len(parsed_preview["records"]) + len(parsed_preview["errors"]),
        metadata_json=json.dumps(
            {
                "artifact_name": parsed_preview.get("artifact_name"),
                "artifact_type": parsed_preview.get("artifact_type"),
                "scanner": scanner_kind,
            }
        ),
        created_at=now_ts,
        updated_at=now_ts,
    )
    try:
        db.add(job)
        db.commit()
        db.refresh(job)
    except Exception:
        db.rollback()
        stored_path = file_meta.get("stored_path")
        if stored_path:
            try:
                object_storage.delete_object(stored_path, expected_org_id=current_user.org_id)
            except Exception:
                pass
        raise

    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="SCAN_UPLOADED",
        resource_type="ingestion_job",
        resource_id=job.id,
        asset_id=target_asset_id,
        metadata={
            "scanner": scanner_kind,
            "filename": job.filename,
            "file_hash": job.file_hash,
            "file_size_bytes": job.file_size_bytes,
        },
    )

    session_factory = sessionmaker(bind=db.get_bind(), autocommit=False, autoflush=False)
    background_tasks.add_task(execute_scan_ingestion_job, job.id, session_factory)
    return _serialize_job(job)


@router.post(
    "/scans/trivy",
    response_model=IngestionJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def upload_trivy_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    asset_id: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Uploads and queues a Trivy JSON vulnerability report for normalization and enrichment."""
    return await _handle_scan_upload("Trivy", file, asset_id, background_tasks, db, current_user)


@router.post(
    "/scans/grype",
    response_model=IngestionJobResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def upload_grype_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    asset_id: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Uploads and queues a Grype JSON vulnerability report for normalization and enrichment."""
    return await _handle_scan_upload("Grype", file, asset_id, background_tasks, db, current_user)


@router.get("/scans", response_model=PagedIngestionJobResponse)
async def list_ingestion_jobs(
    ingestion_type: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    asset_id: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Lists scanner and SBOM ingestion jobs strictly scoped to the caller's organization."""
    q = db.query(IngestionJobRecord).filter(IngestionJobRecord.org_id == current_user.org_id)
    if ingestion_type:
        q = q.filter(IngestionJobRecord.ingestion_type == ingestion_type)
    if status_filter:
        q = q.filter(IngestionJobRecord.processing_status == status_filter)
    if asset_id:
        q = q.filter(IngestionJobRecord.asset_id == asset_id)

    total = q.count()
    rows = (
        q.order_by(IngestionJobRecord.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return PagedIngestionJobResponse(
        items=[_serialize_job(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/scans/{scan_id}", response_model=IngestionJobResponse)
async def get_ingestion_job(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns ingestion job status and summary metrics for the caller's organization."""
    job = (
        db.query(IngestionJobRecord)
        .filter(IngestionJobRecord.id == scan_id, IngestionJobRecord.org_id == current_user.org_id)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail=f"Ingestion job '{scan_id}' not found.")
    return _serialize_job(job)


@router.get("/scans/{scan_id}/errors", response_model=IngestionErrorListResponse)
async def get_ingestion_job_errors(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns structured rejected-record details and failure diagnostics for an ingestion job."""
    job = (
        db.query(IngestionJobRecord)
        .filter(IngestionJobRecord.id == scan_id, IngestionJobRecord.org_id == current_user.org_id)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail=f"Ingestion job '{scan_id}' not found.")

    errors = []
    if job.errors_json:
        try:
            errors = json.loads(job.errors_json)
        except Exception:
            errors = [{"error": job.errors_json}]

    return IngestionErrorListResponse(
        scan_id=job.id,
        ingestion_type=job.ingestion_type,
        processing_status=job.processing_status,
        error_summary=job.error_summary,
        rejected_records=job.rejected_records,
        errors=errors,
    )


@router.post("/scans/{scan_id}/retry", response_model=IngestionJobResponse, status_code=status.HTTP_202_ACCEPTED)
async def retry_ingestion_job(
    scan_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Safely retries a failed or incomplete ingestion job using its persisted verified file."""
    job = (
        db.query(IngestionJobRecord)
        .filter(IngestionJobRecord.id == scan_id, IngestionJobRecord.org_id == current_user.org_id)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail=f"Ingestion job '{scan_id}' not found.")
    stale_in_flight = (
        job.processing_status in ("Validating", "Processing")
        and (time.time() - float(job.updated_at or 0.0)) > 180.0
    )
    if job.processing_status not in ("Failed", "Partially Completed", "Uploaded") and not stale_in_flight:
        raise HTTPException(
            status_code=400,
            detail=f"Job '{scan_id}' is in status '{job.processing_status}' and does not require retry.",
        )
    try:
        has_artifact = object_storage.exists(job.stored_path, expected_org_id=current_user.org_id)
    except StorageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
    if not has_artifact:
        raise HTTPException(
            status_code=400,
            detail="Stored upload file is unavailable; please re-upload the report.",
        )

    job.processing_status = "Uploaded"
    job.error_summary = None
    job.updated_at = time.time()
    db.commit()
    db.refresh(job)

    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="INGESTION_RETRY_REQUESTED",
        resource_type="ingestion_job",
        resource_id=job.id,
        asset_id=job.asset_id,
        metadata={"ingestion_type": job.ingestion_type},
    )

    session_factory = sessionmaker(bind=db.get_bind(), autocommit=False, autoflush=False)
    if job.ingestion_type.startswith("SBOM_"):
        background_tasks.add_task(execute_sbom_ingestion_job, job.id, session_factory)
    else:
        background_tasks.add_task(execute_scan_ingestion_job, job.id, session_factory)
    return _serialize_job(job)


@router.get("/scans/{scan_id}/download")
async def download_ingestion_artifact(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Downloads the original uploaded scan or SBOM JSON payload scoped strictly to the caller's organization."""
    job = (
        db.query(IngestionJobRecord)
        .filter(IngestionJobRecord.id == scan_id, IngestionJobRecord.org_id == current_user.org_id)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail=f"Ingestion job '{scan_id}' not found.")
    try:
        data = object_storage.get_bytes(job.stored_path, expected_org_id=current_user.org_id)
    except StorageObjectNotFoundError:
        raise HTTPException(status_code=404, detail="Stored upload artifact is missing from storage.")
    except StorageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))

    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="INGESTION_ARTIFACT_DOWNLOADED",
        resource_type="ingestion_job",
        resource_id=job.id,
        asset_id=job.asset_id,
        metadata={"ingestion_type": job.ingestion_type, "filename": job.filename},
    )
    return Response(
        content=data,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{job.filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.delete("/scans/{scan_id}", status_code=status.HTTP_200_OK)
async def delete_ingestion_artifact(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
):
    """Deletes an organization-owned ingestion job record and its stored artifact safely (ADMIN only)."""
    job = (
        db.query(IngestionJobRecord)
        .filter(IngestionJobRecord.id == scan_id, IngestionJobRecord.org_id == current_user.org_id)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail=f"Ingestion job '{scan_id}' not found.")

    stored_ref = job.stored_path
    try:
        if stored_ref:
            object_storage.delete_object(stored_ref, expected_org_id=current_user.org_id)
    except StorageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))

    db.delete(job)
    db.commit()
    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="INGESTION_JOB_DELETED",
        resource_type="ingestion_job",
        resource_id=scan_id,
        metadata={"deleted": True},
    )
    return {"deleted": True, "id": scan_id}
