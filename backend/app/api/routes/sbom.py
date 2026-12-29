import json
import os
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session, sessionmaker

from backend.app.api.routes.scans import _serialize_job
from backend.app.core.auth import ROLE_ADMIN, ROLE_SECURITY_ANALYST, get_current_user, require_roles
from backend.app.db.models import AssetRecord, IngestionJobRecord, SBOMComponentRecord, SBOMDocumentRecord, UserRecord
from backend.app.db.session import get_db
from backend.app.schemas.ingestion import (
    IngestionJobResponse,
    PagedSBOMComponentResponse,
    PagedSBOMDocumentResponse,
    SBOMComponentResponse,
    SBOMDocumentResponse,
)
from backend.app.services.audit_service import record_audit_event
from backend.app.services.ingestion_service import execute_sbom_ingestion_job
from backend.app.services.object_storage import object_storage
from backend.app.services.upload_security import validate_and_store_json_upload
from src.ingestion.sbom_parser import parse_sbom_document

router = APIRouter()


def _serialize_sbom_doc(doc: SBOMDocumentRecord) -> SBOMDocumentResponse:
    meta: Dict[str, Any] = {}
    if doc.metadata_json:
        try:
            meta = json.loads(doc.metadata_json)
        except Exception:
            meta = {}
    return SBOMDocumentResponse(
        id=doc.id,
        org_id=doc.org_id,
        asset_id=doc.asset_id,
        ingestion_job_id=doc.ingestion_job_id,
        sbom_format=doc.sbom_format,
        spec_version=doc.spec_version,
        document_name=doc.document_name,
        component_count=doc.component_count,
        vulnerable_component_count=doc.vulnerable_component_count,
        unresolved_component_count=doc.unresolved_component_count,
        metadata=meta,
        created_at=doc.created_at,
    )


def _serialize_component(comp: SBOMComponentRecord) -> SBOMComponentResponse:
    deps: List[str] = []
    if comp.dependencies_json:
        try:
            deps = json.loads(comp.dependencies_json)
        except Exception:
            deps = []
    return SBOMComponentResponse(
        id=comp.id,
        sbom_id=comp.sbom_id,
        org_id=comp.org_id,
        asset_id=comp.asset_id,
        name=comp.name,
        version=comp.version,
        purl=comp.purl,
        cpe=comp.cpe,
        ecosystem=comp.ecosystem,
        supplier=comp.supplier,
        license=comp.license,
        dependencies=deps,
        match_status=comp.match_status,
        match_method=comp.match_method,
        match_confidence=comp.match_confidence if comp.match_confidence is not None else 0.0,
        resolution_reason=comp.resolution_reason,
        created_at=comp.created_at,
    )


@router.post("/sbom/upload", response_model=IngestionJobResponse, status_code=status.HTTP_202_ACCEPTED)
async def upload_sbom_document(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    asset_id: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Uploads and validates a CycloneDX or SPDX JSON SBOM and schedules component resolution."""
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
        category="sbom",
    )

    try:
        parsed_preview = parse_sbom_document(payload)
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
            action="SBOM_UPLOAD_REJECTED",
            resource_type="ingestion_job",
            resource_id=job_id,
            asset_id=target_asset_id,
            metadata={"filename": file_meta.get("filename"), "reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc))

    sbom_fmt = parsed_preview["sbom_format"]
    now_ts = time.time()
    job = IngestionJobRecord(
        id=job_id,
        org_id=current_user.org_id,
        asset_id=target_asset_id,
        uploaded_by_user_id=current_user.id,
        ingestion_type=f"SBOM_{sbom_fmt.upper()}",
        source_name=sbom_fmt,
        filename=file_meta["filename"],
        file_hash=file_meta["file_hash"],
        file_size_bytes=file_meta["file_size_bytes"],
        stored_path=file_meta["stored_path"],
        upload_timestamp=now_ts,
        processing_status="Uploaded",
        total_records=len(parsed_preview["components"]) + len(parsed_preview["errors"]),
        metadata_json=json.dumps(
            {
                "sbom_format": sbom_fmt,
                "spec_version": parsed_preview.get("spec_version"),
                "document_name": parsed_preview.get("document_name"),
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
        action="SBOM_UPLOADED",
        resource_type="ingestion_job",
        resource_id=job.id,
        asset_id=target_asset_id,
        metadata={
            "sbom_format": sbom_fmt,
            "filename": job.filename,
            "file_hash": job.file_hash,
            "components_preview": len(parsed_preview["components"]),
        },
    )

    session_factory = sessionmaker(bind=db.get_bind(), autocommit=False, autoflush=False)
    background_tasks.add_task(execute_sbom_ingestion_job, job.id, session_factory)
    return _serialize_job(job)


@router.get("/sbom", response_model=PagedSBOMDocumentResponse)
async def list_sbom_documents(
    asset_id: Optional[str] = Query(None),
    sbom_format: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Lists ingested SBOM documents scoped to the caller's organization."""
    q = db.query(SBOMDocumentRecord).filter(SBOMDocumentRecord.org_id == current_user.org_id)
    if asset_id:
        q = q.filter(SBOMDocumentRecord.asset_id == asset_id)
    if sbom_format:
        q = q.filter(SBOMDocumentRecord.sbom_format == sbom_format)

    total = q.count()
    rows = (
        q.order_by(SBOMDocumentRecord.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return PagedSBOMDocumentResponse(
        items=[_serialize_sbom_doc(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/sbom/{sbom_id}", response_model=SBOMDocumentResponse)
async def get_sbom_document(
    sbom_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns SBOM document metadata and component counts for the caller's organization."""
    doc = (
        db.query(SBOMDocumentRecord)
        .filter(SBOMDocumentRecord.id == sbom_id, SBOMDocumentRecord.org_id == current_user.org_id)
        .first()
    )
    if not doc:
        raise HTTPException(status_code=404, detail=f"SBOM document '{sbom_id}' not found.")
    return _serialize_sbom_doc(doc)


@router.get("/sbom/{sbom_id}/components", response_model=PagedSBOMComponentResponse)
async def list_sbom_components(
    sbom_id: str,
    match_status: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns parsed components for an SBOM document including matching status and resolution rationale."""
    doc = (
        db.query(SBOMDocumentRecord)
        .filter(SBOMDocumentRecord.id == sbom_id, SBOMDocumentRecord.org_id == current_user.org_id)
        .first()
    )
    if not doc:
        raise HTTPException(status_code=404, detail=f"SBOM document '{sbom_id}' not found.")

    q = db.query(SBOMComponentRecord).filter(
        SBOMComponentRecord.sbom_id == sbom_id,
        SBOMComponentRecord.org_id == current_user.org_id,
    )
    if match_status:
        q = q.filter(SBOMComponentRecord.match_status == match_status)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(
            SBOMComponentRecord.name.ilike(term)
            | SBOMComponentRecord.purl.ilike(term)
            | SBOMComponentRecord.cpe.ilike(term)
        )

    total = q.count()
    rows = (
        q.order_by(SBOMComponentRecord.name.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return PagedSBOMComponentResponse(
        items=[_serialize_component(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )
