from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from typing import Any, Dict, Literal, Optional
from sqlalchemy.orm import Session

from backend.app.core.auth import get_current_user
from backend.app.db.models import UserRecord
from backend.app.db.session import get_db
from backend.app.services.audit_service import record_audit_event
from backend.app.services.pqc_service import PQCSubsystem

router = APIRouter()
pqc_subsystem = PQCSubsystem()


class VerifyAuditRequest(BaseModel):
    canonical_report_hash: str
    digital_signature: str
    cve_id: Optional[str] = None
    evaluation_id: Optional[int] = None
    report_payload: Optional[Dict[str, Any]] = None
    verification_mode: Literal["auto", "certificate_only", "full_report"] = "auto"


class VerifyAuditResponse(BaseModel):
    verified: bool
    status: str
    algorithm: str
    canonical_hash: str
    message: str
    key_id: Optional[str] = None
    evaluation_id: Optional[int] = None
    canonicalization_version: Optional[str] = None
    verification_scope: Optional[str] = None
    report_payload_verified: bool = False


@router.post("/verify-audit", response_model=VerifyAuditResponse)
async def verify_audit_certificate(
    payload: VerifyAuditRequest,
    request: Request,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database session is required for tenant-bound audit verification.",
        )
    result = pqc_subsystem.verify_audit_certificate(
        canonical_report_hash=payload.canonical_report_hash,
        digital_signature=payload.digital_signature,
        db=db,
        org_id=current_user.org_id,
        expected_cve_id=payload.cve_id,
        expected_evaluation_id=payload.evaluation_id,
        report_payload=payload.report_payload,
        verification_mode=payload.verification_mode,
        require_persisted_record=True,
    )
    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="AUDIT_CERTIFICATE_VERIFY",
        resource_type="audit_certificate",
        resource_id=payload.canonical_report_hash[:24],
        cve_id=payload.cve_id,
        metadata={
            "verified": result.get("verified"),
            "status": result.get("status"),
            "key_id": result.get("key_id"),
            "evaluation_id": result.get("evaluation_id"),
            "canonicalization_version": result.get("canonicalization_version"),
            "verification_scope": result.get("verification_scope"),
            "report_payload_verified": result.get("report_payload_verified"),
        },
        ip_address=request.client.host if request.client else None,
    )
    return VerifyAuditResponse(
        verified=bool(result.get("verified", False)),
        status=result.get("status", "UNKNOWN"),
        algorithm=result.get("algorithm", pqc_subsystem.signature_algo),
        canonical_hash=result.get("canonical_hash", payload.canonical_report_hash),
        message=result.get("message", ""),
        key_id=result.get("key_id"),
        evaluation_id=result.get("evaluation_id"),
        canonicalization_version=result.get("canonicalization_version"),
        verification_scope=result.get("verification_scope"),
        report_payload_verified=bool(result.get("report_payload_verified", False)),
    )
