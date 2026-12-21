import json
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.app.core.auth import ROLE_ADMIN, require_roles
from backend.app.db.session import get_db
from backend.app.db.models import AuditLogRecord, UserRecord
from backend.app.services.audit_service import verify_org_audit_log_chain

router = APIRouter()


class AuditLogEntryResponse(BaseModel):
    id: int
    org_id: Optional[str] = None
    user_id: Optional[str] = None
    action: str
    resource_type: str
    resource_id: Optional[str] = None
    metadata: Dict[str, Any]
    ip_address: Optional[str] = None
    cve_id: Optional[str] = None
    asset_id: Optional[str] = None
    timestamp: float


@router.get("/audit-logs", response_model=List[AuditLogEntryResponse])
def list_audit_logs(
    action: Optional[str] = Query(None, description="Filter by action name"),
    resource_type: Optional[str] = Query(None, description="Filter by resource type"),
    limit: int = Query(100, ge=1, le=500),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
    db: Session = Depends(get_db),
):
    """
    Read-only organization-scoped audit log retrieval (ADMIN only).
    Ordinary users cannot read or modify audit records.
    """
    query = db.query(AuditLogRecord).filter(AuditLogRecord.org_id == current_user.org_id)
    if action:
        query = query.filter(AuditLogRecord.action == action.strip().upper())
    if resource_type:
        query = query.filter(AuditLogRecord.resource_type == resource_type.strip().lower())

    rows = query.order_by(AuditLogRecord.timestamp.desc(), AuditLogRecord.id.desc()).limit(limit).all()
    results: List[AuditLogEntryResponse] = []
    for r in rows:
        meta: Dict[str, Any] = {}
        raw = r.metadata_json or r.details_json
        if raw:
            try:
                meta = json.loads(raw)
            except Exception:
                meta = {"raw": str(raw)}
        results.append(
            AuditLogEntryResponse(
                id=r.id,
                org_id=r.org_id,
                user_id=r.user_id,
                action=r.action or r.event_type,
                resource_type=r.resource_type or "legacy",
                resource_id=r.resource_id or r.cve_id or r.asset_id,
                metadata=meta,
                ip_address=r.ip_address,
                cve_id=r.cve_id,
                asset_id=r.asset_id,
                timestamp=r.timestamp or 0.0,
            )
        )
    return results


class AuditLogChainVerificationResponse(BaseModel):
    verified: bool
    status: str
    org_id: str
    algorithm: str
    total_records: int
    signed_records_checked: int
    legacy_unsigned_records: int
    tampered_record_ids: List[int]
    broken_chain_record_ids: List[int]
    missing_key_ids: List[str]


@router.get("/audit-logs/verify", response_model=AuditLogChainVerificationResponse)
def verify_audit_logs_integrity(
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
    db: Session = Depends(get_db),
):
    """
    ADMIN-only verification of the organization's HMAC-SHA512 chained audit log history.
    Reports historical pre-FM-08 unsigned entries transparently without invalidating them.
    """
    return AuditLogChainVerificationResponse(**verify_org_audit_log_chain(db, current_user.org_id))
