import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile, status
from sqlalchemy.orm import Session

from backend.app.core.auth import ROLE_ADMIN, ROLE_SECURITY_ANALYST, get_current_user, require_roles
from backend.app.services.audit_service import record_audit_event
from backend.app.services.object_storage import (
    StorageError,
    StorageObjectNotFoundError,
    object_storage,
)
from backend.app.db.models import (
    FindingRecord,
    RemediationActivityRecord,
    RemediationAssignmentRecord,
    RemediationCommentRecord,
    RemediationEvidenceRecord,
    RiskAcceptanceRequestRecord,
    UserRecord,
    VerificationRecord,
)
from backend.app.db.session import get_db
from backend.app.schemas.finding import FindingDetailResponse
from backend.app.api.routes.findings import get_finding_detail
from backend.app.schemas.remediation import (
    AssignFindingRequest,
    AssigneeOptionResponse,
    CommentCreateRequest,
    LifecycleTransitionRequest,
    RemediationActivityResponse,
    RemediationAssignmentResponse,
    RemediationCommentResponse,
    RemediationEvidenceResponse,
    RiskAcceptanceCreateRequest,
    RiskAcceptanceDecisionRequest,
    RiskAcceptanceResponse,
    VerificationRecordResponse,
    VerifyFindingRequest,
)
from backend.app.services.remediation_service import (
    add_remediation_comment,
    assign_or_reassign_finding,
    create_risk_acceptance_request,
    decide_risk_acceptance_request,
    submit_remediation_evidence,
    transition_finding_lifecycle,
    verify_finding_remediation,
)

router = APIRouter()


def _user_names(db: Session, org_id: str) -> Dict[str, str]:
    return {
        uid: name
        for uid, name in db.query(UserRecord.id, UserRecord.full_name)
        .filter(UserRecord.org_id == org_id)
        .all()
    }


def _ensure_org_finding(db: Session, org_id: str, finding_id: str) -> FindingRecord:
    fnd = (
        db.query(FindingRecord)
        .filter(FindingRecord.id == finding_id, FindingRecord.org_id == org_id)
        .first()
    )
    if not fnd:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")
    return fnd


def _serialize_assignment(rec: RemediationAssignmentRecord, u_map: Dict[str, str]) -> RemediationAssignmentResponse:
    return RemediationAssignmentResponse(
        id=rec.id,
        org_id=rec.org_id,
        finding_id=rec.finding_id,
        assignee_user_id=rec.assignee_user_id,
        assignee_name=u_map.get(rec.assignee_user_id) if rec.assignee_user_id else None,
        assigned_by_user_id=rec.assigned_by_user_id,
        assigned_by_name=u_map.get(rec.assigned_by_user_id) if rec.assigned_by_user_id else None,
        owner_team=rec.owner_team,
        priority_level=rec.priority_level,
        instructions=rec.instructions,
        due_at=rec.due_at,
        is_active=bool(rec.is_active),
        created_at=rec.created_at,
        ended_at=rec.ended_at,
    )


def _serialize_evidence(rec: RemediationEvidenceRecord, u_map: Dict[str, str]) -> RemediationEvidenceResponse:
    refs: List[str] = []
    if rec.reference_urls_json:
        try:
            refs = json.loads(rec.reference_urls_json)
        except Exception:
            refs = []
    return RemediationEvidenceResponse(
        id=rec.id,
        org_id=rec.org_id,
        finding_id=rec.finding_id,
        submitted_by_user_id=rec.submitted_by_user_id,
        submitter_name=u_map.get(rec.submitted_by_user_id) if rec.submitted_by_user_id else None,
        version_number=rec.version_number,
        previous_evidence_id=rec.previous_evidence_id,
        explanation=rec.explanation,
        remediation_notes=rec.remediation_notes,
        fixed_version=rec.fixed_version,
        reference_urls=refs,
        attachment_filename=rec.attachment_filename,
        attachment_mime=rec.attachment_mime,
        attachment_size_bytes=rec.attachment_size_bytes,
        attachment_sha256=rec.attachment_sha256,
        is_immutable=bool(rec.is_immutable),
        created_at=rec.created_at,
    )


def _serialize_verification(rec: VerificationRecord, u_map: Dict[str, str]) -> VerificationRecordResponse:
    ev_ids: List[str] = []
    auto_details: Optional[Dict[str, Any]] = None
    if rec.evidence_ids_json:
        try:
            ev_ids = json.loads(rec.evidence_ids_json)
        except Exception:
            ev_ids = []
    if rec.automated_details_json:
        try:
            auto_details = json.loads(rec.automated_details_json)
        except Exception:
            auto_details = None
    return VerificationRecordResponse(
        id=rec.id,
        org_id=rec.org_id,
        finding_id=rec.finding_id,
        verified_by_user_id=rec.verified_by_user_id,
        verifier_name=u_map.get(rec.verified_by_user_id) if rec.verified_by_user_id else "Automated Scanner Engine",
        method=rec.method,
        outcome=rec.outcome,
        scan_id=rec.scan_id,
        evidence_ids=ev_ids,
        note=rec.note,
        automated_details=auto_details,
        created_at=rec.created_at,
    )


def _serialize_risk_acceptance(rec: RiskAcceptanceRequestRecord, u_map: Dict[str, str]) -> RiskAcceptanceResponse:
    return RiskAcceptanceResponse(
        id=rec.id,
        org_id=rec.org_id,
        finding_id=rec.finding_id,
        requested_by_user_id=rec.requested_by_user_id,
        requester_name=u_map.get(rec.requested_by_user_id) if rec.requested_by_user_id else None,
        risk_owner=rec.risk_owner,
        business_justification=rec.business_justification,
        compensating_controls=rec.compensating_controls,
        supporting_evidence=rec.supporting_evidence,
        review_date=rec.review_date,
        expires_at=rec.expires_at,
        status=rec.status,
        approver_user_id=rec.approver_user_id,
        approver_name=u_map.get(rec.approver_user_id) if rec.approver_user_id else None,
        approval_note=rec.approval_note,
        decided_at=rec.decided_at,
        created_at=rec.created_at,
    )


@router.get("/remediation/assignees", response_model=List[AssigneeOptionResponse])
async def list_remediation_assignees(
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Returns active users within the caller's organization eligible for remediation assignment."""
    users = (
        db.query(UserRecord)
        .filter(UserRecord.org_id == current_user.org_id, UserRecord.is_active.is_(True))
        .order_by(UserRecord.full_name.asc())
        .all()
    )
    return [
        AssigneeOptionResponse(id=u.id, full_name=u.full_name, email=u.email, role=u.role)
        for u in users
    ]


@router.post("/findings/{finding_id}/assign", response_model=RemediationAssignmentResponse, status_code=status.HTTP_201_CREATED)
async def assign_finding(
    finding_id: str,
    payload: AssignFindingRequest,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Assigns a finding to an organization user/team and sets initial SLA deadline if unset."""
    asg = assign_or_reassign_finding(
        db,
        org_id=current_user.org_id,
        finding_id=finding_id,
        actor=current_user,
        assignee_user_id=payload.assignee_user_id,
        owner_team=payload.owner_team,
        priority_level=payload.priority_level,
        instructions=payload.instructions,
        due_at=payload.due_at,
        sla_change_reason=payload.sla_change_reason,
        expected_version=payload.expected_version,
    )
    return _serialize_assignment(asg, _user_names(db, current_user.org_id))


@router.patch("/findings/{finding_id}/assignment", response_model=RemediationAssignmentResponse)
async def reassign_finding(
    finding_id: str,
    payload: AssignFindingRequest,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Reassigns a finding or updates team/priority/instructions while preserving original SLA deadline."""
    asg = assign_or_reassign_finding(
        db,
        org_id=current_user.org_id,
        finding_id=finding_id,
        actor=current_user,
        assignee_user_id=payload.assignee_user_id,
        owner_team=payload.owner_team,
        priority_level=payload.priority_level,
        instructions=payload.instructions,
        due_at=payload.due_at,
        sla_change_reason=payload.sla_change_reason,
        expected_version=payload.expected_version,
    )
    return _serialize_assignment(asg, _user_names(db, current_user.org_id))


@router.get("/findings/{finding_id}/assignment-history", response_model=List[RemediationAssignmentResponse])
async def get_assignment_history(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns full immutable assignment and reassignment history for a finding."""
    _ensure_org_finding(db, current_user.org_id, finding_id)
    rows = (
        db.query(RemediationAssignmentRecord)
        .filter(
            RemediationAssignmentRecord.org_id == current_user.org_id,
            RemediationAssignmentRecord.finding_id == finding_id,
        )
        .order_by(RemediationAssignmentRecord.created_at.desc())
        .all()
    )
    u_map = _user_names(db, current_user.org_id)
    return [_serialize_assignment(r, u_map) for r in rows]


@router.post("/findings/{finding_id}/transition", response_model=FindingDetailResponse)
async def transition_finding(
    finding_id: str,
    payload: LifecycleTransitionRequest,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Transitions finding lifecycle state strictly enforcing workflow graph, verification gates, and RBAC."""
    finding = _ensure_org_finding(db, current_user.org_id, finding_id)
    if (
        current_user.role not in (ROLE_ADMIN, ROLE_SECURITY_ANALYST)
        and finding.assigned_to_user_id != current_user.id
    ):
        raise HTTPException(
            status_code=403,
            detail="Only ADMIN, SECURITY_ANALYST, or the assigned remediation owner may transition finding state.",
        )

    transition_finding_lifecycle(
        db,
        org_id=current_user.org_id,
        finding_id=finding_id,
        actor=current_user,
        target_status=payload.target_status,
        reason=payload.reason,
        expected_version=payload.expected_version,
    )
    return await get_finding_detail(finding_id, db=db, current_user=current_user)


@router.get("/findings/{finding_id}/activity", response_model=List[RemediationActivityResponse])
async def get_finding_activity(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Returns immutable lifecycle, SLA, assignment, evidence, and verification activity timeline."""
    _ensure_org_finding(db, current_user.org_id, finding_id)
    rows = (
        db.query(RemediationActivityRecord)
        .filter(
            RemediationActivityRecord.org_id == current_user.org_id,
            RemediationActivityRecord.finding_id == finding_id,
        )
        .order_by(RemediationActivityRecord.created_at.desc())
        .all()
    )
    u_map = _user_names(db, current_user.org_id)
    out: List[RemediationActivityResponse] = []
    for r in rows:
        meta: Dict[str, Any] = {}
        if r.metadata_json:
            try:
                meta = json.loads(r.metadata_json)
            except Exception:
                meta = {}
        out.append(
            RemediationActivityResponse(
                id=r.id,
                org_id=r.org_id,
                finding_id=r.finding_id,
                actor_user_id=r.actor_user_id,
                actor_name=u_map.get(r.actor_user_id) if r.actor_user_id else "System / SLA Engine",
                activity_type=r.activity_type,
                from_status=r.from_status,
                to_status=r.to_status,
                summary=r.summary,
                metadata=meta,
                created_at=r.created_at,
            )
        )
    return out


@router.post("/findings/{finding_id}/comments", response_model=RemediationCommentResponse, status_code=status.HTTP_201_CREATED)
async def post_finding_comment(
    finding_id: str,
    payload: CommentCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Adds a persistent remediation comment (restricted to ADMIN, SECURITY_ANALYST, or assignee)."""
    finding = _ensure_org_finding(db, current_user.org_id, finding_id)
    if (
        current_user.role not in (ROLE_ADMIN, ROLE_SECURITY_ANALYST)
        and finding.assigned_to_user_id != current_user.id
    ):
        raise HTTPException(status_code=403, detail="VIEWER users cannot post remediation comments unless assigned.")
    cmt = add_remediation_comment(
        db,
        org_id=current_user.org_id,
        finding_id=finding_id,
        actor=current_user,
        body=payload.body,
        is_internal=payload.is_internal,
    )
    return RemediationCommentResponse(
        id=cmt.id,
        org_id=cmt.org_id,
        finding_id=cmt.finding_id,
        author_user_id=cmt.author_user_id,
        author_name=current_user.full_name,
        body=cmt.body,
        is_internal=bool(cmt.is_internal),
        created_at=cmt.created_at,
    )


@router.get("/findings/{finding_id}/comments", response_model=List[RemediationCommentResponse])
async def list_finding_comments(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Lists persistent comments for a finding within the caller's organization."""
    _ensure_org_finding(db, current_user.org_id, finding_id)
    rows = (
        db.query(RemediationCommentRecord)
        .filter(
            RemediationCommentRecord.org_id == current_user.org_id,
            RemediationCommentRecord.finding_id == finding_id,
        )
        .order_by(RemediationCommentRecord.created_at.desc())
        .all()
    )
    u_map = _user_names(db, current_user.org_id)
    return [
        RemediationCommentResponse(
            id=r.id,
            org_id=r.org_id,
            finding_id=r.finding_id,
            author_user_id=r.author_user_id,
            author_name=u_map.get(r.author_user_id) if r.author_user_id else None,
            body=r.body,
            is_internal=bool(r.is_internal),
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.post("/findings/{finding_id}/evidence", response_model=RemediationEvidenceResponse, status_code=status.HTTP_201_CREATED)
async def post_remediation_evidence(
    finding_id: str,
    explanation: str = Form(...),
    remediation_notes: Optional[str] = Form(None),
    fixed_version: Optional[str] = Form(None),
    reference_urls: Optional[str] = Form(None),
    previous_evidence_id: Optional[str] = Form(None),
    submit_for_verification: bool = Form(True),
    file: Optional[UploadFile] = File(None),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Submits immutable remediation evidence with optional verified attachment."""
    urls_list: List[str] = []
    if reference_urls:
        try:
            parsed = json.loads(reference_urls)
            if isinstance(parsed, list):
                urls_list = [str(x) for x in parsed]
        except Exception:
            urls_list = [u.strip() for u in reference_urls.split(",") if u.strip()]

    evd = await submit_remediation_evidence(
        db,
        org_id=current_user.org_id,
        finding_id=finding_id,
        actor=current_user,
        explanation=explanation,
        remediation_notes=remediation_notes,
        fixed_version=fixed_version,
        reference_urls=urls_list,
        previous_evidence_id=previous_evidence_id or None,
        submit_for_verification=submit_for_verification,
        attachment=file,
    )
    return _serialize_evidence(evd, _user_names(db, current_user.org_id))


@router.get("/findings/{finding_id}/evidence", response_model=List[RemediationEvidenceResponse])
async def list_remediation_evidence(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Lists all immutable remediation evidence versions submitted for a finding."""
    _ensure_org_finding(db, current_user.org_id, finding_id)
    rows = (
        db.query(RemediationEvidenceRecord)
        .filter(
            RemediationEvidenceRecord.org_id == current_user.org_id,
            RemediationEvidenceRecord.finding_id == finding_id,
        )
        .order_by(RemediationEvidenceRecord.version_number.desc())
        .all()
    )
    u_map = _user_names(db, current_user.org_id)
    return [_serialize_evidence(r, u_map) for r in rows]


@router.get("/findings/{finding_id}/evidence/{evidence_id}/download")
async def download_remediation_evidence_attachment(
    finding_id: str,
    evidence_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Downloads an immutable remediation evidence attachment scoped strictly to the caller's organization."""
    _ensure_org_finding(db, current_user.org_id, finding_id)
    evd = (
        db.query(RemediationEvidenceRecord)
        .filter(
            RemediationEvidenceRecord.id == evidence_id,
            RemediationEvidenceRecord.finding_id == finding_id,
            RemediationEvidenceRecord.org_id == current_user.org_id,
        )
        .first()
    )
    if not evd:
        raise HTTPException(status_code=404, detail=f"Evidence '{evidence_id}' not found.")
    if not evd.attachment_stored_path:
        raise HTTPException(status_code=404, detail="Evidence record does not have a file attachment.")
    try:
        data = object_storage.get_bytes(evd.attachment_stored_path, expected_org_id=current_user.org_id)
    except StorageObjectNotFoundError:
        raise HTTPException(status_code=404, detail="Evidence attachment is missing from storage.")
    except StorageError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))

    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="EVIDENCE_ATTACHMENT_DOWNLOADED",
        resource_type="remediation_evidence",
        resource_id=evd.id,
        metadata={
            "finding_id": finding_id,
            "attachment_filename": evd.attachment_filename,
            "attachment_sha256": evd.attachment_sha256,
        },
    )
    return Response(
        content=data,
        media_type=evd.attachment_mime or "application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{evd.attachment_filename or "evidence.bin"}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/findings/{finding_id}/verify", response_model=VerificationRecordResponse, status_code=status.HTTP_201_CREATED)
async def verify_finding(
    finding_id: str,
    payload: VerifyFindingRequest,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Executes scanner-based or manual verification and records immutable verification proof."""
    ver = verify_finding_remediation(
        db,
        org_id=current_user.org_id,
        finding_id=finding_id,
        actor=current_user,
        method=payload.method,
        outcome=payload.outcome,
        scan_id=payload.scan_id,
        evidence_ids=payload.evidence_ids,
        note=payload.note,
        expected_version=payload.expected_version,
    )
    return _serialize_verification(ver, _user_names(db, current_user.org_id))


@router.get("/findings/{finding_id}/verification-history", response_model=List[VerificationRecordResponse])
async def get_verification_history(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Lists automated scanner and manual verification records for a finding."""
    _ensure_org_finding(db, current_user.org_id, finding_id)
    rows = (
        db.query(VerificationRecord)
        .filter(
            VerificationRecord.org_id == current_user.org_id,
            VerificationRecord.finding_id == finding_id,
        )
        .order_by(VerificationRecord.created_at.desc())
        .all()
    )
    u_map = _user_names(db, current_user.org_id)
    return [_serialize_verification(r, u_map) for r in rows]


@router.post("/findings/{finding_id}/risk-acceptance", response_model=RiskAcceptanceResponse, status_code=status.HTTP_201_CREATED)
async def request_risk_acceptance(
    finding_id: str,
    payload: RiskAcceptanceCreateRequest,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    """Submits a formal risk acceptance exception request requiring ADMIN approval."""
    req = create_risk_acceptance_request(
        db,
        org_id=current_user.org_id,
        finding_id=finding_id,
        actor=current_user,
        risk_owner=payload.risk_owner,
        business_justification=payload.business_justification,
        compensating_controls=payload.compensating_controls,
        expires_at=payload.expires_at,
        review_date=payload.review_date,
        supporting_evidence=payload.supporting_evidence,
    )
    return _serialize_risk_acceptance(req, _user_names(db, current_user.org_id))


@router.get("/findings/{finding_id}/risk-acceptance", response_model=List[RiskAcceptanceResponse])
async def list_risk_acceptance_requests(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Lists risk acceptance requests and decisions associated with a finding."""
    _ensure_org_finding(db, current_user.org_id, finding_id)
    rows = (
        db.query(RiskAcceptanceRequestRecord)
        .filter(
            RiskAcceptanceRequestRecord.org_id == current_user.org_id,
            RiskAcceptanceRequestRecord.finding_id == finding_id,
        )
        .order_by(RiskAcceptanceRequestRecord.created_at.desc())
        .all()
    )
    u_map = _user_names(db, current_user.org_id)
    return [_serialize_risk_acceptance(r, u_map) for r in rows]


@router.post("/findings/{finding_id}/risk-acceptance/{request_id}/approve", response_model=RiskAcceptanceResponse)
async def approve_risk_acceptance(
    finding_id: str,
    request_id: str,
    payload: RiskAcceptanceDecisionRequest = RiskAcceptanceDecisionRequest(),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
):
    """Approves a pending risk acceptance request (ADMIN only)."""
    req = decide_risk_acceptance_request(
        db,
        org_id=current_user.org_id,
        finding_id=finding_id,
        request_id=request_id,
        actor=current_user,
        approved=True,
        approval_note=payload.approval_note,
    )
    return _serialize_risk_acceptance(req, _user_names(db, current_user.org_id))


@router.post("/findings/{finding_id}/risk-acceptance/{request_id}/reject", response_model=RiskAcceptanceResponse)
async def reject_risk_acceptance(
    finding_id: str,
    request_id: str,
    payload: RiskAcceptanceDecisionRequest = RiskAcceptanceDecisionRequest(),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
):
    """Rejects a pending risk acceptance request (ADMIN only)."""
    req = decide_risk_acceptance_request(
        db,
        org_id=current_user.org_id,
        finding_id=finding_id,
        request_id=request_id,
        actor=current_user,
        approved=False,
        approval_note=payload.approval_note,
    )
    return _serialize_risk_acceptance(req, _user_names(db, current_user.org_id))
