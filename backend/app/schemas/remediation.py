from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AssignFindingRequest(BaseModel):
    assignee_user_id: Optional[str] = None
    owner_team: Optional[str] = Field(None, max_length=100)
    priority_level: Optional[str] = None
    instructions: Optional[str] = Field(None, max_length=2000)
    due_at: Optional[float] = None
    sla_change_reason: Optional[str] = Field(None, max_length=500)
    expected_version: Optional[int] = None


class RemediationAssignmentResponse(BaseModel):
    id: str
    org_id: str
    finding_id: str
    assignee_user_id: Optional[str] = None
    assignee_name: Optional[str] = None
    assigned_by_user_id: Optional[str] = None
    assigned_by_name: Optional[str] = None
    owner_team: Optional[str] = None
    priority_level: Optional[str] = None
    instructions: Optional[str] = None
    due_at: Optional[float] = None
    is_active: bool
    created_at: float
    ended_at: Optional[float] = None


class LifecycleTransitionRequest(BaseModel):
    target_status: str
    reason: Optional[str] = Field(None, max_length=1000)
    expected_version: Optional[int] = None


class RemediationActivityResponse(BaseModel):
    id: str
    org_id: str
    finding_id: str
    actor_user_id: Optional[str] = None
    actor_name: Optional[str] = None
    activity_type: str
    from_status: Optional[str] = None
    to_status: Optional[str] = None
    summary: str
    metadata: Dict[str, Any] = {}
    created_at: float


class CommentCreateRequest(BaseModel):
    body: str = Field(..., min_length=1, max_length=4000)
    is_internal: bool = True


class RemediationCommentResponse(BaseModel):
    id: str
    org_id: str
    finding_id: str
    author_user_id: Optional[str] = None
    author_name: Optional[str] = None
    body: str
    is_internal: bool
    created_at: float


class RemediationEvidenceResponse(BaseModel):
    id: str
    org_id: str
    finding_id: str
    submitted_by_user_id: Optional[str] = None
    submitter_name: Optional[str] = None
    version_number: int
    previous_evidence_id: Optional[str] = None
    explanation: str
    remediation_notes: Optional[str] = None
    fixed_version: Optional[str] = None
    reference_urls: List[str] = []
    attachment_filename: Optional[str] = None
    attachment_mime: Optional[str] = None
    attachment_size_bytes: Optional[int] = None
    attachment_sha256: Optional[str] = None
    is_immutable: bool
    created_at: float


class VerifyFindingRequest(BaseModel):
    method: str = Field(..., description="SCANNER or MANUAL")
    outcome: Optional[str] = Field(
        None,
        description="VERIFIED_FIXED, STILL_VULNERABLE, INSUFFICIENT_EVIDENCE, or FALSE_POSITIVE_CONFIRMED",
    )
    scan_id: Optional[str] = None
    evidence_ids: List[str] = Field(default_factory=list)
    note: str = Field(..., min_length=5, max_length=2000)
    expected_version: Optional[int] = None


class VerificationRecordResponse(BaseModel):
    id: str
    org_id: str
    finding_id: str
    verified_by_user_id: Optional[str] = None
    verifier_name: Optional[str] = None
    method: str
    outcome: str
    scan_id: Optional[str] = None
    evidence_ids: List[str] = []
    note: str
    automated_details: Optional[Dict[str, Any]] = None
    created_at: float


class RiskAcceptanceCreateRequest(BaseModel):
    risk_owner: str = Field(..., min_length=2, max_length=200)
    business_justification: str = Field(..., min_length=10, max_length=3000)
    compensating_controls: str = Field(..., min_length=5, max_length=3000)
    supporting_evidence: Optional[str] = Field(None, max_length=2000)
    review_date: Optional[float] = None
    expires_at: float


class RiskAcceptanceDecisionRequest(BaseModel):
    approval_note: Optional[str] = Field(None, max_length=1000)


class RiskAcceptanceResponse(BaseModel):
    id: str
    org_id: str
    finding_id: str
    requested_by_user_id: Optional[str] = None
    requester_name: Optional[str] = None
    risk_owner: str
    business_justification: str
    compensating_controls: str
    supporting_evidence: Optional[str] = None
    review_date: Optional[float] = None
    expires_at: float
    status: str
    approver_user_id: Optional[str] = None
    approver_name: Optional[str] = None
    approval_note: Optional[str] = None
    decided_at: Optional[float] = None
    created_at: float


class SLAPolicyItem(BaseModel):
    severity_tier: str
    target_seconds: int = Field(..., ge=300)
    escalate_before_seconds: int = Field(default=86400, ge=0)
    is_custom: bool = False
    updated_at: Optional[float] = None


class SLAPolicyUpdateRequest(BaseModel):
    policies: List[SLAPolicyItem]


class SLAHistoryResponse(BaseModel):
    id: str
    org_id: str
    finding_id: str
    event_type: str
    old_due_at: Optional[float] = None
    new_due_at: Optional[float] = None
    reason: Optional[str] = None
    actor_user_id: Optional[str] = None
    created_at: float


class SLAOverviewResponse(BaseModel):
    org_id: str
    total_tracked: int
    compliant_count: int
    approaching_deadline_count: int
    overdue_count: int
    breached_count: int
    paused_count: int
    compliance_percentage: Optional[float] = None


class NotificationResponse(BaseModel):
    id: str
    org_id: str
    recipient_user_id: str
    finding_id: Optional[str] = None
    notification_type: str
    title: str
    message: str
    is_read: bool
    read_at: Optional[float] = None
    created_at: float


class PagedNotificationResponse(BaseModel):
    items: List[NotificationResponse]
    total: int
    unread_count: int


class AssigneeOptionResponse(BaseModel):
    id: str
    full_name: str
    email: str
    role: str


class RemediationAnalyticsResponse(BaseModel):
    org_id: str
    generated_at: float
    filters_applied: Dict[str, Any] = {}
    total_findings: int
    total_open_findings: int
    overdue_findings: int
    sla_breached_count: int
    sla_tracked_count: int
    sla_compliance_percentage: Optional[float] = None
    sla_breach_rate_percentage: Optional[float] = None
    average_time_to_remediation_hours: Optional[float] = None
    mttr_hours: Optional[float] = None
    median_time_to_remediate_hours: Optional[float] = None
    avg_discovery_to_assignment_hours: Optional[float] = None
    avg_assignment_to_verification_hours: Optional[float] = None
    remediation_throughput_resolved: int = 0
    verified_fixes_count: int
    reopened_count: int
    reopened_finding_rate_percentage: Optional[float] = None
    verification_attempts_count: int = 0
    verification_success_rate_percentage: Optional[float] = None
    accepted_risks_count: int
    false_positives_count: int
    open_findings_by_age: Dict[str, int] = {}
    by_status: Dict[str, int]
    by_severity: Dict[str, int]
    by_risk_band: Dict[str, int]
    risk_reduction_timeseries: List[Dict[str, Any]]
    metric_definitions: Dict[str, str]
