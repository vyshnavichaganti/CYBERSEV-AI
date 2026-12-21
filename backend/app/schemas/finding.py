from typing import Any, Dict, List, Optional
from pydantic import BaseModel


class FindingResponse(BaseModel):
    id: str
    org_id: str
    asset_id: Optional[str] = None
    asset_name: Optional[str] = None
    cve_id: Optional[str] = None
    advisory_id: Optional[str] = None
    package_name: str
    package_ecosystem: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None
    purl: Optional[str] = None
    cpe: Optional[str] = None
    scanner_source: str
    sources: List[str] = []
    scanner_severity: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None
    cvss_vector: Optional[str] = None
    cwe_ids: List[str] = []
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    is_kev: bool = False
    ml_predicted_severity: Optional[str] = None
    ml_confidence: Optional[float] = None
    ml_eligibility: Optional[str] = None
    contextual_risk_score: Optional[float] = None
    contextual_risk_band: Optional[str] = None
    remediation_priority: Optional[str] = None
    remediation_urgency: Optional[str] = None
    sla_days: Optional[int] = None
    correlation_confidence: float = 1.0
    correlation_method: Optional[str] = None
    status: str = "DISCOVERED"
    scan_id: Optional[str] = None
    assigned_to_user_id: Optional[str] = None
    assignee_name: Optional[str] = None
    owner_team: Optional[str] = None
    remediation_priority_level: Optional[str] = None
    remediation_instructions: Optional[str] = None
    sla_due_at: Optional[float] = None
    sla_remaining_seconds: Optional[float] = None
    sla_is_overdue: bool = False
    sla_is_paused: bool = False
    sla_breached: bool = False
    verified_at: Optional[float] = None
    closed_at: Optional[float] = None
    version: int = 1
    first_seen_at: float
    last_seen_at: float
    created_at: float
    updated_at: float


class FindingDetailResponse(FindingResponse):
    explanation: Dict[str, Any] = {}
    recommendation: Dict[str, Any] = {}
    provenance: Dict[str, Any] = {}
    source_references: List[str] = []
    asset_summary: Optional[Dict[str, Any]] = None


class PagedFindingResponse(BaseModel):
    items: List[FindingResponse]
    total: int
    page: int
    page_size: int


class AssignAssetRequest(BaseModel):
    asset_id: Optional[str] = None
