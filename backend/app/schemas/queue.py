from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any

class QueueItem(BaseModel):
    id: str
    cve_id: str
    description: str
    predicted_severity: str
    severity_source: Optional[str] = None
    ml_predicted_severity: Optional[str] = None
    cvss_score: Optional[float] = None
    epss_score: Optional[float] = None
    epss_available: bool = False
    is_kev: bool
    cwe_id: Optional[str] = None
    asset_id: str
    asset_name: str
    environment: str
    internet_facing: bool
    asset_criticality: float
    risk_score: float
    risk_band: str
    priority_rank: int
    remediation_urgency: str
    max_remediation_window_days: int
    target_remediation_date: str
    delayed_remediation_impact: str
    prioritization_explanation: Dict[str, Any]
    primary_recommendation: str

class QueueResponse(BaseModel):
    total_count: int
    items: List[QueueItem]
    policy_used: str = "DEFAULT_ENTERPRISE"
    summary_by_urgency: Dict[str, int]
    generated_at: str

class PairwiseComparisonRequest(BaseModel):
    item_a_id: str
    item_b_id: str

class PairwiseComparisonResponse(BaseModel):
    higher_priority_cve: str
    lower_priority_cve: str
    comparison_summary: str
    elevating_factors: List[str]
    mitigating_factors: List[str]
    policy_rationale: str

class BenchmarkEvaluationResponse(BaseModel):
    sample_size: int
    ground_truth_source: str
    strategies_evaluated: List[str]
    metrics_summary: Dict[str, Any]
    key_findings: List[str]
    limitations: str
