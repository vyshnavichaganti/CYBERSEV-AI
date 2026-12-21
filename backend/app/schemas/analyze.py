from pydantic import BaseModel, Field
from typing import Dict, Any, Optional

class AnalyzeRequest(BaseModel):
    model_config = {"extra": "allow"}

    cve_id: str = Field("CVE-2025-12345", description="CVE Identifier")
    description: str = Field(..., min_length=5, max_length=5000, description="Advisory description text")
    cpe_vendor: str = Field("unknown", max_length=100)
    cpe_product: str = Field("unknown", max_length=100)
    epss_score: Optional[float] = Field(None, ge=0.0, le=1.0, description="EPSS score; fetched live if omitted")
    asset_criticality: float = Field(0.50, ge=0.0, le=1.0)
    asset_id: Optional[str] = Field(None, description="Enterprise Asset identifier")
    environment: Optional[str] = Field("Production", description="Asset environment")
    internet_facing: Optional[bool] = Field(None, description="Internet exposure")
    contains_sensitive_data: Optional[bool] = Field(None, description="Contains sensitive customer/financial data")
    cwe_id: Optional[str] = Field(None, description="Associated CWE identifier")


class AnalyzeResponse(BaseModel):
    model_config = {"extra": "allow"}

    cve_id: str
    input_metadata: Dict[str, Any]
    ml_severity_prediction: Dict[str, Any]
    explainability: Dict[str, Any]
    exploitation_signals: Dict[str, Any]
    contextual_risk: Dict[str, Any]
    ssvc_prioritization: Dict[str, Any]
    pqc_audit_certificate: Optional[Dict[str, Any]] = None
    remediation_urgency: Optional[Dict[str, Any]] = None
    delayed_remediation_impact: Optional[Dict[str, Any]] = None
    prioritization_explanation: Optional[Dict[str, Any]] = None
    security_recommendations: Optional[Dict[str, Any]] = None
    cwe_details: Optional[Dict[str, Any]] = None
    asset_context: Optional[Dict[str, Any]] = None
