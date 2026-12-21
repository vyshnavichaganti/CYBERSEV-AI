from pydantic import BaseModel, Field
from typing import Dict, List, Any

class ExplainRequest(BaseModel):
    model_config = {"extra": "allow"}

    cve_id: str = Field("CVE-2025-12345", description="CVE Identifier")
    description: str = Field(..., min_length=5, max_length=5000, description="Vulnerability description text")
    cpe_vendor: str = Field("unknown", max_length=100)
    cpe_product: str = Field("unknown", max_length=100)


class ExplainResponse(BaseModel):
    cve_id: str
    predicted_severity: str
    probabilities: Dict[str, float]
    confidence: float
    supporting_signals: List[Dict[str, Any]]
    counter_signals: List[Dict[str, Any]]
