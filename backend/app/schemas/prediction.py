from pydantic import BaseModel, Field
from typing import Dict

class PredictRequest(BaseModel):
    model_config = {"extra": "allow"}

    cve_id: str = Field("CVE-2025-12345", description="CVE Identifier")
    description: str = Field(..., min_length=5, max_length=5000, description="Vulnerability description text")
    cpe_vendor: str = Field("unknown_vendor", max_length=100, description="CPE Software Vendor")
    cpe_product: str = Field("unknown_product", max_length=100, description="CPE Software Product")


class PredictResponse(BaseModel):
    cve_id: str
    predicted_severity: str
    probabilities: Dict[str, float]
    confidence: float
    model_version: str
    timestamp: str
