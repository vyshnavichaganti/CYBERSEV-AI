from pydantic import BaseModel, Field
from typing import Dict, Any, Optional

class RiskRequest(BaseModel):
    predicted_severity: str = Field(..., description="ML Predicted Severity")
    epss_score: Optional[float] = Field(None, ge=0.0, le=1.0, description="FIRST EPSS exploitability score; omit when unavailable")
    asset_criticality: float = Field(0.50, ge=0.0, le=1.0, description="Operational Asset Criticality")

class RiskResponse(BaseModel):
    ml_derived_severity: str
    external_epss_score: Optional[float] = None
    epss_available: bool = False
    contextual_asset_criticality: float
    risk_score: float
    risk_band: str
    risk_components: Dict[str, Any]
