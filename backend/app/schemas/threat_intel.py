from pydantic import BaseModel, Field
from typing import Optional, List


class EPSSDetails(BaseModel):
    cve_id: str
    epss_score: Optional[float] = Field(None, ge=0.0, le=1.0)
    epss_percentile: Optional[float] = Field(None, ge=0.0, le=1.0)
    epss_available: bool = False
    date: Optional[str] = None
    source: str = "FIRST EPSS API"
    status: str = "SUCCESS"
    availability_status: Optional[str] = None
    cached: bool = False
    is_live_data: bool = False
    is_stale: bool = False
    cache_age_seconds: Optional[float] = None
    fetched_at: Optional[str] = None
    reason: Optional[str] = None
    note: Optional[str] = None


class CISAKEVDetails(BaseModel):
    cve_id: str
    is_kev: bool = False
    status: str = "NOT_IN_KEV"
    vendor: Optional[str] = None
    product: Optional[str] = None
    vulnerability_name: Optional[str] = None
    date_added: Optional[str] = None
    due_date: Optional[str] = None
    known_ransomware_campaign_use: Optional[str] = None
    notes: Optional[str] = None
    source: str = "Official CISA KEV Catalog"
    is_live_data: bool = False
    is_stale: bool = False
    catalog_is_stale: bool = False
    sync_is_stale: bool = False
    catalog_released_at: Optional[str] = None
    catalog_date_status: Optional[str] = None
    catalog_last_synced_at: Optional[str] = None


class CWEDetails(BaseModel):
    cwe_id: str
    cwe_name: str
    category: str
    description: Optional[str] = None
    mitigations: List[str] = Field(default_factory=list)


class ThreatIntelligenceResponse(BaseModel):
    cve_id: str
    epss: EPSSDetails
    cisa_kev: CISAKEVDetails
    cwe: Optional[CWEDetails] = None
    historical_notes: Optional[str] = None
