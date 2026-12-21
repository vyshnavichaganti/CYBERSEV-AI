from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any

ALLOWED_ASSET_TYPES = {
    "Server",
    "Workstation",
    "Laptop",
    "Cloud instance",
    "Container",
    "Network device",
    "Database",
    "Application",
    "Other",
    # Backward-compatible legacy types
    "Web Server",
    "Application Server",
    "Endpoint",
    "Cloud Workload",
    "Development System",
}

ALLOWED_ENVIRONMENTS = {"Development", "Testing", "Staging", "Production", "Test"}
ALLOWED_CRITICALITIES = {"Low", "Medium", "High", "Critical"}


class AssetCreateRequest(BaseModel):
    asset_id: Optional[str] = Field(None, min_length=2, max_length=64, description="Unique asset identifier (auto-generated if omitted)")
    asset_name: str = Field(..., min_length=2, max_length=150, description="Human readable asset name")
    asset_type: str = Field("Server", description="Asset type")
    hostname: Optional[str] = Field(None, max_length=255)
    ip_address: Optional[str] = Field(None, max_length=64)
    operating_system: Optional[str] = Field(None, max_length=150)
    environment: str = Field("Production", description="Development, Testing, Staging, Production")
    criticality: Optional[float] = Field(None, ge=0.0, le=1.0, description="Normalized criticality [0.0-1.0]")
    internet_facing: bool = Field(False)
    contains_sensitive_data: bool = Field(False)
    business_criticality: str = Field("Medium", description="Low, Medium, High, Critical")
    affected_software: List[str] = Field(default_factory=list)
    owner: Optional[str] = Field(None, max_length=150)
    owner_team: Optional[str] = Field("SecOps", max_length=100)
    business_unit: Optional[str] = Field(None, max_length=150)
    location: Optional[str] = Field(None, max_length=150)
    description: Optional[str] = Field(None, max_length=2000)
    tags: List[str] = Field(default_factory=list)
    patch_available: bool = Field(True)
    operating_environment: str = Field("Linux", max_length=150)
    is_simulated_demo_data: bool = Field(False)

    @field_validator("asset_type")
    @classmethod
    def validate_asset_type(cls, v: str) -> str:
        if v not in ALLOWED_ASSET_TYPES:
            raise ValueError(f"Unsupported asset_type '{v}'. Allowed: {sorted(ALLOWED_ASSET_TYPES)}")
        return v

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, v: str) -> str:
        if v not in ALLOWED_ENVIRONMENTS:
            raise ValueError(f"Unsupported environment '{v}'. Allowed: {sorted(ALLOWED_ENVIRONMENTS)}")
        return v

    @field_validator("business_criticality")
    @classmethod
    def validate_criticality(cls, v: str) -> str:
        if v not in ALLOWED_CRITICALITIES:
            raise ValueError(f"Unsupported business_criticality '{v}'. Allowed: {sorted(ALLOWED_CRITICALITIES)}")
        return v


class AssetUpdateRequest(BaseModel):
    asset_name: Optional[str] = Field(None, min_length=2, max_length=150)
    asset_type: Optional[str] = None
    hostname: Optional[str] = Field(None, max_length=255)
    ip_address: Optional[str] = Field(None, max_length=64)
    operating_system: Optional[str] = Field(None, max_length=150)
    environment: Optional[str] = None
    criticality: Optional[float] = Field(None, ge=0.0, le=1.0)
    internet_facing: Optional[bool] = None
    contains_sensitive_data: Optional[bool] = None
    business_criticality: Optional[str] = None
    affected_software: Optional[List[str]] = None
    owner: Optional[str] = Field(None, max_length=150)
    owner_team: Optional[str] = Field(None, max_length=100)
    business_unit: Optional[str] = Field(None, max_length=150)
    location: Optional[str] = Field(None, max_length=150)
    description: Optional[str] = Field(None, max_length=2000)
    tags: Optional[List[str]] = None
    patch_available: Optional[bool] = None
    operating_environment: Optional[str] = Field(None, max_length=150)
    status: Optional[str] = Field(None, pattern="^(ACTIVE|ARCHIVED)$")

    @field_validator("asset_type")
    @classmethod
    def validate_asset_type(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in ALLOWED_ASSET_TYPES:
            raise ValueError(f"Unsupported asset_type '{v}'.")
        return v

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in ALLOWED_ENVIRONMENTS:
            raise ValueError(f"Unsupported environment '{v}'.")
        return v

    @field_validator("business_criticality")
    @classmethod
    def validate_criticality(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in ALLOWED_CRITICALITIES:
            raise ValueError(f"Unsupported business_criticality '{v}'.")
        return v


class AssetResponse(BaseModel):
    asset_id: str
    org_id: str
    asset_name: str
    asset_type: str
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    operating_system: Optional[str] = None
    environment: str
    criticality: float
    internet_facing: bool
    contains_sensitive_data: bool
    business_criticality: str
    affected_software: List[str]
    owner: Optional[str] = None
    owner_team: Optional[str] = None
    business_unit: Optional[str] = None
    location: Optional[str] = None
    description: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    patch_available: bool
    operating_environment: str
    status: str = "ACTIVE"
    composite_exposure_factor: float
    vulnerability_count: int = 0
    open_findings_count: int = 0
    resolved_findings_count: int = 0
    closed_findings_count: int = 0
    overdue_findings_count: int = 0
    kev_findings_count: int = 0
    max_risk_score: Optional[float] = None
    avg_risk_score: Optional[float] = None
    is_simulated_demo_data: bool = False
    created_at: Optional[float] = None
    updated_at: Optional[float] = None
    last_discovered_at: Optional[float] = None


class AssetHistoryEvent(BaseModel):
    action: str
    user_id: Optional[str] = None
    timestamp: float
    metadata: Dict[str, Any] = Field(default_factory=dict)


class AssetDetailResponse(AssetResponse):
    scan_count: int = 0
    sbom_count: int = 0
    recent_history: List[AssetHistoryEvent] = Field(default_factory=list)


class PagedAssetResponse(BaseModel):
    items: List[AssetResponse]
    total: int
    page: int
    page_size: int
