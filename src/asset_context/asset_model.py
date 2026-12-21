from enum import Enum
from typing import Dict, Any
from pydantic import BaseModel, Field


class AssetType(str, Enum):
    SERVER = "Server"
    WORKSTATION = "Workstation"
    LAPTOP = "Laptop"
    CLOUD_INSTANCE = "Cloud instance"
    CONTAINER = "Container"
    NETWORK_DEVICE = "Network device"
    DATABASE = "Database"
    APPLICATION = "Application"
    OTHER = "Other"
    # Legacy / Phase 1-2 compatible values
    WEB_SERVER = "Web Server"
    APPLICATION_SERVER = "Application Server"
    ENDPOINT = "Endpoint"
    CLOUD_WORKLOAD = "Cloud Workload"
    DEVELOPMENT_SYSTEM = "Development System"


class EnvironmentType(str, Enum):
    PRODUCTION = "Production"
    STAGING = "Staging"
    TESTING = "Testing"
    DEVELOPMENT = "Development"
    TEST = "Test"


class BusinessCriticality(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class AssetContext(BaseModel):
    """
    Enterprise Asset Context Model.
    Provides multi-factor environmental context for contextual risk and priority calculations.
    """
    asset_id: str = Field(..., description="Unique enterprise asset identifier")
    asset_name: str = Field(..., description="Human-readable asset name")
    asset_type: AssetType = Field(AssetType.APPLICATION_SERVER, description="Type of technical asset")
    environment: EnvironmentType = Field(EnvironmentType.PRODUCTION, description="Deployment tier/environment")
    criticality: float = Field(0.50, ge=0.0, le=1.0, description="Normalized asset criticality score [0.0 - 1.0]")
    internet_facing: bool = Field(False, description="Whether the asset is directly exposed to public Internet traffic")
    contains_sensitive_data: bool = Field(False, description="Whether the asset stores or processes PII, PCI, or sensitive intellectual property")
    business_criticality: BusinessCriticality = Field(BusinessCriticality.MEDIUM, description="Business impact classification")
    affected_software: str = Field("unknown", description="Primary software stack / CPE running on asset")
    owner_team: str = Field("SecOps / Infrastructure", description="Team responsible for patching this asset")
    patch_available: bool = Field(True, description="Whether a vendor patch or upgrade is currently available")
    operating_environment: str = Field("Linux / Docker Container", description="Host OS and execution environment")
    is_simulated_demo_data: bool = Field(False, description="Factual flag indicating if this asset is a demo/simulated record")

    def calculate_asset_impact_factor(self) -> float:
        """
        Calculates normalized composite asset impact factor [0.0 - 1.0] for the Risk Engine:
        - Base criticality rating (weight 0.40)
        - Internet exposure factor (weight 0.25): 1.0 if public, 0.35 if internal
        - Sensitive data factor (weight 0.20): 1.0 if sensitive, 0.30 if none
        - Environment multiplier (weight 0.15): Prod=1.0, Stage=0.70, Dev/Test=0.40
        """
        base_crit = self.criticality
        exposure_val = 1.0 if self.internet_facing else 0.35
        sensitive_val = 1.0 if self.contains_sensitive_data else 0.30

        env_weights = {
            EnvironmentType.PRODUCTION: 1.0,
            EnvironmentType.STAGING: 0.70,
            EnvironmentType.TESTING: 0.45,
            EnvironmentType.DEVELOPMENT: 0.40,
            EnvironmentType.TEST: 0.35,
        }
        env_val = env_weights.get(self.environment, 0.50)

        composite_impact = (
            (0.40 * base_crit)
            + (0.25 * exposure_val)
            + (0.20 * sensitive_val)
            + (0.15 * env_val)
        )
        return round(max(0.05, min(1.0, composite_impact)), 4)

    def to_summary_dict(self) -> Dict[str, Any]:
        """Provides concise summary dictionary for API responses."""
        return {
            "asset_id": self.asset_id,
            "asset_name": self.asset_name,
            "asset_type": self.asset_type.value if hasattr(self.asset_type, "value") else str(self.asset_type),
            "environment": self.environment.value if hasattr(self.environment, "value") else str(self.environment),
            "criticality": self.criticality,
            "internet_facing": self.internet_facing,
            "contains_sensitive_data": self.contains_sensitive_data,
            "business_criticality": self.business_criticality.value if hasattr(self.business_criticality, "value") else str(self.business_criticality),
            "affected_software": self.affected_software,
            "patch_available": self.patch_available,
            "owner_team": self.owner_team,
            "composite_impact_factor": self.calculate_asset_impact_factor(),
            "is_simulated_demo_data": self.is_simulated_demo_data,
        }

    @property
    def composite_exposure_factor(self) -> float:
        return self.calculate_asset_impact_factor()

    def to_dict(self) -> Dict[str, Any]:
        return self.to_summary_dict()
