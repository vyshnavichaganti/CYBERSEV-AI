from typing import List, Dict, Optional
from src.asset_context.asset_model import (
    AssetContext,
    AssetType,
    EnvironmentType,
    BusinessCriticality,
)

# Standard Enterprise Demo Assets (Factual Simulated Records)
DEMO_ASSET_INVENTORY: List[AssetContext] = [
    AssetContext(
        asset_id="ASSET-PROD-DMZ-01",
        asset_name="Public Edge Ingress & API Gateway",
        asset_type=AssetType.WEB_SERVER,
        environment=EnvironmentType.PRODUCTION,
        criticality=0.95,
        internet_facing=True,
        contains_sensitive_data=True,
        business_criticality=BusinessCriticality.CRITICAL,
        affected_software="apache:http_server / nginx",
        owner_team="Edge Infrastructure & SRE",
        patch_available=True,
        operating_environment="Ubuntu 22.04 LTS / Kubernetes Cluster",
        is_simulated_demo_data=True,
    ),
    AssetContext(
        asset_id="ASSET-PROD-DB-01",
        asset_name="Core Customer Financial Records Database",
        asset_type=AssetType.DATABASE,
        environment=EnvironmentType.PRODUCTION,
        criticality=0.90,
        internet_facing=False,
        contains_sensitive_data=True,
        business_criticality=BusinessCriticality.CRITICAL,
        affected_software="postgresql / oracle:database",
        owner_team="Database Administrators (DBA)",
        patch_available=True,
        operating_environment="Red Hat Enterprise Linux 9",
        is_simulated_demo_data=True,
    ),
    AssetContext(
        asset_id="ASSET-PROD-APP-02",
        asset_name="Internal Payment Processing Cluster",
        asset_type=AssetType.APPLICATION_SERVER,
        environment=EnvironmentType.PRODUCTION,
        criticality=0.85,
        internet_facing=False,
        contains_sensitive_data=True,
        business_criticality=BusinessCriticality.HIGH,
        affected_software="spring_framework / openjdk",
        owner_team="Core Banking Engineering",
        patch_available=False,  # Unpatched zero-day simulation
        operating_environment="Alpine Linux Containers",
        is_simulated_demo_data=True,
    ),
    AssetContext(
        asset_id="ASSET-STAGE-WEB-01",
        asset_name="Staging Pre-Release Customer Portal",
        asset_type=AssetType.WEB_SERVER,
        environment=EnvironmentType.STAGING,
        criticality=0.55,
        internet_facing=True,
        contains_sensitive_data=False,
        business_criticality=BusinessCriticality.MEDIUM,
        affected_software="apache:http_server",
        owner_team="QA & Release Engineering",
        patch_available=True,
        operating_environment="Debian 12 / AWS EKS",
        is_simulated_demo_data=True,
    ),
    AssetContext(
        asset_id="ASSET-DEV-TEST-01",
        asset_name="Sandbox Integration Testing Node",
        asset_type=AssetType.DEVELOPMENT_SYSTEM,
        environment=EnvironmentType.DEVELOPMENT,
        criticality=0.20,
        internet_facing=False,
        contains_sensitive_data=False,
        business_criticality=BusinessCriticality.LOW,
        affected_software="apache:http_server / nodejs",
        owner_team="Engineering Onboarding",
        patch_available=True,
        operating_environment="Dev VM Sandbox",
        is_simulated_demo_data=True,
    ),
]


def get_demo_assets() -> List[AssetContext]:
    """Returns the enterprise demo asset inventory."""
    return [a.model_copy() for a in DEMO_ASSET_INVENTORY]


def get_demo_asset_by_id(asset_id: str) -> Optional[AssetContext]:
    """Looks up a demo asset by ID."""
    asset_clean = str(asset_id).strip().upper()
    for a in DEMO_ASSET_INVENTORY:
        if a.asset_id.upper() == asset_clean:
            return a.model_copy()
    return None
