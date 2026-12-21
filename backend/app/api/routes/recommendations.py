from typing import Optional, Dict, Any
from fastapi import APIRouter, Query, Depends
from sqlalchemy.orm import Session

from backend.app.core.auth import get_current_user
from backend.app.db.session import get_db
from backend.app.db.models import AssetRecord, VulnerabilityRecord, UserRecord
from backend.app.dependencies.model import get_inference_pipeline
from src.threat_intelligence.epss_client import EPSSClient, get_epss_client
from src.threat_intelligence.kev_client import KEVClient, get_kev_client
from src.asset_context.asset_model import AssetContext
from src.risk_engine.recommendations import RecommendationEngine

router = APIRouter()

rec_engine = RecommendationEngine()


@router.get("/recommendations/{cve_id}")
def get_vulnerability_recommendations(
    cve_id: str,
    asset_id: Optional[str] = Query(None, description="Optional Asset ID for tailored recommendations"),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
    epss_client: EPSSClient = Depends(get_epss_client),
    kev_client: KEVClient = Depends(get_kev_client),
) -> Dict[str, Any]:
    """Generates actionable, evidence-based security recommendations scoped to caller's organization."""
    cve_clean = cve_id.strip().upper()

    epss_data = epss_client.get_score(cve_clean)
    kev_info = kev_client.lookup(cve_clean)

    asset_ctx = None
    if asset_id:
        rec = (
            db.query(AssetRecord)
            .filter(AssetRecord.asset_id == asset_id, AssetRecord.org_id == current_user.org_id)
            .first()
        )
        if rec:
            asset_ctx = AssetContext(
                asset_id=rec.asset_id,
                asset_name=rec.asset_name,
                asset_type=rec.asset_type,
                environment=rec.environment,
                criticality=rec.criticality,
                internet_facing=rec.internet_facing,
                contains_sensitive_data=rec.contains_sensitive_data,
                business_criticality=rec.business_criticality,
                affected_software=str(rec.affected_software or "unknown"),
                owner_team=rec.owner_team or "SecOps",
                patch_available=rec.patch_available,
                operating_environment=rec.operating_environment,
                is_simulated_demo_data=rec.is_simulated_demo_data,
            )

    if not asset_ctx:
        asset_ctx = AssetContext(
            asset_id="generic_host",
            asset_name="Production Application Host",
            asset_type="Application Server",
            environment="Production",
            criticality=0.75,
            internet_facing=True,
            contains_sensitive_data=True,
            business_criticality="High",
            patch_available=True,
        )

    vuln_rec = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.cve_id == cve_clean).first()
    cwe_id = vuln_rec.cwe_id if vuln_rec else None
    resolved_severity = vuln_rec.authoritative_cvss_severity if vuln_rec else None
    if not resolved_severity and vuln_rec and vuln_rec.description:
        try:
            ml_out = get_inference_pipeline().predict_advisory(
                desc_text=vuln_rec.description,
                cpe_vendor=vuln_rec.vendor or "unknown_vendor",
                cpe_product=vuln_rec.product or "unknown_product",
                cve_id=cve_clean,
                epss_score=epss_data.get("epss_score"),
                asset_context=asset_ctx,
            )
            resolved_severity = ml_out["ml_severity_prediction"]["predicted_severity"]
        except Exception:
            resolved_severity = None
    if not resolved_severity:
        resolved_severity = "HIGH" if kev_info["is_kev"] else "MEDIUM"

    return rec_engine.generate_recommendations(
        cve_id=cve_clean,
        predicted_severity=resolved_severity,
        is_kev=kev_info["is_kev"],
        epss_score=epss_data.get("epss_score"),
        asset_context=asset_ctx,
        cwe_id=cwe_id,
    )
