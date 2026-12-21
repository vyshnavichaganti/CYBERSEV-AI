from typing import Optional
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.app.core.auth import (
    ROLE_ADMIN,
    ROLE_SECURITY_ANALYST,
    get_current_user,
    require_roles,
)
from backend.app.schemas.risk import RiskRequest, RiskResponse
from backend.app.db.session import get_db
from backend.app.db.models import (
    ThreatIntelRecord,
    RiskEvaluationRecord,
    AssetRecord,
    UserRecord,
)
from src.risk_engine.risk_score import calculate_contextual_risk
from src.threat_intelligence.epss_client import EPSSClient, get_epss_client
from src.threat_intelligence.kev_client import KEVClient, get_kev_client

router = APIRouter()


def _calculate_risk_response(
    predicted_severity: str,
    epss_score: Optional[float],
    asset_criticality: float,
    is_kev: bool = False,
) -> RiskResponse:
    risk_info = calculate_contextual_risk(
        predicted_severity=predicted_severity,
        epss_score=epss_score,
        asset_criticality=asset_criticality,
        is_kev=is_kev,
    )
    return RiskResponse(
        ml_derived_severity=predicted_severity,
        external_epss_score=epss_score,
        epss_available=epss_score is not None,
        contextual_asset_criticality=asset_criticality,
        risk_score=risk_info["risk_score"],
        risk_band=risk_info["risk_band"],
        risk_components=risk_info,
    )


@router.post("/risk", response_model=RiskResponse)
async def evaluate_contextual_risk(
    payload: RiskRequest,
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    return _calculate_risk_response(
        payload.predicted_severity,
        payload.epss_score,
        payload.asset_criticality,
    )


@router.post("/risk/calculate", response_model=RiskResponse)
async def calculate_contextual_risk_alias(
    payload: RiskRequest,
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
):
    return _calculate_risk_response(
        payload.predicted_severity,
        payload.epss_score,
        payload.asset_criticality,
    )


@router.get("/risk/{cve_id}", response_model=RiskResponse)
def get_cve_risk(
    cve_id: str,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
    epss_client: EPSSClient = Depends(get_epss_client),
    kev_client: KEVClient = Depends(get_kev_client),
):
    """Computes or retrieves organization-scoped contextual risk for a specific CVE."""
    cve_clean = cve_id.strip().upper()

    eval_rec = (
        db.query(RiskEvaluationRecord)
        .filter(
            RiskEvaluationRecord.cve_id == cve_clean,
            RiskEvaluationRecord.org_id == current_user.org_id,
        )
        .order_by(RiskEvaluationRecord.id.desc())
        .first()
    )
    if eval_rec:
        intel_rec = db.query(ThreatIntelRecord).filter(ThreatIntelRecord.cve_id == cve_clean).first()
        epss_score = intel_rec.epss_score if intel_rec else epss_client.get_score(cve_clean).get("epss_score")
        is_kev = bool(intel_rec.is_kev) if intel_rec else kev_client.lookup(cve_clean)["is_kev"]
        asset_criticality = 0.80
        if eval_rec.asset_id:
            asset_rec = (
                db.query(AssetRecord)
                .filter(
                    AssetRecord.asset_id == eval_rec.asset_id,
                    AssetRecord.org_id == current_user.org_id,
                )
                .first()
            )
            if asset_rec:
                asset_criticality = asset_rec.criticality
        return _calculate_risk_response(
            eval_rec.predicted_severity,
            epss_score,
            asset_criticality,
            is_kev=is_kev,
        )

    epss_data = epss_client.get_score(cve_clean)
    kev_info = kev_client.lookup(cve_clean)
    severity = "HIGH" if kev_info["is_kev"] else "MEDIUM"

    return _calculate_risk_response(
        predicted_severity=severity,
        epss_score=epss_data.get("epss_score"),
        asset_criticality=0.75,
        is_kev=kev_info["is_kev"],
    )
