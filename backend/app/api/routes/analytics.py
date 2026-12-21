from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.app.core.auth import get_current_user
from backend.app.db.models import UserRecord
from backend.app.db.session import get_db
from backend.app.services import analytics_service

router = APIRouter()


def _parse_filters(
    start_ts: Optional[float] = Query(None),
    end_ts: Optional[float] = Query(None),
    severity: Optional[str] = Query(None),
    environment: Optional[str] = Query(None),
    asset_id: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    assigned_to_user_id: Optional[str] = Query(None),
) -> Dict[str, Any]:
    try:
        return analytics_service._normalized_filters_dict(
            start_ts=start_ts,
            end_ts=end_ts,
            severity=severity,
            environment=environment,
            asset_id=asset_id,
            status=status,
            assigned_to_user_id=assigned_to_user_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/analytics/overview")
async def analytics_overview(
    filters: Dict[str, Any] = Depends(_parse_filters),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Organization-scoped enterprise security overview KPIs, freshness, and recent activity."""
    return analytics_service.get_overview_kpis(db, current_user.org_id, filters)


@router.get("/analytics/security-posture")
async def analytics_security_posture(
    filters: Dict[str, Any] = Depends(_parse_filters),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Combined security posture dashboard payload from persisted org findings, assets, and SLAs."""
    return {
        "overview": analytics_service.get_overview_kpis(db, current_user.org_id, filters),
        "severity": analytics_service.get_severity_analytics(db, current_user.org_id, filters),
        "risk_trends": analytics_service.get_risk_trends(db, current_user.org_id, filters),
        "assets": analytics_service.get_asset_exposure_analytics(db, current_user.org_id, filters),
        "threat_intelligence": analytics_service.get_threat_intelligence_analytics(db, current_user.org_id, filters),
    }


@router.get("/analytics/severity")
async def analytics_severity(
    filters: Dict[str, Any] = Depends(_parse_filters),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Distinct severity distributions across ML, CVSS, scanner severities, and contextual risk bands."""
    return analytics_service.get_severity_analytics(db, current_user.org_id, filters)


@router.get("/analytics/risk-trends")
async def analytics_risk_trends(
    filters: Dict[str, Any] = Depends(_parse_filters),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """UTC daily discovery, verified/closed resolution, reopening, KEV, and risk score trends."""
    return analytics_service.get_risk_trends(db, current_user.org_id, filters)


@router.get("/analytics/assets")
async def analytics_assets(
    filters: Dict[str, Any] = Depends(_parse_filters),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Asset inventory breakdown, critical production exposure, and asset risk ranking."""
    return analytics_service.get_asset_exposure_analytics(db, current_user.org_id, filters)


@router.get("/analytics/threat-intelligence")
async def analytics_threat_intelligence(
    filters: Dict[str, Any] = Depends(_parse_filters),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """KEV exposure, EPSS/CVSS distributions, known-fix availability, and LIVE/CACHED/STALE/UNAVAILABLE freshness."""
    return analytics_service.get_threat_intelligence_analytics(db, current_user.org_id, filters)


@router.get("/analytics/prioritization")
async def analytics_prioritization(
    limit: int = Query(25, ge=1, le=100),
    filters: Dict[str, Any] = Depends(_parse_filters),
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """Top prioritized open findings with contextual risk, CVSS, ML severity, EPSS, KEV, and explainability factors."""
    return analytics_service.get_prioritization_analytics(db, current_user.org_id, filters, limit=limit)


@router.get("/analytics/sbom")
async def analytics_sbom(
    db: Session = Depends(get_db),
    current_user: UserRecord = Depends(get_current_user),
):
    """SBOM component inventory, unresolved counts, ecosystem breakdown, and repeated vulnerable dependencies."""
    return analytics_service.get_sbom_analytics(db, current_user.org_id)
