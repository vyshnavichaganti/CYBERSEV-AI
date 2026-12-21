from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.app.core.auth import get_current_user
from backend.app.db.models import AssetRecord, RiskEvaluationRecord, UserRecord
from backend.app.db.session import get_db

router = APIRouter()


class DecisionEntryResponse(BaseModel):
    id: int
    org_id: str
    cve_id: str
    asset_id: Optional[str] = None
    asset_name: Optional[str] = None
    predicted_severity: str
    confidence: float
    risk_score: float
    risk_band: str
    priority: str
    urgency: str
    sla_days: int
    composite_priority_score: float
    delayed_impact_statement: Optional[str] = None
    created_at: float


def _serialize_decision(rec: RiskEvaluationRecord, asset_names: Dict[str, str]) -> DecisionEntryResponse:
    return DecisionEntryResponse(
        id=rec.id,
        org_id=rec.org_id,
        cve_id=rec.cve_id,
        asset_id=rec.asset_id,
        asset_name=asset_names.get(rec.asset_id) if rec.asset_id else None,
        predicted_severity=rec.predicted_severity,
        confidence=float(rec.confidence),
        risk_score=float(rec.risk_score),
        risk_band=rec.risk_band,
        priority=rec.priority,
        urgency=rec.urgency or "Medium",
        sla_days=int(rec.sla_days if rec.sla_days is not None else 30),
        composite_priority_score=float(rec.composite_priority_score or rec.risk_score),
        delayed_impact_statement=rec.delayed_impact_statement,
        created_at=float(rec.created_at or 0.0),
    )


@router.get("/decisions", response_model=List[DecisionEntryResponse])
def list_org_decisions(
    severity: Optional[str] = Query(None),
    priority: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns persisted vulnerability decision records scoped to the caller's organization."""
    q = db.query(RiskEvaluationRecord).filter(RiskEvaluationRecord.org_id == current_user.org_id)
    if severity:
        q = q.filter(RiskEvaluationRecord.predicted_severity == severity.strip().upper())
    if priority:
        q = q.filter(RiskEvaluationRecord.priority == priority.strip())
    if search and search.strip():
        term = f"%{search.strip()}%"
        q = q.filter(
            or_(
                RiskEvaluationRecord.cve_id.ilike(term),
                RiskEvaluationRecord.delayed_impact_statement.ilike(term),
                RiskEvaluationRecord.asset_id.ilike(term),
            )
        )

    rows = q.order_by(RiskEvaluationRecord.created_at.desc(), RiskEvaluationRecord.id.desc()).limit(limit).all()
    asset_ids = {r.asset_id for r in rows if r.asset_id}
    asset_names: Dict[str, str] = {}
    if asset_ids:
        asset_names = {
            aid: name
            for aid, name in db.query(AssetRecord.asset_id, AssetRecord.asset_name)
            .filter(AssetRecord.org_id == current_user.org_id, AssetRecord.asset_id.in_(asset_ids))
            .all()
        }
    return [_serialize_decision(r, asset_names) for r in rows]


@router.get("/decisions/{decision_id}", response_model=DecisionEntryResponse)
def get_org_decision(
    decision_id: str,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Looks up a persisted decision record by numeric ID or latest org evaluation for CVE ID."""
    q = db.query(RiskEvaluationRecord).filter(RiskEvaluationRecord.org_id == current_user.org_id)
    rec = None
    if decision_id.isdigit():
        rec = q.filter(RiskEvaluationRecord.id == int(decision_id)).first()
    if rec is None:
        rec = (
            q.filter(RiskEvaluationRecord.cve_id == decision_id.strip().upper())
            .order_by(RiskEvaluationRecord.created_at.desc(), RiskEvaluationRecord.id.desc())
            .first()
        )
    if rec is None:
        raise HTTPException(
            status_code=404,
            detail=f"Persisted decision record '{decision_id}' not found in your organization.",
        )

    asset_names: Dict[str, str] = {}
    if rec.asset_id:
        asset_rec = (
            db.query(AssetRecord.asset_name)
            .filter(AssetRecord.org_id == current_user.org_id, AssetRecord.asset_id == rec.asset_id)
            .first()
        )
        if asset_rec:
            asset_names[rec.asset_id] = asset_rec[0]
    return _serialize_decision(rec, asset_names)
