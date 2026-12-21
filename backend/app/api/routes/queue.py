import os
import json
import time
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Query, Depends
from sqlalchemy.orm import Session, joinedload

from backend.app.core.auth import get_current_user
from backend.app.dependencies.model import get_inference_pipeline
from backend.app.schemas.queue import (
    QueueResponse,
    QueueItem,
    PairwiseComparisonRequest,
    PairwiseComparisonResponse,
    BenchmarkEvaluationResponse,
)
from backend.app.db.session import get_db
from backend.app.db.models import (
    VulnerabilityRecord,
    VulnerabilityAssetMapping,
    UserRecord,
)
from src.risk_engine.prioritization_engine import PrioritizationEngine
from src.asset_context.asset_model import AssetContext
from src.risk_engine.recommendations import RecommendationEngine
from src.explainability.ranking_explainer import PrioritizationExplainer

router = APIRouter()

BENCHMARK_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", "reports", "prioritization_benchmark_results.json")
)


def _build_queue_from_db(
    db: Session,
    org_id: str,
    policy_name: str = "DEFAULT_ENTERPRISE",
) -> List[Dict[str, Any]]:
    """
    Constructs candidate records strictly scoped to `org_id` using eager joins
    and feeds them to PrioritizationEngine.
    """
    mappings = (
        db.query(VulnerabilityAssetMapping)
        .options(
            joinedload(VulnerabilityAssetMapping.vulnerability).joinedload(VulnerabilityRecord.threat_intel),
            joinedload(VulnerabilityAssetMapping.asset),
        )
        .filter(VulnerabilityAssetMapping.org_id == org_id)
        .all()
    )
    candidates = []

    for m in mappings:
        vuln = m.vulnerability
        asset_rec = m.asset
        if not vuln or not asset_rec or asset_rec.org_id != org_id:
            continue

        intel = vuln.threat_intel
        asset_ctx = AssetContext(
            asset_id=asset_rec.asset_id,
            asset_name=asset_rec.asset_name,
            asset_type=asset_rec.asset_type,
            environment=asset_rec.environment,
            criticality=asset_rec.criticality,
            internet_facing=asset_rec.internet_facing,
            contains_sensitive_data=asset_rec.contains_sensitive_data,
            affected_software=str(asset_rec.affected_software or "unknown"),
            owner_team=asset_rec.owner_team or "SecOps",
            patch_available=asset_rec.patch_available,
            operating_environment=asset_rec.operating_environment,
            is_simulated_demo_data=bool(asset_rec.is_demo),
        )

        epss_score = intel.epss_score if intel else None
        is_kev = intel.is_kev if intel else False
        cwe_id = vuln.cwe_id

        effective_sev = vuln.authoritative_cvss_severity
        if not effective_sev and vuln.description:
            try:
                ml_out = get_inference_pipeline().predict_advisory(
                    desc_text=vuln.description,
                    cpe_vendor=vuln.vendor or "unknown_vendor",
                    cpe_product=vuln.product or "unknown_product",
                    cve_id=vuln.cve_id,
                    epss_score=epss_score,
                    asset_context=asset_ctx,
                )
                effective_sev = ml_out["ml_severity_prediction"]["predicted_severity"]
            except Exception:
                effective_sev = None

        candidates.append(
            {
                "id": f"{vuln.cve_id}::{asset_rec.asset_id}",
                "cve_id": vuln.cve_id,
                "description": vuln.description,
                "predicted_severity": effective_sev or "MEDIUM",
                "cvss_score": vuln.cvss_score,
                "epss_score": epss_score,
                "is_kev": is_kev,
                "cwe_id": cwe_id,
                "asset": asset_ctx,
            }
        )

    engine = PrioritizationEngine(policy_name=policy_name)
    return engine.rank_queue(candidates)


@router.get("/queue", response_model=QueueResponse)
def get_prioritization_queue(
    policy: str = Query("DEFAULT_ENTERPRISE", description="Risk policy (DEFAULT_ENTERPRISE, THREAT_CENTRIC, ASSET_CENTRIC)"),
    urgency_filter: Optional[str] = Query(None, description="Filter by urgency: Immediate, Urgent, High, Medium, Planned"),
    environment_filter: Optional[str] = Query(None, description="Filter by environment: Production, Staging, Development"),
    is_kev_only: Optional[bool] = Query(False, description="Filter to only CISA KEV confirmed exploited CVEs"),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieves the ranked remediation queue scoped to the user's organization."""
    ranked_candidates = _build_queue_from_db(db, org_id=current_user.org_id, policy_name=policy)

    items: List[QueueItem] = []
    urgency_counts: Dict[str, int] = {"Immediate": 0, "Urgent": 0, "High": 0, "Medium": 0, "Planned": 0}
    rec_eng = RecommendationEngine()
    explainer = PrioritizationExplainer()

    for c in ranked_candidates:
        urg = c["urgency_info"]["urgency"]
        urgency_counts[urg] = urgency_counts.get(urg, 0) + 1

        if urgency_filter and urg.lower() != urgency_filter.lower():
            continue
        if environment_filter and c["asset"].environment.lower() != environment_filter.lower():
            continue
        if is_kev_only and not c["is_kev"]:
            continue

        rec_data = rec_eng.generate_recommendations(
            cve_id=c["cve_id"],
            predicted_severity=c["predicted_severity"],
            is_kev=c["is_kev"],
            epss_score=c["epss_score"],
            asset_context=c["asset"],
            cwe_id=c.get("cwe_id"),
        )

        xai_breakdown = explainer.explain_priority(
            risk_score=c["risk_score"],
            predicted_severity=c["predicted_severity"],
            epss_score=c["epss_score"],
            is_kev=c["is_kev"],
            asset_context=c["asset"],
            rank=c["priority_rank"],
            total_items=len(ranked_candidates),
        )

        items.append(
            QueueItem(
                id=c["id"],
                cve_id=c["cve_id"],
                description=c["description"],
                predicted_severity=c["predicted_severity"],
                cvss_score=c.get("cvss_score"),
                epss_score=c["epss_score"],
                epss_available=bool(c.get("epss_available", c["epss_score"] is not None)),
                is_kev=c["is_kev"],
                cwe_id=c.get("cwe_id"),
                asset_id=c["asset"].asset_id,
                asset_name=c["asset"].asset_name,
                environment=c["asset"].environment,
                internet_facing=c["asset"].internet_facing,
                asset_criticality=c["asset"].criticality,
                risk_score=c["risk_score"],
                risk_band=c["risk_band"],
                priority_rank=c["priority_rank"],
                remediation_urgency=urg,
                max_remediation_window_days=c["urgency_info"]["max_remediation_window_days"],
                target_remediation_date=c["urgency_info"]["target_remediation_date"],
                delayed_remediation_impact=c["delayed_impact"]["impact_statement"],
                prioritization_explanation=xai_breakdown,
                primary_recommendation=rec_data["primary_action"]["title"],
            )
        )

    return QueueResponse(
        total_count=len(items),
        items=items,
        policy_used=policy,
        summary_by_urgency=urgency_counts,
        generated_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    )


@router.post("/queue/compare", response_model=PairwiseComparisonResponse)
def compare_queue_items(
    payload: PairwiseComparisonRequest,
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Explains comparative prioritization trade-offs within the user's organization."""
    ranked_candidates = _build_queue_from_db(db, org_id=current_user.org_id)
    item_map = {c["id"]: c for c in ranked_candidates}

    item_a = item_map.get(payload.item_a_id)
    item_b = item_map.get(payload.item_b_id)

    if not item_a or not item_b:
        raise HTTPException(
            status_code=404,
            detail="One or both queue item identifiers could not be resolved.",
        )

    comparison = PrioritizationEngine.explain_pairwise_comparison(item_a, item_b)
    return PairwiseComparisonResponse(
        higher_priority_cve=comparison["higher_priority_cve"],
        lower_priority_cve=comparison["lower_priority_cve"],
        comparison_summary=comparison["comparison_summary"],
        elevating_factors=comparison["elevating_factors"],
        mitigating_factors=comparison["mitigating_factors"],
        policy_rationale=comparison["policy_rationale"],
    )


@router.get("/prioritization/benchmarks", response_model=BenchmarkEvaluationResponse)
def get_prioritization_benchmarks(current_user: UserRecord = Depends(get_current_user)):
    """Returns empirical evaluation metrics across prioritization strategies."""
    if not os.path.exists(BENCHMARK_PATH):
        raise HTTPException(status_code=404, detail="Benchmark evaluation artifact not found.")

    with open(BENCHMARK_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    return BenchmarkEvaluationResponse(
        sample_size=data.get("sample_size", 120),
        ground_truth_source=data.get("ground_truth_source", "CISA KEV Catalog"),
        strategies_evaluated=list(data.get("strategies", {}).keys()),
        metrics_summary=data.get("strategies", {}),
        key_findings=data.get("summary_findings", []),
        limitations=data.get("limitations", "Proxy ground truth based on CISA KEV."),
    )
