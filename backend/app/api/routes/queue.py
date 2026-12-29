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
    AssetRecord,
    FindingRecord,
    VulnerabilityRecord,
    VulnerabilityAssetMapping,
    UserRecord,
)
from backend.app.services.sla_service import is_active_finding_status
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
    seen_pairs = set()

    # 1. Include active normalized FindingRecords scoped to org_id
    active_findings = (
        db.query(FindingRecord)
        .filter(FindingRecord.org_id == org_id)
        .all()
    )
    asset_map = {
        a.asset_id: a
        for a in db.query(AssetRecord).filter(AssetRecord.org_id == org_id).all()
    }
    for f in active_findings:
        if not is_active_finding_status(f.status):
            continue
        asset_rec = asset_map.get(f.asset_id) if f.asset_id else None
        if asset_rec is not None:
            asset_ctx = AssetContext(
                asset_id=asset_rec.asset_id,
                asset_name=asset_rec.asset_name,
                asset_type=asset_rec.asset_type,
                environment=asset_rec.environment,
                criticality=asset_rec.criticality if asset_rec.criticality is not None else 0.50,
                internet_facing=bool(asset_rec.internet_facing),
                contains_sensitive_data=bool(asset_rec.contains_sensitive_data),
                affected_software=str(asset_rec.affected_software or "unknown"),
                owner_team=asset_rec.owner_team or "SecOps",
                patch_available=bool(asset_rec.patch_available),
                operating_environment=asset_rec.operating_environment or "Linux",
                is_simulated_demo_data=bool(asset_rec.is_demo),
            )
        else:
            asset_ctx = AssetContext(
                asset_id=f.asset_id or "UNMAPPED",
                asset_name="Unmapped Asset",
                asset_type="Application Server",
                environment="Production",
                criticality=0.50,
                internet_facing=False,
                contains_sensitive_data=False,
                affected_software=f.package_name or "unknown",
                owner_team=f.owner_team or "SecOps",
                patch_available=bool(f.fixed_version),
                operating_environment="Linux",
                is_simulated_demo_data=False,
            )

        adv_id = (f.cve_id or f.advisory_id or f.id).strip()
        if f.cve_id and f.asset_id:
            seen_pairs.add((f.cve_id.strip().upper(), f.asset_id))
        cwe_first = None
        if f.cwe_ids_json:
            try:
                cwe_list = json.loads(f.cwe_ids_json)
                if isinstance(cwe_list, list) and cwe_list:
                    cwe_first = str(cwe_list[0])
            except Exception:
                cwe_first = None
        eff_sev = f.cvss_severity or f.ml_predicted_severity or f.scanner_severity or "MEDIUM"
        sev_source = (
            "CVSS"
            if f.cvss_severity
            else ("ML" if f.ml_predicted_severity else ("SCANNER" if f.scanner_severity else "DEFAULT"))
        )
        candidates.append(
            {
                "id": f.id,
                "cve_id": adv_id,
                "description": f.description or f.title or f"Normalized finding for {f.package_name}",
                "predicted_severity": eff_sev.upper() if eff_sev.upper() in ("LOW", "MEDIUM", "HIGH", "CRITICAL") else "MEDIUM",
                "severity_source": sev_source,
                "ml_predicted_severity": f.ml_predicted_severity.upper() if f.ml_predicted_severity else None,
                "cvss_score": f.cvss_score,
                "epss_score": f.epss_score,
                "is_kev": bool(f.is_kev),
                "cwe_id": cwe_first,
                "asset": asset_ctx,
            }
        )

    # 2. Include legacy VulnerabilityAssetMapping rows not already represented in active FindingRecords
    for m in mappings:
        vuln = m.vulnerability
        asset_rec = m.asset
        if not vuln or not asset_rec or asset_rec.org_id != org_id:
            continue
        if (vuln.cve_id.strip().upper(), asset_rec.asset_id) in seen_pairs:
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
        sev_source = "CVSS" if effective_sev else "ML"
        ml_sev_val = None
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
                ml_sev_val = effective_sev
            except Exception:
                effective_sev = None
                sev_source = "DEFAULT"

        candidates.append(
            {
                "id": f"{vuln.cve_id}::{asset_rec.asset_id}",
                "cve_id": vuln.cve_id,
                "description": vuln.description,
                "predicted_severity": effective_sev or "MEDIUM",
                "severity_source": sev_source,
                "ml_predicted_severity": ml_sev_val,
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
                severity_source=c.get("severity_source"),
                ml_predicted_severity=c.get("ml_predicted_severity"),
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
