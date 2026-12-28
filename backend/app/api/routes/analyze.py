import time
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from backend.app.core.auth import ROLE_ADMIN, ROLE_SECURITY_ANALYST, require_roles
from backend.app.schemas.analyze import AnalyzeRequest, AnalyzeResponse
from backend.app.dependencies.model import get_inference_pipeline
from backend.app.core.security import validate_no_forbidden_ml_inputs
from backend.app.services.pqc_service import PQCSubsystem, compute_evaluation_fingerprint
from backend.app.services.audit_service import record_audit_event
from backend.app.db.session import get_db
from backend.app.db.models import RiskEvaluationRecord, AssetRecord, UserRecord, VulnerabilityRecord
from src.threat_intelligence.epss_client import EPSSClient, get_epss_client
from src.threat_intelligence.kev_client import KEVClient, get_kev_client
from src.threat_intelligence.cwe_registry import CWERegistry
from backend.app.api.routes.threat_intel import KNOWN_CVE_CWE_MAPPING
from src.asset_context.asset_model import AssetContext
from src.risk_engine.prioritization_engine import (
    determine_remediation_urgency,
    generate_delayed_remediation_impact,
)
from src.explainability.ranking_explainer import PrioritizationExplainer
from src.risk_engine.recommendations import RecommendationEngine

router = APIRouter()
pqc_subsystem = PQCSubsystem()
prioritization_explainer = PrioritizationExplainer()
rec_engine = RecommendationEngine()


def _execute_analysis(
    payload: AnalyzeRequest,
    pipeline,
    db: Optional[Session] = None,
    current_user: Optional[UserRecord] = None,
    ip_address: Optional[str] = None,
    epss_client: Optional[EPSSClient] = None,
    kev_client: Optional[KEVClient] = None,
) -> dict:
    validate_no_forbidden_ml_inputs(payload.model_dump())

    epss = epss_client or get_epss_client()
    kev = kev_client or get_kev_client()

    cve_id = payload.cve_id.strip().upper() if payload.cve_id else "CVE-2025-12345"
    org_id = current_user.org_id if current_user else "org-default"
    user_id = current_user.id if current_user else None

    # 1. Resolve EPSS score (live/cached API if omitted, or user-supplied; never substitute 0.01)
    if payload.epss_score is not None:
        epss_score: Optional[float] = float(payload.epss_score)
        epss_intel: Optional[dict] = {
            "status": "SUPPLIED",
            "availability_status": "AVAILABLE",
            "source": "USER_SUPPLIED",
            "is_live_data": False,
            "fetched_at": None,
        }
    else:
        epss_intel = epss.get_score(cve_id)
        epss_score = epss_intel.get("epss_score")

    # 2. Resolve Asset Context (strictly scoped to caller's org_id; reject missing/cross-tenant asset_id)
    asset_ctx = None
    db_asset_rec: Optional[AssetRecord] = None
    supplied_asset_id = payload.asset_id.strip() if payload.asset_id and payload.asset_id.strip() else None

    if supplied_asset_id:
        if not db:
            raise HTTPException(
                status_code=503,
                detail="Database session unavailable to resolve authorized asset context.",
            )
        db_asset_rec = (
            db.query(AssetRecord)
            .filter(
                AssetRecord.asset_id == supplied_asset_id,
                AssetRecord.org_id == org_id,
                AssetRecord.status != "ARCHIVED",
            )
            .first()
        )
        if not db_asset_rec:
            raise HTTPException(
                status_code=404,
                detail=f"Asset '{supplied_asset_id}' not found in your organization.",
            )
        db_criticality = float(db_asset_rec.criticality) if db_asset_rec.criticality is not None else 0.50
        asset_ctx = AssetContext(
            asset_id=db_asset_rec.asset_id,
            asset_name=db_asset_rec.asset_name,
            asset_type=db_asset_rec.asset_type,
            environment=db_asset_rec.environment,
            criticality=db_criticality,
            internet_facing=bool(db_asset_rec.internet_facing),
            contains_sensitive_data=bool(db_asset_rec.contains_sensitive_data),
            business_criticality=db_asset_rec.business_criticality or "Medium",
            affected_software=str(db_asset_rec.affected_software or "unknown"),
            owner_team=db_asset_rec.owner_team or "SecOps",
            patch_available=bool(db_asset_rec.patch_available) if db_asset_rec.patch_available is not None else True,
            operating_environment=db_asset_rec.operating_environment or db_asset_rec.operating_system or "Linux",
            is_simulated_demo_data=bool(db_asset_rec.is_simulated_demo_data),
        )
        context_source = "DATABASE_ASSET"
        is_authoritative_context = True
    else:
        request_context_fields = payload.model_fields_set & {
            "asset_criticality",
            "environment",
            "internet_facing",
            "contains_sensitive_data",
        }
        context_source = "REQUEST_FALLBACK" if request_context_fields else "DEFAULT_FALLBACK"
        is_authoritative_context = False
        req_criticality = float(payload.asset_criticality)
        asset_ctx = AssetContext(
            asset_id="default_target",
            asset_name="Target Operational Environment (Unbound Fallback)" if context_source == "DEFAULT_FALLBACK" else "Target Operational Environment (Request Context)",
            asset_type="Application Server",
            environment=payload.environment or "Production",
            criticality=req_criticality,
            internet_facing=(
                payload.internet_facing
                if payload.internet_facing is not None
                else (req_criticality >= 0.7)
            ),
            contains_sensitive_data=(
                payload.contains_sensitive_data
                if payload.contains_sensitive_data is not None
                else False
            ),
            business_criticality="High" if req_criticality >= 0.7 else "Medium",
            patch_available=True,
        )

    effective_asset_criticality = float(asset_ctx.criticality)

    t0 = time.time()
    res = pipeline.predict_advisory(
        desc_text=payload.description,
        cpe_vendor=payload.cpe_vendor,
        cpe_product=payload.cpe_product,
        cve_id=cve_id,
        epss_score=epss_score,
        asset_criticality=effective_asset_criticality,
        asset_context=asset_ctx,
    )
    inf_ms = (time.time() - t0) * 1000.0

    # Ensure returned input_metadata reflects the exact authoritative/fallback context used
    input_meta = res.setdefault("input_metadata", {})
    input_meta["asset_id"] = db_asset_rec.asset_id if db_asset_rec else None
    input_meta["asset_criticality"] = effective_asset_criticality
    input_meta["asset_impact_factor"] = res.get("contextual_risk", {}).get(
        "asset_component", round(asset_ctx.calculate_asset_impact_factor(), 2)
    )
    input_meta["asset_context_source"] = context_source
    input_meta["is_authoritative_asset_context"] = is_authoritative_context
    if "asset_criticality" in payload.model_fields_set:
        input_meta["request_supplied_asset_criticality"] = float(payload.asset_criticality)

    from backend.app.observability.metrics import metrics_collector

    metrics_collector.record_prediction(
        severity=res.get("ml_severity_prediction", {}).get("predicted_severity", "LOW"),
        risk_band=res.get("contextual_risk", {}).get("risk_band", "LOW"),
        ssvc_priority=res.get("ssvc_prioritization", {}).get("priority", "TRACK"),
        inference_ms=inf_ms,
    )

    # 3. Enrich with CISA KEV official details and explicit EPSS provenance
    kev_info = kev.lookup(cve_id)
    is_kev = kev_info.get("is_kev", False)
    res["exploitation_signals"]["cisa_kev"] = kev_info
    if epss_intel is not None:
        res["exploitation_signals"]["epss_status"] = epss_intel.get("status")
        res["exploitation_signals"]["epss_availability_status"] = epss_intel.get("availability_status")
        res["exploitation_signals"]["epss_source"] = epss_intel.get("source")
        res["exploitation_signals"]["epss_is_live_data"] = bool(epss_intel.get("is_live_data", False))
        res["exploitation_signals"]["epss_fetched_at"] = epss_intel.get("fetched_at")

    pred_severity = res.get("ml_severity_prediction", {}).get("predicted_severity", "MEDIUM")
    risk_score = res.get("contextual_risk", {}).get("risk_score", 0.50)

    # 4. Remediation Urgency & SLA
    urgency_info = determine_remediation_urgency(
        risk_score=risk_score,
        predicted_severity=pred_severity,
        epss_score=epss_score,
        is_kev=is_kev,
        asset_context=asset_ctx,
    )
    res["remediation_urgency"] = urgency_info

    # 5. Delayed Remediation Impact
    delayed_impact = generate_delayed_remediation_impact(
        cve_id=cve_id,
        predicted_severity=pred_severity,
        epss_score=epss_score,
        is_kev=is_kev,
        urgency=urgency_info["urgency"],
        asset_context=asset_ctx,
        patch_available=asset_ctx.patch_available if asset_ctx else True,
    )
    res["delayed_remediation_impact"] = delayed_impact

    # 6. Prioritization Explainability (Layer 2)
    p_xai = prioritization_explainer.explain_priority(
        risk_score=risk_score,
        predicted_severity=pred_severity,
        epss_score=epss_score,
        is_kev=is_kev,
        asset_context=asset_ctx,
    )
    res["prioritization_explanation"] = p_xai

    # 7. CWE Classification (resolve from request, cached VulnerabilityRecord, or vetted mapping; never fabricate CWE-78)
    cwe_id = payload.cwe_id.strip().upper() if payload.cwe_id and payload.cwe_id.strip() else None
    if not cwe_id and db is not None:
        vuln_rec = db.query(VulnerabilityRecord.cwe_id).filter(VulnerabilityRecord.cve_id == cve_id).first()
        if vuln_rec and vuln_rec[0]:
            cwe_id = str(vuln_rec[0]).strip().upper()
    if not cwe_id:
        cwe_id = KNOWN_CVE_CWE_MAPPING.get(cve_id)
    if cwe_id:
        res["cwe_details"] = CWERegistry.get(cwe_id)

    # 8. Actionable Security Recommendations
    recommendations = rec_engine.generate_recommendations(
        cve_id=cve_id,
        predicted_severity=pred_severity,
        is_kev=is_kev,
        epss_score=epss_score,
        asset_context=asset_ctx,
        cwe_id=cwe_id,
    )
    res["security_recommendations"] = recommendations

    # 9. Asset Context profile (explicitly tagged with resolved source)
    asset_ctx_dict = asset_ctx.to_dict()
    asset_ctx_dict["context_source"] = context_source
    asset_ctx_dict["is_authoritative"] = is_authoritative_context
    res["asset_context"] = asset_ctx_dict

    # 10 & 11. Database Persistence, Bound Audit Certificate, & Chained Audit Trail
    persisted_asset_id = db_asset_rec.asset_id if db_asset_rec else None
    if db:
        try:
            eval_record = RiskEvaluationRecord(
                org_id=org_id,
                cve_id=cve_id,
                asset_id=persisted_asset_id,
                predicted_severity=pred_severity,
                confidence=float(res.get("ml_severity_prediction", {}).get("confidence", 0.85)),
                risk_score=risk_score,
                risk_band=res.get("contextual_risk", {}).get("risk_band", "LOW"),
                priority=res.get("ssvc_prioritization", {}).get("priority", "TRACK"),
                urgency=urgency_info["urgency"],
                sla_days=urgency_info["max_remediation_window_days"],
                composite_priority_score=risk_score,
                delayed_impact_statement=delayed_impact.get("impact_statement", ""),
                created_at=time.time(),
            )
            db.add(eval_record)
            db.flush()
            db.refresh(eval_record)

            eval_fp = compute_evaluation_fingerprint(eval_record)
            audit_cert = pqc_subsystem.generate_signed_audit_certificate(
                res,
                org_id=org_id,
                user_id=user_id,
                evaluation_id=eval_record.id,
                asset_id=persisted_asset_id,
                evaluation_fingerprint=eval_fp,
                db=db,
                commit=False,
            )
            res["pqc_audit_certificate"] = audit_cert

            record_audit_event(
                db=db,
                org_id=org_id,
                user_id=user_id,
                action="VULNERABILITY_ANALYZE",
                resource_type="risk_evaluation",
                resource_id=str(eval_record.id),
                cve_id=cve_id,
                asset_id=persisted_asset_id,
                metadata={
                    "cve_id": cve_id,
                    "evaluation_id": eval_record.id,
                    "predicted_severity": pred_severity,
                    "risk_score": risk_score,
                    "ssvc_priority": res.get("ssvc_prioritization", {}).get("priority"),
                    "urgency": urgency_info["urgency"],
                    "certificate_id": audit_cert.get("certificate_id"),
                    "canonical_report_hash": audit_cert.get("canonical_report_hash"),
                    "key_id": audit_cert.get("key_id"),
                },
                ip_address=ip_address,
                commit=False,
            )
            db.commit()
        except Exception as e:
            db.rollback()
            res["pqc_audit_certificate"] = None
            print(f"[!] Warning: Failed to persist evaluation record: {e}")
    else:
        res["pqc_audit_certificate"] = pqc_subsystem.generate_signed_audit_certificate(res)

    return res


@router.post("/analyze", response_model=AnalyzeResponse)
def analyze_vulnerability_advisory(
    payload: AnalyzeRequest,
    request: Request,
    pipeline=Depends(get_inference_pipeline),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
    db: Session = Depends(get_db),
    epss_client: EPSSClient = Depends(get_epss_client),
    kev_client: KEVClient = Depends(get_kev_client),
):
    ip = request.client.host if request.client else None
    res = _execute_analysis(
        payload,
        pipeline,
        db,
        current_user=current_user,
        ip_address=ip,
        epss_client=epss_client,
        kev_client=kev_client,
    )
    return AnalyzeResponse(**res)


@router.post("/cves/analyze", response_model=AnalyzeResponse)
def analyze_vulnerability_advisory_alias(
    payload: AnalyzeRequest,
    request: Request,
    pipeline=Depends(get_inference_pipeline),
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN, ROLE_SECURITY_ANALYST)),
    db: Session = Depends(get_db),
    epss_client: EPSSClient = Depends(get_epss_client),
    kev_client: KEVClient = Depends(get_kev_client),
):
    ip = request.client.host if request.client else None
    res = _execute_analysis(
        payload,
        pipeline,
        db,
        current_user=current_user,
        ip_address=ip,
        epss_client=epss_client,
        kev_client=kev_client,
    )
    return AnalyzeResponse(**res)
