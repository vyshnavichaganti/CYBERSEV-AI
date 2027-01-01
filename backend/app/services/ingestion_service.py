import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.app.db.models import (
    AssetRecord,
    AuditLogRecord,
    FindingRecord,
    IngestionJobRecord,
    SBOMComponentRecord,
    SBOMDocumentRecord,
)


def _has_job_audit_event(
    db,
    org_id: str,
    action: str,
    resource_id: str,
    job_id: str,
) -> bool:
    """Return True if an audit event for this ingestion job has already been recorded."""
    rows = (
        db.query(AuditLogRecord)
        .filter(
            AuditLogRecord.org_id == org_id,
            AuditLogRecord.action == action,
            AuditLogRecord.resource_id == resource_id,
        )
        .all()
    )
    for row in rows:
        if resource_id == job_id:
            return True
        if row.metadata_json:
            try:
                meta = json.loads(row.metadata_json)
            except Exception:
                continue
            if isinstance(meta, dict) and meta.get("job_id") == job_id:
                return True
    return False
from backend.app.dependencies.model import get_inference_pipeline
from backend.app.services.audit_service import record_audit_event
from backend.app.services.object_storage import StorageObjectNotFoundError, object_storage
from backend.app.services.remediation_service import (
    _packages_match,
    normalize_finding_status,
    record_remediation_activity,
    run_automated_scanner_verification_on_ingestion,
)
from backend.app.services.sla_service import (
    create_notification_idempotent,
    effective_finding_severity,
    ensure_initial_sla_deadline,
    normalize_authoritative_cvss,
    recalculate_sla_on_reopen,
    resolve_effective_severity_with_source,
    resolve_policy_sla_days,
)
from src.asset_context.asset_model import AssetContext
from src.explainability.ranking_explainer import PrioritizationExplainer
from src.ingestion.correlation import (
    build_vulnerability_product_index,
    compute_correlation_key,
    match_sbom_component_to_vulnerabilities,
    merge_finding_provenance,
    resolve_asset_for_ingestion,
)
from src.ingestion.grype_parser import parse_grype_report
from src.ingestion.sbom_parser import parse_cpe, parse_purl, parse_sbom_document
from src.ingestion.trivy_parser import parse_trivy_report
from src.risk_engine.prioritization_engine import determine_remediation_urgency
from src.risk_engine.recommendations import RecommendationEngine
from src.risk_engine.risk_score import calculate_contextual_risk
from src.risk_engine.ssvc import determine_ssvc_priority
from src.threat_intelligence.epss_client import EPSSClient, get_epss_client
from src.threat_intelligence.kev_client import KEVClient, get_kev_client
from src.threat_intelligence.nvd_client import NVDClient, get_nvd_client

_prioritization_explainer = PrioritizationExplainer()
_rec_engine = RecommendationEngine()


def _asset_rec_to_context(rec: Optional[AssetRecord]) -> Optional[AssetContext]:
    if rec is None:
        return None
    return AssetContext(
        asset_id=rec.asset_id,
        asset_name=rec.asset_name,
        asset_type=rec.asset_type,
        environment=rec.environment,
        criticality=rec.criticality if rec.criticality is not None else 0.50,
        internet_facing=bool(rec.internet_facing),
        contains_sensitive_data=bool(rec.contains_sensitive_data),
        business_criticality=rec.business_criticality or "Medium",
        affected_software=str(rec.affected_software or "unknown"),
        owner_team=rec.owner_team or "SecOps",
        patch_available=bool(rec.patch_available),
        operating_environment=rec.operating_environment or rec.operating_system or "Linux",
        is_simulated_demo_data=bool(rec.is_demo),
    )


def _map_scanner_severity_fallback(scanner_sev: Optional[str]) -> Optional[str]:
    s = (scanner_sev or "").strip().upper()
    if s in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        return s
    return None


def _compute_risk_and_recommendations(
    *,
    cve_or_adv_id: str,
    effective_sev: Optional[str],
    epss_score: Optional[float],
    is_kev: bool,
    asset_rec: Optional[AssetRecord],
    fixed_version: Optional[str],
    cwe_first: Optional[str],
    product: Optional[str],
) -> Dict[str, Any]:
    """Computes contextual risk, SSVC priority, remediation urgency, Layer-2 explanation, and recommendations."""
    asset_ctx = _asset_rec_to_context(asset_rec)
    if effective_sev is None:
        return {
            "risk_score": None,
            "risk_band": None,
            "ssvc_priority": None,
            "urgency_tier": None,
            "sla_days": None,
            "layer2_exp": None,
            "rec_data": None,
        }

    effective_epss = epss_score
    patch_avail = bool(fixed_version) or (asset_ctx.patch_available if asset_ctx else True)

    risk_info = calculate_contextual_risk(
        predicted_severity=effective_sev,
        epss_score=effective_epss,
        asset_criticality=asset_ctx.criticality if asset_ctx else 0.50,
        is_kev=is_kev,
        asset_context=asset_ctx,
    )
    risk_score = risk_info["risk_score"]
    risk_band = risk_info["risk_band"]
    ssvc_info = determine_ssvc_priority(
        risk_score=risk_score,
        predicted_severity=effective_sev,
        epss_score=effective_epss,
        is_kev=is_kev,
        asset_criticality=asset_ctx.criticality if asset_ctx else 0.50,
    )
    urgency_info = determine_remediation_urgency(
        risk_score=risk_score,
        predicted_severity=effective_sev,
        epss_score=effective_epss,
        is_kev=is_kev,
        asset_context=asset_ctx,
        patch_available=patch_avail,
    )
    layer2_exp = _prioritization_explainer.explain_prioritization(
        {
            "cve_id": cve_or_adv_id,
            "urgency": urgency_info,
            "contextual_risk": risk_info,
            "predicted_severity": effective_sev,
            "epss_score": effective_epss,
            "is_kev": is_kev,
            "asset_context": asset_ctx.to_dict() if asset_ctx else {},
        }
    )
    rec_data = _rec_engine.generate_recommendations(
        cve_id=cve_or_adv_id,
        predicted_severity=effective_sev,
        epss_score=effective_epss,
        is_kev=is_kev,
        urgency=urgency_info["urgency"],
        cwe_id=cwe_first,
        asset_context=asset_ctx,
        patch_available=patch_avail,
        product=product,
    )
    return {
        "risk_score": risk_score,
        "risk_band": risk_band,
        "ssvc_priority": ssvc_info["priority"],
        "urgency_tier": urgency_info["urgency"],
        "sla_days": None,
        "layer2_exp": layer2_exp,
        "rec_data": rec_data,
    }


def recalculate_finding_context(
    db: Session,
    finding: FindingRecord,
    asset_rec: Optional[AssetRecord],
) -> FindingRecord:
    """Re-evaluates contextual risk, SSVC priority, and recommendations when an asset mapping changes."""
    effective_sev, effective_sev_source = resolve_effective_severity_with_source(
        finding.cvss_severity,
        finding.ml_predicted_severity,
        _map_scanner_severity_fallback(finding.scanner_severity),
    )
    cwe_list = json.loads(finding.cwe_ids_json) if finding.cwe_ids_json else []
    cwe_first = cwe_list[0] if cwe_list else None
    computed = _compute_risk_and_recommendations(
        cve_or_adv_id=finding.cve_id or finding.package_name,
        effective_sev=effective_sev,
        epss_score=finding.epss_score,
        is_kev=bool(finding.is_kev),
        asset_rec=asset_rec,
        fixed_version=finding.fixed_version,
        cwe_first=cwe_first,
        product=finding.package_name,
    )
    finding.asset_id = asset_rec.asset_id if asset_rec else None
    finding.correlation_method = "MANUAL_ASSET_ASSIGNMENT" if asset_rec else finding.correlation_method
    if computed["risk_score"] is not None:
        finding.contextual_risk_score = computed["risk_score"]
        finding.contextual_risk_band = computed["risk_band"]
        finding.remediation_priority = computed["ssvc_priority"]
        finding.remediation_urgency = computed["urgency_tier"]
        finding.sla_days = resolve_policy_sla_days(db, finding.org_id, effective_sev)
    exp_bundle = json.loads(finding.explanation_json) if finding.explanation_json else {}
    exp_bundle["prioritization_explanation"] = computed["layer2_exp"]
    finding.explanation_json = json.dumps(exp_bundle)
    prov_bundle = json.loads(finding.provenance_json) if finding.provenance_json else {}
    prov_bundle["effective_severity"] = effective_sev
    prov_bundle["effective_severity_source"] = effective_sev_source
    finding.provenance_json = json.dumps(prov_bundle)
    if computed["rec_data"]:
        finding.recommendation_json = json.dumps(computed["rec_data"])
    finding.updated_at = time.time()
    db.commit()
    db.refresh(finding)
    return finding


def _collect_authoritative_aliases(
    raw_rec: Dict[str, Any],
    cve_id: Optional[str],
    advisory_id: Optional[str],
) -> List[str]:
    aliases = set()
    for val in (cve_id, advisory_id):
        if val and str(val).strip():
            aliases.add(str(val).strip().upper())
    for alias in raw_rec.get("advisory_aliases") or []:
        if alias and str(alias).strip():
            aliases.add(str(alias).strip().upper())
    return sorted(aliases)


def _find_existing_alias_finding(
    db: Session,
    *,
    org_id: str,
    asset_id: Optional[str],
    raw_rec: Dict[str, Any],
    incoming_aliases: List[str],
) -> Optional[FindingRecord]:
    """
    Looks up an existing FindingRecord within the exact same (org_id, asset_id) boundary
    sharing an authoritative advisory alias AND matching package + installed version.
    """
    if not incoming_aliases:
        return None

    alias_set = set(incoming_aliases)
    q = db.query(FindingRecord).filter(FindingRecord.org_id == org_id)
    if asset_id is None:
        q = q.filter(FindingRecord.asset_id.is_(None))
    else:
        q = q.filter(FindingRecord.asset_id == asset_id)

    candidates = q.all()
    r_pkg = (raw_rec.get("package_name") or "").strip().lower()
    r_purl = (raw_rec.get("purl") or "").strip().lower()
    r_eco = (raw_rec.get("package_ecosystem") or "").strip().lower()
    r_ver = (raw_rec.get("installed_version") or "").strip().lower()

    for cand in candidates:
        cand_ver = (cand.installed_version or "").strip().lower()
        if cand_ver != r_ver:
            continue
        cand_pkg = (cand.package_name or "").strip().lower()
        cand_purl = (cand.purl or "").strip().lower()
        cand_eco = (cand.package_ecosystem or "").strip().lower()
        if not _packages_match(cand_pkg, cand_purl, cand_eco, r_pkg, r_purl, r_eco):
            continue

        cand_aliases = set()
        if cand.cve_id and cand.cve_id.strip():
            cand_aliases.add(cand.cve_id.strip().upper())
        if getattr(cand, "advisory_id", None) and cand.advisory_id.strip():
            cand_aliases.add(cand.advisory_id.strip().upper())
        if cand.provenance_json:
            try:
                prov = json.loads(cand.provenance_json)
                if isinstance(prov, dict):
                    for a in prov.get("advisory_aliases") or []:
                        if a and str(a).strip():
                            cand_aliases.add(str(a).strip().upper())
            except Exception:
                pass

        if alias_set & cand_aliases:
            return cand

    return None


_REOPENABLE_RESOLVED_STATUSES = {"CLOSED", "VERIFIED"}
_AUTHORITATIVE_SBOM_REOPEN_METHODS = {
    "EXACT_CPE_VERSION",
    "CPE_VERSION_RANGE",
    "CISA_KEV_PRODUCT",
}


def _has_authoritative_reopen_evidence(
    raw_rec: Dict[str, Any],
    advisory_id: Optional[str],
    existing: FindingRecord,
    allow_reopen: bool,
) -> bool:
    """
    Returns True only when a re-scan provides positive, unambiguous vulnerability
    evidence sufficient to reopen a previously CLOSED or VERIFIED finding.
    Never reopens on missing advisory identity, missing package identity, or
    version-less records when the finding tracks an installed_version.
    """
    if not allow_reopen:
        return False
    adv_clean = str(advisory_id or "").strip().upper()
    has_cve = bool(raw_rec.get("cve_id") and str(raw_rec.get("cve_id")).strip())
    has_adv = bool(adv_clean and not adv_clean.startswith("NOADV:"))
    if not (has_cve or has_adv):
        return False
    if not str(raw_rec.get("package_name") or "").strip():
        return False
    if existing.installed_version and not str(raw_rec.get("installed_version") or "").strip():
        return False
    return True


def _reopen_resolved_finding_on_rescan(
    db: Session,
    finding: FindingRecord,
    *,
    scan_id: str,
    detection_source: str,
    raw_rec: Dict[str, Any],
    now_ts: float,
    actor_user_id: Optional[str] = None,
) -> bool:
    """
    Transitions a CLOSED or VERIFIED FindingRecord to REOPENED on positive re-detection,
    preserves prior history/verification records, recalculates SLA via FM-04 policy,
    and emits idempotent activity, notification, and audit trail records.
    """
    prev_status = normalize_finding_status(finding.status)
    if prev_status not in _REOPENABLE_RESOLVED_STATUSES:
        return False

    previous_closed_at = finding.closed_at
    previous_verified_at = finding.verified_at
    adv_token = getattr(finding, "advisory_id", None) or finding.cve_id or raw_rec.get("advisory_id")

    finding.status = "REOPENED"
    finding.closed_at = None
    finding.verified_at = None
    finding.updated_at = now_ts
    finding.version = (finding.version or 1) + 1

    new_due_at = recalculate_sla_on_reopen(
        db,
        finding,
        now_ts=now_ts,
        reason=f"Reopened after positive re-detection by {detection_source} (job {scan_id}).",
        actor_user_id=actor_user_id,
    )
    sev_tier = effective_finding_severity(finding)

    record_remediation_activity(
        db,
        org_id=finding.org_id,
        finding_id=finding.id,
        actor_user_id=actor_user_id,
        activity_type="FINDING_REOPENED",
        from_status=prev_status,
        to_status="REOPENED",
        summary=(
            f"Finding reopened: {adv_token} re-detected on {finding.package_name} "
            f"by {detection_source} (job {scan_id})."
        ),
        metadata={
            "scan_id": scan_id,
            "job_id": scan_id,
            "detection_source": detection_source,
            "cve_id": finding.cve_id,
            "advisory_id": getattr(finding, "advisory_id", None),
            "package_name": finding.package_name,
            "installed_version": raw_rec.get("installed_version") or finding.installed_version,
            "previous_status": prev_status,
            "previous_closed_at": previous_closed_at,
            "previous_verified_at": previous_verified_at,
            "recalculated_sla_due_at": new_due_at,
            "recalculated_sla_tier": sev_tier,
        },
    )

    if finding.assigned_to_user_id:
        create_notification_idempotent(
            db,
            org_id=finding.org_id,
            recipient_user_id=finding.assigned_to_user_id,
            finding_id=finding.id,
            notification_type="FINDING_REOPENED",
            title=f"Finding reopened on {detection_source} rescan ({sev_tier})",
            message=(
                f"{adv_token} on {finding.package_name} returned to REOPENED after "
                f"{detection_source} job {scan_id}."
            ),
            dedupe_key=f"finding:{finding.id}:reopened:{scan_id}",
        )

    record_audit_event(
        db=db,
        org_id=finding.org_id,
        user_id=actor_user_id,
        action="FINDING_REOPENED_ON_RESCAN",
        resource_type="finding",
        resource_id=finding.id,
        cve_id=finding.cve_id,
        asset_id=finding.asset_id,
        metadata={
            "scan_id": scan_id,
            "job_id": scan_id,
            "detection_source": detection_source,
            "advisory_id": adv_token,
            "package_name": finding.package_name,
            "installed_version": raw_rec.get("installed_version") or finding.installed_version,
            "from_status": prev_status,
            "to_status": "REOPENED",
            "recalculated_sla_due_at": new_due_at,
            "sla_severity_tier": sev_tier,
        },
        commit=False,
    )
    return True


def _apply_pending_reopens(
    db: Session,
    org_id: str,
    pending_reopens: Dict[str, Dict[str, Any]],
) -> int:
    """Applies deferred reopen transitions after a job completes without errors."""
    reopened_count = 0
    for cand in pending_reopens.values():
        fnd = (
            db.query(FindingRecord)
            .filter(
                FindingRecord.id == cand["finding_id"],
                FindingRecord.org_id == org_id,
            )
            .first()
        )
        if fnd is not None and _reopen_resolved_finding_on_rescan(
            db,
            fnd,
            scan_id=cand["scan_id"],
            detection_source=cand["detection_source"],
            raw_rec=cand["raw_rec"],
            now_ts=cand["now_ts"],
            actor_user_id=cand["actor_user_id"],
        ):
            reopened_count += 1
    return reopened_count


def enrich_and_upsert_finding(
    db: Session,
    org_id: str,
    scan_id: str,
    raw_rec: Dict[str, Any],
    asset_rec: Optional[AssetRecord],
    corr_method: str,
    corr_confidence: float,
    nvd_cache: Dict[str, Dict[str, Any]],
    epss_map: Dict[str, Dict[str, Any]],
    nvd_client: NVDClient,
    kev_client: KEVClient,
    pipeline: Any,
    allow_reopen: bool = True,
    defer_reopen: bool = False,
    actor_user_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Correlates, enriches (NVD, EPSS, KEV, strict t=0 ML, Risk, SSVC), and upserts
    a normalized FindingRecord without overwriting historical evidence, lifecycle status,
    or authoritative CVSS/ML scores.
    """
    now_ts = time.time()
    raw_cve = raw_rec.get("cve_id")
    cve_id = str(raw_cve).strip().upper() if raw_cve and str(raw_cve).strip() else None
    raw_adv = raw_rec.get("advisory_id")
    advisory_id = (
        str(raw_adv).strip().upper()
        if raw_adv and str(raw_adv).strip()
        else cve_id
    )
    if advisory_id:
        corr_advisory = advisory_id
    else:
        # Missing advisory IDs must never collapse unrelated findings on bare package_name.
        title_txt = str(raw_rec.get("title") or "").strip()
        desc_txt = str(raw_rec.get("description") or "").strip()
        if title_txt or desc_txt:
            sig_src = f"{raw_rec.get('scanner_source', '')}|{title_txt}|{desc_txt}".encode("utf-8")
            corr_advisory = f"NOADV:{hashlib.sha256(sig_src).hexdigest()[:16]}"
        else:
            corr_advisory = f"NOADV:UNIQ:{uuid.uuid4().hex[:12]}"

    asset_id = asset_rec.asset_id if asset_rec else None
    incoming_aliases = _collect_authoritative_aliases(raw_rec, cve_id, advisory_id)

    corr_key = compute_correlation_key(
        asset_id=asset_id,
        cve_id=cve_id,
        advisory_id=corr_advisory,
        package_name=raw_rec["package_name"],
        installed_version=raw_rec.get("installed_version"),
    )

    existing = (
        db.query(FindingRecord)
        .filter(FindingRecord.org_id == org_id, FindingRecord.correlation_key == corr_key)
        .first()
    )
    if existing is None and incoming_aliases:
        existing = _find_existing_alias_finding(
            db,
            org_id=org_id,
            asset_id=asset_id,
            raw_rec=raw_rec,
            incoming_aliases=incoming_aliases,
        )
    is_duplicate = existing is not None

    # 1. NVD Enrichment (per-scan cache to avoid redundant lookups)
    nvd_info: Dict[str, Any] = {}
    if cve_id:
        if cve_id not in nvd_cache:
            nvd_cache[cve_id] = nvd_client.get_cve(cve_id, db=db)
        nvd_info = nvd_cache[cve_id]

    # 2. EPSS & KEV Enrichment
    epss_info = epss_map.get(cve_id, {}) if cve_id else {}
    epss_score: Optional[float] = epss_info.get("epss_score") if cve_id else None
    epss_pct: Optional[float] = epss_info.get("epss_percentile") if cve_id else None
    kev_info = kev_client.lookup(cve_id) if cve_id else {"is_kev": False, "status": "NO_CVE"}
    is_kev = bool(kev_info.get("is_kev", False))

    # 3. Validate & Preserve Authoritative CVSS separately from Scanner / ML values
    # NVD published CVSS takes precedence; invalid or unsupported CVSS is never silently coerced.
    nvd_score, nvd_sev = normalize_authoritative_cvss(
        nvd_info.get("cvss_score"), nvd_info.get("cvss_severity")
    )
    scan_score, scan_sev = normalize_authoritative_cvss(
        raw_rec.get("cvss_score"), raw_rec.get("cvss_severity")
    )
    if nvd_score is not None or nvd_sev is not None:
        cvss_score, cvss_severity = nvd_score, nvd_sev
    else:
        cvss_score, cvss_severity = scan_score, scan_sev
    cvss_vector = raw_rec.get("cvss_vector")

    # 4. Strict ML Compatibility Check (never feed bare package names into ML)
    advisory_desc = nvd_info.get("description") or raw_rec.get("description")
    cpe_parsed = parse_cpe(raw_rec.get("cpe"))
    purl_parsed = parse_purl(raw_rec.get("purl"))
    cpe_vendor = nvd_info.get("cpe_vendor") or cpe_parsed.get("vendor") or purl_parsed.get("namespace") or "unknown"
    cpe_product = nvd_info.get("cpe_product") or cpe_parsed.get("product") or raw_rec.get("package_name") or "unknown"

    ml_predicted_severity: Optional[str] = None
    ml_confidence: Optional[float] = None
    ml_explanation: Optional[Dict[str, Any]] = None
    ml_eligibility = "INELIGIBLE_NO_ADVISORY_TEXT"

    if pipeline is not None and advisory_desc and len(advisory_desc.strip()) >= 20:
        ml_out = pipeline.predict_advisory(
            desc_text=advisory_desc,
            cpe_vendor=str(cpe_vendor),
            cpe_product=str(cpe_product),
            cve_id=cve_id or advisory_id or corr_advisory,
            epss_score=epss_score,
            asset_criticality=asset_rec.criticality if asset_rec else 0.50,
        )
        ml_predicted_severity = ml_out["ml_severity_prediction"]["predicted_severity"]
        ml_confidence = ml_out["ml_severity_prediction"]["confidence"]
        ml_explanation = ml_out["explainability"]
        ml_eligibility = "ELIGIBLE_NVD_T0" if nvd_info.get("description") else "ELIGIBLE_SCANNER_ADVISORY_T0"

    # 5. Contextual Risk & SSVC Priority using explicit severity precedence:
    # Authoritative published CVSS severity FIRST -> ML prediction fallback -> scanner fallback.
    # Reprocessing preserves already-persisted authoritative CVSS severity.
    existing_cvss_sev = (
        normalize_authoritative_cvss(None, existing.cvss_severity)[1]
        if existing
        else None
    )
    auth_cvss_severity = existing_cvss_sev or cvss_severity
    auth_ml_severity = ml_predicted_severity or (existing.ml_predicted_severity if existing else None)
    effective_sev, effective_sev_source = resolve_effective_severity_with_source(
        auth_cvss_severity,
        auth_ml_severity,
        _map_scanner_severity_fallback(raw_rec.get("scanner_severity")),
    )
    effective_fixed_version = raw_rec.get("fixed_version") or (existing.fixed_version if existing else None)
    cwe_first = (raw_rec.get("cwe_ids") or [None])[0] or nvd_info.get("cwe_id")
    computed = _compute_risk_and_recommendations(
        cve_or_adv_id=cve_id or advisory_id or corr_advisory,
        effective_sev=effective_sev,
        epss_score=epss_score,
        is_kev=is_kev,
        asset_rec=asset_rec,
        fixed_version=effective_fixed_version,
        cwe_first=cwe_first,
        product=raw_rec.get("package_name"),
    )
    risk_score = computed["risk_score"]
    risk_band = computed["risk_band"]
    ssvc_priority = computed["ssvc_priority"]
    urgency_tier = computed["urgency_tier"]
    sla_days = resolve_policy_sla_days(db, org_id, effective_sev) if effective_sev else None
    layer2_exp = computed["layer2_exp"]
    rec_data = computed["rec_data"]

    merged = merge_finding_provenance(
        existing.sources_json if existing else None,
        existing.source_references_json if existing else None,
        existing.cwe_ids_json if existing else None,
        raw_rec,
        scan_id,
    )

    provenance = {
        "nvd_status": nvd_info.get("availability_status", "NO_CVE" if not cve_id else "UNCHECKED"),
        "nvd_source": nvd_info.get("source"),
        "nvd_last_updated_at": nvd_info.get("last_updated_at"),
        "epss_status": epss_info.get("status", "UNAVAILABLE" if cve_id else "NO_CVE"),
        "epss_availability_status": epss_info.get("availability_status", "UNAVAILABLE" if cve_id else "NO_CVE"),
        "epss_available": epss_score is not None,
        "epss_source": epss_info.get("source"),
        "epss_fetched_at": epss_info.get("fetched_at"),
        "epss_is_live_data": epss_info.get("is_live_data", False),
        "kev_status": kev_info.get("status"),
        "kev_last_synced_at": kev_info.get("catalog_last_synced_at"),
        "ml_eligibility": ml_eligibility,
        "effective_severity": effective_sev,
        "effective_severity_source": effective_sev_source,
        "advisory_aliases": incoming_aliases,
        "enriched_at": datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat(),
    }

    explanation_bundle = {
        "ml_explainability": ml_explanation,
        "prioritization_explanation": layer2_exp,
    }

    if existing:
        existing.last_seen_at = now_ts
        existing.updated_at = now_ts
        existing.scan_id = scan_id
        if not existing.cve_id and cve_id:
            existing.cve_id = cve_id
        if not getattr(existing, "advisory_id", None) and advisory_id:
            existing.advisory_id = advisory_id
        if not existing.title and raw_rec.get("title"):
            existing.title = raw_rec.get("title")
        if not existing.description and advisory_desc:
            existing.description = advisory_desc
        if not existing.purl and raw_rec.get("purl"):
            existing.purl = raw_rec.get("purl")
        if not existing.cpe and raw_rec.get("cpe"):
            existing.cpe = raw_rec.get("cpe")
        if not existing.package_ecosystem and raw_rec.get("package_ecosystem"):
            existing.package_ecosystem = raw_rec.get("package_ecosystem")
        existing.sources_json = merged["sources_json"]
        existing.source_references_json = merged["source_references_json"]
        existing.cwe_ids_json = merged["cwe_ids_json"]
        if not existing.fixed_version and raw_rec.get("fixed_version"):
            existing.fixed_version = raw_rec.get("fixed_version")
        if existing.cvss_score is None and cvss_score is not None:
            existing.cvss_score = cvss_score
        if existing.cvss_severity is None and cvss_severity is not None:
            existing.cvss_severity = cvss_severity
        if not existing.cvss_vector and cvss_vector:
            existing.cvss_vector = cvss_vector
        if epss_score is not None:
            existing.epss_score = epss_score
            existing.epss_percentile = epss_pct
        existing.is_kev = is_kev or existing.is_kev
        if ml_predicted_severity:
            existing.ml_predicted_severity = ml_predicted_severity
            existing.ml_confidence = ml_confidence
            existing.ml_eligibility = ml_eligibility
        if risk_score is not None:
            existing.contextual_risk_score = risk_score
            existing.contextual_risk_band = risk_band
            existing.remediation_priority = ssvc_priority
            existing.remediation_urgency = urgency_tier
            existing.sla_days = sla_days

        # Preserve prior ML explainability and provenance metadata when new scan omits details
        prev_exp = {}
        if existing.explanation_json:
            try:
                prev_exp = json.loads(existing.explanation_json) or {}
            except Exception:
                prev_exp = {}
        merged_exp = {
            "ml_explainability": ml_explanation if ml_explanation is not None else prev_exp.get("ml_explainability"),
            "prioritization_explanation": layer2_exp if layer2_exp is not None else prev_exp.get("prioritization_explanation"),
        }
        existing.explanation_json = json.dumps(merged_exp)
        if rec_data:
            existing.recommendation_json = json.dumps(rec_data)

        prev_prov = {}
        if existing.provenance_json:
            try:
                prev_prov = json.loads(existing.provenance_json) or {}
            except Exception:
                prev_prov = {}
        merged_aliases = sorted(
            {str(a).strip().upper() for a in (prev_prov.get("advisory_aliases") or []) if a}
            | set(incoming_aliases)
        )
        merged_prov = dict(prev_prov)
        for pk, pv in provenance.items():
            if pv is not None or pk not in merged_prov:
                merged_prov[pk] = pv
        if merged_aliases:
            merged_prov["advisory_aliases"] = merged_aliases
        existing.provenance_json = json.dumps(merged_prov)

        reopened = False
        reopen_candidate: Optional[Dict[str, Any]] = None
        current_status = normalize_finding_status(existing.status)
        if current_status in _REOPENABLE_RESOLVED_STATUSES and _has_authoritative_reopen_evidence(
            raw_rec=raw_rec,
            advisory_id=advisory_id,
            existing=existing,
            allow_reopen=allow_reopen,
        ):
            if defer_reopen:
                reopen_candidate = {
                    "finding_id": existing.id,
                    "scan_id": scan_id,
                    "detection_source": raw_rec.get("scanner_source") or "Scanner",
                    "raw_rec": dict(raw_rec),
                    "now_ts": now_ts,
                    "actor_user_id": actor_user_id,
                }
            else:
                reopened = _reopen_resolved_finding_on_rescan(
                    db,
                    existing,
                    scan_id=scan_id,
                    detection_source=raw_rec.get("scanner_source") or "Scanner",
                    raw_rec=raw_rec,
                    now_ts=now_ts,
                    actor_user_id=actor_user_id,
                )

        finding_obj = existing
    else:
        finding_obj = FindingRecord(
            id=f"fnd-{uuid.uuid4().hex[:12]}",
            org_id=org_id,
            asset_id=asset_id,
            cve_id=cve_id,
            advisory_id=advisory_id,
            package_name=raw_rec["package_name"],
            package_ecosystem=raw_rec.get("package_ecosystem"),
            installed_version=raw_rec.get("installed_version"),
            fixed_version=raw_rec.get("fixed_version"),
            purl=raw_rec.get("purl"),
            cpe=raw_rec.get("cpe"),
            scanner_source=raw_rec["scanner_source"],
            sources_json=merged["sources_json"],
            scanner_severity=raw_rec.get("scanner_severity"),
            title=raw_rec.get("title"),
            description=advisory_desc,
            cvss_score=cvss_score,
            cvss_severity=cvss_severity,
            cvss_vector=cvss_vector,
            cwe_ids_json=merged["cwe_ids_json"],
            epss_score=epss_score,
            epss_percentile=epss_pct,
            is_kev=is_kev,
            ml_predicted_severity=ml_predicted_severity,
            ml_confidence=ml_confidence,
            ml_eligibility=ml_eligibility,
            contextual_risk_score=risk_score,
            contextual_risk_band=risk_band,
            remediation_priority=ssvc_priority,
            remediation_urgency=urgency_tier,
            sla_days=sla_days,
            explanation_json=json.dumps(explanation_bundle),
            recommendation_json=json.dumps(rec_data) if rec_data else None,
            provenance_json=json.dumps(provenance),
            source_references_json=merged["source_references_json"],
            correlation_key=corr_key,
            correlation_confidence=corr_confidence,
            correlation_method=corr_method,
            status="DISCOVERED",
            scan_id=scan_id,
            first_seen_at=now_ts,
            last_seen_at=now_ts,
            created_at=now_ts,
            updated_at=now_ts,
        )
        db.add(finding_obj)
        db.flush()
        ensure_initial_sla_deadline(db, finding_obj)
        record_remediation_activity(
            db,
            org_id=org_id,
            finding_id=finding_obj.id,
            actor_user_id=None,
            activity_type="FINDING_DISCOVERED",
            from_status=None,
            to_status="DISCOVERED",
            summary=f"Finding discovered via {raw_rec['scanner_source']} ({raw_rec['package_name']}).",
            metadata={"scan_id": scan_id, "cve_id": cve_id},
        )

    if asset_rec is not None:
        asset_rec.last_discovered_at = now_ts

    db.flush()
    out: Dict[str, Any] = {
        "finding_id": finding_obj.id,
        "is_duplicate": is_duplicate,
        "reopened": reopened if is_duplicate else False,
    }
    if is_duplicate and reopen_candidate is not None:
        out["reopen_candidate"] = reopen_candidate
    return out


def _load_payload_from_job(job: IngestionJobRecord) -> Dict[str, Any]:
    try:
        raw_bytes = object_storage.get_bytes(job.stored_path, expected_org_id=job.org_id)
    except StorageObjectNotFoundError as exc:
        raise FileNotFoundError("Stored ingestion file is no longer available in storage.") from exc
    return json.loads(raw_bytes.decode("utf-8"))


def recover_interrupted_ingestion_jobs(
    db: Session,
    *,
    stale_after_seconds: float = 180.0,
) -> int:
    """
    Marks stalled in-flight ingestion jobs (left behind by a server restart or worker exit)
    as Failed so users can immediately click Retry from persisted storage without re-uploading.
    """
    cutoff = time.time() - float(stale_after_seconds)
    try:
        stalled = (
            db.query(IngestionJobRecord)
            .filter(
                IngestionJobRecord.processing_status.in_(["Uploaded", "Validating", "Processing"]),
                IngestionJobRecord.updated_at < cutoff,
            )
            .all()
        )
        if not stalled:
            return 0
        now_ts = time.time()
        for job in stalled:
            job.processing_status = "Failed"
            job.error_summary = (
                "Ingestion was interrupted by a server restart before completion; click Retry to re-run from stored artifact."
            )
            job.updated_at = now_ts
        db.commit()
        return len(stalled)
    except Exception:
        db.rollback()
        return 0


def execute_scan_ingestion_job(
    job_id: str,
    session_factory: Any,
    nvd_client: Optional[NVDClient] = None,
    epss_client: Optional[EPSSClient] = None,
    kev_client: Optional[KEVClient] = None,
) -> None:
    """Executes Trivy or Grype scan ingestion, correlation, and enrichment safely."""
    t0 = time.time()
    db: Session = session_factory()
    try:
        job = db.query(IngestionJobRecord).filter(IngestionJobRecord.id == job_id).first()
        if not job:
            return

        job.processing_status = "Validating"
        job.updated_at = time.time()
        db.commit()

        payload = _load_payload_from_job(job)
        if job.ingestion_type == "SCAN_TRIVY":
            parsed = parse_trivy_report(payload)
        elif job.ingestion_type == "SCAN_GRYPE":
            parsed = parse_grype_report(payload)
        else:
            raise ValueError(f"Unsupported scan ingestion_type '{job.ingestion_type}'.")

        job.processing_status = "Processing"
        job.scan_timestamp = parsed.get("scan_timestamp")
        job.metadata_json = json.dumps(
            {
                "artifact_name": parsed.get("artifact_name"),
                "artifact_type": parsed.get("artifact_type"),
                "scanner": parsed.get("scanner"),
            }
        )
        db.commit()

        nvd = nvd_client or get_nvd_client()
        epss = epss_client or get_epss_client()
        kev = kev_client or get_kev_client()
        try:
            pipeline = get_inference_pipeline()
        except Exception:
            pipeline = None

        unique_cves = sorted({r["cve_id"] for r in parsed["records"] if r.get("cve_id")})
        epss_map = epss.get_batch_epss(unique_cves) if unique_cves else {}
        nvd_cache: Dict[str, Dict[str, Any]] = {}

        accepted = 0
        duplicates = 0
        reopened_count = 0
        errors = list(parsed["errors"])
        scan_has_initial_errors = len(errors) > 0
        pending_reopens: Dict[str, Dict[str, Any]] = {}

        for raw_rec in parsed["records"]:
            try:
                rec_nvd_cache = dict(nvd_cache)
                with db.begin_nested():
                    asset_rec, corr_method, corr_conf = resolve_asset_for_ingestion(
                        db=db,
                        org_id=job.org_id,
                        explicit_asset_id=job.asset_id,
                        target=raw_rec.get("target"),
                        artifact_name=raw_rec.get("artifact_name"),
                    )
                    res = enrich_and_upsert_finding(
                        db=db,
                        org_id=job.org_id,
                        scan_id=job.id,
                        raw_rec=raw_rec,
                        asset_rec=asset_rec,
                        corr_method=corr_method,
                        corr_confidence=corr_conf,
                        nvd_cache=rec_nvd_cache,
                        epss_map=epss_map,
                        nvd_client=nvd,
                        kev_client=kev,
                        pipeline=pipeline,
                        allow_reopen=(not scan_has_initial_errors),
                        defer_reopen=True,
                        actor_user_id=job.uploaded_by_user_id,
                    )
                nvd_cache.update(rec_nvd_cache)
                if res["is_duplicate"]:
                    duplicates += 1
                    cand = res.get("reopen_candidate")
                    if cand and cand["finding_id"] not in pending_reopens:
                        pending_reopens[cand["finding_id"]] = cand
                else:
                    accepted += 1
            except Exception as exc:
                errors.append(
                    {
                        "cve_id": raw_rec.get("cve_id"),
                        "package": raw_rec.get("package_name"),
                        "error": str(exc),
                    }
                )

        # Apply reopen transitions ONLY when the scan finishes completely with zero errors.
        if not errors and pending_reopens:
            reopened_count = _apply_pending_reopens(db, job.org_id, pending_reopens)

        job.total_records = parsed["total_records"]
        job.accepted_records = accepted
        job.duplicate_records = duplicates
        job.rejected_records = len(errors)
        job.errors_json = json.dumps(errors[:200])
        job.error_summary = f"{len(errors)} record(s) rejected." if errors else None
        meta_scan = json.loads(job.metadata_json or "{}")
        meta_scan["findings_reopened"] = reopened_count
        job.metadata_json = json.dumps(meta_scan)
        job.processing_duration_ms = round((time.time() - t0) * 1000.0, 2)
        if errors and (accepted + duplicates) > 0:
            job.processing_status = "Partially Completed"
        elif errors and (accepted + duplicates) == 0:
            job.processing_status = "Failed"
        else:
            job.processing_status = "Completed"
        job.updated_at = time.time()
        db.commit()

        # Run automated scanner verification for findings on the target asset when scan succeeds
        if job.processing_status in ("Completed", "Partially Completed"):
            try:
                target_asset_rec, _, _ = resolve_asset_for_ingestion(
                    db=db,
                    org_id=job.org_id,
                    explicit_asset_id=job.asset_id,
                    target=None,
                    artifact_name=parsed.get("artifact_name"),
                )
                ver_summary = run_automated_scanner_verification_on_ingestion(
                    db,
                    org_id=job.org_id,
                    scan_job=job,
                    parsed_records=parsed["records"],
                    asset_id=target_asset_rec.asset_id if target_asset_rec else job.asset_id,
                    parsed_payload=payload,
                    parsed_errors=errors,
                )
                if ver_summary["checked"] > 0:
                    meta_obj = json.loads(job.metadata_json or "{}")
                    meta_obj["automated_verification"] = ver_summary
                    job.metadata_json = json.dumps(meta_obj)
                    db.commit()
            except Exception as ver_exc:
                db.rollback()
                meta_obj = json.loads(job.metadata_json or "{}")
                meta_obj["automated_verification_error"] = str(ver_exc)
                job.metadata_json = json.dumps(meta_obj)
                db.commit()

        record_audit_event(
            db=db,
            org_id=job.org_id,
            user_id=job.uploaded_by_user_id,
            action="SCAN_INGESTION_COMPLETE",
            resource_type="ingestion_job",
            resource_id=job.id,
            asset_id=job.asset_id,
            metadata={
                "ingestion_type": job.ingestion_type,
                "status": job.processing_status,
                "accepted": accepted,
                "duplicates": duplicates,
                "rejected": len(errors),
            },
        )
    except Exception as exc:
        db.rollback()
        job = db.query(IngestionJobRecord).filter(IngestionJobRecord.id == job_id).first()
        if job:
            job.processing_status = "Failed"
            job.error_summary = str(exc)
            job.errors_json = json.dumps([{"error": str(exc)}])
            job.processing_duration_ms = round((time.time() - t0) * 1000.0, 2)
            job.updated_at = time.time()
            db.commit()
    finally:
        db.close()


def _sbom_component_key(comp: Dict[str, Any]) -> str:
    """Deterministic component fingerprint for intra-SBOM and re-import deduplication."""
    raw = "|".join(
        [
            (comp.get("name") or "").strip().lower(),
            (comp.get("version") or "").strip().lower(),
            (comp.get("purl") or "").strip().lower(),
            (comp.get("cpe") or "").strip().lower(),
            (comp.get("ecosystem") or "").strip().lower(),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:48]


def _dedupe_sbom_components(components: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_key: Dict[str, Dict[str, Any]] = {}
    for comp in components:
        ckey = _sbom_component_key(comp)
        if ckey not in by_key:
            copy_comp = dict(comp)
            copy_comp["_component_key"] = ckey
            copy_comp["dependencies"] = list(comp.get("dependencies") or [])
            by_key[ckey] = copy_comp
        else:
            existing_deps = by_key[ckey]["dependencies"]
            for dep in comp.get("dependencies") or []:
                if dep not in existing_deps:
                    existing_deps.append(dep)
    return list(by_key.values())


def _sbom_content_fingerprint(parsed: Dict[str, Any], deduped_components: List[Dict[str, Any]]) -> str:
    keys = sorted(c["_component_key"] for c in deduped_components)
    raw = "|".join(
        [
            (parsed.get("sbom_format") or "").strip().upper(),
            (parsed.get("document_name") or "").strip().lower(),
            ",".join(keys),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def execute_sbom_ingestion_job(
    job_id: str,
    session_factory: Any,
    nvd_client: Optional[NVDClient] = None,
    epss_client: Optional[EPSSClient] = None,
    kev_client: Optional[KEVClient] = None,
    post_ingestion_hook: Optional[
        Callable[[Session, IngestionJobRecord, SBOMDocumentRecord, Dict[str, Any]], Optional[Dict[str, Any]]]
    ] = None,
) -> None:
    """Executes CycloneDX or SPDX SBOM parsing, deduplicated component storage, and conservative CVE correlation."""
    t0 = time.time()
    db: Session = session_factory()
    try:
        job = db.query(IngestionJobRecord).filter(IngestionJobRecord.id == job_id).first()
        if not job:
            return

        job.processing_status = "Validating"
        job.updated_at = time.time()
        db.commit()

        payload = _load_payload_from_job(job)
        parsed = parse_sbom_document(payload)

        job.processing_status = "Processing"
        job.ingestion_type = f"SBOM_{parsed['sbom_format'].upper()}"
        job.source_name = parsed["sbom_format"]
        job.scan_timestamp = parsed.get("timestamp")
        db.commit()

        nvd = nvd_client or get_nvd_client()
        epss = epss_client or get_epss_client()
        kev = kev_client or get_kev_client()
        try:
            pipeline = get_inference_pipeline()
        except Exception:
            pipeline = None

        asset_rec, corr_method, corr_conf = resolve_asset_for_ingestion(
            db=db,
            org_id=job.org_id,
            explicit_asset_id=job.asset_id,
            target=parsed.get("document_name"),
            artifact_name=parsed.get("document_name"),
        )
        resolved_asset_id = asset_rec.asset_id if asset_rec else job.asset_id

        deduped_components = _dedupe_sbom_components(parsed["components"])
        intra_duplicates = max(0, len(parsed["components"]) - len(deduped_components))
        content_fp = _sbom_content_fingerprint(parsed, deduped_components)

        # Avoid duplicate SBOM document / component creation on job retry or same-SBOM re-import
        existing_doc = (
            db.query(SBOMDocumentRecord)
            .filter(SBOMDocumentRecord.ingestion_job_id == job.id)
            .first()
        )
        if existing_doc is None:
            doc_q = db.query(SBOMDocumentRecord).filter(SBOMDocumentRecord.org_id == job.org_id)
            if resolved_asset_id is None:
                doc_q = doc_q.filter(SBOMDocumentRecord.asset_id.is_(None))
            else:
                doc_q = doc_q.filter(SBOMDocumentRecord.asset_id == resolved_asset_id)

            if job.file_hash:
                existing_doc = doc_q.filter(
                    (SBOMDocumentRecord.content_fingerprint == content_fp)
                    | (SBOMDocumentRecord.file_hash == job.file_hash)
                ).first()
            else:
                existing_doc = doc_q.filter(
                    SBOMDocumentRecord.content_fingerprint == content_fp
                ).first()

        is_reimport = existing_doc is not None
        if is_reimport:
            sbom_doc = existing_doc
            sbom_doc.spec_version = parsed["spec_version"]
            sbom_doc.document_name = parsed["document_name"]
            sbom_doc.file_hash = job.file_hash
            sbom_doc.content_fingerprint = content_fp
            sbom_doc.component_count = len(deduped_components)
            sbom_doc.metadata_json = json.dumps(parsed.get("metadata") or {})
            db.flush()
            existing_comps_rows = (
                db.query(SBOMComponentRecord)
                .filter(SBOMComponentRecord.sbom_id == sbom_doc.id)
                .all()
            )
            existing_comp_map: Dict[str, SBOMComponentRecord] = {}
            for ec in existing_comps_rows:
                ekey = ec.component_key or _sbom_component_key(
                    {
                        "name": ec.name,
                        "version": ec.version,
                        "purl": ec.purl,
                        "cpe": ec.cpe,
                        "ecosystem": ec.ecosystem,
                    }
                )
                existing_comp_map[ekey] = ec
        else:
            sbom_doc = SBOMDocumentRecord(
                id=f"sbom-{uuid.uuid4().hex[:12]}",
                org_id=job.org_id,
                asset_id=resolved_asset_id,
                ingestion_job_id=job.id,
                sbom_format=parsed["sbom_format"],
                spec_version=parsed["spec_version"],
                document_name=parsed["document_name"],
                file_hash=job.file_hash,
                content_fingerprint=content_fp,
                component_count=len(deduped_components),
                metadata_json=json.dumps(parsed.get("metadata") or {}),
                created_at=time.time(),
            )
            db.add(sbom_doc)
            db.flush()
            existing_comp_map = {}

        # Match deduplicated components using one-pass product index (avoids O(components * all CVEs))
        vuln_index = build_vulnerability_product_index(db)
        comp_matches = []
        matched_cve_ids = set()
        for comp in deduped_components:
            m = match_sbom_component_to_vulnerabilities(db, comp, kev, vuln_index=vuln_index)
            comp_matches.append((comp, m))
            for mc in m["matched_cves"]:
                cid = str(mc.get("cve_id") or "").upper()
                if cid.startswith("CVE-"):
                    matched_cve_ids.add(cid)

        epss_map = epss.get_batch_epss(sorted(matched_cve_ids)) if matched_cve_ids else {}
        nvd_cache: Dict[str, Dict[str, Any]] = {}

        vuln_components = 0
        unresolved_components = 0
        accepted_findings = 0
        duplicates = 0
        reused_components = 0
        reopened_sbom_findings = 0
        sbom_has_errors = bool(parsed["errors"])
        pending_sbom_reopens: Dict[str, Dict[str, Any]] = {}
        sbom_item_errors: List[Dict[str, Any]] = []

        for comp, match in comp_matches:
            try:
                comp_reused = 0
                comp_accepted = 0
                comp_dups = 0
                comp_reopens: Dict[str, Dict[str, Any]] = {}
                comp_nvd_cache = dict(nvd_cache)
                with db.begin_nested():
                    ckey = comp["_component_key"]
                    comp_rec = existing_comp_map.get(ckey)
                    if comp_rec is not None:
                        comp_reused = 1
                        comp_rec.dependencies_json = json.dumps(comp.get("dependencies") or [])
                        comp_rec.match_status = match["match_status"]
                        comp_rec.match_method = match["match_method"]
                        comp_rec.match_confidence = match["match_confidence"]
                        comp_rec.resolution_reason = match["resolution_reason"]
                        comp_rec.component_key = ckey
                    else:
                        comp_rec = SBOMComponentRecord(
                            id=f"comp-{uuid.uuid4().hex[:12]}",
                            sbom_id=sbom_doc.id,
                            org_id=job.org_id,
                            asset_id=resolved_asset_id,
                            name=comp["name"],
                            version=comp.get("version"),
                            purl=comp.get("purl"),
                            cpe=comp.get("cpe"),
                            ecosystem=comp.get("ecosystem"),
                            supplier=comp.get("supplier"),
                            license=comp.get("license"),
                            dependencies_json=json.dumps(comp.get("dependencies") or []),
                            match_status=match["match_status"],
                            match_method=match["match_method"],
                            match_confidence=match["match_confidence"],
                            resolution_reason=match["resolution_reason"],
                            component_key=ckey,
                            created_at=time.time(),
                        )
                        db.add(comp_rec)

                    for mc in match["matched_cves"]:
                        adv_token = str(mc.get("advisory_id") or mc["cve_id"]).strip().upper()
                        raw_rec = {
                            "cve_id": adv_token if adv_token.startswith("CVE-") else None,
                            "advisory_id": adv_token,
                            "package_name": comp["name"],
                            "package_ecosystem": comp.get("ecosystem") or "sbom",
                            "installed_version": comp.get("version"),
                            "fixed_version": mc.get("fixed_version"),
                            "purl": comp.get("purl"),
                            "cpe": comp.get("cpe"),
                            "scanner_source": f"SBOM-{parsed['sbom_format']}",
                            "scanner_severity": mc.get("cvss_severity") or "UNKNOWN",
                            "title": f"{adv_token} in {comp['name']}",
                            "description": mc.get("description"),
                            "cvss_score": mc.get("cvss_score"),
                            "cvss_vector": None,
                            "cwe_ids": [mc["cwe_id"]] if mc.get("cwe_id") else [],
                            "references": [],
                        }
                        allow_sbom_reopen = (
                            not sbom_has_errors
                            and bool(str(comp.get("version") or "").strip())
                            and mc.get("match_method") in _AUTHORITATIVE_SBOM_REOPEN_METHODS
                        )
                        res = enrich_and_upsert_finding(
                            db=db,
                            org_id=job.org_id,
                            scan_id=job.id,
                            raw_rec=raw_rec,
                            asset_rec=asset_rec,
                            corr_method=f"SBOM_{mc['match_method']}" if asset_rec else corr_method,
                            corr_confidence=mc["match_confidence"],
                            nvd_cache=comp_nvd_cache,
                            epss_map=epss_map,
                            nvd_client=nvd,
                            kev_client=kev,
                            pipeline=pipeline,
                            allow_reopen=allow_sbom_reopen,
                            defer_reopen=True,
                            actor_user_id=job.uploaded_by_user_id,
                        )
                        if res["is_duplicate"]:
                            comp_dups += 1
                            cand = res.get("reopen_candidate")
                            if cand and cand["finding_id"] not in comp_reopens:
                                comp_reopens[cand["finding_id"]] = cand
                        else:
                            comp_accepted += 1

                nvd_cache.update(comp_nvd_cache)

                if match["match_status"] == "MATCHED_VULNERABLE":
                    vuln_components += 1
                elif match["match_status"] == "UNRESOLVED":
                    unresolved_components += 1
                reused_components += comp_reused
                accepted_findings += comp_accepted
                duplicates += comp_dups
                pending_sbom_reopens.update(comp_reopens)
            except Exception as exc:
                sbom_item_errors.append(
                    {
                        "component": comp.get("name"),
                        "version": comp.get("version"),
                        "error": str(exc),
                    }
                )

        sbom_doc.vulnerable_component_count = vuln_components
        sbom_doc.unresolved_component_count = unresolved_components

        errors = list(parsed["errors"]) + sbom_item_errors
        if not errors and pending_sbom_reopens:
            reopened_sbom_findings = _apply_pending_reopens(db, job.org_id, pending_sbom_reopens)

        job.total_records = len(parsed["components"]) + len(errors)
        job.accepted_records = max(0, len(deduped_components) - reused_components - len(sbom_item_errors))
        job.rejected_records = len(errors)
        job.duplicate_records = duplicates + intra_duplicates + reused_components
        job.unresolved_records = unresolved_components
        job.errors_json = json.dumps(errors[:200])
        job.metadata_json = json.dumps(
            {
                "sbom_id": sbom_doc.id,
                "sbom_format": parsed["sbom_format"],
                "spec_version": parsed["spec_version"],
                "document_name": parsed["document_name"],
                "findings_created": accepted_findings,
                "findings_reopened": reopened_sbom_findings,
                "reused_existing_components": reused_components,
                "deduplicated_same_sbom": is_reimport,
            }
        )
        job.processing_duration_ms = round((time.time() - t0) * 1000.0, 2)
        job.processing_status = "Partially Completed" if errors else "Completed"
        job.updated_at = time.time()

        if not _has_job_audit_event(
            db, job.org_id, "SBOM_INGESTION_COMPLETE", sbom_doc.id, job.id
        ):
            record_audit_event(
                db=db,
                org_id=job.org_id,
                user_id=job.uploaded_by_user_id,
                action="SBOM_INGESTION_COMPLETE",
                resource_type="sbom_document",
                resource_id=sbom_doc.id,
                asset_id=job.asset_id,
                metadata={
                    "job_id": job.id,
                    "sbom_format": parsed["sbom_format"],
                    "components": len(deduped_components),
                    "reused_existing_components": reused_components,
                    "vulnerable_components": vuln_components,
                    "unresolved_components": unresolved_components,
                    "findings_created": accepted_findings,
                    "deduplicated_same_sbom": is_reimport,
                },
                commit=False,
            )
        db.commit()

        # Optional post-ingestion operation MUST remain isolated so post-commit failures
        # never falsify an already-committed SBOM ingestion job as Failed.
        if post_ingestion_hook is not None:
            try:
                hook_res = post_ingestion_hook(db, job, sbom_doc, parsed)
                meta_obj = json.loads(job.metadata_json or "{}")
                if hook_res is not None:
                    meta_obj["post_ingestion_verification"] = hook_res
                meta_obj["post_ingestion_status"] = "OK"
                job.metadata_json = json.dumps(meta_obj)
                job.updated_at = time.time()
                db.commit()
            except Exception as post_exc:
                db.rollback()
                meta_obj = json.loads(job.metadata_json or "{}")
                meta_obj["post_ingestion_status"] = "FAILED"
                meta_obj["post_ingestion_verification_error"] = str(post_exc)
                job.metadata_json = json.dumps(meta_obj)
                job.error_summary = (
                    f"{job.error_summary} | Post-ingestion operation warning: {post_exc}"
                    if job.error_summary
                    else f"SBOM ingested cleanly; optional post-ingestion operation failed: {post_exc}"
                )
                job.updated_at = time.time()
                if not _has_job_audit_event(
                    db, job.org_id, "SBOM_POST_INGESTION_WARNING", sbom_doc.id, job.id
                ):
                    record_audit_event(
                        db=db,
                        org_id=job.org_id,
                        user_id=job.uploaded_by_user_id,
                        action="SBOM_POST_INGESTION_WARNING",
                        resource_type="sbom_document",
                        resource_id=sbom_doc.id,
                        asset_id=job.asset_id,
                        metadata={"error": str(post_exc), "job_id": job.id},
                        commit=False,
                    )
                db.commit()
    except Exception as exc:
        db.rollback()
        job = db.query(IngestionJobRecord).filter(IngestionJobRecord.id == job_id).first()
        if job:
            job.processing_status = "Failed"
            job.error_summary = str(exc)
            job.errors_json = json.dumps([{"error": str(exc)}])
            job.processing_duration_ms = round((time.time() - t0) * 1000.0, 2)
            job.updated_at = time.time()
            if not _has_job_audit_event(
                db, job.org_id, "SBOM_INGESTION_FAILED", job.id, job.id
            ):
                record_audit_event(
                    db=db,
                    org_id=job.org_id,
                    user_id=job.uploaded_by_user_id,
                    action="SBOM_INGESTION_FAILED",
                    resource_type="ingestion_job",
                    resource_id=job.id,
                    asset_id=job.asset_id,
                    metadata={
                        "job_id": job.id,
                        "filename": job.filename,
                        "error": str(exc),
                    },
                    commit=False,
                )
            db.commit()
    finally:
        db.close()
