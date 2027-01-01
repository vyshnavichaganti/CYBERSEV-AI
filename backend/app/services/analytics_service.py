import json
import os
import statistics
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, or_
from sqlalchemy.orm import Session, load_only

from backend.app.db.models import (
    AssetRecord,
    AuditLogRecord,
    FindingRecord,
    IngestionJobRecord,
    RemediationActivityRecord,
    RemediationAssignmentRecord,
    SBOMComponentRecord,
    SBOMDocumentRecord,
    ThreatIntelRecord,
    UserRecord,
    VerificationRecord,
    VulnerabilityRecord,
)
from backend.app.services.remediation_service import normalize_finding_status
from backend.app.services.sla_service import (
    TERMINAL_OR_EXEMPT_SLA_STATUSES,
    canonical_finding_status,
    compute_sla_snapshot,
    effective_finding_severity,
    evaluate_org_slas_and_expiries,
    is_active_finding_status,
    is_closed_finding_status,
    is_resolved_finding_status,
    resolve_effective_severity,
)
from src.threat_intelligence.kev_client import KEVClient

METRIC_DEFINITIONS: Dict[str, Dict[str, str]] = {
    "total_findings": {
        "formula": "COUNT(DISTINCT findings.correlation_key) within organization and active filters",
        "notes": "Deduplicated across Trivy, Grype, CycloneDX, and SPDX; multi-scanner detections count once.",
    },
    "open_findings": {
        "formula": "COUNT(findings WHERE status NOT IN {VERIFIED, CLOSED, ACCEPTED_RISK, FALSE_POSITIVE})",
        "notes": "Never treats accepted risks or verified/closed findings as open.",
    },
    "high_risk_findings": {
        "formula": "COUNT(open findings WHERE contextual_risk_band IN {HIGH, CRITICAL} OR contextual_risk_score >= 0.65)",
        "notes": "Uses contextual risk thresholds rather than raw CVSS or ML severity alone.",
    },
    "high_epss_findings": {
        "formula": "COUNT(findings WHERE epss_score >= 0.50)",
        "notes": "Null/unavailable EPSS values are excluded from high-EPSS count, never imputed.",
    },
    "sla_compliance_percentage": {
        "formula": "(compliant SLA-tracked findings / total SLA-tracked findings) * 100",
        "notes": "Excludes ACCEPTED_RISK and FALSE_POSITIVE; returns null when tracked count is 0.",
    },
    "sla_breach_rate_percentage": {
        "formula": "(sla_breached findings / total SLA-tracked findings) * 100",
        "notes": "Returns null when tracked count is 0.",
    },
    "mean_time_to_remediate_hours": {
        "formula": "MEAN((COALESCE(verified_at, closed_at) - first_seen_at) / 3600) across status IN {VERIFIED, CLOSED}",
        "notes": "Excludes ACCEPTED_RISK, FALSE_POSITIVE, and unresolved open items; null if none.",
    },
    "median_time_to_remediate_hours": {
        "formula": "MEDIAN((COALESCE(verified_at, closed_at) - first_seen_at) / 3600) across status IN {VERIFIED, CLOSED}",
        "notes": "Robust central tendency in UTC hours; null if zero verified/closed findings.",
    },
    "reopened_finding_rate_percentage": {
        "formula": "(COUNT(DISTINCT findings transitioned to REOPENED) / total_findings) * 100",
        "notes": "Computed over UTC activity history; null when total_findings == 0.",
    },
    "verification_success_rate_percentage": {
        "formula": "(VerificationRecords with outcome IN {VERIFIED_FIXED, FALSE_POSITIVE_CONFIRMED} / total VerificationRecords) * 100",
        "notes": "Includes both automated scanner verification and manual verifier decisions.",
    },
    "risk_trends": {
        "formula": "UTC daily counts using first_seen_at for discoveries and COALESCE(verified_at, closed_at) for resolutions",
        "notes": "Discovery timestamps and remediation timestamps are never conflated.",
    },
}


def _safe_json(text: Optional[str], default: Any) -> Any:
    if not text:
        return default
    try:
        return json.loads(text)
    except Exception:
        return default


def _utc_day(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def _normalized_filters_dict(
    *,
    start_ts: Optional[float] = None,
    end_ts: Optional[float] = None,
    severity: Optional[str] = None,
    environment: Optional[str] = None,
    asset_id: Optional[str] = None,
    status: Optional[str] = None,
    assigned_to_user_id: Optional[str] = None,
) -> Dict[str, Any]:
    if start_ts is not None and end_ts is not None and start_ts > end_ts:
        raise ValueError("start_ts must be less than or equal to end_ts.")
    return {
        "start_ts": start_ts,
        "end_ts": end_ts,
        "severity": severity.strip().upper() if severity and severity.strip() else None,
        "environment": environment.strip() if environment and environment.strip() else None,
        "asset_id": asset_id.strip() if asset_id and asset_id.strip() else None,
        "status": normalize_finding_status(status) if status and status.strip() else None,
        "assigned_to_user_id": assigned_to_user_id.strip() if assigned_to_user_id and assigned_to_user_id.strip() else None,
    }


def _query_org_findings_with_assets(
    db: Session,
    org_id: str,
    filters: Dict[str, Any],
    *,
    include_explanation: bool = False,
    include_provenance: bool = False,
) -> Tuple[List[FindingRecord], Dict[str, AssetRecord]]:
    """
    Loads deduplicated org findings filtered by date, severity, environment, asset, status, and assignee.
    Projects only scalar analytics columns via `load_only` (skipping unused heavy text/JSON blobs)
    plus an org-scoped asset dictionary lookup.
    """
    asset_rows = db.query(AssetRecord).filter(AssetRecord.org_id == org_id).all()
    asset_map = {a.asset_id: a for a in asset_rows}

    projected_cols = [
        FindingRecord.id,
        FindingRecord.org_id,
        FindingRecord.asset_id,
        FindingRecord.cve_id,
        FindingRecord.package_name,
        FindingRecord.installed_version,
        FindingRecord.fixed_version,
        FindingRecord.status,
        FindingRecord.cvss_score,
        FindingRecord.cvss_severity,
        FindingRecord.ml_predicted_severity,
        FindingRecord.ml_confidence,
        FindingRecord.ml_eligibility,
        FindingRecord.scanner_severity,
        FindingRecord.contextual_risk_score,
        FindingRecord.contextual_risk_band,
        FindingRecord.remediation_priority,
        FindingRecord.is_kev,
        FindingRecord.epss_score,
        FindingRecord.first_seen_at,
        FindingRecord.verified_at,
        FindingRecord.closed_at,
        FindingRecord.sla_due_at,
        FindingRecord.sla_paused_at,
        FindingRecord.sla_breached,
        FindingRecord.assigned_to_user_id,
    ]
    if include_explanation:
        projected_cols.append(FindingRecord.explanation_json)
    if include_provenance:
        projected_cols.append(FindingRecord.provenance_json)

    q = (
        db.query(FindingRecord)
        .options(load_only(*projected_cols))
        .filter(FindingRecord.org_id == org_id)
    )
    if filters.get("start_ts") is not None:
        q = q.filter(FindingRecord.first_seen_at >= filters["start_ts"])
    if filters.get("end_ts") is not None:
        q = q.filter(FindingRecord.first_seen_at <= filters["end_ts"])
    if filters.get("asset_id"):
        if filters["asset_id"] == "__UNMAPPED__":
            q = q.filter(FindingRecord.asset_id.is_(None))
        else:
            q = q.filter(FindingRecord.asset_id == filters["asset_id"])
    if filters.get("status"):
        if filters["status"] == "DISCOVERED":
            q = q.filter(FindingRecord.status.in_(("DISCOVERED", "OPEN")))
        else:
            q = q.filter(FindingRecord.status == filters["status"])
    if filters.get("assigned_to_user_id"):
        q = q.filter(FindingRecord.assigned_to_user_id == filters["assigned_to_user_id"])
    if filters.get("environment"):
        env_asset_ids = [
            a.asset_id for a in asset_rows if (a.environment or "").lower() == filters["environment"].lower()
        ]
        if not env_asset_ids:
            return [], asset_map
        q = q.filter(FindingRecord.asset_id.in_(env_asset_ids))

    rows = q.all()
    if filters.get("severity"):
        target_sev = filters["severity"]
        rows = [f for f in rows if effective_finding_severity(f) == target_sev]
    return rows, asset_map


def _collect_data_freshness(db: Session, org_id: str) -> Dict[str, Any]:
    last_ing = (
        db.query(func.max(IngestionJobRecord.updated_at))
        .filter(
            IngestionJobRecord.org_id == org_id,
            IngestionJobRecord.processing_status.in_(("Completed", "Partially Completed")),
        )
        .scalar()
    )
    last_epss = db.query(func.max(ThreatIntelRecord.last_checked_at)).scalar()
    last_nvd = db.query(func.max(VulnerabilityRecord.last_updated_at)).scalar()
    kev_synced_at = None
    kev_catalog_released_at = None
    kev_loaded = False
    kev_sync_status = "UNINITIALIZED"
    try:
        from backend.app.services.kev_sync_service import hydrate_kev_client_from_db
        from src.threat_intelligence.kev_client import KEVClient, get_kev_client

        kev_client = get_kev_client()
        if isinstance(kev_client, KEVClient) and not kev_client.is_loaded:
            hydrate_kev_client_from_db(db, kev_client=kev_client, write_local_cache=False)
        kev_summary = kev_client.get_summary()
        kev_synced_at = kev_summary.get("last_synced_at")
        kev_catalog_released_at = kev_summary.get("catalog_released_at")
        kev_loaded = bool(kev_summary.get("is_loaded", False))
        kev_sync_status = str(kev_summary.get("sync_status") or "UNINITIALIZED")
    except Exception:
        kev_synced_at = None
        kev_catalog_released_at = None
        kev_loaded = False
        kev_sync_status = "UNINITIALIZED"

    return {
        "timezone": "UTC",
        "last_successful_ingestion_at": last_ing,
        "last_epss_sync_at": last_epss,
        "last_nvd_sync_at": last_nvd,
        "last_kev_sync_at": kev_synced_at,
        "last_kev_catalog_released_at": kev_catalog_released_at,
        "kev_loaded": kev_loaded,
        "kev_sync_status": kev_sync_status,
    }


def get_overview_kpis(
    db: Session,
    org_id: str,
    filters: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    evaluate_org_slas_and_expiries(db, org_id)
    f_dict = filters or _normalized_filters_dict()
    now_ts = time.time()

    asset_rows = (
        db.query(AssetRecord.asset_id, AssetRecord.environment, AssetRecord.status)
        .filter(AssetRecord.org_id == org_id)
        .all()
    )
    total_assets_count = len(asset_rows)
    active_assets_count = 0
    assets_by_env: Dict[str, int] = {}
    env_asset_ids: Optional[List[str]] = None
    if f_dict.get("environment"):
        target_env = f_dict["environment"].lower()
        env_asset_ids = [aid for aid, env, _ in asset_rows if (env or "").lower() == target_env]

    for _, env, a_status in asset_rows:
        if a_status != "ARCHIVED":
            active_assets_count += 1
            env_key = env or "Unknown"
            assets_by_env[env_key] = assets_by_env.get(env_key, 0) + 1

    if env_asset_ids is not None and not env_asset_ids:
        finding_rows = []
    else:
        fq = db.query(
            FindingRecord.id,
            FindingRecord.status,
            FindingRecord.ml_predicted_severity,
            FindingRecord.cvss_severity,
            FindingRecord.scanner_severity,
            FindingRecord.contextual_risk_band,
            FindingRecord.contextual_risk_score,
            FindingRecord.is_kev,
            FindingRecord.epss_score,
            FindingRecord.sla_due_at,
            FindingRecord.sla_paused_at,
            FindingRecord.sla_breached,
            FindingRecord.closed_at,
            FindingRecord.verified_at,
        ).filter(FindingRecord.org_id == org_id)
        if f_dict.get("start_ts") is not None:
            fq = fq.filter(FindingRecord.first_seen_at >= f_dict["start_ts"])
        if f_dict.get("end_ts") is not None:
            fq = fq.filter(FindingRecord.first_seen_at <= f_dict["end_ts"])
        if f_dict.get("asset_id"):
            if f_dict["asset_id"] == "__UNMAPPED__":
                fq = fq.filter(FindingRecord.asset_id.is_(None))
            else:
                fq = fq.filter(FindingRecord.asset_id == f_dict["asset_id"])
        if f_dict.get("status"):
            if f_dict["status"] == "DISCOVERED":
                fq = fq.filter(FindingRecord.status.in_(("DISCOVERED", "OPEN")))
            else:
                fq = fq.filter(FindingRecord.status == f_dict["status"])
        if f_dict.get("assigned_to_user_id"):
            fq = fq.filter(FindingRecord.assigned_to_user_id == f_dict["assigned_to_user_id"])
        if env_asset_ids is not None:
            fq = fq.filter(FindingRecord.asset_id.in_(env_asset_ids))

        raw_rows = fq.all()
        target_sev = f_dict.get("severity")
        if target_sev:
            finding_rows = [r for r in raw_rows if effective_finding_severity(r) == target_sev]
        else:
            finding_rows = raw_rows

    open_findings = 0
    critical_findings = 0
    total_critical_findings = 0
    high_risk_findings = 0
    kev_listed_findings = 0
    high_epss_findings = 0
    overdue_items = 0
    sla_breaches = 0
    verified_fixes = 0
    closed_findings = 0
    accepted_risks = 0
    false_positives = 0
    unresolved_findings = 0

    for f in finding_rows:
        st = canonical_finding_status(f.status)
        sev = effective_finding_severity(f)
        is_open = is_active_finding_status(st)
        if is_open:
            open_findings += 1
            unresolved_findings += 1
        if sev == "CRITICAL":
            total_critical_findings += 1
            if is_open:
                critical_findings += 1
        if is_open and (
            (f.contextual_risk_band or "").upper() in ("HIGH", "CRITICAL")
            or (f.contextual_risk_score is not None and f.contextual_risk_score >= 0.65)
        ):
            high_risk_findings += 1
        if f.is_kev:
            kev_listed_findings += 1
        if f.epss_score is not None and f.epss_score >= 0.50:
            high_epss_findings += 1

        snap = compute_sla_snapshot(f, now_ts=now_ts)
        if snap["is_overdue"]:
            overdue_items += 1
        if snap["sla_breached"]:
            sla_breaches += 1
        if is_resolved_finding_status(st):
            verified_fixes += 1
        if is_closed_finding_status(st):
            closed_findings += 1
        if st == "ACCEPTED_RISK":
            accepted_risks += 1
        if st == "FALSE_POSITIVE":
            false_positives += 1

    unresolved_sbom_components = (
        db.query(func.count(SBOMComponentRecord.id))
        .filter(SBOMComponentRecord.org_id == org_id, SBOMComponentRecord.match_status == "UNRESOLVED")
        .scalar()
        or 0
    )

    recent_jobs = (
        db.query(IngestionJobRecord)
        .filter(IngestionJobRecord.org_id == org_id)
        .order_by(IngestionJobRecord.created_at.desc())
        .limit(10)
        .all()
    )
    total_ingestions = (
        db.query(func.count(IngestionJobRecord.id))
        .filter(IngestionJobRecord.org_id == org_id)
        .scalar()
        or 0
    )

    recent_acts = (
        db.query(RemediationActivityRecord)
        .filter(RemediationActivityRecord.org_id == org_id)
        .order_by(RemediationActivityRecord.created_at.desc())
        .limit(12)
        .all()
    )
    user_map = {
        uid: name
        for uid, name in db.query(UserRecord.id, UserRecord.full_name).filter(UserRecord.org_id == org_id).all()
    }

    return {
        "org_id": org_id,
        "generated_at": now_ts,
        "total_assets": total_assets_count,
        "active_assets": active_assets_count,
        "assets_by_environment": assets_by_env,
        "total_findings": len(finding_rows),
        "open_findings": open_findings,
        "critical_findings": critical_findings,
        "total_critical_findings": total_critical_findings,
        "high_risk_findings": high_risk_findings,
        "kev_listed_findings": kev_listed_findings,
        "high_epss_findings": high_epss_findings,
        "overdue_remediation_items": overdue_items,
        "sla_breaches": sla_breaches,
        "verified_fixes": verified_fixes,
        "resolved_findings": verified_fixes,
        "closed_findings": closed_findings,
        "accepted_risks": accepted_risks,
        "false_positives": false_positives,
        "unresolved_findings": unresolved_findings,
        "unresolved_sbom_components": int(unresolved_sbom_components),
        "total_ingestion_jobs": int(total_ingestions),
        "recent_ingestions": [
            {
                "id": j.id,
                "ingestion_type": j.ingestion_type,
                "source_name": j.source_name,
                "filename": j.filename,
                "processing_status": j.processing_status,
                "accepted_records": j.accepted_records,
                "duplicate_records": j.duplicate_records,
                "upload_timestamp": j.upload_timestamp,
            }
            for j in recent_jobs
        ],
        "recent_activity": [
            {
                "id": a.id,
                "finding_id": a.finding_id,
                "activity_type": a.activity_type,
                "actor_name": user_map.get(a.actor_user_id) if a.actor_user_id else "System / Ingestion",
                "summary": a.summary,
                "created_at": a.created_at,
            }
            for a in recent_acts
        ],
        "data_freshness": _collect_data_freshness(db, org_id),
        "metric_definitions": METRIC_DEFINITIONS,
    }


def get_severity_analytics(
    db: Session,
    org_id: str,
    filters: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    f_dict = filters or _normalized_filters_dict()
    findings, _ = _query_org_findings_with_assets(db, org_id, f_dict)

    effective_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    ml_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INELIGIBLE": 0}
    cvss_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNAVAILABLE": 0}
    scanner_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    risk_band_dist = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0, "UNSCORED": 0}

    for f in findings:
        eff = resolve_effective_severity(
            f.cvss_severity, f.ml_predicted_severity, f.scanner_severity
        )
        effective_dist[eff or "UNKNOWN"] += 1

        ml_s = (f.ml_predicted_severity or "").upper()
        ml_dist[ml_s if ml_s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "INELIGIBLE"] += 1

        cv_s = (f.cvss_severity or "").upper()
        cvss_dist[cv_s if cv_s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "UNAVAILABLE"] += 1

        sc_s = (f.scanner_severity or "").upper()
        scanner_dist[sc_s if sc_s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "UNKNOWN"] += 1

        rb = (f.contextual_risk_band or "UNSCORED").upper()
        risk_band_dist[rb if rb in risk_band_dist else "UNSCORED"] += 1

    return {
        "org_id": org_id,
        "total_findings": len(findings),
        "severity_distribution": effective_dist,
        "ml_severity_distribution": ml_dist,
        "cvss_severity_distribution": cvss_dist,
        "scanner_severity_distribution": scanner_dist,
        "contextual_risk_distribution": risk_band_dist,
        "contextual_risk_thresholds": {
            "CRITICAL": ">= 0.85",
            "HIGH": "0.65 - 0.849",
            "MODERATE": "0.40 - 0.649",
            "LOW": "< 0.40",
        },
    }


def get_risk_trends(
    db: Session,
    org_id: str,
    filters: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    f_dict = filters or _normalized_filters_dict()
    findings, _ = _query_org_findings_with_assets(db, org_id, f_dict)

    reopened_activities = (
        db.query(RemediationActivityRecord)
        .filter(
            RemediationActivityRecord.org_id == org_id,
            RemediationActivityRecord.to_status == "REOPENED",
        )
        .all()
    )
    finding_ids_set = {f.id for f in findings}

    buckets: Dict[str, Dict[str, Any]] = {}

    def _ensure(day: str) -> Dict[str, Any]:
        return buckets.setdefault(
            day,
            {
                "date": day,
                "new_findings": 0,
                "resolved_findings": 0,
                "reopened_findings": 0,
                "kev_findings": 0,
                "_risk_scores": [],
            },
        )

    for f in findings:
        disc_day = _utc_day(f.first_seen_at)
        b = _ensure(disc_day)
        b["new_findings"] += 1
        if f.is_kev:
            b["kev_findings"] += 1
        if f.contextual_risk_score is not None:
            b["_risk_scores"].append(float(f.contextual_risk_score))

        st = normalize_finding_status(f.status)
        res_ts = f.verified_at or f.closed_at
        if st in ("VERIFIED", "CLOSED") and res_ts is not None:
            rem_day = _utc_day(res_ts)
            rb = _ensure(rem_day)
            rb["resolved_findings"] += 1

    for act in reopened_activities:
        if f_dict.get("start_ts") and act.created_at < f_dict["start_ts"]:
            continue
        if f_dict.get("end_ts") and act.created_at > f_dict["end_ts"]:
            continue
        if act.finding_id in finding_ids_set or not any(
            f_dict.get(k) for k in ("severity", "environment", "asset_id", "status", "assigned_to_user_id")
        ):
            _ensure(_utc_day(act.created_at))["reopened_findings"] += 1

    series = []
    cum_kev = 0
    cum_open = 0
    for day in sorted(buckets.keys()):
        b = buckets[day]
        scores = b.pop("_risk_scores")
        avg_risk = round(sum(scores) / len(scores), 4) if scores else None
        cum_kev += b["kev_findings"]
        cum_open = max(0, cum_open + b["new_findings"] + b["reopened_findings"] - b["resolved_findings"])
        series.append(
            {
                **b,
                "avg_risk_score": avg_risk,
                "cumulative_kev_findings": cum_kev,
                "cumulative_open_estimate": cum_open,
            }
        )

    return {
        "org_id": org_id,
        "timezone": "UTC",
        "series": series,
    }


def get_asset_exposure_analytics(
    db: Session,
    org_id: str,
    filters: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    f_dict = filters or _normalized_filters_dict()
    findings, asset_map = _query_org_findings_with_assets(db, org_id, f_dict)

    active_assets = [a for a in asset_map.values() if a.status != "ARCHIVED"]
    if f_dict.get("environment"):
        active_assets = [
            a for a in active_assets if (a.environment or "").lower() == f_dict["environment"].lower()
        ]

    by_type: Dict[str, int] = {}
    by_criticality: Dict[str, int] = {}
    by_environment: Dict[str, int] = {}
    risk_by_env_scores: Dict[str, List[float]] = {}
    findings_by_asset: Dict[str, List[FindingRecord]] = {}

    for a in active_assets:
        by_type[a.asset_type] = by_type.get(a.asset_type, 0) + 1
        bc = a.business_criticality or "Medium"
        by_criticality[bc] = by_criticality.get(bc, 0) + 1
        env = a.environment or "Unknown"
        by_environment[env] = by_environment.get(env, 0) + 1

    unmapped_findings = 0
    for f in findings:
        st = canonical_finding_status(f.status)
        if f.asset_id and f.asset_id in asset_map:
            findings_by_asset.setdefault(f.asset_id, []).append(f)
            if is_active_finding_status(st) and f.contextual_risk_score is not None:
                env = asset_map[f.asset_id].environment or "Unknown"
                risk_by_env_scores.setdefault(env, []).append(float(f.contextual_risk_score))
        else:
            if is_active_finding_status(st):
                unmapped_findings += 1

    risk_by_env = {
        env: {
            "asset_count": by_environment.get(env, 0),
            "open_scored_findings": len(risk_by_env_scores.get(env, [])),
            "avg_risk_score": round(sum(risk_by_env_scores[env]) / len(risk_by_env_scores[env]), 3)
            if risk_by_env_scores.get(env)
            else None,
            "max_risk_score": round(max(risk_by_env_scores[env]), 3)
            if risk_by_env_scores.get(env)
            else None,
        }
        for env in sorted(set(by_environment.keys()) | set(risk_by_env_scores.keys()))
    }

    asset_ranking = []
    critical_prod_assets = []
    for a in active_assets:
        f_list = findings_by_asset.get(a.asset_id, [])
        open_list = [f for f in f_list if is_active_finding_status(f.status)]
        scores = [float(f.contextual_risk_score) for f in open_list if f.contextual_risk_score is not None]
        crit_cnt = sum(1 for f in open_list if effective_finding_severity(f) == "CRITICAL")
        kev_cnt = sum(1 for f in open_list if f.is_kev)
        max_r = round(max(scores), 3) if scores else 0.0
        avg_r = round(sum(scores) / len(scores), 3) if scores else 0.0
        # Transparent ranking index: combines max risk, open criticals, KEVs, and internet exposure
        exposure_index = round((max_r * 60.0) + min(crit_cnt * 10.0, 20.0) + min(kev_cnt * 15.0, 20.0), 2) if open_list else 0.0

        row = {
            "asset_id": a.asset_id,
            "asset_name": a.asset_name,
            "asset_type": a.asset_type,
            "environment": a.environment,
            "business_criticality": a.business_criticality,
            "internet_facing": bool(a.internet_facing),
            "total_findings": len(f_list),
            "open_findings": len(open_list),
            "critical_open_findings": crit_cnt,
            "kev_open_findings": kev_cnt,
            "avg_risk_score": avg_r if scores else None,
            "max_risk_score": max_r if scores else None,
            "exposure_score": exposure_index,
        }
        asset_ranking.append(row)
        if (a.environment or "").lower() == "production" and (a.business_criticality or "").lower() == "critical":
            critical_prod_assets.append(row)

    asset_ranking.sort(key=lambda r: (r["exposure_score"], r["open_findings"]), reverse=True)
    return {
        "org_id": org_id,
        "total_active_assets": len(active_assets),
        "unmapped_open_findings": unmapped_findings,
        "assets_by_type": by_type,
        "assets_by_criticality": by_criticality,
        "assets_by_environment": by_environment,
        "risk_by_environment": risk_by_env,
        "critical_production_assets": critical_prod_assets,
        "asset_exposure_ranking": asset_ranking[:25],
    }


def get_sbom_analytics(db: Session, org_id: str) -> Dict[str, Any]:
    docs = (
        db.query(SBOMDocumentRecord)
        .options(
            load_only(
                SBOMDocumentRecord.id,
                SBOMDocumentRecord.sbom_format,
                SBOMDocumentRecord.created_at,
            )
        )
        .filter(SBOMDocumentRecord.org_id == org_id)
        .all()
    )
    comps = (
        db.query(SBOMComponentRecord)
        .options(
            load_only(
                SBOMComponentRecord.id,
                SBOMComponentRecord.sbom_id,
                SBOMComponentRecord.asset_id,
                SBOMComponentRecord.name,
                SBOMComponentRecord.version,
                SBOMComponentRecord.ecosystem,
                SBOMComponentRecord.match_status,
            )
        )
        .filter(SBOMComponentRecord.org_id == org_id)
        .all()
    )

    status_counts = {"MATCHED_VULNERABLE": 0, "MATCHED_CLEAN": 0, "UNRESOLVED": 0}
    vuln_by_eco: Dict[str, int] = {}
    all_by_eco: Dict[str, int] = {}
    vuln_pkg_assets: Dict[str, Dict[str, Any]] = {}

    for c in comps:
        st = c.match_status or "UNRESOLVED"
        status_counts[st] = status_counts.get(st, 0) + 1
        eco = (c.ecosystem or "unknown").lower()
        all_by_eco[eco] = all_by_eco.get(eco, 0) + 1
        if st == "MATCHED_VULNERABLE":
            vuln_by_eco[eco] = vuln_by_eco.get(eco, 0) + 1
            pkg_key = f"{eco}:{c.name.lower()}@{c.version or '*'}"
            entry = vuln_pkg_assets.setdefault(
                pkg_key,
                {
                    "package_name": c.name,
                    "version": c.version,
                    "ecosystem": eco,
                    "sbom_ids": set(),
                    "asset_ids": set(),
                    "occurrences": 0,
                },
            )
            entry["occurrences"] += 1
            entry["sbom_ids"].add(c.sbom_id)
            if c.asset_id:
                entry["asset_ids"].add(c.asset_id)

    repeated = [
        {
            "package_name": v["package_name"],
            "version": v["version"],
            "ecosystem": v["ecosystem"],
            "occurrences": v["occurrences"],
            "affected_assets_count": len(v["asset_ids"]),
            "sbom_documents_count": len(v["sbom_ids"]),
        }
        for v in vuln_pkg_assets.values()
        if v["occurrences"] >= 2 or len(v["asset_ids"]) >= 2
    ]
    repeated.sort(key=lambda r: (r["occurrences"], r["affected_assets_count"]), reverse=True)

    latest_sbom_at = max((d.created_at for d in docs), default=None)
    formats: Dict[str, int] = {}
    for d in docs:
        formats[d.sbom_format] = formats.get(d.sbom_format, 0) + 1

    return {
        "org_id": org_id,
        "total_sbom_documents": len(docs),
        "sbom_formats": formats,
        "total_components": len(comps),
        "components_with_known_cves": status_counts.get("MATCHED_VULNERABLE", 0),
        "clean_matched_components": status_counts.get("MATCHED_CLEAN", 0),
        "unresolved_components": status_counts.get("UNRESOLVED", 0),
        "vulnerable_by_ecosystem": vuln_by_eco,
        "components_by_ecosystem": all_by_eco,
        "repeated_vulnerable_dependencies": repeated[:20],
        "data_freshness": {
            "latest_sbom_ingested_at": latest_sbom_at,
            "note": "SBOM component matching relies on cached NVD/KEV intelligence; clean matches do not guarantee zero undisclosed CVEs.",
        },
    }


def get_threat_intelligence_analytics(
    db: Session,
    org_id: str,
    filters: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    f_dict = filters or _normalized_filters_dict()
    findings, asset_map = _query_org_findings_with_assets(
        db, org_id, f_dict, include_provenance=True
    )
    now_ts = time.time()
    seven_days_ago = now_ts - 7 * 86400

    kev_findings = []
    newly_observed_kev = 0
    epss_dist = {"critical_ge_0_7": 0, "high_0_4_to_0_7": 0, "moderate_0_1_to_0_4": 0, "low_lt_0_1": 0, "unavailable": 0}
    cvss_dist = {"critical_9_to_10": 0, "high_7_to_8_9": 0, "medium_4_to_6_9": 0, "low_0_1_to_3_9": 0, "unavailable": 0}
    with_fix = 0
    without_fix = 0

    source_freshness = {"LIVE": 0, "CACHED": 0, "STALE": 0, "UNAVAILABLE": 0}

    for f in findings:
        if f.fixed_version and str(f.fixed_version).strip():
            with_fix += 1
        else:
            without_fix += 1

        if f.is_kev:
            if f.first_seen_at >= seven_days_ago:
                newly_observed_kev += 1
            kev_findings.append(
                {
                    "finding_id": f.id,
                    "cve_id": f.cve_id,
                    "package_name": f.package_name,
                    "asset_name": asset_map[f.asset_id].asset_name if f.asset_id in asset_map else None,
                    "status": normalize_finding_status(f.status),
                    "epss_score": f.epss_score,
                    "contextual_risk_score": f.contextual_risk_score,
                    "first_seen_at": f.first_seen_at,
                }
            )

        if f.epss_score is None:
            epss_dist["unavailable"] += 1
        elif f.epss_score >= 0.7:
            epss_dist["critical_ge_0_7"] += 1
        elif f.epss_score >= 0.4:
            epss_dist["high_0_4_to_0_7"] += 1
        elif f.epss_score >= 0.1:
            epss_dist["moderate_0_1_to_0_4"] += 1
        else:
            epss_dist["low_lt_0_1"] += 1

        if f.cvss_score is None:
            cvss_dist["unavailable"] += 1
        elif f.cvss_score >= 9.0:
            cvss_dist["critical_9_to_10"] += 1
        elif f.cvss_score >= 7.0:
            cvss_dist["high_7_to_8_9"] += 1
        elif f.cvss_score >= 4.0:
            cvss_dist["medium_4_to_6_9"] += 1
        else:
            cvss_dist["low_0_1_to_3_9"] += 1

        prov = _safe_json(f.provenance_json, {})
        nvd_st = str(prov.get("nvd_status") or "UNAVAILABLE").upper()
        epss_live = bool(prov.get("epss_is_live_data", False))
        epss_st = str(prov.get("epss_status") or "UNAVAILABLE").upper()
        if epss_live or "LIVE" in nvd_st:
            source_freshness["LIVE"] += 1
        elif "STALE" in epss_st or "STALE" in nvd_st:
            source_freshness["STALE"] += 1
        elif "CACHED" in epss_st or nvd_st == "AVAILABLE":
            source_freshness["CACHED"] += 1
        else:
            source_freshness["UNAVAILABLE"] += 1

    nvd_status_counts = {
        str(st or "UNKNOWN"): int(cnt)
        for st, cnt in db.query(VulnerabilityRecord.status, func.count(VulnerabilityRecord.cve_id))
        .group_by(VulnerabilityRecord.status)
        .all()
    }
    epss_cache_counts = {
        str(st or "UNKNOWN"): int(cnt)
        for st, cnt in db.query(ThreatIntelRecord.status, func.count(ThreatIntelRecord.id))
        .group_by(ThreatIntelRecord.status)
        .all()
    }

    return {
        "org_id": org_id,
        "total_findings": len(findings),
        "kev_exposure_count": len(kev_findings),
        "newly_observed_kev_7d": newly_observed_kev,
        "kev_findings": sorted(kev_findings, key=lambda x: x["contextual_risk_score"] or 0.0, reverse=True)[:25],
        "epss_distribution": epss_dist,
        "cvss_distribution": cvss_dist,
        "vulnerabilities_with_known_fix": with_fix,
        "vulnerabilities_without_known_fix": without_fix,
        "finding_intel_freshness": source_freshness,
        "upstream_feed_status": {
            "nvd_records_by_status": nvd_status_counts,
            "epss_records_by_status": epss_cache_counts,
            **_collect_data_freshness(db, org_id),
        },
    }


def get_advanced_remediation_analytics(
    db: Session,
    org_id: str,
    filters: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    evaluate_org_slas_and_expiries(db, org_id)
    f_dict = filters or _normalized_filters_dict()
    now_ts = time.time()

    findings, _ = _query_org_findings_with_assets(db, org_id, f_dict)
    finding_ids = [f.id for f in findings]

    by_status: Dict[str, int] = {}
    by_severity: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_risk_band: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0, "UNSCORED": 0}
    open_by_age = {"lt_24h": 0, "1_to_7d": 0, "8_to_30d": 0, "gt_30d": 0}

    open_count = 0
    overdue_count = 0
    breached_count = 0
    sla_tracked = 0
    sla_compliant = 0
    verified_fixes = 0
    accepted_risks = 0
    false_positives = 0

    closed_durations_h: List[float] = []
    mttr_durations_h: List[float] = []
    daily_buckets: Dict[str, Dict[str, float]] = {}

    for f in findings:
        st = normalize_finding_status(f.status)
        by_status[st] = by_status.get(st, 0) + 1
        sev = effective_finding_severity(f)
        by_severity[sev] = by_severity.get(sev, 0) + 1
        rb = (f.contextual_risk_band or "UNSCORED").upper()
        by_risk_band[rb] = by_risk_band.get(rb, 0) + 1

        if st not in TERMINAL_OR_EXEMPT_SLA_STATUSES:
            open_count += 1
            age_h = max(0.0, (now_ts - f.first_seen_at) / 3600.0)
            if age_h < 24:
                open_by_age["lt_24h"] += 1
            elif age_h <= 168:
                open_by_age["1_to_7d"] += 1
            elif age_h <= 720:
                open_by_age["8_to_30d"] += 1
            else:
                open_by_age["gt_30d"] += 1

        if st in ("VERIFIED", "CLOSED"):
            verified_fixes += 1
        if st == "ACCEPTED_RISK":
            accepted_risks += 1
        if st == "FALSE_POSITIVE":
            false_positives += 1

        snap = compute_sla_snapshot(f, now_ts=now_ts)
        if snap["is_overdue"]:
            overdue_count += 1
        if snap["sla_breached"]:
            breached_count += 1

        if f.sla_due_at is not None and st not in ("ACCEPTED_RISK", "FALSE_POSITIVE"):
            sla_tracked += 1
            if not snap["sla_breached"] and not snap["is_overdue"]:
                sla_compliant += 1

        if st == "CLOSED" and f.closed_at is not None and f.closed_at >= f.first_seen_at:
            closed_durations_h.append((f.closed_at - f.first_seen_at) / 3600.0)

        end_ts = f.verified_at or f.closed_at
        if st in ("VERIFIED", "CLOSED") and end_ts is not None and end_ts >= f.first_seen_at:
            mttr_durations_h.append((end_ts - f.first_seen_at) / 3600.0)

        disc_day = _utc_day(f.first_seen_at)
        bd = daily_buckets.setdefault(
            disc_day,
            {"discovered_count": 0, "remediated_count": 0, "discovered_risk_sum": 0.0, "remediated_risk_sum": 0.0},
        )
        bd["discovered_count"] += 1
        bd["discovered_risk_sum"] += float(f.contextual_risk_score or 0.0)

        if st in ("VERIFIED", "CLOSED") and end_ts is not None:
            rem_day = _utc_day(end_ts)
            br = daily_buckets.setdefault(
                rem_day,
                {"discovered_count": 0, "remediated_count": 0, "discovered_risk_sum": 0.0, "remediated_risk_sum": 0.0},
            )
            br["remediated_count"] += 1
            br["remediated_risk_sum"] += float(f.contextual_risk_score or 0.0)

    # Discovery -> Assignment & Assignment -> Verification times using earliest assignment per finding
    disc_to_assign_h: List[float] = []
    assign_to_ver_h: List[float] = []
    reopened_finding_ids = set()
    reopened_count = 0
    ver_total = 0
    ver_success = 0

    if finding_ids:
        asg_rows = (
            db.query(RemediationAssignmentRecord.finding_id, func.min(RemediationAssignmentRecord.created_at))
            .filter(
                RemediationAssignmentRecord.org_id == org_id,
                RemediationAssignmentRecord.finding_id.in_(finding_ids),
            )
            .group_by(RemediationAssignmentRecord.finding_id)
            .all()
        )
        earliest_asg = {fid: ts for fid, ts in asg_rows}
        for f in findings:
            if f.id in earliest_asg:
                a_ts = earliest_asg[f.id]
                if a_ts >= f.first_seen_at:
                    disc_to_assign_h.append((a_ts - f.first_seen_at) / 3600.0)
                if f.verified_at is not None and f.verified_at >= a_ts:
                    assign_to_ver_h.append((f.verified_at - a_ts) / 3600.0)

        reopen_acts = (
            db.query(RemediationActivityRecord.finding_id)
            .filter(
                RemediationActivityRecord.org_id == org_id,
                RemediationActivityRecord.finding_id.in_(finding_ids),
                RemediationActivityRecord.to_status == "REOPENED",
            )
            .all()
        )
        reopened_count = len(reopen_acts)
        reopened_finding_ids = {fid for (fid,) in reopen_acts}

        ver_rows = (
            db.query(VerificationRecord.outcome)
            .filter(
                VerificationRecord.org_id == org_id,
                VerificationRecord.finding_id.in_(finding_ids),
            )
            .all()
        )
        ver_total = len(ver_rows)
        ver_success = sum(1 for (out,) in ver_rows if out in ("VERIFIED_FIXED", "FALSE_POSITIVE_CONFIRMED"))

    timeseries = []
    cum_open_risk = 0.0
    for day in sorted(daily_buckets.keys()):
        b = daily_buckets[day]
        cum_open_risk = max(0.0, cum_open_risk + b["discovered_risk_sum"] - b["remediated_risk_sum"])
        timeseries.append(
            {
                "date": day,
                "discovered_count": int(b["discovered_count"]),
                "remediated_count": int(b["remediated_count"]),
                "discovered_risk_sum": round(b["discovered_risk_sum"], 3),
                "remediated_risk_sum": round(b["remediated_risk_sum"], 3),
                "cumulative_open_risk_sum": round(cum_open_risk, 3),
            }
        )

    total_n = len(findings)
    sla_compliance_pct = round((sla_compliant / sla_tracked) * 100.0, 2) if sla_tracked > 0 else None
    sla_breach_rate_pct = round((breached_count / sla_tracked) * 100.0, 2) if sla_tracked > 0 else None
    mttr_mean = round(sum(mttr_durations_h) / len(mttr_durations_h), 2) if mttr_durations_h else None
    mttr_median = round(statistics.median(mttr_durations_h), 2) if mttr_durations_h else None
    avg_ttr = round(sum(closed_durations_h) / len(closed_durations_h), 2) if closed_durations_h else None
    reopened_rate = round((len(reopened_finding_ids) / total_n) * 100.0, 2) if total_n > 0 else None
    ver_success_rate = round((ver_success / ver_total) * 100.0, 2) if ver_total > 0 else None
    avg_disc_asg = round(sum(disc_to_assign_h) / len(disc_to_assign_h), 2) if disc_to_assign_h else None
    avg_asg_ver = round(sum(assign_to_ver_h) / len(assign_to_ver_h), 2) if assign_to_ver_h else None

    return {
        "org_id": org_id,
        "generated_at": now_ts,
        "filters_applied": f_dict,
        "total_findings": total_n,
        "total_open_findings": open_count,
        "overdue_findings": overdue_count,
        "sla_breached_count": breached_count,
        "sla_tracked_count": sla_tracked,
        "sla_compliance_percentage": sla_compliance_pct,
        "sla_breach_rate_percentage": sla_breach_rate_pct,
        "average_time_to_remediation_hours": avg_ttr,
        "mttr_hours": mttr_mean,
        "median_time_to_remediate_hours": mttr_median,
        "avg_discovery_to_assignment_hours": avg_disc_asg,
        "avg_assignment_to_verification_hours": avg_asg_ver,
        "remediation_throughput_resolved": verified_fixes,
        "verified_fixes_count": verified_fixes,
        "reopened_count": reopened_count,
        "reopened_finding_rate_percentage": reopened_rate,
        "verification_attempts_count": ver_total,
        "verification_success_rate_percentage": ver_success_rate,
        "accepted_risks_count": accepted_risks,
        "false_positives_count": false_positives,
        "open_findings_by_age": open_by_age,
        "by_status": by_status,
        "by_severity": by_severity,
        "by_risk_band": by_risk_band,
        "risk_reduction_timeseries": timeseries,
        "metric_definitions": {k: v["formula"] for k, v in METRIC_DEFINITIONS.items()},
    }


def get_prioritization_analytics(
    db: Session,
    org_id: str,
    filters: Optional[Dict[str, Any]] = None,
    limit: int = 25,
) -> Dict[str, Any]:
    f_dict = filters or _normalized_filters_dict()
    findings, asset_map = _query_org_findings_with_assets(
        db, org_id, f_dict, include_explanation=True
    )
    now_ts = time.time()

    open_findings = [
        f for f in findings if normalize_finding_status(f.status) not in TERMINAL_OR_EXEMPT_SLA_STATUSES
    ]
    open_findings.sort(
        key=lambda f: (
            1 if f.is_kev else 0,
            float(f.contextual_risk_score or 0.0),
            float(f.epss_score) if f.epss_score is not None else -1.0,
        ),
        reverse=True,
    )

    ranked_items = []
    for idx, f in enumerate(open_findings[:limit], start=1):
        asset = asset_map.get(f.asset_id) if f.asset_id else None
        exp = _safe_json(f.explanation_json, {})
        snap = compute_sla_snapshot(f, now_ts=now_ts)
        ranked_items.append(
            {
                "rank": idx,
                "finding_id": f.id,
                "cve_id": f.cve_id,
                "package_name": f.package_name,
                "installed_version": f.installed_version,
                "fixed_version": f.fixed_version,
                "has_known_fix": bool(f.fixed_version and str(f.fixed_version).strip()),
                "status": normalize_finding_status(f.status),
                "contextual_risk_score": f.contextual_risk_score,
                "contextual_risk_band": f.contextual_risk_band,
                "remediation_priority": f.remediation_priority,
                "cvss_score": f.cvss_score,
                "cvss_severity": f.cvss_severity,
                "ml_predicted_severity": f.ml_predicted_severity,
                "ml_confidence": f.ml_confidence,
                "ml_eligibility": f.ml_eligibility,
                "epss_score": f.epss_score,
                "is_kev": bool(f.is_kev),
                "asset_id": f.asset_id,
                "asset_name": asset.asset_name if asset else None,
                "asset_criticality": asset.criticality if asset else None,
                "environment": asset.environment if asset else None,
                "internet_facing": bool(asset.internet_facing) if asset else False,
                "sla_remaining_seconds": snap["remaining_seconds"],
                "sla_is_overdue": snap["is_overdue"],
                "prioritization_explanation": exp.get("prioritization_explanation") or {},
                "ml_explainability": exp.get("ml_explainability"),
            }
        )

    return {
        "org_id": org_id,
        "total_open_evaluated": len(open_findings),
        "ranked_findings": ranked_items,
    }
