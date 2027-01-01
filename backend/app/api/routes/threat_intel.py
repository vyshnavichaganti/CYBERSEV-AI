import os
import time
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app.core.auth import ROLE_ADMIN, get_current_user, require_roles
from backend.app.services.audit_service import record_audit_event
from backend.app.schemas.threat_intel import (
    ThreatIntelligenceResponse,
    EPSSDetails,
    CISAKEVDetails,
    CWEDetails,
)
from backend.app.db.session import get_db
from backend.app.db.models import ThreatIntelRecord, VulnerabilityRecord, FindingRecord, RiskEvaluationRecord, UserRecord
from backend.app.services.kev_sync_service import hydrate_kev_client_from_db, sync_kev_catalog_to_db
from src.threat_intelligence.epss_client import EPSSClient, get_epss_client
from src.threat_intelligence.kev_client import KEVClient, get_kev_client
from src.threat_intelligence.cwe_registry import CWERegistry

router = APIRouter()

# Fallback mapping of well-known reference CVEs when vulnerability row has no CWE
KNOWN_CVE_CWE_MAPPING = {
    "CVE-2023-25690": "CWE-444",
    "CVE-2021-44228": "CWE-502",
    "CVE-2024-3400": "CWE-77",
    "CVE-2024-21887": "CWE-78",
    "CVE-2024-1709": "CWE-287",
    "CVE-2024-8888": "CWE-78",
    "CVE-2024-9999": "CWE-79",
}


@router.get("/threat-intelligence/overview")
def get_threat_intelligence_overview(
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
    kev_client: KEVClient = Depends(get_kev_client),
):
    """
    Returns honest threat-intelligence feed freshness (LIVE/CACHED/STALE/UNAVAILABLE)
    and persisted cached/org-relevant threat intelligence records. Zero fabricated CVEs.
    """
    now_ts = time.time()
    if isinstance(kev_client, KEVClient) and not kev_client.is_loaded:
        hydrate_kev_client_from_db(db, kev_client=kev_client, write_local_cache=False)
    kev_summary = kev_client.get_summary()
    kev_count = int(kev_summary.get("total_records", len(getattr(kev_client, "_kev_map", {}) or {})))
    kev_loaded = bool(kev_summary.get("is_loaded", kev_client.is_loaded))
    kev_is_stale = bool(kev_summary.get("is_stale", kev_client.is_stale))
    kev_sync_status = str(kev_summary.get("sync_status", getattr(kev_client, "last_sync_status", "UNINITIALIZED")))
    if not kev_loaded:
        kev_status = "UNAVAILABLE"
    elif kev_is_stale:
        kev_status = "STALE"
    elif kev_sync_status == "SYNCED_LIVE":
        kev_status = "LIVE"
    else:
        kev_status = "CACHED"

    epss_total = db.query(func.count(ThreatIntelRecord.id)).scalar() or 0
    epss_latest_ts = db.query(func.max(ThreatIntelRecord.last_checked_at)).scalar()
    epss_stale_count = (
        db.query(func.count(ThreatIntelRecord.id))
        .filter(ThreatIntelRecord.stale_after_ts.isnot(None), ThreatIntelRecord.stale_after_ts < now_ts)
        .scalar()
        or 0
    )
    if epss_total == 0:
        epss_status = "UNAVAILABLE"
        epss_detail = "No EPSS entries cached yet; query a CVE below to fetch from FIRST EPSS API."
    elif epss_stale_count >= epss_total:
        epss_status = "STALE"
        epss_detail = f"{epss_total} cached EPSS records exceeded 72h TTL; refresh recommended."
    else:
        epss_status = "CACHED"
        epss_detail = f"{epss_total} cached FIRST EPSS records ({epss_stale_count} stale)."

    nvd_total = db.query(func.count(VulnerabilityRecord.cve_id)).scalar() or 0
    nvd_latest_ts = db.query(func.max(VulnerabilityRecord.last_updated_at)).scalar()
    if nvd_total == 0:
        nvd_status = "UNAVAILABLE"
        nvd_detail = "No NVD 2.0 CVE metadata cached locally yet."
    else:
        nvd_status = "CACHED"
        nvd_detail = f"{nvd_total} NVD CVE records persisted in local cache."

    feeds = [
        {
            "feed": "FIRST EPSS Exploit Feed",
            "status": epss_status,
            "detail": epss_detail,
            "last_synced_at": datetime.fromtimestamp(epss_latest_ts, tz=timezone.utc).isoformat()
            if epss_latest_ts
            else None,
            "record_count": int(epss_total),
        },
        {
            "feed": "CISA KEV Catalog",
            "status": kev_status,
            "detail": (
                f"{kev_count} known exploited vulnerabilities loaded "
                f"(catalog_date_status={kev_summary.get('catalog_date_status')}, "
                f"catalog_is_stale={kev_summary.get('catalog_is_stale')}, "
                f"sync_is_stale={kev_summary.get('sync_is_stale')}, "
                f"sync_status={kev_sync_status})."
                if kev_loaded
                else f"CISA KEV catalog is not synchronized yet (sync_status={kev_sync_status})."
            ),
            "last_synced_at": kev_summary.get("last_synced_at"),
            "catalog_released_at": kev_summary.get("catalog_released_at"),
            "catalog_date_status": kev_summary.get("catalog_date_status"),
            "catalog_is_stale": bool(kev_summary.get("catalog_is_stale", True)),
            "sync_is_stale": bool(kev_summary.get("sync_is_stale", True)),
            "sync_freshness_status": kev_summary.get("sync_freshness_status"),
            "sync_status": kev_sync_status,
            "last_sync_error": kev_summary.get("last_sync_error"),
            "record_count": kev_count,
        },
        {
            "feed": "NVD / CVE Metadata API 2.0",
            "status": nvd_status,
            "detail": nvd_detail,
            "last_synced_at": datetime.fromtimestamp(nvd_latest_ts, tz=timezone.utc).isoformat()
            if nvd_latest_ts
            else None,
            "record_count": int(nvd_total),
        },
    ]

    intel_rows = (
        db.query(ThreatIntelRecord)
        .order_by(ThreatIntelRecord.last_checked_at.desc(), ThreatIntelRecord.id.desc())
        .limit(50)
        .all()
    )
    intel_cves = [r.cve_id for r in intel_rows]
    vuln_map = {
        v.cve_id: v
        for v in db.query(VulnerabilityRecord)
        .filter(VulnerabilityRecord.cve_id.in_(intel_cves))
        .all()
    } if intel_cves else {}

    ml_eval_map: dict[str, str] = {}
    if intel_cves:
        eval_rows = (
            db.query(RiskEvaluationRecord.cve_id, RiskEvaluationRecord.predicted_severity)
            .filter(
                RiskEvaluationRecord.org_id == current_user.org_id,
                RiskEvaluationRecord.cve_id.in_(intel_cves),
            )
            .order_by(RiskEvaluationRecord.id.desc())
            .all()
        )
        for ev_cve, ev_sev in eval_rows:
            if ev_cve not in ml_eval_map and ev_sev:
                ml_eval_map[ev_cve] = ev_sev

    records = []
    seen_cves = set()
    for r in intel_rows:
        seen_cves.add(r.cve_id)
        v = vuln_map.get(r.cve_id)
        records.append(
            {
                "cve_id": r.cve_id,
                "description": v.description if v else None,
                "cvss_score": v.cvss_score if v else None,
                "cvss_severity": v.authoritative_cvss_severity if v else None,
                "predicted_severity": ml_eval_map.get(r.cve_id),
                "epss_score": r.epss_score,
                "epss_percentile": r.epss_percentile,
                "is_kev": bool(r.is_kev),
                "ransomware_use": r.ransomware_use,
                "source": r.source,
                "status": r.status,
                "fetched_at": r.fetched_at,
                "last_checked_at": r.last_checked_at,
                "is_stale": bool(r.stale_after_ts is not None and r.stale_after_ts < now_ts),
            }
        )

    # Also surface org findings' CVEs if not yet in ThreatIntelRecord
    org_findings = (
        db.query(FindingRecord)
        .filter(FindingRecord.org_id == current_user.org_id, FindingRecord.cve_id.isnot(None))
        .order_by(FindingRecord.contextual_risk_score.desc(), FindingRecord.last_seen_at.desc())
        .limit(30)
        .all()
    )
    for f in org_findings:
        if f.cve_id and f.cve_id not in seen_cves:
            seen_cves.add(f.cve_id)
            records.append(
                {
                    "cve_id": f.cve_id,
                    "description": f.description,
                    "cvss_score": f.cvss_score,
                    "cvss_severity": f.cvss_severity,
                    "predicted_severity": f.ml_predicted_severity,
                    "epss_score": f.epss_score,
                    "epss_percentile": f.epss_percentile,
                    "is_kev": bool(f.is_kev),
                    "ransomware_use": None,
                    "source": f.scanner_source,
                    "status": "ORG_FINDING",
                    "fetched_at": None,
                    "last_checked_at": f.last_seen_at,
                    "is_stale": False,
                }
            )

    org_kev_count = (
        db.query(func.count(FindingRecord.id))
        .filter(FindingRecord.org_id == current_user.org_id, FindingRecord.is_kev.is_(True))
        .scalar()
        or 0
    )

    return {
        "org_id": current_user.org_id,
        "feeds": feeds,
        "records": records,
        "org_kev_findings_count": int(org_kev_count),
        "total_cached_intel_records": int(epss_total),
    }


@router.post("/threat-intelligence/kev/sync")
def sync_kev_catalog_endpoint(
    current_user: UserRecord = Depends(require_roles(ROLE_ADMIN)),
    db: Session = Depends(get_db),
    kev_client: KEVClient = Depends(get_kev_client),
):
    """Triggers an on-demand CISA KEV catalog synchronization (ADMIN only) and returns updated summary."""
    result = sync_kev_catalog_to_db(db, kev_client=kev_client, force=True)
    summary = result["kev_summary"]
    synced = bool(result["synced"])
    record_audit_event(
        db=db,
        org_id=current_user.org_id,
        user_id=current_user.id,
        action="KEV_CATALOG_SYNC",
        resource_type="threat_intelligence",
        resource_id="cisa_kev",
        metadata={
            "synced": synced,
            "skipped": bool(result.get("skipped", False)),
            "preserved_existing_catalog": bool(result.get("preserved_existing_catalog", False)),
            "sync_status": summary.get("sync_status"),
            "catalog_released_at": summary.get("catalog_released_at"),
            "last_synced_at": summary.get("last_synced_at"),
            "last_sync_error": result.get("error") or summary.get("last_sync_error"),
        },
    )
    return {
        "synced": synced,
        "skipped": bool(result.get("skipped", False)),
        "reason": result.get("reason"),
        "preserved_existing_catalog": bool(result.get("preserved_existing_catalog", False)),
        "error": result.get("error"),
        "kev_summary": summary,
    }


@router.get("/threat-intelligence/{cve_id}", response_model=ThreatIntelligenceResponse)
def get_threat_intelligence(
    cve_id: str,
    refresh: bool = Query(False, description="Force live EPSS refresh"),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
    epss_client: EPSSClient = Depends(get_epss_client),
    kev_client: KEVClient = Depends(get_kev_client),
):
    """
    Fetches threat intelligence from FIRST EPSS API and official CISA KEV catalog.
    Enriches with CWE classification and caches results persistently when CVE exists in DB.
    """
    cve_clean = cve_id.strip().upper()
    if not cve_clean.startswith("CVE-"):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid CVE identifier format: '{cve_id}'. Must start with 'CVE-'.",
        )

    # 1. Fetch EPSS data
    epss_data = epss_client.get_score(cve_clean, force_refresh=refresh)

    # 2. Fetch CISA KEV data
    kev_info = kev_client.lookup(cve_clean)

    # 3. Lookup CWE from DB vulnerability record or known mapping
    vuln_rec = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.cve_id == cve_clean).first()
    cwe_id = (vuln_rec.cwe_id if vuln_rec and vuln_rec.cwe_id else None) or KNOWN_CVE_CWE_MAPPING.get(cve_clean)
    cwe_info = None
    if cwe_id:
        cwe_meta = CWERegistry.get(cwe_id)
        if cwe_meta:
            cwe_info = CWEDetails(
                cwe_id=cwe_meta["cwe_id"],
                cwe_name=cwe_meta["name"],
                category=cwe_meta["category"],
                description=cwe_meta["description"],
                mitigations=cwe_meta["mitigations"],
            )

    # 4. Persist/update ThreatIntelRecord only if parent VulnerabilityRecord exists (FK safety)
    if vuln_rec is not None:
        try:
            now_ts = time.time()
            record = db.query(ThreatIntelRecord).filter(ThreatIntelRecord.cve_id == cve_clean).first()
            epss_score_val = epss_data.get("epss_score")
            epss_status_val = epss_data.get("status", "UNAVAILABLE")
            next_stale_ts = None if epss_status_val == "UNAVAILABLE" else now_ts + (72.0 * 3600.0)
            if not record:
                record = ThreatIntelRecord(
                    cve_id=cve_clean,
                    epss_score=epss_score_val,
                    epss_percentile=epss_data.get("epss_percentile"),
                    is_kev=kev_info["is_kev"],
                    kev_date_added=kev_info.get("date_added"),
                    kev_due_date=kev_info.get("due_date"),
                    ransomware_use=kev_info.get("known_ransomware_campaign_use") or "Unknown",
                    source=epss_data.get("source", "FIRST_EPSS_UNAVAILABLE"),
                    status=epss_status_val,
                    fetched_at=epss_data.get("fetched_at") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    last_checked_at=now_ts,
                    stale_after_ts=next_stale_ts,
                    created_at=now_ts,
                )
                db.add(record)
            else:
                record.epss_score = epss_score_val
                record.epss_percentile = epss_data.get("epss_percentile")
                record.is_kev = kev_info["is_kev"]
                record.kev_date_added = kev_info.get("date_added")
                record.kev_due_date = kev_info.get("due_date")
                record.ransomware_use = kev_info.get("known_ransomware_campaign_use") or "Unknown"
                record.source = epss_data.get("source", record.source)
                record.status = epss_status_val
                record.fetched_at = epss_data.get("fetched_at") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                record.last_checked_at = now_ts
                record.stale_after_ts = next_stale_ts
            db.commit()
        except Exception as e:
            db.rollback()
            print(f"[!] Warning: Failed to persist threat intel record: {e}")

    return ThreatIntelligenceResponse(
        cve_id=cve_clean,
        epss=EPSSDetails(
            cve_id=cve_clean,
            epss_score=epss_data.get("epss_score"),
            epss_percentile=epss_data.get("epss_percentile"),
            epss_available=epss_data.get("epss_score") is not None,
            date=epss_data.get("date"),
            source=epss_data.get("source", "FIRST_EPSS_UNAVAILABLE"),
            status=epss_data.get("status", "UNAVAILABLE"),
            availability_status=epss_data.get("availability_status"),
            cached=bool(epss_data.get("cached", False)),
            is_live_data=bool(epss_data.get("is_live_data", False)),
            is_stale=bool(epss_data.get("is_stale", False)),
            cache_age_seconds=epss_data.get("cache_age_seconds"),
            fetched_at=epss_data.get("fetched_at"),
            reason=epss_data.get("reason"),
            note=epss_data.get("note"),
        ),
        cisa_kev=CISAKEVDetails(
            cve_id=cve_clean,
            is_kev=kev_info["is_kev"],
            status=kev_info.get("status", "NOT_IN_KEV"),
            vendor=kev_info.get("vendor"),
            product=kev_info.get("product"),
            vulnerability_name=kev_info.get("vulnerability_name"),
            date_added=kev_info.get("date_added"),
            due_date=kev_info.get("due_date"),
            known_ransomware_campaign_use=kev_info.get("known_ransomware_campaign_use"),
            notes=kev_info.get("notes"),
            source=kev_info.get("source", "CISA_KEV_CATALOG"),
            is_live_data=bool(kev_info.get("is_live_data", False)),
            is_stale=bool(kev_info.get("is_stale", False)),
            catalog_is_stale=bool(kev_info.get("catalog_is_stale", False)),
            sync_is_stale=bool(kev_info.get("sync_is_stale", False)),
            catalog_released_at=kev_info.get("catalog_released_at"),
            catalog_date_status=kev_info.get("catalog_date_status"),
            catalog_last_synced_at=kev_info.get("catalog_last_synced_at"),
        ),
        cwe=cwe_info,
        historical_notes="Threat intelligence retrieved with explicit cache/live provenance.",
    )
