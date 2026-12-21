from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.app.core.auth import get_current_user
from backend.app.db.session import get_db
from backend.app.db.models import UserRecord, VulnerabilityRecord
from src.threat_intelligence.epss_client import EPSSClient, get_epss_client
from src.threat_intelligence.kev_client import KEVClient, get_kev_client
from src.threat_intelligence.nvd_client import NVDClient, get_nvd_client
from src.threat_intelligence.cwe_registry import CWERegistry

router = APIRouter()


def _fetch_cve_details(
    cve_id: str,
    db: Optional[Session] = None,
    force_refresh: bool = False,
    *,
    nvd_client: Optional[NVDClient] = None,
    epss_client: Optional[EPSSClient] = None,
    kev_client: Optional[KEVClient] = None,
):
    cve_clean = cve_id.strip().upper()
    if not cve_clean.startswith("CVE-"):
        raise HTTPException(status_code=400, detail="Invalid CVE format. Must start with 'CVE-'.")

    nvd = nvd_client or get_nvd_client()
    epss = epss_client or get_epss_client()
    kev = kev_client or get_kev_client()

    # 1. NVD 2.0 + DB Cache lookup
    nvd_info = nvd.get_cve(cve_clean, db=db, force_refresh=force_refresh)
    if nvd_info.get("availability_status") == "INVALID_CVE_ID":
        raise HTTPException(status_code=400, detail=f"Invalid CVE identifier format: '{cve_id}'.")

    # 2. Threat intel lookup
    epss_info = epss.get_score(cve_clean)
    kev_info = kev.lookup(cve_clean)

    # 3. CWE resolution
    cwe_id = nvd_info.get("cwe_id")
    if not cwe_id and db is not None:
        db_vuln = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.cve_id == cve_clean).first()
        if db_vuln and db_vuln.cwe_id:
            cwe_id = db_vuln.cwe_id
    cwe_meta = CWERegistry.get(cwe_id) if cwe_id else None

    return {
        "cve_id": cve_clean,
        "description": nvd_info.get("description"),
        "cvss_score": nvd_info.get("cvss_score"),
        "cvss_severity": nvd_info.get("cvss_severity"),
        "cpe_vendor": nvd_info.get("cpe_vendor", "unknown"),
        "cpe_product": nvd_info.get("cpe_product", "unknown"),
        "affected_vendors": nvd_info.get("affected_vendors", []),
        "affected_products": nvd_info.get("affected_products", []),
        "cwe_id": cwe_id,
        "cwe_ids": nvd_info.get("cwe_ids", []),
        "affected_cpes": nvd_info.get("affected_cpes", []),
        "cpe_version_ranges": nvd_info.get("cpe_version_ranges", []),
        "non_vulnerable_cpes": nvd_info.get("non_vulnerable_cpes", []),
        "cpe_total_count": nvd_info.get("cpe_total_count", len(nvd_info.get("affected_cpes", []))),
        "cpe_truncated": bool(nvd_info.get("cpe_truncated", False)),
        "published_date": nvd_info.get("published_date"),
        "nvd_modified_date": nvd_info.get("nvd_modified_date"),
        "nvd_source": {
            "source": nvd_info.get("source"),
            "cache_origin": nvd_info.get("cache_origin"),
            "availability_status": nvd_info.get("availability_status"),
            "freshness_status": nvd_info.get("freshness_status"),
            "last_updated_at": nvd_info.get("last_updated_at"),
            "cache_expires_at": nvd_info.get("cache_expires_at"),
            "is_live_data": nvd_info.get("is_live_data", False),
            "is_stale": nvd_info.get("is_stale", False),
        },
        "operational_enrichment": {
            "cisa_kev": kev_info,
            "epss": epss_info,
            "cwe": cwe_meta,
        },
        "disclaimer": "T0 advisory information and ML severity predictions require text payload input via /predict or /analyze endpoints.",
    }


@router.get("/cves/search")
def search_nvd_cves(
    keyword: Optional[str] = Query(None, min_length=2, max_length=120),
    cpe_name: Optional[str] = Query(None, min_length=3, max_length=200),
    results_per_page: int = Query(10, ge=1, le=50),
    max_pages: int = Query(1, ge=1, le=3),
    current_user: UserRecord = Depends(get_current_user),
    nvd_client: NVDClient = Depends(get_nvd_client),
):
    if not keyword and not cpe_name:
        raise HTTPException(status_code=422, detail="Provide either 'keyword' or 'cpe_name' search parameter.")
    return nvd_client.fetch_cves_paginated(
        keyword_search=keyword,
        cpe_name=cpe_name,
        results_per_page=results_per_page,
        max_pages=max_pages,
    )


@router.get("/cve/{cve_id}")
def get_cve_details(
    cve_id: str,
    refresh: bool = Query(False, description="Force live NVD 2.0 refresh"),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
    nvd_client: NVDClient = Depends(get_nvd_client),
    epss_client: EPSSClient = Depends(get_epss_client),
    kev_client: KEVClient = Depends(get_kev_client),
):
    return _fetch_cve_details(
        cve_id,
        db,
        force_refresh=refresh,
        nvd_client=nvd_client,
        epss_client=epss_client,
        kev_client=kev_client,
    )


@router.get("/cves/{cve_id}")
def get_cves_details_plural(
    cve_id: str,
    refresh: bool = Query(False, description="Force live NVD 2.0 refresh"),
    current_user: UserRecord = Depends(get_current_user),
    db: Session = Depends(get_db),
    nvd_client: NVDClient = Depends(get_nvd_client),
    epss_client: EPSSClient = Depends(get_epss_client),
    kev_client: KEVClient = Depends(get_kev_client),
):
    return _fetch_cve_details(
        cve_id,
        db,
        force_refresh=refresh,
        nvd_client=nvd_client,
        epss_client=epss_client,
        kev_client=kev_client,
    )
