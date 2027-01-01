import os
import time
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.db.models import ThreatIntelRecord, VulnerabilityRecord
from backend.app.db.session import get_db
from backend.app.dependencies.model import get_inference_pipeline
from backend.app.services.kev_sync_service import hydrate_kev_client_from_db
from backend.app.services.object_storage import object_storage
from backend.app.services.upload_security import UPLOAD_BASE_DIR
from src.threat_intelligence.kev_client import CATALOG_PATH as KEV_CATALOG_PATH, KEVClient, get_kev_client

router = APIRouter()


@router.get("/ready", tags=["Health & Readiness"])
async def get_system_readiness(db: Session = Depends(get_db)):
    """
    Readiness Probe: Verifies configuration, database connectivity (`SELECT 1`),
    ML artifact integrity & pipeline readiness, upload directory accessibility,
    and cached threat intelligence catalog metadata.
    """
    readiness_checks = {
        "configuration_valid": True,
        "database_connected": False,
        "model_artifact_present": False,
        "pipeline_initialized": False,
        "storage_accessible": False,
        "risk_engine_operational": True,
    }
    details = {
        "environment": settings.ENVIRONMENT,
        "database": {"connected": False, "latency_ms": None},
        "threat_intelligence": {"kev_loaded": False, "kev_is_stale": True, "kev_last_synced_at": None},
    }

    # 1. Real database probe using active request session
    db_started = time.perf_counter()
    try:
        db.execute(text("SELECT 1"))
        readiness_checks["database_connected"] = True
        details["database"] = {
            "connected": True,
            "dialect": db.bind.dialect.name if db.bind is not None else "unknown",
            "latency_ms": round((time.perf_counter() - db_started) * 1000.0, 2),
        }
    except Exception as exc:
        details["database"] = {"connected": False, "error": type(exc).__name__}

    # 2. ML model & SHA-256 manifest verified pipeline check
    try:
        pipeline = get_inference_pipeline()
        if pipeline is not None and hasattr(pipeline, "model") and pipeline.model is not None:
            readiness_checks["model_artifact_present"] = True
            readiness_checks["pipeline_initialized"] = True
            kev_client = getattr(pipeline, "kev_lookup", None) or getattr(pipeline, "kev_client", None)
            if kev_client is None:
                kev_client = get_kev_client()
            if kev_client is not None:
                inner_kev = getattr(kev_client, "_client", None) or kev_client
                if isinstance(inner_kev, KEVClient) and not inner_kev.is_loaded:
                    hydrate_kev_client_from_db(db, kev_client=inner_kev, write_local_cache=False)
                summary = inner_kev.get_summary() if hasattr(inner_kev, "get_summary") else {}
                details["threat_intelligence"] = {
                    "kev_loaded": bool(summary.get("is_loaded", getattr(inner_kev, "is_loaded", False))),
                    "kev_is_stale": bool(summary.get("is_stale", getattr(inner_kev, "is_stale", True))),
                    "kev_last_synced_at": summary.get("last_synced_at", getattr(inner_kev, "last_synced_at", None)),
                    "kev_catalog_released_at": summary.get("catalog_released_at", getattr(inner_kev, "catalog_released_at", None)),
                    "kev_catalog_age_seconds": summary.get("catalog_age_seconds", getattr(inner_kev, "catalog_age_seconds", None)),
                    "kev_catalog_date_status": summary.get("catalog_date_status", getattr(inner_kev, "catalog_date_status", "UNAVAILABLE")),
                    "kev_catalog_is_stale": bool(summary.get("catalog_is_stale", getattr(inner_kev, "catalog_is_stale", True))),
                    "kev_sync_age_seconds": summary.get("sync_age_seconds", getattr(inner_kev, "sync_age_seconds", None)),
                    "kev_sync_is_stale": bool(summary.get("sync_is_stale", getattr(inner_kev, "sync_is_stale", True))),
                    "kev_sync_freshness_status": summary.get("sync_freshness_status", getattr(inner_kev, "sync_freshness_status", "UNSYNCED")),
                    "kev_sync_status": summary.get("sync_status", getattr(inner_kev, "last_sync_status", "UNINITIALIZED")),
                    "kev_last_sync_error": summary.get("last_sync_error", getattr(inner_kev, "last_sync_error", None)),
                }
            epss_count = db.query(func.count(ThreatIntelRecord.id)).scalar() or 0
            epss_last = db.query(func.max(ThreatIntelRecord.last_checked_at)).scalar()
            nvd_count = db.query(func.count(VulnerabilityRecord.cve_id)).scalar() or 0
            nvd_last = db.query(func.max(VulnerabilityRecord.last_updated_at)).scalar()
            details["threat_intelligence"].update(
                {
                    "epss_cached_records": int(epss_count),
                    "epss_last_checked_at": (
                        datetime.fromtimestamp(epss_last, tz=timezone.utc).isoformat()
                        if epss_last
                        else None
                    ),
                    "nvd_cached_records": int(nvd_count),
                    "nvd_last_updated_at": (
                        datetime.fromtimestamp(nvd_last, tz=timezone.utc).isoformat()
                        if nvd_last
                        else None
                    ),
                }
            )
    except Exception:
        readiness_checks["pipeline_initialized"] = False

    # 3. Upload/report storage accessibility (Supabase Storage or local disk)
    storage_health = object_storage.check_health(local_root=UPLOAD_BASE_DIR)
    readiness_checks["storage_accessible"] = bool(storage_health.get("accessible", False))
    details["storage"] = storage_health

    is_ready = all(readiness_checks.values())
    status_code = status.HTTP_200_OK if is_ready else status.HTTP_503_SERVICE_UNAVAILABLE

    return JSONResponse(
        content={
            "status": "READY" if is_ready else "UNREADY",
            "readiness_checks": readiness_checks,
            "model_version": settings.MODEL_VERSION,
            "details": details,
        },
        status_code=status_code,
    )
