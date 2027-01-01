"""Durable PostgreSQL-backed CISA KEV catalog synchronization and hydration service."""
from __future__ import annotations

import hashlib
import logging
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.db.models import KEVCatalogEntryRecord, KEVSyncStateRecord
from backend.app.db.session import SessionLocal
from src.threat_intelligence.kev_client import (
    KEVClient,
    _parse_utc_timestamp,
    get_kev_client,
    validate_kev_catalog_payload,
)

logger = logging.getLogger("cybersev.kev_sync")

KEV_SYNC_STATE_ID = "cisa_kev"
_PG_KEV_SYNC_LOCK_KEY = 84729104
_SQLITE_KEV_SYNC_LOCK = threading.RLock()
_BULK_INSERT_CHUNK_SIZE = 500
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def sanitize_kev_error(err: Optional[str]) -> str:
    """Normalizes internal sync errors into safe, non-sensitive diagnostic tokens."""
    if not err:
        return "UNKNOWN_ERROR"
    cleaned = _URL_RE.sub("", str(err)).strip()
    if not cleaned:
        return "SYNC_FAILED"
    head = cleaned.split()[0].strip(":,;")
    if _SAFE_TOKEN_RE.match(head):
        return head
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", head)[:64].strip("_")
    return safe or "SYNC_FAILED"


def _row_to_entry_dict(row: KEVCatalogEntryRecord) -> Dict[str, Any]:
    return {
        "cve_id": row.cve_id,
        "vendor": row.vendor,
        "product": row.product,
        "vulnerability_name": row.vulnerability_name,
        "date_added": row.date_added,
        "due_date": row.due_date,
        "known_ransomware_campaign_use": row.known_ransomware_campaign_use,
        "required_action": row.required_action,
        "notes": row.notes,
    }


def _state_to_dict(state: KEVSyncStateRecord) -> Dict[str, Any]:
    return {
        "catalog_title": state.catalog_title,
        "catalog_version": state.catalog_version,
        "date_released": state.date_released,
        "catalog_released_at": state.catalog_released_at,
        "last_synced_at": state.last_synced_at,
        "sync_status": state.sync_status,
        "last_sync_error": state.last_sync_error,
        "record_count": state.record_count,
        "catalog_sha256": state.catalog_sha256,
    }


def hydrate_kev_client_from_db(
    db: Session,
    kev_client: Optional[KEVClient] = None,
    *,
    write_local_cache: bool = True,
) -> bool:
    """Loads durable KEV catalog records from DB into the active KEVClient if DB has data."""
    client = kev_client if kev_client is not None else get_kev_client()
    if not isinstance(client, KEVClient):
        return False

    try:
        state = (
            db.query(KEVSyncStateRecord)
            .filter(KEVSyncStateRecord.id == KEV_SYNC_STATE_ID)
            .first()
        )
        if state is None or int(state.record_count or 0) <= 0:
            return False

        rows = (
            db.query(KEVCatalogEntryRecord)
            .order_by(KEVCatalogEntryRecord.cve_id.asc())
            .all()
        )
    except SQLAlchemyError:
        db.rollback()
        return False

    if not rows:
        return False

    entries = [_row_to_entry_dict(r) for r in rows]
    client.load_from_db_records(
        entries,
        _state_to_dict(state),
        write_local_cache=write_local_cache,
    )
    return True


def _acquire_sync_lock(db: Session) -> Tuple[bool, Optional[Any], bool]:
    """Acquires cross-worker PostgreSQL advisory lock or in-process lock fallback."""
    bind = db.get_bind()
    dialect_name = bind.dialect.name if bind is not None else ""
    if dialect_name == "postgresql" and bind is not None:
        conn = bind.connect()
        try:
            acquired = bool(
                conn.execute(
                    text("SELECT pg_try_advisory_lock(:lock_key)"),
                    {"lock_key": _PG_KEV_SYNC_LOCK_KEY},
                ).scalar()
            )
            try:
                conn.commit()
            except Exception:
                pass
            if not acquired:
                conn.close()
                return False, None, True
            return True, conn, True
        except Exception:
            try:
                conn.invalidate()
            except Exception:
                pass
            conn.close()
            raise

    acquired = _SQLITE_KEV_SYNC_LOCK.acquire(blocking=False)
    return acquired, None, False


def _release_sync_lock(pg_conn: Optional[Any], is_pg: bool) -> None:
    if is_pg:
        if pg_conn is not None:
            try:
                pg_conn.execute(
                    text("SELECT pg_advisory_unlock(:lock_key)"),
                    {"lock_key": _PG_KEV_SYNC_LOCK_KEY},
                )
                pg_conn.commit()
            except Exception:
                # Never return a pooled session that may still hold an advisory lock.
                try:
                    pg_conn.invalidate()
                except Exception:
                    pass
            finally:
                try:
                    pg_conn.close()
                except Exception:
                    pass
    else:
        try:
            _SQLITE_KEV_SYNC_LOCK.release()
        except RuntimeError:
            pass


def _is_db_catalog_fresh(db: Session, client: KEVClient, max_sync_age_hours: Optional[int] = None) -> bool:
    """Returns True if DB already holds a populated KEV catalog within freshness thresholds."""
    state = (
        db.query(KEVSyncStateRecord)
        .filter(KEVSyncStateRecord.id == KEV_SYNC_STATE_ID)
        .first()
    )
    if state is None or int(state.record_count or 0) <= 0:
        return False

    max_sync_seconds = float(
        (max_sync_age_hours * 3600)
        if max_sync_age_hours is not None
        else client.max_age_seconds
    )

    synced_iso, sync_age_seconds, synced_status = _parse_utc_timestamp(state.last_synced_at)
    if synced_status != "VALID" or synced_iso is None or sync_age_seconds is None:
        return False
    if sync_age_seconds > max_sync_seconds:
        return False

    rel_iso, rel_age_seconds, rel_status = _parse_utc_timestamp(
        state.catalog_released_at or state.date_released
    )
    if rel_status != "VALID" or rel_iso is None or rel_age_seconds is None:
        return False
    if rel_age_seconds > client.max_age_seconds:
        return False

    return True


def _record_sync_failure_preserving_catalog(
    db: Session,
    client: KEVClient,
    safe_err: str,
) -> bool:
    """Records a sanitized sync error without deleting or corrupting existing catalog entries."""
    has_existing_db = False
    try:
        state = (
            db.query(KEVSyncStateRecord)
            .filter(KEVSyncStateRecord.id == KEV_SYNC_STATE_ID)
            .first()
        )
        entry_count = int(db.query(KEVCatalogEntryRecord).count())
        has_existing_db = entry_count > 0
        fallback_status = (
            f"STALE_CACHE_FALLBACK ({safe_err})"[:64]
            if has_existing_db
            else f"UNAVAILABLE ({safe_err})"[:64]
        )
        if state is None:
            state = KEVSyncStateRecord(
                id=KEV_SYNC_STATE_ID,
                sync_status=fallback_status,
                last_sync_error=safe_err,
                record_count=entry_count,
                updated_at=time.time(),
            )
            db.add(state)
        else:
            state.sync_status = fallback_status
            state.last_sync_error = safe_err
            state.record_count = entry_count
            state.updated_at = time.time()
        db.commit()
    except Exception:
        db.rollback()

    if has_existing_db:
        hydrate_kev_client_from_db(db, client, write_local_cache=False)

    if client.is_loaded:
        client.last_sync_error = safe_err
        client.last_sync_status = f"STALE_CACHE_FALLBACK ({safe_err})"[:64]
        client._compute_staleness()
        return True

    client.last_sync_error = safe_err
    client.last_sync_status = f"UNAVAILABLE ({safe_err})"[:64]
    client._compute_staleness()
    return False


def sync_kev_catalog_to_db(
    db: Session,
    *,
    kev_client: Optional[KEVClient] = None,
    force: bool = False,
    timeout_seconds: float = 15.0,
    max_sync_age_hours: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Fetches, validates, and atomically persists the official CISA KEV catalog into PostgreSQL/SQLite,
    refreshing KEVClient memory and local JSON cache while preserving prior valid data on any failure.
    """
    client = kev_client if kev_client is not None else get_kev_client()

    # Preserve compatibility with test doubles injected via FastAPI dependency overrides.
    if not isinstance(client, KEVClient):
        synced = bool(client.sync_catalog(force=force))
        summary = client.get_summary()
        return {
            "synced": synced,
            "skipped": False,
            "reason": None,
            "preserved_existing_catalog": bool(summary.get("is_loaded", summary.get("loaded"))),
            "error": summary.get("last_sync_error"),
            "kev_summary": summary,
        }

    acquired, pg_conn, is_pg = _acquire_sync_lock(db)
    if not acquired:
        hydrate_kev_client_from_db(db, client, write_local_cache=False)
        return {
            "synced": False,
            "skipped": True,
            "reason": "SYNC_IN_PROGRESS",
            "preserved_existing_catalog": bool(client.is_loaded),
            "error": None,
            "kev_summary": client.get_summary(),
        }

    try:
        if not force and _is_db_catalog_fresh(db, client, max_sync_age_hours=max_sync_age_hours):
            if not client.is_loaded:
                hydrate_kev_client_from_db(db, client, write_local_cache=True)
            return {
                "synced": True,
                "skipped": True,
                "reason": "ALREADY_FRESH",
                "preserved_existing_catalog": True,
                "error": None,
                "kev_summary": client.get_summary(),
            }

        payload, raw_text, fetch_err = client.fetch_and_validate_catalog(
            timeout_seconds=timeout_seconds
        )
        if payload is None or raw_text is None:
            safe_err = sanitize_kev_error(fetch_err or "SYNC_FAILED")
            preserved = _record_sync_failure_preserving_catalog(db, client, safe_err)
            return {
                "synced": False,
                "skipped": False,
                "reason": None,
                "preserved_existing_catalog": preserved,
                "error": safe_err,
                "kev_summary": client.get_summary(),
            }

        meta, entries_map = validate_kev_catalog_payload(payload)
        synced_iso = datetime.now(timezone.utc).isoformat()
        now_ts = time.time()
        catalog_sha256 = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()

        entry_rows: List[Dict[str, Any]] = [
            {
                "cve_id": item["cve_id"],
                "vendor": item["vendor"],
                "product": item["product"],
                "vulnerability_name": item["vulnerability_name"],
                "date_added": item["date_added"],
                "due_date": item["due_date"],
                "known_ransomware_campaign_use": item["known_ransomware_campaign_use"],
                "required_action": item["required_action"],
                "notes": item["notes"],
                "updated_at": now_ts,
            }
            for item in entries_map.values()
        ]

        raw_date_released = meta.get("date_released")
        date_released_str = str(raw_date_released)[:64] if raw_date_released is not None else None
        rel_iso, _, _ = _parse_utc_timestamp(raw_date_released)

        sync_state_dict = {
            "catalog_title": meta["title"],
            "catalog_version": meta["catalog_version"],
            "date_released": date_released_str,
            "catalog_released_at": rel_iso,
            "last_synced_at": synced_iso,
            "sync_status": "SYNCED_LIVE",
            "last_sync_error": None,
            "record_count": len(entry_rows),
            "catalog_sha256": catalog_sha256,
        }

        try:
            db.query(KEVCatalogEntryRecord).delete(synchronize_session=False)
            for idx in range(0, len(entry_rows), _BULK_INSERT_CHUNK_SIZE):
                chunk = entry_rows[idx : idx + _BULK_INSERT_CHUNK_SIZE]
                db.bulk_insert_mappings(KEVCatalogEntryRecord, chunk)

            state = (
                db.query(KEVSyncStateRecord)
                .filter(KEVSyncStateRecord.id == KEV_SYNC_STATE_ID)
                .first()
            )
            if state is None:
                state = KEVSyncStateRecord(id=KEV_SYNC_STATE_ID)
                db.add(state)

            state.catalog_title = sync_state_dict["catalog_title"]
            state.catalog_version = sync_state_dict["catalog_version"]
            state.date_released = sync_state_dict["date_released"]
            state.catalog_released_at = sync_state_dict["catalog_released_at"]
            state.last_synced_at = sync_state_dict["last_synced_at"]
            state.sync_status = sync_state_dict["sync_status"]
            state.last_sync_error = None
            state.record_count = sync_state_dict["record_count"]
            state.catalog_sha256 = sync_state_dict["catalog_sha256"]
            state.updated_at = now_ts
            db.commit()
        except Exception as exc:
            db.rollback()
            logger.warning("CISA KEV DB transaction rolled back: %s", type(exc).__name__)
            safe_err = "DATABASE_ERROR"
            preserved = _record_sync_failure_preserving_catalog(db, client, safe_err)
            return {
                "synced": False,
                "skipped": False,
                "reason": None,
                "preserved_existing_catalog": preserved,
                "error": safe_err,
                "kev_summary": client.get_summary(),
            }

        client.load_from_db_records(
            entry_rows,
            sync_state_dict,
            raw_catalog_text=raw_text,
            write_local_cache=True,
        )
        return {
            "synced": True,
            "skipped": False,
            "reason": None,
            "preserved_existing_catalog": False,
            "error": None,
            "kev_summary": client.get_summary(),
        }
    finally:
        _release_sync_lock(pg_conn, is_pg)


def sync_kev_if_due(
    session_factory: Optional[Any] = None,
    *,
    kev_client: Optional[KEVClient] = None,
    max_sync_age_hours: Optional[int] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Hydrates KEV from DB and runs a scheduled sync if the DB catalog is missing or stale."""
    factory = session_factory or SessionLocal
    db = factory()
    try:
        hydrate_kev_client_from_db(db, kev_client=kev_client, write_local_cache=True)
        interval_hours = (
            max_sync_age_hours
            if max_sync_age_hours is not None
            else max(1, int(getattr(settings, "KEV_SYNC_INTERVAL_HOURS", 12)))
        )
        return sync_kev_catalog_to_db(
            db,
            kev_client=kev_client,
            force=force,
            max_sync_age_hours=interval_hours,
        )
    except Exception as exc:
        safe_err = sanitize_kev_error(type(exc).__name__)
        client = kev_client if kev_client is not None else get_kev_client()
        return {
            "synced": False,
            "skipped": False,
            "reason": None,
            "preserved_existing_catalog": bool(getattr(client, "is_loaded", False)),
            "error": safe_err,
            "kev_summary": client.get_summary() if hasattr(client, "get_summary") else {},
        }
    finally:
        db.close()
