import json
import os
import re
import threading
import time
from datetime import date, datetime, timezone
from typing import Any, Dict, Optional, Tuple
import httpx

from src.threat_intelligence._io_utils import atomic_write_text, get_path_lock

DEFAULT_KEV_CATALOG_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
CATALOG_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "data", "raw", "cisa_kev.json")
)


def resolve_kev_cache_path(explicit_path: Optional[str] = None) -> str:
    """Resolves CISA KEV catalog cache path, honoring `KEV_CACHE_PATH` when not overridden."""
    if explicit_path is not None and str(explicit_path).strip():
        return os.path.abspath(explicit_path)
    env_path = os.getenv("KEV_CACHE_PATH", "").strip()
    if env_path:
        return os.path.abspath(env_path)
    return CATALOG_PATH
CLOCK_SKEW_TOLERANCE_SECONDS = 300.0
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

_KEV_SINGLETON_LOCK = threading.Lock()
_KEV_CLIENT_INSTANCE: Optional["KEVClient"] = None
_KEV_CLIENT_OVERRIDE: Optional["KEVClient"] = None


def _reject_non_finite_json(val: str) -> None:
    raise ValueError(f"Non-finite JSON constant '{val}' is not allowed.")


def validate_kev_catalog_payload(
    payload: Any,
) -> Tuple[Dict[str, Any], Dict[str, Dict[str, Any]]]:
    """
    Strictly validates an upstream CISA KEV catalog payload and builds normalized entries.
    Raises ValueError('INVALID_CATALOG_PAYLOAD') when structure or entries are invalid/empty.
    """
    if not isinstance(payload, dict):
        raise ValueError("INVALID_CATALOG_PAYLOAD")
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list) or len(vulns) == 0:
        raise ValueError("INVALID_CATALOG_PAYLOAD")

    entries_map: Dict[str, Dict[str, Any]] = {}
    for item in vulns:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not _CVE_ID_RE.fullmatch(cve_id):
            continue
        entries_map[cve_id] = {
            "cve_id": cve_id,
            "is_kev": True,
            "vendor": str(item.get("vendorProject") or "Unknown")[:200],
            "product": str(item.get("product") or "Unknown")[:200],
            "vulnerability_name": str(item.get("vulnerabilityName") or "")[:500],
            "date_added": str(item.get("dateAdded") or "")[:50],
            "due_date": str(item.get("dueDate") or "")[:50],
            "known_ransomware_campaign_use": str(
                item.get("knownRansomwareCampaignUse") or "Unknown"
            )[:64],
            "required_action": str(item.get("requiredAction") or ""),
            "notes": str(item.get("notes") or ""),
            "source": "CISA_KEV_CATALOG",
            "status": "KNOWN_EXPLOITED",
            "is_live_data": False,
        }

    if not entries_map:
        raise ValueError("INVALID_CATALOG_PAYLOAD")

    meta = {
        "title": str(payload.get("title") or "CISA Known Exploited Vulnerabilities")[:255],
        "catalog_version": str(payload.get("catalogVersion") or "")[:64],
        "date_released": payload.get("dateReleased"),
        "count": len(entries_map),
    }
    return meta, entries_map


def _parse_utc_timestamp(
    raw_value: Any,
    now_dt: Optional[datetime] = None,
    clock_skew_tolerance_seconds: float = CLOCK_SKEW_TOLERANCE_SECONDS,
) -> Tuple[Optional[str], Optional[float], str]:
    """
    Parses a timestamp value into UTC ISO-8601 format and computes elapsed age.

    Returns (normalized_iso, age_seconds, status) where status is one of:
    VALID, MISSING, MALFORMED, FUTURE_DATED.
    """
    if raw_value is None:
        return None, None, "MISSING"
    if not isinstance(raw_value, str):
        return None, None, "MALFORMED"
    text = raw_value.strip()
    if not text:
        return None, None, "MISSING"

    try:
        if _DATE_ONLY_RE.fullmatch(text):
            parsed_date = date.fromisoformat(text)
            dt = datetime(
                parsed_date.year,
                parsed_date.month,
                parsed_date.day,
                0,
                0,
                0,
                tzinfo=timezone.utc,
            )
        else:
            iso_candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
            dt = datetime.fromisoformat(iso_candidate)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
    except ValueError:
        return None, None, "MALFORMED"

    if dt.year < 1990 or dt.year > 2100:
        return None, None, "MALFORMED"

    ref_now = now_dt if now_dt is not None else datetime.now(timezone.utc)
    delta_seconds = (ref_now - dt).total_seconds()
    if delta_seconds < -clock_skew_tolerance_seconds:
        return dt.isoformat(), None, "FUTURE_DATED"

    return dt.isoformat(), max(0.0, delta_seconds), "VALID"


class KEVClient:
    """
    Client for CISA Known Exploited Vulnerabilities (KEV) Catalog.
    Provides thread-safe cached parsing, atomic catalog updates, retry-backed
    synchronization, and explicit separation of catalog release age vs local sync freshness.
    Strictly reports factual KEV membership without fabrication.
    """

    def __init__(
        self,
        catalog_url: Optional[str] = None,
        catalog_path: Optional[str] = None,
        auto_sync: bool = False,
        max_age_days: float = 7.0,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.5,
    ):
        self.catalog_url = catalog_url or os.getenv("CISA_KEV_CATALOG_URL", DEFAULT_KEV_CATALOG_URL)
        self.catalog_path = resolve_kev_cache_path(catalog_path)
        self.sync_meta_path = f"{self.catalog_path}.sync_meta.json"
        self.max_age_seconds = max_age_days * 86400.0
        self.max_retries = max_retries
        self.backoff_base_seconds = backoff_base_seconds
        self._lock = threading.RLock()
        self._http_lock = threading.Lock()
        self._http_client: Optional[httpx.Client] = None
        self._kev_map: Dict[str, Dict[str, Any]] = {}
        self._metadata: Dict[str, Any] = {}
        self.is_loaded: bool = False
        self.last_synced_at: Optional[str] = None
        self.last_sync_status: str = "UNINITIALIZED"
        self.last_sync_error: Optional[str] = None
        self.is_stale: bool = True
        self.catalog_released_at: Optional[str] = None
        self.catalog_age_seconds: Optional[float] = None
        self.catalog_date_status: str = "UNAVAILABLE"
        self.catalog_is_stale: bool = True
        self.sync_age_seconds: Optional[float] = None
        self.sync_is_stale: bool = True
        self.sync_freshness_status: str = "UNSYNCED"
        self._raw_date_released: Any = None
        self._has_raw_date_released: bool = False
        self._db_hydrated: bool = False
        self._db_synced_at_raw: Optional[str] = None
        self._last_loaded_mtime_ns: Optional[int] = None
        self._last_loaded_sync_meta_mtime_ns: Optional[int] = None

        if auto_sync and not os.path.exists(self.catalog_path):
            self.sync_catalog()
        else:
            self._load_catalog()

    def _get_http_client(self, timeout_seconds: float = 15.0) -> httpx.Client:
        with self._http_lock:
            if self._http_client is None or self._http_client.is_closed:
                self._http_client = httpx.Client(timeout=timeout_seconds)
            return self._http_client

    def close(self) -> None:
        with self._http_lock:
            if self._http_client is not None and not self._http_client.is_closed:
                self._http_client.close()
            self._http_client = None

    def _read_sync_meta(self) -> Dict[str, Any]:
        if not os.path.exists(self.sync_meta_path):
            self._last_loaded_sync_meta_mtime_ns = None
            return {}
        try:
            with get_path_lock(self.sync_meta_path):
                stat_res = os.stat(self.sync_meta_path)
                with open(self.sync_meta_path, "r", encoding="utf-8") as f:
                    payload = json.load(f)
                self._last_loaded_sync_meta_mtime_ns = stat_res.st_mtime_ns
                return payload if isinstance(payload, dict) else {}
        except Exception:
            return {}

    def _write_sync_meta(
        self,
        *,
        last_synced_at: str,
        last_sync_status: str,
        catalog_version: str = "",
        catalog_date_released: Any = None,
    ) -> None:
        payload = {
            "last_synced_at": last_synced_at,
            "last_sync_status": last_sync_status,
            "last_sync_error": None,
            "catalog_version": catalog_version,
            "catalog_date_released": catalog_date_released,
        }
        with get_path_lock(self.sync_meta_path):
            atomic_write_text(
                self.sync_meta_path,
                json.dumps(payload, indent=2),
                encoding="utf-8",
            )
            try:
                self._last_loaded_sync_meta_mtime_ns = os.stat(self.sync_meta_path).st_mtime_ns
            except OSError:
                self._last_loaded_sync_meta_mtime_ns = None

    def _sync_metadata_freshness_fields(self) -> None:
        if not self._metadata:
            return
        self._metadata["last_synced_at"] = self.last_synced_at
        self._metadata["sync_age_seconds"] = (
            round(self.sync_age_seconds, 2) if self.sync_age_seconds is not None else None
        )
        self._metadata["sync_is_stale"] = self.sync_is_stale
        self._metadata["sync_freshness_status"] = self.sync_freshness_status
        self._metadata["sync_status"] = self.last_sync_status
        self._metadata["last_sync_error"] = self.last_sync_error
        self._metadata["catalog_released_at"] = self.catalog_released_at
        self._metadata["catalog_age_seconds"] = (
            round(self.catalog_age_seconds, 2) if self.catalog_age_seconds is not None else None
        )
        self._metadata["catalog_date_status"] = self.catalog_date_status
        self._metadata["catalog_is_stale"] = self.catalog_is_stale
        self._metadata["is_stale"] = self.is_stale

    def _compute_staleness(
        self,
        catalog_data: Optional[Dict[str, Any]] = None,
        now_dt: Optional[datetime] = None,
    ) -> Optional[float]:
        """
        Computes catalog release age (from `dateReleased`) and sync freshness
        (from recorded successful sync metadata) without conflating file mtime.
        """
        with self._lock:
            ref_now = now_dt if now_dt is not None else datetime.now(timezone.utc)
            disk_exists = os.path.exists(self.catalog_path)
            if not disk_exists and not self._db_hydrated:
                self.catalog_released_at = None
                self.catalog_age_seconds = None
                self.catalog_date_status = "UNAVAILABLE"
                self.catalog_is_stale = True
                self.last_synced_at = None
                self.sync_age_seconds = None
                self.sync_is_stale = True
                self.sync_freshness_status = "UNSYNCED"
                self.is_stale = True
                self._raw_date_released = None
                self._has_raw_date_released = False
                self._sync_metadata_freshness_fields()
                return None

            raw_date_released: Any = None
            catalog_json_valid = True
            if catalog_data is not None:
                raw_date_released = catalog_data.get("dateReleased")
                self._raw_date_released = raw_date_released
                self._has_raw_date_released = True
            elif not disk_exists and self._db_hydrated:
                raw_date_released = self._raw_date_released
            else:
                disk_changed = False
                try:
                    cur_mtime_ns = os.stat(self.catalog_path).st_mtime_ns
                    disk_changed = (
                        self._last_loaded_mtime_ns is None
                        or cur_mtime_ns != self._last_loaded_mtime_ns
                    )
                except OSError:
                    disk_changed = True

                if self._has_raw_date_released and not disk_changed:
                    raw_date_released = self._raw_date_released
                else:
                    try:
                        with get_path_lock(self.catalog_path):
                            with open(self.catalog_path, "r", encoding="utf-8") as f:
                                disk_data = json.load(f)
                        if isinstance(disk_data, dict):
                            raw_date_released = disk_data.get("dateReleased")
                            self._raw_date_released = raw_date_released
                            self._has_raw_date_released = True
                        else:
                            catalog_json_valid = False
                    except Exception:
                        catalog_json_valid = False

            if not catalog_json_valid:
                self.catalog_released_at = None
                self.catalog_age_seconds = None
                self.catalog_date_status = "MALFORMED"
                self.catalog_is_stale = True
            else:
                released_iso, rel_age, rel_status = _parse_utc_timestamp(
                    raw_date_released, now_dt=ref_now
                )
                self.catalog_released_at = released_iso
                self.catalog_age_seconds = rel_age
                self.catalog_date_status = rel_status
                self.catalog_is_stale = (
                    rel_status != "VALID"
                    or rel_age is None
                    or rel_age >= self.max_age_seconds
                )

            if self._db_hydrated and not os.path.exists(self.sync_meta_path):
                raw_synced_at = self._db_synced_at_raw
            else:
                sync_meta = self._read_sync_meta()
                raw_synced_at = sync_meta.get("last_synced_at")
                if raw_synced_at is None and self._db_hydrated:
                    raw_synced_at = self._db_synced_at_raw
            if raw_synced_at is None or (isinstance(raw_synced_at, str) and not raw_synced_at.strip()):
                self.last_synced_at = None
                self.sync_age_seconds = None
                self.sync_is_stale = True
                self.sync_freshness_status = "UNSYNCED"
            else:
                synced_iso, sync_age, sync_parse_status = _parse_utc_timestamp(
                    raw_synced_at, now_dt=ref_now
                )
                if sync_parse_status == "VALID" and sync_age is not None:
                    self.last_synced_at = synced_iso
                    self.sync_age_seconds = sync_age
                    self.sync_is_stale = sync_age >= self.max_age_seconds
                    self.sync_freshness_status = "STALE" if self.sync_is_stale else "FRESH"
                elif sync_parse_status == "FUTURE_DATED":
                    self.last_synced_at = synced_iso
                    self.sync_age_seconds = None
                    self.sync_is_stale = True
                    self.sync_freshness_status = "FUTURE_DATED"
                else:
                    self.last_synced_at = None
                    self.sync_age_seconds = None
                    self.sync_is_stale = True
                    self.sync_freshness_status = "MALFORMED"

            self.is_stale = bool(self.catalog_is_stale or self.sync_is_stale)
            self._sync_metadata_freshness_fields()
            return self.catalog_age_seconds

    def fetch_and_validate_catalog(
        self,
        timeout_seconds: float = 15.0,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
        """
        Fetches and strictly validates the upstream CISA KEV catalog without modifying
        in-memory state, disk cache, or database records.

        Returns `(payload, raw_text, error_code)`.
        """
        last_err: Optional[str] = None
        client = self._get_http_client(timeout_seconds=timeout_seconds)
        for attempt in range(self.max_retries + 1):
            try:
                resp = client.get(self.catalog_url, timeout=timeout_seconds)
                if resp.status_code == 200:
                    raw_text = getattr(resp, "text", None)
                    if isinstance(raw_text, str) and raw_text.strip():
                        try:
                            payload = json.loads(raw_text, parse_constant=_reject_non_finite_json)
                        except ValueError:
                            payload = None
                    else:
                        payload = resp.json()
                        raw_text = json.dumps(payload)
                    try:
                        validate_kev_catalog_payload(payload)
                        return payload, raw_text, None
                    except ValueError:
                        last_err = "INVALID_CATALOG_PAYLOAD"
                else:
                    last_err = f"HTTP_{resp.status_code}"
            except Exception as exc:
                last_err = type(exc).__name__

            if attempt < self.max_retries:
                time.sleep(min(self.backoff_base_seconds * (2 ** attempt), 4.0))

        return None, None, last_err or "SYNC_FAILED"

    def load_from_db_records(
        self,
        entries: Any,
        sync_state: Dict[str, Any],
        *,
        raw_catalog_text: Optional[str] = None,
        write_local_cache: bool = True,
    ) -> None:
        """Hydrates KEVClient memory (and optionally local JSON cache) from durable DB records."""
        new_map: Dict[str, Dict[str, Any]] = {}
        for item in entries:
            cve_id = str(item.get("cve_id") or "").strip().upper()
            if not cve_id:
                continue
            new_map[cve_id] = {
                "cve_id": cve_id,
                "is_kev": True,
                "vendor": str(item.get("vendor") or "Unknown"),
                "product": str(item.get("product") or "Unknown"),
                "vulnerability_name": str(item.get("vulnerability_name") or ""),
                "date_added": item.get("date_added") or "",
                "due_date": item.get("due_date") or "",
                "known_ransomware_campaign_use": str(
                    item.get("known_ransomware_campaign_use") or "Unknown"
                ),
                "required_action": item.get("required_action") or "",
                "notes": item.get("notes") or "",
                "source": "CISA_KEV_CATALOG",
                "status": "KNOWN_EXPLOITED",
                "is_live_data": False,
            }

        date_released = sync_state.get("date_released")
        last_synced_at = sync_state.get("last_synced_at")
        sync_status = str(sync_state.get("sync_status") or ("SYNCED_LIVE" if new_map else "UNINITIALIZED"))
        last_sync_error = sync_state.get("last_sync_error")
        catalog_version = str(sync_state.get("catalog_version") or "")
        catalog_title = str(sync_state.get("catalog_title") or "CISA Known Exploited Vulnerabilities")

        with self._lock:
            self._kev_map = new_map
            self.is_loaded = len(new_map) > 0
            self._db_hydrated = self.is_loaded
            self._raw_date_released = date_released
            self._has_raw_date_released = date_released is not None
            self._db_synced_at_raw = last_synced_at
            self.last_sync_status = sync_status
            self.last_sync_error = last_sync_error

            if write_local_cache and self.is_loaded:
                try:
                    cache_text = raw_catalog_text
                    if not cache_text:
                        cache_payload = {
                            "title": catalog_title,
                            "catalogVersion": catalog_version,
                            "dateReleased": date_released,
                            "count": len(new_map),
                            "vulnerabilities": [
                                {
                                    "cveID": v["cve_id"],
                                    "vendorProject": v["vendor"],
                                    "product": v["product"],
                                    "vulnerabilityName": v["vulnerability_name"],
                                    "dateAdded": v["date_added"],
                                    "dueDate": v["due_date"],
                                    "knownRansomwareCampaignUse": v["known_ransomware_campaign_use"],
                                    "requiredAction": v["required_action"],
                                    "notes": v["notes"],
                                }
                                for v in new_map.values()
                            ],
                        }
                        cache_text = json.dumps(cache_payload)
                    with get_path_lock(self.catalog_path):
                        atomic_write_text(self.catalog_path, cache_text, encoding="utf-8")
                        self._last_loaded_mtime_ns = os.stat(self.catalog_path).st_mtime_ns
                    if last_synced_at:
                        self._write_sync_meta(
                            last_synced_at=last_synced_at,
                            last_sync_status=sync_status,
                            catalog_version=catalog_version,
                            catalog_date_released=date_released,
                        )
                except OSError:
                    # Local disk is only a cache when backed by DB; proceed with in-memory hydration.
                    pass

            age = self._compute_staleness(
                catalog_data={"dateReleased": date_released} if self.is_loaded else None
            )
            if self.is_loaded:
                self._metadata = {
                    "title": catalog_title,
                    "catalog_version": catalog_version,
                    "date_released": date_released or "",
                    "catalog_released_at": self.catalog_released_at,
                    "catalog_date_status": self.catalog_date_status,
                    "catalog_age_seconds": round(age, 2) if age is not None else None,
                    "catalog_is_stale": self.catalog_is_stale,
                    "total_vulnerabilities": len(new_map),
                    "catalog_file": self.catalog_path,
                    "last_synced_at": self.last_synced_at,
                    "sync_age_seconds": (
                        round(self.sync_age_seconds, 2)
                        if self.sync_age_seconds is not None
                        else None
                    ),
                    "sync_is_stale": self.sync_is_stale,
                    "sync_freshness_status": self.sync_freshness_status,
                    "sync_status": self.last_sync_status,
                    "last_sync_error": self.last_sync_error,
                    "is_stale": self.is_stale,
                }
                for entry in self._kev_map.values():
                    entry.update(
                        {
                            "is_stale": self.is_stale,
                            "catalog_is_stale": self.catalog_is_stale,
                            "sync_is_stale": self.sync_is_stale,
                            "catalog_released_at": self.catalog_released_at,
                            "catalog_date_status": self.catalog_date_status,
                            "catalog_last_synced_at": self.last_synced_at,
                        }
                    )
            else:
                self._metadata = {}

    def sync_catalog(self, force: bool = False, timeout_seconds: float = 15.0) -> bool:
        """
        Synchronizes local catalog with CISA upstream feed using exponential backoff retries.
        Downloads only if missing, forced, or either catalog release age or sync age exceeds max_age_days.
        """
        with self._lock:
            self._compute_staleness()
            if (
                (os.path.exists(self.catalog_path) or self._db_hydrated)
                and not force
                and not self.catalog_is_stale
                and not self.sync_is_stale
            ):
                if os.path.exists(self.catalog_path):
                    self._load_catalog()
                self.last_sync_status = "CACHED_FRESH"
                self.last_sync_error = None
                self._sync_metadata_freshness_fields()
                return True

        payload, raw_text, last_err = self.fetch_and_validate_catalog(timeout_seconds=timeout_seconds)
        if payload is not None and raw_text is not None:
            synced_iso = datetime.now(timezone.utc).isoformat()
            with get_path_lock(self.catalog_path):
                atomic_write_text(self.catalog_path, raw_text, encoding="utf-8")
            self._write_sync_meta(
                last_synced_at=synced_iso,
                last_sync_status="SYNCED_LIVE",
                catalog_version=str(payload.get("catalogVersion", "")),
                catalog_date_released=payload.get("dateReleased"),
            )
            with self._lock:
                self._db_hydrated = False
                self.last_sync_error = None
                self.last_sync_status = "SYNCED_LIVE"
                self._load_catalog()
            return True

        # Fall back to existing catalog if download fails without faking a new sync timestamp
        with self._lock:
            self.last_sync_error = last_err
            if os.path.exists(self.catalog_path):
                self._load_catalog()
                self.last_sync_status = f"STALE_CACHE_FALLBACK ({last_err})"
                self._sync_metadata_freshness_fields()
                return True
            if self._db_hydrated and self.is_loaded:
                self.last_sync_status = f"STALE_CACHE_FALLBACK ({last_err})"
                self._sync_metadata_freshness_fields()
                return True

            self._compute_staleness()
            self.is_loaded = False
            self.last_sync_status = f"UNAVAILABLE ({last_err})"
            return False

    def _reload_if_disk_changed(self) -> None:
        if not os.path.exists(self.catalog_path):
            if self.is_loaded and not self._db_hydrated:
                self._load_catalog()
            return
        try:
            cur_mtime_ns = os.stat(self.catalog_path).st_mtime_ns
        except OSError:
            return
        if self._last_loaded_mtime_ns is None or cur_mtime_ns != self._last_loaded_mtime_ns:
            self._load_catalog()
            return
        try:
            cur_meta_mtime_ns = (
                os.stat(self.sync_meta_path).st_mtime_ns
                if os.path.exists(self.sync_meta_path)
                else None
            )
        except OSError:
            cur_meta_mtime_ns = None
        if cur_meta_mtime_ns != self._last_loaded_sync_meta_mtime_ns:
            self._compute_staleness()

    def _load_catalog(self) -> None:
        """Loads and indexes the local JSON catalog."""
        with self._lock, get_path_lock(self.catalog_path):
            if not os.path.exists(self.catalog_path):
                self.is_loaded = False
                self._kev_map = {}
                self._metadata = {}
                self._last_loaded_mtime_ns = None
                self._compute_staleness()
                return

            try:
                stat_res = os.stat(self.catalog_path)
                with open(self.catalog_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if not isinstance(data, dict):
                    raise ValueError("KEV catalog root must be a JSON object")

                age = self._compute_staleness(catalog_data=data)

                self._metadata = {
                    "title": data.get("title", "CISA Known Exploited Vulnerabilities"),
                    "catalog_version": data.get("catalogVersion", ""),
                    "date_released": data.get("dateReleased", ""),
                    "catalog_released_at": self.catalog_released_at,
                    "catalog_date_status": self.catalog_date_status,
                    "catalog_age_seconds": round(age, 2) if age is not None else None,
                    "catalog_is_stale": self.catalog_is_stale,
                    "total_vulnerabilities": data.get("count", len(data.get("vulnerabilities", []))),
                    "catalog_file": self.catalog_path,
                    "last_synced_at": self.last_synced_at,
                    "sync_age_seconds": (
                        round(self.sync_age_seconds, 2)
                        if self.sync_age_seconds is not None
                        else None
                    ),
                    "sync_is_stale": self.sync_is_stale,
                    "sync_freshness_status": self.sync_freshness_status,
                    "sync_status": self.last_sync_status,
                    "last_sync_error": self.last_sync_error,
                    "is_stale": self.is_stale,
                }

                new_map: Dict[str, Dict[str, Any]] = {}
                for v in data.get("vulnerabilities", []):
                    cve_id = str(v.get("cveID", "")).strip().upper()
                    if not cve_id:
                        continue

                    new_map[cve_id] = {
                        "cve_id": cve_id,
                        "is_kev": True,
                        "vendor": v.get("vendorProject", "Unknown"),
                        "product": v.get("product", "Unknown"),
                        "vulnerability_name": v.get("vulnerabilityName", ""),
                        "date_added": v.get("dateAdded", ""),
                        "due_date": v.get("dueDate", ""),
                        "known_ransomware_campaign_use": v.get("knownRansomwareCampaignUse", "Unknown"),
                        "required_action": v.get("requiredAction", ""),
                        "notes": v.get("notes", ""),
                        "source": "CISA_KEV_CATALOG",
                        "status": "KNOWN_EXPLOITED",
                        "is_live_data": False,
                        "is_stale": self.is_stale,
                        "catalog_is_stale": self.catalog_is_stale,
                        "sync_is_stale": self.sync_is_stale,
                        "catalog_released_at": self.catalog_released_at,
                        "catalog_date_status": self.catalog_date_status,
                        "catalog_last_synced_at": self.last_synced_at,
                    }

                self._kev_map = new_map
                self._last_loaded_mtime_ns = stat_res.st_mtime_ns
                self.is_loaded = True
                if self.last_sync_status in {"UNINITIALIZED", "LOAD_ERROR"}:
                    if not self.last_synced_at:
                        self.last_sync_status = "CACHED_UNSYNCED"
                    elif self.is_stale:
                        self.last_sync_status = "CACHED_STALE"
                    else:
                        self.last_sync_status = "CACHED_FRESH"
                    self._sync_metadata_freshness_fields()
            except Exception as exc:
                self.is_loaded = False
                self._kev_map = {}
                self._last_loaded_mtime_ns = None
                self.last_sync_status = "LOAD_ERROR"
                self.last_sync_error = type(exc).__name__
                self._compute_staleness()

    def lookup(self, cve_id: str) -> Dict[str, Any]:
        """Looks up KEV membership and enrichment fields for a CVE ID."""
        cve_clean = str(cve_id).strip().upper()
        with self._lock:
            self._reload_if_disk_changed()
            self._compute_staleness()
            if not cve_clean or not cve_clean.startswith("CVE-"):
                return {
                    "cve_id": cve_clean,
                    "is_kev": False,
                    "status": "INVALID_CVE_ID",
                    "vendor": None,
                    "product": None,
                    "vulnerability_name": None,
                    "date_added": None,
                    "due_date": None,
                    "known_ransomware_campaign_use": "Unknown",
                    "required_action": None,
                    "notes": None,
                    "source": "CISA_KEV_CATALOG",
                    "is_live_data": False,
                    "is_stale": self.is_stale,
                    "catalog_is_stale": self.catalog_is_stale,
                    "sync_is_stale": self.sync_is_stale,
                    "catalog_released_at": self.catalog_released_at,
                    "catalog_date_status": self.catalog_date_status,
                    "catalog_last_synced_at": self.last_synced_at,
                }

            if cve_clean in self._kev_map:
                entry = self._kev_map[cve_clean].copy()
                entry.update(
                    {
                        "is_stale": self.is_stale,
                        "catalog_is_stale": self.catalog_is_stale,
                        "sync_is_stale": self.sync_is_stale,
                        "catalog_released_at": self.catalog_released_at,
                        "catalog_date_status": self.catalog_date_status,
                        "catalog_last_synced_at": self.last_synced_at,
                    }
                )
                return entry

            return {
                "cve_id": cve_clean,
                "is_kev": False,
                "status": "NOT_IN_KEV" if self.is_loaded else "CATALOG_UNAVAILABLE",
                "vendor": None,
                "product": None,
                "vulnerability_name": None,
                "date_added": None,
                "due_date": None,
                "known_ransomware_campaign_use": "Unknown",
                "required_action": None,
                "notes": None,
                "source": "CISA_KEV_CATALOG",
                "is_live_data": False,
                "is_stale": self.is_stale,
                "catalog_is_stale": self.catalog_is_stale,
                "sync_is_stale": self.sync_is_stale,
                "catalog_released_at": self.catalog_released_at,
                "catalog_date_status": self.catalog_date_status,
                "catalog_last_synced_at": self.last_synced_at,
            }

    def get_summary(self) -> Dict[str, Any]:
        """Returns catalog summary metrics including dual catalog-release and sync freshness."""
        with self._lock:
            self._reload_if_disk_changed()
            self._compute_staleness()
            return {
                "is_loaded": self.is_loaded,
                "total_records": len(self._kev_map),
                "is_stale": self.is_stale,
                "catalog_released_at": self.catalog_released_at,
                "catalog_age_seconds": (
                    round(self.catalog_age_seconds, 2)
                    if self.catalog_age_seconds is not None
                    else None
                ),
                "catalog_date_status": self.catalog_date_status,
                "catalog_is_stale": self.catalog_is_stale,
                "last_synced_at": self.last_synced_at,
                "sync_age_seconds": (
                    round(self.sync_age_seconds, 2)
                    if self.sync_age_seconds is not None
                    else None
                ),
                "sync_is_stale": self.sync_is_stale,
                "sync_freshness_status": self.sync_freshness_status,
                "sync_status": self.last_sync_status,
                "last_sync_error": self.last_sync_error,
                "metadata": dict(self._metadata),
            }


def get_kev_client() -> KEVClient:
    """Thread-safe shared KEVClient factory (supports test override)."""
    global _KEV_CLIENT_INSTANCE
    if _KEV_CLIENT_OVERRIDE is not None:
        return _KEV_CLIENT_OVERRIDE
    if _KEV_CLIENT_INSTANCE is None:
        with _KEV_SINGLETON_LOCK:
            if _KEV_CLIENT_OVERRIDE is not None:
                return _KEV_CLIENT_OVERRIDE
            if _KEV_CLIENT_INSTANCE is None:
                _KEV_CLIENT_INSTANCE = KEVClient()
    return _KEV_CLIENT_INSTANCE


def override_kev_client(client: Optional[KEVClient]) -> None:
    """Overrides the shared KEVClient instance for isolated tests."""
    global _KEV_CLIENT_OVERRIDE
    with _KEV_SINGLETON_LOCK:
        _KEV_CLIENT_OVERRIDE = client


def reset_kev_client() -> None:
    """Closes and clears the shared KEVClient singleton and override state."""
    global _KEV_CLIENT_INSTANCE, _KEV_CLIENT_OVERRIDE
    with _KEV_SINGLETON_LOCK:
        if _KEV_CLIENT_INSTANCE is not None:
            _KEV_CLIENT_INSTANCE.close()
        _KEV_CLIENT_INSTANCE = None
        _KEV_CLIENT_OVERRIDE = None
