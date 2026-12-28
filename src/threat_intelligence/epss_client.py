import json
import logging
import math
import os
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import httpx

from src.threat_intelligence._io_utils import atomic_write_text, get_path_lock

logger = logging.getLogger("cybersev_epss_client")
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

CACHE_FILE_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "data", "interim", "epss_cache.json")
)


def resolve_epss_cache_path(explicit_path: Optional[str] = None) -> str:
    """Resolves EPSS cache JSON path, honoring `EPSS_CACHE_PATH` when not overridden."""
    if explicit_path is not None and str(explicit_path).strip():
        return os.path.abspath(explicit_path)
    env_path = os.getenv("EPSS_CACHE_PATH", "").strip()
    if env_path:
        return os.path.abspath(env_path)
    return CACHE_FILE_PATH
DEFAULT_EPSS_API_URL = "https://api.first.org/data/v1/epss"

_EPSS_SINGLETON_LOCK = threading.Lock()
_EPSS_CLIENT_INSTANCE: Optional["EPSSClient"] = None
_EPSS_CLIENT_OVERRIDE: Optional["EPSSClient"] = None


class EPSSClient:
    """
    Production-grade client for the FIRST Exploit Prediction Scoring System (EPSS) API.
    Features:
    - Thread-safe cache access & atomic temp-file + os.replace() JSON persistence.
    - Shared persistent httpx.Client with clean lifecycle closing.
    - Live HTTP queries with configurable timeouts and exponential backoff retries.
    - Persistent local caching with explicit freshness/staleness metadata.
    - Batch CVE query support.
    - Graceful degradation when offline or rate-limited.
    - Strict provenance: cached hits are explicitly labeled `is_live_data=False, cached=True`.
    """

    def __init__(
        self,
        api_url: Optional[str] = None,
        cache_path: Optional[str] = None,
        timeout_seconds: float = 6.0,
        cache_ttl_hours: float = 72.0,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.25,
    ):
        self.api_url = api_url or os.getenv("EPSS_FEED_URL", DEFAULT_EPSS_API_URL)
        self.cache_path = resolve_epss_cache_path(cache_path)
        self.timeout_seconds = timeout_seconds
        self.cache_ttl_seconds = cache_ttl_hours * 3600.0
        self.max_retries = max_retries
        self.backoff_base_seconds = backoff_base_seconds
        self._cache_lock = threading.RLock()
        self._http_lock = threading.Lock()
        self._http_client: Optional[httpx.Client] = None
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._last_loaded_mtime_ns: Optional[int] = None
        self._load_cache()

    def _get_http_client(self) -> httpx.Client:
        with self._http_lock:
            if self._http_client is None or self._http_client.is_closed:
                self._http_client = httpx.Client(timeout=self.timeout_seconds)
            return self._http_client

    def close(self) -> None:
        with self._http_lock:
            if self._http_client is not None and not self._http_client.is_closed:
                self._http_client.close()
            self._http_client = None

    def _load_cache(self) -> None:
        with self._cache_lock, get_path_lock(self.cache_path):
            if os.path.exists(self.cache_path):
                try:
                    stat_res = os.stat(self.cache_path)
                    with open(self.cache_path, "r", encoding="utf-8") as f:
                        loaded = json.load(f)
                    if isinstance(loaded, dict):
                        self._cache = loaded
                    else:
                        self._cache = {}
                    self._last_loaded_mtime_ns = stat_res.st_mtime_ns
                except Exception:
                    self._cache = {}
                    self._last_loaded_mtime_ns = None
            else:
                self._cache = {}
                self._last_loaded_mtime_ns = None

    def _refresh_cache_if_stale_on_disk(self) -> None:
        """Reloads/merges disk updates written by another instance or test process."""
        with self._cache_lock, get_path_lock(self.cache_path):
            if not os.path.exists(self.cache_path):
                return
            try:
                cur_mtime_ns = os.stat(self.cache_path).st_mtime_ns
            except OSError:
                return
            if self._last_loaded_mtime_ns is not None and cur_mtime_ns == self._last_loaded_mtime_ns:
                return
            try:
                with open(self.cache_path, "r", encoding="utf-8") as f:
                    disk_data = json.load(f)
                if isinstance(disk_data, dict):
                    merged = dict(disk_data)
                    for k, v in self._cache.items():
                        disk_entry = merged.get(k)
                        if disk_entry is None or float(v.get("cached_timestamp", 0)) >= float(
                            disk_entry.get("cached_timestamp", 0)
                        ):
                            merged[k] = v
                    self._cache = merged
                    self._last_loaded_mtime_ns = cur_mtime_ns
            except Exception:
                pass

    def _save_cache(self, updated_keys: Optional[Dict[str, Dict[str, Any]]] = None) -> None:
        with self._cache_lock, get_path_lock(self.cache_path):
            if updated_keys:
                self._cache.update(updated_keys)
            try:
                # Merge any newer entries written concurrently before atomic replace
                if os.path.exists(self.cache_path):
                    try:
                        with open(self.cache_path, "r", encoding="utf-8") as f:
                            disk_data = json.load(f)
                        if isinstance(disk_data, dict):
                            for k, v in disk_data.items():
                                cur_entry = self._cache.get(k)
                                if cur_entry is None or float(v.get("cached_timestamp", 0)) > float(
                                    cur_entry.get("cached_timestamp", 0)
                                ):
                                    self._cache[k] = v
                    except Exception:
                        pass

                serialized = json.dumps(self._cache, indent=2)
                atomic_write_text(self.cache_path, serialized, encoding="utf-8")
                try:
                    self._last_loaded_mtime_ns = os.stat(self.cache_path).st_mtime_ns
                except OSError:
                    pass
            except Exception as exc:
                logger.warning("Failed to persist EPSS cache atomically: %s", type(exc).__name__)

    @staticmethod
    def _parse_probability(raw_val: Any) -> Optional[float]:
        """Strictly parses a probability in [0.0, 1.0]; returns None on invalid/missing input."""
        if raw_val is None or isinstance(raw_val, bool):
            return None
        try:
            val = float(raw_val)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(val) or val < 0.0 or val > 1.0:
            return None
        return round(val, 5)

    def _invalid_input_response(self, cve_clean: str) -> Dict[str, Any]:
        return {
            "cve_id": cve_clean,
            "epss_score": None,
            "epss_percentile": None,
            "epss_available": False,
            "date": None,
            "source": "VALIDATION",
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "status": "INVALID_CVE_ID",
            "availability_status": "INVALID_INPUT",
            "is_live_data": False,
            "cached": False,
            "is_stale": True,
            "cache_age_seconds": None,
        }

    def _not_found_response(self, cve_clean: str, fetched_iso: Optional[str] = None) -> Dict[str, Any]:
        return {
            "cve_id": cve_clean,
            "epss_score": None,
            "epss_percentile": None,
            "epss_available": False,
            "date": None,
            "source": "FIRST_EPSS_NOT_FOUND",
            "fetched_at": fetched_iso or datetime.now(timezone.utc).isoformat(),
            "status": "NOT_FOUND",
            "availability_status": "NOT_FOUND",
            "is_live_data": True,
            "cached": False,
            "is_stale": False,
            "cache_age_seconds": 0.0,
        }

    def _request_with_retry(
        self,
        url: str,
        *,
        timeout_seconds: Optional[float] = None,
        max_retries: Optional[int] = None,
    ) -> Dict[str, Any]:
        retries = self.max_retries if max_retries is None else max_retries
        timeout = self.timeout_seconds if timeout_seconds is None else timeout_seconds
        last_reason = "API_UNAVAILABLE"
        client = self._get_http_client()
        for attempt in range(retries + 1):
            try:
                response = client.get(url, timeout=timeout)
                if response.status_code == 200:
                    payload = response.json()
                    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                        return {"ok": False, "reason": "MALFORMED_RESPONSE"}
                    return {"ok": True, "payload": payload}
                if response.status_code in (429, 500, 502, 503, 504):
                    last_reason = f"API_HTTP_{response.status_code}"
                else:
                    return {"ok": False, "reason": f"API_HTTP_{response.status_code}"}
            except Exception as exc:
                last_reason = f"API_ERROR: {type(exc).__name__}"

            if attempt < retries:
                time.sleep(min(self.backoff_base_seconds * (2 ** attempt), 3.0))

        return {"ok": False, "reason": last_reason}

    def get_epss(
        self,
        cve_id: str,
        force_refresh: bool = False,
        timeout_seconds: Optional[float] = None,
        max_retries: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Retrieves EPSS exploitability probability for a single CVE ID without substituting fake defaults."""
        cve_clean = str(cve_id).strip().upper()
        if not cve_clean or not CVE_PATTERN.match(cve_clean):
            return self._invalid_input_response(cve_clean)

        now_ts = time.time()
        with self._cache_lock:
            self._refresh_cache_if_stale_on_disk()
            if not force_refresh and cve_clean in self._cache:
                entry = self._cache[cve_clean]
                cached_ts = float(entry.get("cached_timestamp", 0))
                cache_age = max(0.0, now_ts - cached_ts)
                cached_data = entry.get("data") if isinstance(entry, dict) else None
                cached_score = self._parse_probability(
                    cached_data.get("epss_score") if isinstance(cached_data, dict) else None
                )
                if cached_score is not None and cache_age < self.cache_ttl_seconds:
                    res = cached_data.copy()
                    res["epss_score"] = cached_score
                    res["epss_available"] = True
                    res["source"] = "FIRST_EPSS_CACHE"
                    res["status"] = "CACHED"
                    res["availability_status"] = "AVAILABLE"
                    res["is_live_data"] = False
                    res["cached"] = True
                    res["is_stale"] = False
                    res["cache_age_seconds"] = round(cache_age, 2)
                    return res

        url = f"{self.api_url}?cve={cve_clean}"
        api_res = self._request_with_retry(
            url,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
        )

        if api_res["ok"]:
            payload = api_res["payload"]
            data_list = payload.get("data", [])
            if data_list:
                item = data_list[0]
                if not isinstance(item, dict):
                    return self._fallback_response(cve_clean, "MALFORMED_ITEM")
                score = self._parse_probability(item.get("epss"))
                if score is None:
                    return self._fallback_response(cve_clean, "INVALID_EPSS_VALUE")
                percentile = self._parse_probability(item.get("percentile"))
                date_val = str(item.get("date", "")) if item.get("date") is not None else None
                fetched_iso = datetime.now(timezone.utc).isoformat()

                result = {
                    "cve_id": cve_clean,
                    "epss_score": score,
                    "epss_percentile": percentile,
                    "epss_available": True,
                    "date": date_val,
                    "source": "FIRST_EPSS_LIVE",
                    "fetched_at": fetched_iso,
                    "status": "SUCCESS",
                    "availability_status": "AVAILABLE",
                    "is_live_data": True,
                    "cached": False,
                    "is_stale": False,
                    "cache_age_seconds": 0.0,
                }

                self._save_cache({cve_clean: {"cached_timestamp": now_ts, "data": result.copy()}})
                return result

            return self._not_found_response(cve_clean)

        return self._fallback_response(cve_clean, api_res["reason"])

    def get_score(
        self,
        cve_id: str,
        force_refresh: bool = False,
        timeout_seconds: Optional[float] = None,
        max_retries: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Parity alias for get_epss."""
        return self.get_epss(
            cve_id,
            force_refresh=force_refresh,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
        )

    def get_batch_epss(
        self,
        cve_ids: List[str],
        timeout_seconds: Optional[float] = None,
        max_retries: Optional[int] = None,
    ) -> Dict[str, Dict[str, Any]]:
        """
        Retrieves EPSS records for a batch of CVE IDs.
        Distinguishes CVEs genuinely absent from a valid HTTP 200 payload (NOT_FOUND)
        from upstream errors / malformed responses (UNAVAILABLE or STALE_CACHE).
        """
        results: Dict[str, Dict[str, Any]] = {}
        missing_cves: List[str] = []

        now_ts = time.time()
        with self._cache_lock:
            self._refresh_cache_if_stale_on_disk()
            for raw_cve in cve_ids:
                cve_clean = str(raw_cve).strip().upper()
                if not cve_clean:
                    continue
                if not CVE_PATTERN.match(cve_clean):
                    results[cve_clean] = self._invalid_input_response(cve_clean)
                    continue

                if cve_clean in self._cache:
                    entry = self._cache[cve_clean]
                    cache_age = max(0.0, now_ts - float(entry.get("cached_timestamp", 0)))
                    cached_data = entry.get("data") if isinstance(entry, dict) else None
                    cached_score = self._parse_probability(
                        cached_data.get("epss_score") if isinstance(cached_data, dict) else None
                    )
                    if cached_score is not None and cache_age < self.cache_ttl_seconds:
                        res = cached_data.copy()
                        res["epss_score"] = cached_score
                        res["epss_available"] = True
                        res["source"] = "FIRST_EPSS_CACHE"
                        res["status"] = "CACHED"
                        res["availability_status"] = "AVAILABLE"
                        res["is_live_data"] = False
                        res["cached"] = True
                        res["is_stale"] = False
                        res["cache_age_seconds"] = round(cache_age, 2)
                        results[cve_clean] = res
                        continue

                if cve_clean not in missing_cves:
                    missing_cves.append(cve_clean)

        if not missing_cves:
            return results

        new_cache_entries: Dict[str, Dict[str, Any]] = {}
        chunk_size = 50
        for i in range(0, len(missing_cves), chunk_size):
            chunk = missing_cves[i : i + chunk_size]
            cve_param = ",".join(chunk)
            url = f"{self.api_url}?cve={cve_param}"
            api_res = self._request_with_retry(
                url,
                timeout_seconds=timeout_seconds,
                max_retries=max_retries,
            )
            if api_res["ok"]:
                payload = api_res["payload"]
                fetched_iso = datetime.now(timezone.utc).isoformat()
                malformed_returned_cves: set = set()
                for item in payload.get("data", []):
                    if not isinstance(item, dict):
                        continue
                    cve_ret = str(item.get("cve", "")).strip().upper()
                    if not cve_ret:
                        continue
                    score = self._parse_probability(item.get("epss"))
                    if score is None:
                        malformed_returned_cves.add(cve_ret)
                        continue
                    pct = self._parse_probability(item.get("percentile"))
                    record = {
                        "cve_id": cve_ret,
                        "epss_score": score,
                        "epss_percentile": pct,
                        "epss_available": True,
                        "date": str(item.get("date", "")) if item.get("date") is not None else None,
                        "source": "FIRST_EPSS_LIVE",
                        "fetched_at": fetched_iso,
                        "status": "SUCCESS",
                        "availability_status": "AVAILABLE",
                        "is_live_data": True,
                        "cached": False,
                        "is_stale": False,
                        "cache_age_seconds": 0.0,
                    }
                    results[cve_ret] = record
                    new_cache_entries[cve_ret] = {
                        "cached_timestamp": now_ts,
                        "data": record.copy(),
                    }

                # CVEs in a successful HTTP 200 chunk absent from data are genuinely NOT_FOUND
                for cve in chunk:
                    if cve not in results:
                        if cve in malformed_returned_cves:
                            results[cve] = self._fallback_response(cve, "INVALID_EPSS_VALUE")
                        else:
                            results[cve] = self._not_found_response(cve, fetched_iso=fetched_iso)
            else:
                reason = str(api_res.get("reason") or "API_UNAVAILABLE")
                for cve in chunk:
                    if cve not in results:
                        results[cve] = self._fallback_response(cve, reason)

        if new_cache_entries:
            self._save_cache(new_cache_entries)
        return results

    def _fallback_response(self, cve_id: str, reason: str) -> Dict[str, Any]:
        """Provides an honest fallback response using valid stale cache if available, else None."""
        now_ts = time.time()
        with self._cache_lock:
            self._refresh_cache_if_stale_on_disk()
            if cve_id in self._cache:
                entry = self._cache[cve_id]
                cached_ts = float(entry.get("cached_timestamp", now_ts))
                cache_age = max(0.0, now_ts - cached_ts)
                cached_data = entry.get("data") if isinstance(entry, dict) else None
                cached_score = self._parse_probability(
                    cached_data.get("epss_score") if isinstance(cached_data, dict) else None
                )
                if cached_score is not None:
                    res = cached_data.copy()
                    res["epss_score"] = cached_score
                    res["epss_available"] = True
                    res["source"] = "FIRST_EPSS_EXPIRED_CACHE"
                    res["status"] = "STALE_CACHE_FALLBACK"
                    res["availability_status"] = "STALE_CACHE"
                    res["is_live_data"] = False
                    res["cached"] = True
                    res["is_stale"] = True
                    res["cache_age_seconds"] = round(cache_age, 2)
                    res["fetched_at"] = res.get("fetched_at") or datetime.fromtimestamp(
                        cached_ts, tz=timezone.utc
                    ).isoformat()
                    res["note"] = f"Using stale cached value due to {reason}"
                    return res

        return {
            "cve_id": cve_id,
            "epss_score": None,
            "epss_percentile": None,
            "epss_available": False,
            "date": None,
            "source": "FIRST_EPSS_UNAVAILABLE",
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "status": "UNAVAILABLE",
            "availability_status": "UNAVAILABLE",
            "reason": reason,
            "is_live_data": False,
            "cached": False,
            "is_stale": True,
            "cache_age_seconds": None,
        }


def get_epss_client() -> EPSSClient:
    """Thread-safe shared EPSSClient factory (supports test override)."""
    global _EPSS_CLIENT_INSTANCE
    if _EPSS_CLIENT_OVERRIDE is not None:
        return _EPSS_CLIENT_OVERRIDE
    if _EPSS_CLIENT_INSTANCE is None:
        with _EPSS_SINGLETON_LOCK:
            if _EPSS_CLIENT_OVERRIDE is not None:
                return _EPSS_CLIENT_OVERRIDE
            if _EPSS_CLIENT_INSTANCE is None:
                _EPSS_CLIENT_INSTANCE = EPSSClient()
    return _EPSS_CLIENT_INSTANCE


def override_epss_client(client: Optional[EPSSClient]) -> None:
    """Overrides the shared EPSSClient instance for isolated tests."""
    global _EPSS_CLIENT_OVERRIDE
    with _EPSS_SINGLETON_LOCK:
        _EPSS_CLIENT_OVERRIDE = client


def reset_epss_client() -> None:
    """Closes and clears the shared EPSSClient singleton and override state."""
    global _EPSS_CLIENT_INSTANCE, _EPSS_CLIENT_OVERRIDE
    with _EPSS_SINGLETON_LOCK:
        if _EPSS_CLIENT_INSTANCE is not None:
            _EPSS_CLIENT_INSTANCE.close()
        _EPSS_CLIENT_INSTANCE = None
        _EPSS_CLIENT_OVERRIDE = None
