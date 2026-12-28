import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
import httpx
from sqlalchemy.orm import Session

DEFAULT_NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CPE_SPLIT_RE = re.compile(r"(?<!\\):")
DEFAULT_MAX_CPE_ENTRIES = 5000
DEFAULT_REFRESH_FAILURE_COOLDOWN_SECONDS = 300.0

# Process-wide synchronized NVD rate-limit slots keyed by (api_url, has_api_key)
# Lock is held only for monotonic timestamp reservation, never across sleep/network I/O.
_RATE_LIMIT_GUARD = threading.Lock()
_RATE_LIMIT_SLOTS: Dict[Tuple[str, bool], Dict[str, Any]] = {}

_NVD_SINGLETON_LOCK = threading.Lock()
_NVD_CLIENT_INSTANCE: Optional["NVDClient"] = None
_NVD_CLIENT_OVERRIDE: Optional["NVDClient"] = None


def _get_rate_limit_bucket(api_url: str, has_api_key: bool) -> Dict[str, Any]:
    key = (api_url.rstrip("/"), has_api_key)
    with _RATE_LIMIT_GUARD:
        bucket = _RATE_LIMIT_SLOTS.get(key)
        if bucket is None:
            bucket = {"lock": threading.Lock(), "next_allowed_monotonic": 0.0}
            _RATE_LIMIT_SLOTS[key] = bucket
        return bucket


def reset_nvd_rate_limit_state() -> None:
    """Clears process-wide NVD rate-limit timestamps (for deterministic isolated tests)."""
    with _RATE_LIMIT_GUARD:
        _RATE_LIMIT_SLOTS.clear()


class NVDClient:
    """
    Production-grade NVD API 2.0 client with:
    - Synchronized slot-reserved rate limiting (5 req/30s public vs 50 req/30s API-key)
    - Shared persistent HTTP client pooling with clean lifecycle closing
    - Exponential backoff retries on transient HTTP 429/5xx and network timeouts
    - Persistent SQLAlchemy DB caching in `vulnerabilities`
    - Stale-cache fallback when upstream NVD is unavailable
    - Explicit distinction between FETCHED, CACHED, STALE_CACHE, NOT_FOUND, and UNAVAILABLE
    """

    def __init__(
        self,
        api_url: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout_seconds: float = 10.0,
        cache_ttl_hours: float = 24.0,
        seed_ttl_hours: Optional[float] = None,
        refresh_cooldown_seconds: float = DEFAULT_REFRESH_FAILURE_COOLDOWN_SECONDS,
        max_cpe_entries: Optional[int] = None,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.5,
        min_interval_seconds: Optional[float] = None,
    ):
        self.api_url = api_url or os.getenv("NVD_API_URL", DEFAULT_NVD_API_URL)
        self.api_key = api_key if api_key is not None else os.getenv("NVD_API_KEY", "")
        self.timeout_seconds = timeout_seconds
        self.cache_ttl_seconds = cache_ttl_hours * 3600.0
        self.seed_ttl_seconds = (
            float(seed_ttl_hours) * 3600.0
            if seed_ttl_hours is not None
            else self.cache_ttl_seconds
        )
        self.refresh_cooldown_seconds = max(0.0, float(refresh_cooldown_seconds))
        if max_cpe_entries is not None:
            self.max_cpe_entries = max(1, int(max_cpe_entries))
        else:
            env_max = os.getenv("CYBERSEV_MAX_NVD_CPE_ENTRIES", "").strip()
            self.max_cpe_entries = max(1, int(env_max)) if env_max.isdigit() else DEFAULT_MAX_CPE_ENTRIES
        self.max_retries = max_retries
        self.backoff_base_seconds = backoff_base_seconds
        if min_interval_seconds is not None:
            self.min_interval_seconds = min_interval_seconds
        else:
            self.min_interval_seconds = 0.65 if self.api_key else 6.0
        self._last_request_ts: float = 0.0
        self._http_lock = threading.Lock()
        self._http_client: Optional[httpx.Client] = None
        self._cooldown_lock = threading.Lock()
        self._refresh_failures: Dict[str, Dict[str, Any]] = {}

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

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json", "User-Agent": "CYBERSEV-AI/2.0"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    def _respect_rate_limit(self, min_interval_override: Optional[float] = None) -> None:
        interval = self.min_interval_seconds if min_interval_override is None else min_interval_override
        if interval <= 0:
            return
        bucket = _get_rate_limit_bucket(self.api_url, bool(self.api_key))
        with bucket["lock"]:
            now_mono = time.monotonic()
            scheduled = max(now_mono, float(bucket["next_allowed_monotonic"]))
            bucket["next_allowed_monotonic"] = scheduled + interval
            self._last_request_ts = time.time()
        wait_s = scheduled - now_mono
        if wait_s > 0:
            time.sleep(wait_s)

    def _is_in_refresh_cooldown(
        self, cve_id: str, now_ts: float
    ) -> Tuple[bool, Optional[str], Optional[float]]:
        if self.refresh_cooldown_seconds <= 0:
            return False, None, None
        with self._cooldown_lock:
            entry = self._refresh_failures.get(cve_id)
            if not entry:
                return False, None, None
            until_ts = float(entry.get("until_ts", 0.0))
            if until_ts > now_ts:
                return True, entry.get("error"), until_ts
            self._refresh_failures.pop(cve_id, None)
            return False, None, None

    def _record_refresh_failure(self, cve_id: str, now_ts: float, error: str) -> Optional[float]:
        if self.refresh_cooldown_seconds <= 0:
            return None
        until_ts = now_ts + self.refresh_cooldown_seconds
        with self._cooldown_lock:
            self._refresh_failures[cve_id] = {"until_ts": until_ts, "error": error}
        return until_ts

    def _clear_refresh_failure(self, cve_id: str) -> None:
        with self._cooldown_lock:
            self._refresh_failures.pop(cve_id, None)

    @staticmethod
    def _iter_config_cpe_matches(
        configurations: Any,
        *,
        max_depth: int = 32,
    ) -> Iterable[Tuple[Dict[str, Any], bool]]:
        """Yields (cpeMatch_dict, is_negated) across nested NVD configurations/nodes."""
        if not isinstance(configurations, list):
            return

        def _walk_node(node: Any, parent_negated: bool, depth: int) -> Iterable[Tuple[Dict[str, Any], bool]]:
            if depth > max_depth or not isinstance(node, dict):
                return
            node_negated = parent_negated or bool(node.get("negate", False))
            matches = node.get("cpeMatch")
            if isinstance(matches, list):
                for m in matches:
                    if isinstance(m, dict):
                        yield m, node_negated
            for child_key in ("nodes", "children"):
                children = node.get(child_key)
                if isinstance(children, list):
                    for child in children:
                        yield from _walk_node(child, node_negated, depth + 1)

        for cfg in configurations:
            if not isinstance(cfg, dict):
                continue
            cfg_negated = bool(cfg.get("negate", False))
            if isinstance(cfg.get("cpeMatch"), list):
                yield from _walk_node(cfg, cfg_negated, 0)
            for key in ("nodes", "children"):
                nodes = cfg.get(key)
                if isinstance(nodes, list):
                    for node in nodes:
                        yield from _walk_node(node, cfg_negated, 0)

    @staticmethod
    def _parse_cpe_components(criteria: str) -> Optional[Tuple[Optional[str], Optional[str], Optional[str]]]:
        """Parses CPE 2.3 or CPE 2.2 URI into normalized (vendor, product, version)."""
        if not isinstance(criteria, str):
            return None
        cleaned = criteria.strip()
        if cleaned.startswith("cpe:2.3:"):
            parts = _CPE_SPLIT_RE.split(cleaned)
            if len(parts) < 5:
                return None
            v_raw, p_raw = parts[3], parts[4]
            ver_raw = parts[5] if len(parts) >= 6 else "*"
        elif cleaned.startswith("cpe:/"):
            parts = cleaned.split(":")
            if len(parts) < 4:
                return None
            v_raw, p_raw = parts[2], parts[3]
            ver_raw = parts[4] if len(parts) >= 5 else "*"
        else:
            return None

        v_clean = v_raw.strip().lower()
        p_clean = p_raw.strip().lower()
        ver_clean = ver_raw.strip()
        vendor = None if v_clean in ("", "*", "-") else v_clean
        product = None if p_clean in ("", "*", "-") else p_clean
        version = None if ver_clean in ("", "*", "-") else ver_clean
        return vendor, product, version

    @staticmethod
    def _parse_nvd_cve_item(
        item: Dict[str, Any],
        max_cpe_entries: int = DEFAULT_MAX_CPE_ENTRIES,
    ) -> Dict[str, Any]:
        cve = item.get("cve", item)
        cve_id = str(cve.get("id", "")).strip().upper()

        # English description
        description = None
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en" and d.get("value"):
                description = d["value"].strip()
                break
        if not description and cve.get("descriptions"):
            description = cve["descriptions"][0].get("value")

        # CVSS metrics (prefer v3.1 Primary -> v4.0 Primary -> v3.0 -> v2)
        metrics = cve.get("metrics", {})
        cvss_score: Optional[float] = None
        cvss_severity: Optional[str] = None
        for metric_key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(metric_key, [])
            if not metric_list:
                continue
            primary = [m for m in metric_list if m.get("type") == "Primary"]
            chosen = primary[0] if primary else metric_list[0]
            cvss_data = chosen.get("cvssData", {})
            raw_score = cvss_data.get("baseScore")
            parsed_score: Optional[float] = None
            if raw_score is not None and not isinstance(raw_score, bool):
                try:
                    cand_score = float(raw_score)
                    if 0.0 <= cand_score <= 10.0:
                        parsed_score = cand_score
                except (TypeError, ValueError):
                    parsed_score = None
            sev = cvss_data.get("baseSeverity") or chosen.get("baseSeverity")
            parsed_sev = (
                str(sev).strip().upper()
                if isinstance(sev, str) and str(sev).strip().upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
                else None
            )
            if raw_score is not None and parsed_score is None:
                continue
            cvss_score = parsed_score
            cvss_severity = parsed_sev
            break

        # CWE IDs
        cwe_ids: List[str] = []
        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                val = str(desc.get("value", "")).strip().upper()
                if val.startswith("CWE-") and val not in cwe_ids:
                    cwe_ids.append(val)

        # CPE vendor/product + full CPE criteria + version-range bounds (vulnerable & non-vulnerable)
        affected_cpes: List[str] = []
        seen_vuln_cpes: Set[str] = set()
        cpe_version_ranges: List[Dict[str, Any]] = []
        seen_vuln_ranges: Set[Tuple[Any, ...]] = set()

        non_vulnerable_cpes: List[str] = []
        seen_non_vuln_cpes: Set[str] = set()
        non_vulnerable_cpe_ranges: List[Dict[str, Any]] = []
        seen_non_vuln_ranges: Set[Tuple[Any, ...]] = set()

        affected_vendors: List[str] = []
        seen_vendors: Set[str] = set()
        affected_products: List[str] = []
        seen_products: Set[str] = set()

        cpe_total_count = 0
        cpe_truncated = False
        cap = max(1, int(max_cpe_entries))

        for match, is_negated in NVDClient._iter_config_cpe_matches(cve.get("configurations", [])):
            criteria = str(match.get("criteria") or match.get("cpe23Uri") or "").strip()
            if not criteria:
                continue
            parsed_cpe = NVDClient._parse_cpe_components(criteria)
            if parsed_cpe is None:
                continue
            v_part, p_part, ver_part = parsed_cpe

            raw_vuln = match.get("vulnerable", True)
            if isinstance(raw_vuln, bool):
                match_vuln = raw_vuln
            elif isinstance(raw_vuln, str):
                match_vuln = raw_vuln.strip().lower() != "false"
            else:
                match_vuln = bool(raw_vuln)
            is_vulnerable = bool(match_vuln and not is_negated)

            range_entry = {
                "criteria": criteria,
                "vendor": v_part,
                "product": p_part,
                "exact_version": ver_part,
                "versionStartIncluding": match.get("versionStartIncluding"),
                "versionStartExcluding": match.get("versionStartExcluding"),
                "versionEndIncluding": match.get("versionEndIncluding"),
                "versionEndExcluding": match.get("versionEndExcluding"),
                "vulnerable": is_vulnerable,
            }
            range_key = (
                criteria,
                ver_part,
                range_entry["versionStartIncluding"],
                range_entry["versionStartExcluding"],
                range_entry["versionEndIncluding"],
                range_entry["versionEndExcluding"],
                is_vulnerable,
            )

            if is_vulnerable:
                if range_key not in seen_vuln_ranges:
                    seen_vuln_ranges.add(range_key)
                    cpe_total_count += 1
                    if len(cpe_version_ranges) < cap:
                        cpe_version_ranges.append(range_entry)
                    else:
                        cpe_truncated = True

                if criteria not in seen_vuln_cpes:
                    seen_vuln_cpes.add(criteria)
                    if len(affected_cpes) < cap:
                        affected_cpes.append(criteria)
                    else:
                        cpe_truncated = True

                if v_part and v_part not in seen_vendors:
                    seen_vendors.add(v_part)
                    affected_vendors.append(v_part)
                if p_part and p_part not in seen_products:
                    seen_products.add(p_part)
                    affected_products.append(p_part)
            else:
                if range_key not in seen_non_vuln_ranges:
                    seen_non_vuln_ranges.add(range_key)
                    if len(non_vulnerable_cpe_ranges) < cap:
                        non_vulnerable_cpe_ranges.append(range_entry)
                if criteria not in seen_non_vuln_cpes:
                    seen_non_vuln_cpes.add(criteria)
                    if len(non_vulnerable_cpes) < cap:
                        non_vulnerable_cpes.append(criteria)

        vendor = affected_vendors[0] if affected_vendors else "unknown"
        product = affected_products[0] if affected_products else "unknown"

        return {
            "cve_id": cve_id,
            "description": description,
            "cvss_score": cvss_score,
            "cvss_severity": cvss_severity,
            "cwe_id": cwe_ids[0] if cwe_ids else None,
            "cwe_ids": cwe_ids,
            "cpe_vendor": vendor,
            "cpe_product": product,
            "affected_vendors": affected_vendors,
            "affected_products": affected_products,
            "affected_cpes": affected_cpes,
            "cpe_version_ranges": cpe_version_ranges,
            "non_vulnerable_cpes": non_vulnerable_cpes,
            "non_vulnerable_cpe_ranges": non_vulnerable_cpe_ranges,
            "cpe_total_count": cpe_total_count,
            "cpe_truncated": cpe_truncated,
            "published_date": cve.get("published"),
            "nvd_modified_date": cve.get("lastModified"),
        }

    def _request_with_retry(
        self,
        params: Dict[str, Any],
        *,
        timeout_seconds: Optional[float] = None,
        max_retries: Optional[int] = None,
        min_interval_seconds: Optional[float] = None,
    ) -> Dict[str, Any]:
        retries = self.max_retries if max_retries is None else max_retries
        timeout = self.timeout_seconds if timeout_seconds is None else timeout_seconds
        last_error: Optional[str] = None
        client = self._get_http_client()
        for attempt in range(retries + 1):
            self._respect_rate_limit(min_interval_override=min_interval_seconds)
            try:
                resp = client.get(
                    self.api_url,
                    params=params,
                    headers=self._headers(),
                    timeout=timeout,
                )

                if resp.status_code == 200:
                    return {"ok": True, "payload": resp.json()}

                if resp.status_code in (429, 500, 502, 503, 504):
                    last_error = f"HTTP_{resp.status_code}"
                else:
                    return {"ok": False, "error": f"HTTP_{resp.status_code}"}
            except Exception as exc:
                last_error = f"{type(exc).__name__}"

            if attempt < retries:
                sleep_s = self.backoff_base_seconds * (2 ** attempt)
                time.sleep(min(sleep_s, 5.0))

        return {"ok": False, "error": last_error or "NVD_UNAVAILABLE"}

    @staticmethod
    def _derive_vendors_products_from_cpes(
        cpe_strings: List[str],
        ranges: List[Dict[str, Any]],
        fallback_vendor: Optional[str] = None,
        fallback_product: Optional[str] = None,
    ) -> Tuple[List[str], List[str]]:
        vendors: List[str] = []
        seen_v: Set[str] = set()
        products: List[str] = []
        seen_p: Set[str] = set()

        for r in ranges:
            if not isinstance(r, dict) or r.get("vulnerable") is False:
                continue
            rv = str(r.get("vendor") or "").strip().lower()
            rp = str(r.get("product") or "").strip().lower()
            if rv and rv not in ("unknown", "*", "-") and rv not in seen_v:
                seen_v.add(rv)
                vendors.append(rv)
            if rp and rp not in ("unknown", "*", "-") and rp not in seen_p:
                seen_p.add(rp)
                products.append(rp)

        for c in cpe_strings:
            parsed = NVDClient._parse_cpe_components(c)
            if parsed is None:
                continue
            v_part, p_part, _ = parsed
            if v_part and v_part not in seen_v:
                seen_v.add(v_part)
                vendors.append(v_part)
            if p_part and p_part not in seen_p:
                seen_p.add(p_part)
                products.append(p_part)

        fv = (fallback_vendor or "").strip().lower()
        if fv and fv not in ("unknown", "*", "-") and fv not in seen_v:
            vendors.insert(0, fv)
        fp = (fallback_product or "").strip().lower()
        if fp and fp not in ("unknown", "*", "-") and fp not in seen_p:
            products.insert(0, fp)
        return vendors, products

    def _db_record_to_dict(
        self,
        rec: Any,
        is_stale: bool,
        is_live: bool,
        availability_status: str,
        *,
        freshness_status: Optional[str] = None,
        refresh_error: Optional[str] = None,
        refresh_deferred_until: Optional[float] = None,
    ) -> Dict[str, Any]:
        cwe_ids: List[str] = []
        if getattr(rec, "cwe_ids_json", None):
            try:
                cwe_ids = json.loads(rec.cwe_ids_json)
            except Exception:
                cwe_ids = []
        elif rec.cwe_id:
            cwe_ids = [rec.cwe_id]

        affected_cpes: List[str] = []
        cpe_version_ranges: List[Dict[str, Any]] = []
        non_vulnerable_cpes: List[str] = []
        non_vulnerable_cpe_ranges: List[Dict[str, Any]] = []
        affected_vendors: List[str] = []
        affected_products: List[str] = []
        cpe_total_count: Optional[int] = None
        cpe_truncated = False

        if getattr(rec, "affected_cpes_json", None):
            try:
                loaded_cpes = json.loads(rec.affected_cpes_json)
                if isinstance(loaded_cpes, dict):
                    affected_cpes = list(loaded_cpes.get("cpes") or [])
                    cpe_version_ranges = [
                        r for r in (loaded_cpes.get("ranges") or [])
                        if isinstance(r, dict) and r.get("vulnerable") is not False
                    ]
                    non_vulnerable_cpes = list(loaded_cpes.get("non_vulnerable_cpes") or [])
                    non_vulnerable_cpe_ranges = list(loaded_cpes.get("non_vulnerable_ranges") or [])
                    affected_vendors = [str(v) for v in (loaded_cpes.get("vendors") or []) if v]
                    affected_products = [str(p) for p in (loaded_cpes.get("products") or []) if p]
                    cpe_total_count = loaded_cpes.get("cpe_total_count")
                    cpe_truncated = bool(loaded_cpes.get("cpe_truncated", False))
                elif isinstance(loaded_cpes, list):
                    affected_cpes = [c for c in loaded_cpes if isinstance(c, str)]
            except Exception:
                affected_cpes = []
                cpe_version_ranges = []

        if not affected_vendors or not affected_products:
            derived_v, derived_p = self._derive_vendors_products_from_cpes(
                affected_cpes,
                cpe_version_ranges,
                fallback_vendor=getattr(rec, "vendor", None),
                fallback_product=getattr(rec, "product", None),
            )
            if not affected_vendors:
                affected_vendors = derived_v
            if not affected_products:
                affected_products = derived_p

        if cpe_total_count is None:
            cpe_total_count = max(len(affected_cpes), len(cpe_version_ranges))

        last_updated_iso = (
            datetime.fromtimestamp(rec.last_updated_at, tz=timezone.utc).isoformat()
            if getattr(rec, "last_updated_at", None)
            else None
        )
        cache_expires_iso = (
            datetime.fromtimestamp(rec.cache_expires_at, tz=timezone.utc).isoformat()
            if getattr(rec, "cache_expires_at", None) is not None
            else None
        )
        cache_origin = getattr(rec, "source", None) or "NVD_DB_CACHE"
        is_seed = cache_origin.upper() == "SEED" or cache_origin.upper().endswith("_SEED")
        resolved_source = cache_origin if is_seed else ("NVD_STALE_CACHE" if is_stale else cache_origin)
        resolved_freshness = freshness_status or (
            "STALE" if is_stale else "FRESH"
        )

        res: Dict[str, Any] = {
            "cve_id": rec.cve_id,
            "description": rec.description,
            "cvss_score": rec.cvss_score,
            "cvss_severity": rec.cvss_severity,
            "cwe_id": rec.cwe_id,
            "cwe_ids": cwe_ids,
            "cpe_vendor": (rec.vendor if rec.vendor and rec.vendor != "unknown" else None)
            or (affected_vendors[0] if affected_vendors else "unknown"),
            "cpe_product": (rec.product if rec.product and rec.product != "unknown" else None)
            or (affected_products[0] if affected_products else "unknown"),
            "affected_vendors": affected_vendors,
            "affected_products": affected_products,
            "affected_cpes": affected_cpes,
            "cpe_version_ranges": cpe_version_ranges,
            "non_vulnerable_cpes": non_vulnerable_cpes,
            "non_vulnerable_cpe_ranges": non_vulnerable_cpe_ranges,
            "cpe_total_count": int(cpe_total_count),
            "cpe_truncated": bool(cpe_truncated),
            "published_date": rec.published_date,
            "nvd_modified_date": getattr(rec, "nvd_modified_date", None),
            "source": resolved_source,
            "cache_origin": cache_origin,
            "availability_status": availability_status,
            "freshness_status": resolved_freshness,
            "last_updated_at": last_updated_iso,
            "cache_expires_at": cache_expires_iso,
            "is_live_data": is_live,
            "is_stale": is_stale,
        }
        if refresh_error is not None:
            res["refresh_error"] = refresh_error
        if refresh_deferred_until is not None:
            res["refresh_deferred_until"] = datetime.fromtimestamp(
                refresh_deferred_until, tz=timezone.utc
            ).isoformat()
        return res

    @staticmethod
    def _build_affected_cpes_payload(parsed: Dict[str, Any]) -> str:
        return json.dumps(
            {
                "cpes": parsed.get("affected_cpes", []),
                "ranges": parsed.get("cpe_version_ranges", []),
                "vendors": parsed.get("affected_vendors", []),
                "products": parsed.get("affected_products", []),
                "non_vulnerable_cpes": parsed.get("non_vulnerable_cpes", []),
                "non_vulnerable_ranges": parsed.get("non_vulnerable_cpe_ranges", []),
                "cpe_total_count": int(parsed.get("cpe_total_count", len(parsed.get("affected_cpes", [])))),
                "cpe_truncated": bool(parsed.get("cpe_truncated", False)),
            }
        )

    def get_cve(
        self,
        cve_id: str,
        db: Optional[Session] = None,
        force_refresh: bool = False,
        timeout_seconds: Optional[float] = None,
        max_retries: Optional[int] = None,
        min_interval_seconds: Optional[float] = None,
        commit_cache: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Retrieves a CVE record using DB cache + live NVD API 2.0 enrichment.
        Enforces explicit seed-cache freshness & failure cooldown policies without
        erasing valid cached records or hammering unavailable upstream feeds.
        """
        cve_clean = str(cve_id).strip().upper()
        if not CVE_PATTERN.match(cve_clean):
            return {
                "cve_id": cve_clean,
                "description": None,
                "cvss_score": None,
                "cvss_severity": None,
                "cwe_id": None,
                "cwe_ids": [],
                "cpe_vendor": "unknown",
                "cpe_product": "unknown",
                "affected_vendors": [],
                "affected_products": [],
                "affected_cpes": [],
                "cpe_version_ranges": [],
                "non_vulnerable_cpes": [],
                "non_vulnerable_cpe_ranges": [],
                "cpe_total_count": 0,
                "cpe_truncated": False,
                "source": "VALIDATION",
                "cache_origin": "VALIDATION",
                "availability_status": "INVALID_CVE_ID",
                "freshness_status": "INVALID_CVE_ID",
                "last_updated_at": None,
                "cache_expires_at": None,
                "is_live_data": False,
                "is_stale": False,
            }

        now_ts = time.time()
        cached_rec = None
        is_seed = False
        if db is not None:
            from backend.app.db.models import VulnerabilityRecord
            cached_rec = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.cve_id == cve_clean).first()
            if cached_rec is not None:
                cache_origin = getattr(cached_rec, "source", None) or "NVD_DB_CACHE"
                is_seed = cache_origin.upper() == "SEED" or cache_origin.upper().endswith("_SEED")
                if not force_refresh and getattr(cached_rec, "status", "FETCHED") == "FETCHED":
                    explicit_expiry = getattr(cached_rec, "cache_expires_at", None)
                    if explicit_expiry is not None:
                        if float(explicit_expiry) > now_ts:
                            return self._db_record_to_dict(
                                cached_rec,
                                is_stale=False,
                                is_live=False,
                                availability_status="CACHED_SEED" if is_seed else "CACHED",
                                freshness_status="SEED_WITHIN_TTL" if is_seed else "FRESH",
                            )
                        in_cd, cd_err, cd_until = self._is_in_refresh_cooldown(cve_clean, now_ts)
                        if in_cd:
                            return self._db_record_to_dict(
                                cached_rec,
                                is_stale=True,
                                is_live=False,
                                availability_status="CACHED_SEED" if is_seed else "STALE_CACHE_FALLBACK",
                                freshness_status="SEED_EXPIRED" if is_seed else "EXPIRED",
                                refresh_error=cd_err,
                                refresh_deferred_until=cd_until,
                            )
                    elif is_seed:
                        ref_ts = getattr(cached_rec, "last_updated_at", None)
                        if ref_ts is None:
                            ref_ts = getattr(cached_rec, "created_at", None)
                        if (
                            ref_ts is not None
                            and self.seed_ttl_seconds > 0
                            and (now_ts - float(ref_ts)) < self.seed_ttl_seconds
                        ):
                            return self._db_record_to_dict(
                                cached_rec,
                                is_stale=False,
                                is_live=False,
                                availability_status="CACHED_SEED",
                                freshness_status="SEED_WITHIN_TTL",
                            )
                        in_cd, cd_err, cd_until = self._is_in_refresh_cooldown(cve_clean, now_ts)
                        if in_cd:
                            return self._db_record_to_dict(
                                cached_rec,
                                is_stale=True,
                                is_live=False,
                                availability_status="CACHED_SEED",
                                freshness_status="SEED_EXPIRED" if ref_ts is not None else "SEED_UNVERIFIED",
                                refresh_error=cd_err,
                                refresh_deferred_until=cd_until,
                            )
                    else:
                        in_cd, cd_err, cd_until = self._is_in_refresh_cooldown(cve_clean, now_ts)
                        if in_cd:
                            return self._db_record_to_dict(
                                cached_rec,
                                is_stale=True,
                                is_live=False,
                                availability_status="STALE_CACHE_FALLBACK",
                                freshness_status="MISSING_EXPIRY",
                                refresh_error=cd_err,
                                refresh_deferred_until=cd_until,
                            )

        # Query NVD API 2.0
        api_res = self._request_with_retry(
            {"cveId": cve_clean},
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            min_interval_seconds=min_interval_seconds,
        )
        if api_res["ok"]:
            payload = api_res["payload"]
            vulns = payload.get("vulnerabilities", [])
            if not vulns:
                return {
                    "cve_id": cve_clean,
                    "description": None,
                    "cvss_score": None,
                    "cvss_severity": None,
                    "cwe_id": None,
                    "cwe_ids": [],
                    "cpe_vendor": "unknown",
                    "cpe_product": "unknown",
                    "affected_vendors": [],
                    "affected_products": [],
                    "affected_cpes": [],
                    "cpe_version_ranges": [],
                    "non_vulnerable_cpes": [],
                    "non_vulnerable_cpe_ranges": [],
                    "cpe_total_count": 0,
                    "cpe_truncated": False,
                    "source": "NVD_API_2.0",
                    "cache_origin": "NVD_API_2.0",
                    "availability_status": "NOT_FOUND",
                    "freshness_status": "NOT_FOUND",
                    "last_updated_at": datetime.now(timezone.utc).isoformat(),
                    "cache_expires_at": None,
                    "is_live_data": True,
                    "is_stale": False,
                }

            self._clear_refresh_failure(cve_clean)
            parsed = self._parse_nvd_cve_item(vulns[0], max_cpe_entries=self.max_cpe_entries)
            cache_expires_ts = now_ts + self.cache_ttl_seconds
            if db is not None and parsed.get("description"):
                from sqlalchemy.exc import IntegrityError
                from backend.app.db.models import VulnerabilityRecord

                def _populate_record(target_rec: VulnerabilityRecord) -> None:
                    target_rec.description = parsed["description"]
                    target_rec.vendor = (parsed["cpe_vendor"] or "unknown")[:100]
                    target_rec.product = (parsed["cpe_product"] or "unknown")[:100]
                    target_rec.cvss_score = parsed["cvss_score"]
                    target_rec.cvss_severity = parsed["cvss_severity"]
                    target_rec.cwe_id = parsed["cwe_id"]
                    target_rec.cwe_ids_json = json.dumps(parsed["cwe_ids"])
                    target_rec.affected_cpes_json = self._build_affected_cpes_payload(parsed)
                    target_rec.published_date = parsed["published_date"]
                    target_rec.nvd_modified_date = parsed["nvd_modified_date"]
                    target_rec.source = "NVD_API_2.0"
                    target_rec.status = "FETCHED"
                    target_rec.last_updated_at = now_ts
                    target_rec.cache_expires_at = cache_expires_ts

                # Never commit or roll back a caller's active nested transaction/savepoint.
                # Only commit top-level when not inside a nested transaction unless overridden.
                should_commit = (
                    not db.in_nested_transaction()
                    if commit_cache is None
                    else bool(commit_cache)
                )
                if should_commit:
                    rec = cached_rec or VulnerabilityRecord(cve_id=cve_clean)
                    _populate_record(rec)
                    if cached_rec is None:
                        db.add(rec)
                    try:
                        db.commit()
                    except IntegrityError:
                        db.rollback()
                        existing_rec = (
                            db.query(VulnerabilityRecord)
                            .filter(VulnerabilityRecord.cve_id == cve_clean)
                            .first()
                        )
                        if existing_rec is not None:
                            _populate_record(existing_rec)
                            try:
                                db.commit()
                            except Exception:
                                db.rollback()
                    except Exception:
                        db.rollback()
                else:
                    # Inside an outer transaction/SAVEPOINT: isolate cache upsert in an inner SAVEPOINT and flush.
                    try:
                        with db.begin_nested():
                            rec = cached_rec or VulnerabilityRecord(cve_id=cve_clean)
                            _populate_record(rec)
                            if cached_rec is None:
                                db.add(rec)
                            db.flush()
                    except IntegrityError:
                        existing_rec = (
                            db.query(VulnerabilityRecord)
                            .filter(VulnerabilityRecord.cve_id == cve_clean)
                            .first()
                        )
                        if existing_rec is not None:
                            try:
                                with db.begin_nested():
                                    _populate_record(existing_rec)
                                    db.flush()
                            except Exception:
                                pass
                    except Exception:
                        pass

            parsed.update(
                {
                    "source": "NVD_API_2.0",
                    "cache_origin": "NVD_API_2.0",
                    "availability_status": "FETCHED",
                    "freshness_status": "FRESH",
                    "last_updated_at": datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat(),
                    "cache_expires_at": datetime.fromtimestamp(cache_expires_ts, tz=timezone.utc).isoformat(),
                    "is_live_data": True,
                    "is_stale": False,
                }
            )
            return parsed

        # NVD API unavailable -> record failure cooldown and preserve valid cached/seed record
        err_msg = api_res.get("error", "NVD_UNAVAILABLE")
        cd_until = self._record_refresh_failure(cve_clean, now_ts, err_msg)
        if cached_rec is not None:
            return self._db_record_to_dict(
                cached_rec,
                is_stale=True,
                is_live=False,
                availability_status="CACHED_SEED" if is_seed else "STALE_CACHE_FALLBACK",
                freshness_status="SEED_REFRESH_FAILED" if is_seed else "EXPIRED_REFRESH_FAILED",
                refresh_error=err_msg,
                refresh_deferred_until=cd_until,
            )

        return {
            "cve_id": cve_clean,
            "description": None,
            "cvss_score": None,
            "cvss_severity": None,
            "cwe_id": None,
            "cwe_ids": [],
            "cpe_vendor": "unknown",
            "cpe_product": "unknown",
            "affected_vendors": [],
            "affected_products": [],
            "affected_cpes": [],
            "cpe_version_ranges": [],
            "non_vulnerable_cpes": [],
            "non_vulnerable_cpe_ranges": [],
            "cpe_total_count": 0,
            "cpe_truncated": False,
            "source": "NVD_API_2.0",
            "cache_origin": "NVD_API_2.0",
            "availability_status": "UNAVAILABLE",
            "freshness_status": "UNAVAILABLE",
            "error": err_msg,
            "last_updated_at": None,
            "cache_expires_at": None,
            "is_live_data": False,
            "is_stale": False,
        }

    def fetch_cves_paginated(
        self,
        keyword_search: Optional[str] = None,
        cpe_name: Optional[str] = None,
        results_per_page: int = 20,
        max_pages: int = 3,
    ) -> Dict[str, Any]:
        """Fetches paginated CVE search results from NVD API 2.0."""
        collected: List[Dict[str, Any]] = []
        start_index = 0
        total_results = 0

        for _ in range(max_pages):
            params: Dict[str, Any] = {
                "startIndex": start_index,
                "resultsPerPage": max(1, min(results_per_page, 200)),
            }
            if keyword_search:
                params["keywordSearch"] = keyword_search
            if cpe_name:
                params["cpeName"] = cpe_name

            res = self._request_with_retry(params)
            if not res["ok"]:
                return {
                    "availability_status": "UNAVAILABLE" if not collected else "PARTIAL",
                    "error": res.get("error"),
                    "total_results": total_results,
                    "items": collected,
                }

            payload = res["payload"]
            total_results = int(payload.get("totalResults", 0))
            vulns = payload.get("vulnerabilities", [])
            for item in vulns:
                collected.append(
                    self._parse_nvd_cve_item(item, max_cpe_entries=self.max_cpe_entries)
                )

            start_index += len(vulns)
            if not vulns or start_index >= total_results:
                break

        return {
            "availability_status": "FETCHED" if collected else "NOT_FOUND",
            "total_results": total_results,
            "items": collected,
        }


def get_nvd_client() -> NVDClient:
    """Thread-safe shared NVDClient factory (supports test override)."""
    global _NVD_CLIENT_INSTANCE
    if _NVD_CLIENT_OVERRIDE is not None:
        return _NVD_CLIENT_OVERRIDE
    if _NVD_CLIENT_INSTANCE is None:
        with _NVD_SINGLETON_LOCK:
            if _NVD_CLIENT_OVERRIDE is not None:
                return _NVD_CLIENT_OVERRIDE
            if _NVD_CLIENT_INSTANCE is None:
                _NVD_CLIENT_INSTANCE = NVDClient()
    return _NVD_CLIENT_INSTANCE


def override_nvd_client(client: Optional[NVDClient]) -> None:
    """Overrides the shared NVDClient instance for isolated tests."""
    global _NVD_CLIENT_OVERRIDE
    with _NVD_SINGLETON_LOCK:
        _NVD_CLIENT_OVERRIDE = client


def reset_nvd_client() -> None:
    """Closes and clears the shared NVDClient singleton and override state."""
    global _NVD_CLIENT_INSTANCE, _NVD_CLIENT_OVERRIDE
    with _NVD_SINGLETON_LOCK:
        if _NVD_CLIENT_INSTANCE is not None:
            _NVD_CLIENT_INSTANCE.close()
        _NVD_CLIENT_INSTANCE = None
        _NVD_CLIENT_OVERRIDE = None
    reset_nvd_rate_limit_state()
