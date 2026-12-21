# CYBERSEV-AI 2.0 — Live Threat Intelligence & NVD 2.0 Integration

---

## 1. NVD API 2.0 Client (`src/threat_intelligence/nvd_client.py`)

### Capabilities
- Queries `https://services.nvd.nist.gov/rest/json/cves/2.0` (`NVD_API_URL`) for single CVEs (`get_cve`) and paginated keyword/CPE searches (`fetch_cves_paginated`).
- Supports optional `NVD_API_KEY` header (`apiKey`), automatically adjusting request pacing (`0.65s` interval with key vs `6.0s` without key).
- Retries transient HTTP `429` and `5xx` responses and network exceptions with exponential backoff (`max_retries=2`).
- Parses English description, CVSS v3.1/v3.0/v2 base score & severity, primary and full CWE IDs, CPE vendor/product + affected CPE URIs, and published/modified timestamps.
- Persists fetched records in `vulnerabilities` (`VulnerabilityRecord`) with `source="NVD_API_2.0"`, `last_updated_at`, and `cache_expires_at` (24-hour default TTL).

### Provenance & Availability States
| `availability_status` | `is_live_data` | `is_stale` | Meaning |
|---|---|---|---|
| `FETCHED` | `True` | `False` | Retrieved live from NVD API 2.0 and cached to DB. |
| `CACHED` | `False` | `False` | Served from fresh DB cache (`cache_expires_at > now`). |
| `CACHED_SEED` | `False` | `False` | Served from initial reference seed when NVD is unreachable. |
| `STALE_CACHE_FALLBACK` | `False` | `True` | NVD unreachable/timed out; expired DB cache returned safely. |
| `NOT_FOUND` | `True` | `False` | NVD API responded `200 OK` with `totalResults == 0`. |
| `UNAVAILABLE` | `False` | `False` | NVD unreachable and no DB cache exists (`description: null`). |
| `INVALID_CVE_ID` | `False` | `False` | Input failed `^CVE-\d{4}-\d{4,}$` validation. |

No synthetic or fabricated CVE records are ever generated when NVD is unavailable or missing a CVE.

---

## 2. Hardened FIRST EPSS Client (`src/threat_intelligence/epss_client.py`)

- **Cache Provenance Fixed**:
  - `FIRST_EPSS_LIVE`: `status="SUCCESS"`, `is_live_data=True`, `cached=False`, `is_stale=False`, `cache_age_seconds=0.0`.
  - `FIRST_EPSS_CACHE`: `status="CACHED"`, **`is_live_data=False`**, `cached=True`, `is_stale=False`, `cache_age_seconds=<float>`. Cached entries are never labeled live.
  - `FIRST_EPSS_EXPIRED_CACHE`: `status="STALE_CACHE_FALLBACK"`, `is_live_data=False`, `cached=True`, `is_stale=True`, `cache_age_seconds=<float>`. Fixes the Phase 1 `KeyError: 'status'` regression when offline.
  - `FALLBACK_DEFAULT`: `status="UNAVAILABLE"` (or `"INVALID_CVE_ID"`), `epss_score=0.01`, `is_live_data=False`, `is_stale=True`.
- **Retries**: Exponential backoff retries on `429`/`5xx`/timeouts (`max_retries=2`).

---

## 3. Hardened CISA KEV Client (`src/threat_intelligence/kev_client.py`)

- Loads `data/raw/cisa_kev.json` (`1,739` entries) and tracks `last_synced_at`, `catalog_age_seconds`, `is_stale` (7-day threshold), and `sync_status`.
- `sync_catalog()` retries transient failures with exponential backoff and validates `"vulnerabilities"` before overwriting the local catalog, falling back safely to the existing catalog if CISA is unreachable.
- `lookup()` sets `is_live_data=False`, `is_stale`, and `catalog_last_synced_at`.

---

## 4. API Exposure
- `GET /api/v1/cve/{cve_id}` & `GET /api/v1/cves/{cve_id}` (with `?refresh=true` support)
- `GET /api/v1/cves/search` (paginated NVD 2.0 keyword/CPE search)
- `GET /api/v1/threat-intelligence/{cve_id}` (with `?refresh=true` support and FK-safe DB persistence)
