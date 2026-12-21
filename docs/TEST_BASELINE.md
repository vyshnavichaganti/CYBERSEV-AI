# CYBERSEV-AI 2.0 — Phase 1: Test & Build Baseline

**Execution Date:** December 9, 2026  
**Environment:** Windows 10/11, Python 3.10.9 (`pytest 9.1.1`), Node.js / Next.js `16.3.4` (Turbopack), TypeScript `5.9.3`, ESLint `9` (offline sandbox without outbound internet access).

---

## 1. Summary Matrix (Actual Executed Checks)

| Check | Command | Exit Code | Result | Duration |
|---|---|---|---|---|
| **Baseline Backend & Unit Tests (Pre-Fix)** | `pytest tests/ -v --tb=short` | `0` | **103 passed**, 10 warnings | `52.14s` |
| **Phase 1 Critical Fix Regression Tests** | `pytest tests/test_phase1_critical_fixes.py -v` | `0` | **4 passed**, 0 warnings | `7.81s` |
| **Complete Test Suite (Post-Fix)** | `pytest tests/ -v --tb=short` | `0` | **107 passed**, 10 warnings | `29.96s` |
| **TypeScript Type Check** | `.\frontend\node_modules\.bin\tsc.cmd -p frontend\tsconfig.json --noEmit` | `0` | **0 errors** | `16s` |
| **Frontend ESLint Check** | `npm --prefix frontend run lint` | `1` | **Failed: 134 problems (79 errors, 55 warnings)** | `39s` |
| **Frontend Production Build** | `npm --prefix frontend run build` | `1` | **Failed (offline font fetch from `fonts.googleapis.com`)** | `24s` |
| **Robustness & XAI Script** | `python scripts/test_robustness_and_explainability.py` | `1` | **Failed at Test 3 (`KeyError: 'status'`)** | `<5s` |
| **Live E2E API Script** | `scripts/test_live_e2e_api.py` | *Not Run* | Requires live Uvicorn process on `127.0.0.1:8000`; tested via `TestClient` instead. | `—` |

---

## 2. Detailed Backend `pytest` Breakdown (103 Baseline Tests)

| Test Suite | Tests | Status | What It Covers |
|---|---|---|---|
| `tests/test_phase6_suite.py` | 20 | Passed | Frozen model loading, 10,267 feature dims, leakage guards, probability bounds, Layer-1 XAI, risk score bounds, KEV lookup, SSVC mapping, offline inference schema. |
| `tests/test_phase7_suite.py` | 23 | Passed | FastAPI `/health`, `/predict`, `/explain`, `/risk`, `/cve/{id}`, `/analyze`, validation (422), security headers, PQC certificate field check, SQL injection / unicode input safety. |
| `tests/test_phase9_integration.py` | 9 | Passed | Phase 9 API contract & `FORBIDDEN_INPUT` (HTTP 400) verification. |
| `tests/test_phase10_suite.py` | 6 | Passed | `/ready`, `/api/v1/ready`, `/metrics` (Prometheus), `/api/v1/metrics/json`, metrics collector counters. |
| `tests/test_preprocessing.py` | 9 | Passed | Zero CVSS/EPSS/KEV/URL leakage in features, ordinal encoding, cross-split deduplication, 11,451 record count consistency. |
| `tests/test_research_validation.py` | 6 | Passed | `compute_ndcg_at_k`, non-circular triage target, deterministic tie-breaking, simulated asset labeling, EPSS fallback, policy bounds. |
| `tests/test_threat_intel_and_prioritization.py` | 30 | Passed | EPSS/KEV/CWE clients, asset exposure factor, policies, urgency SLAs, delayed impact safety wording, queue ranking, pairwise compare, recommendations, Layer-2 XAI, `/threat-intelligence`, `/assets`, `/queue`, `/prioritization/benchmarks`, `/models`. |
| `tests/test_phase1_critical_fixes.py` *(Added)* | 4 | Passed | Regression tests for `GET /recommendations/{id}`, `GET /risk/{id}` with DB record, `POST /assets` with `affected_software` list, and `PrioritizationExplainer` zero-positive-factor guard. |

### Warnings Observed
- **10 Pydantic Deprecation Warnings** in `tests/test_research_validation.py` originating from `src/asset_context/demo_catalog.py:91` (`[a.copy() for a in DEMO_ASSET_INVENTORY]` -> `BaseModel.copy` deprecated in Pydantic V2 in favor of `model_copy`).

---

## 3. Failures & Defects Identified During Baseline Verification

1. **Verified HTTP 500 Crashes (Fixed in Phase 1)**:
   - `GET /api/v1/recommendations/CVE-2023-25690?asset_id=ASSET-PROD-DMZ-01` -> `AttributeError: 'ThreatIntelRecord' object has no attribute 'cwe_id'`.
   - `GET /api/v1/risk/CVE-2023-25690` -> `AttributeError: 'RiskEvaluationRecord' object has no attribute 'epss_score'`.
   - `POST /api/v1/assets` with `affected_software: ["nginx", "openssl"]` -> `sqlite3.InterfaceError` binding `list` to `String(255)`.
2. **`scripts/test_robustness_and_explainability.py` Failure (Offline)**:
   - Test 3 (`Stale Threat Intelligence Cache Handling`) inserts a mock cache dict without `"status"` and expects `"status"` on `res_expired` (`KeyError: 'status'` at line 127 when offline causes `_fallback_response` to return `FIRST_EPSS_EXPIRED_CACHE` copy without `"status"`).
3. **`frontend` ESLint Failures (`134` problems: `79` errors, `55` warnings)**:
   - Primarily `@typescript-eslint/no-explicit-any` across `audit/page.tsx`, `queue/page.tsx`, `explainability/page.tsx`, `health/page.tsx`, `system/page.tsx`, `DecisionResult.tsx`, `CveDetailDrawer.tsx`, `RecentAnalysesTable.tsx`, `lib/api.ts`; `react/no-unescaped-entities` in JSX quotes; and unused imports/variables (`@typescript-eslint/no-unused-vars`).
4. **`frontend` Production Build Failure (`next build`)**:
   - Fails in offline environments (`fonts.googleapis.com` unreachable for `Geist` and `Geist_Mono` in `frontend/src/app/layout.tsx`). Succeeds only when outbound network access to Google Fonts is available.

---

## 4. Known Test Suite Limitations

- **Shared Mutable Production SQLite DB**: `tests/test_phase7_suite.py`, `test_phase9_integration.py`, and `test_threat_intel_and_prioritization.py` execute against the live `data/cybersev.db` file (causing `risk_evaluations` to grow to 114 rows). Phase 2 should add a `pytest` fixture isolating tests to a temporary SQLite DB.
- **No Frontend Automated Tests**: There are currently zero unit/component/E2E tests (Vitest/Jest/Playwright) in `frontend/`.
- **Slow Offline Test Latency**: Because `data/interim/epss_cache.json` has a 72h TTL (last updated Oct 13, 2026), expired cache entries trigger synchronous `httpx` network timeouts (6s each) in offline runs, increasing suite time from ~11s to ~52s.
- **Untested Routes Prior to Phase 1**: `GET /api/v1/recommendations/{cve_id}`, `GET /api/v1/risk/{cve_id}`, `POST /api/v1/assets`, `POST /api/v1/queue/compare` HTTP route, and `POST /api/v1/verify-audit` had gaps in route-level automated coverage.
