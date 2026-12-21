# CYBERSEV-AI 2.0 — Phase 1: Technical Gap Analysis

**Audit Date:** December 9, 2026  
**Scope:** Gaps between the existing academic prototype and an SMB-first real-world Vulnerability Management & Contextual Risk Prioritization Platform.

---

## 1. Critical Security & Integrity Gaps

| ID | Component | Observed Issue | Risk / Impact |
|---|---|---|---|
| **SEC-01** | `backend/app/services/pqc_service.py` | `PQCSubsystem` simulates ML-DSA-65 and ML-KEM-768 using `hashlib.sha512("ML-DSA-65-SECRET-KEY:{report_hash}")` and `hashlib.sha256` with a hardcoded string literal. | No asymmetric keypair or real FIPS 203/204 cryptography; anyone with source access can forge audit certificates. |
| **SEC-02** | `frontend/src/app/audit/page.tsx` | `handleVerify` `catch` block returns `{ verified: true, status: 'INTEGRITY_VERIFIED', ... }` when the backend verification API fails or is unreachable. | **False-positive security verification**: displays "VERIFICATION SUCCESSFUL" even when the backend is offline or throws an error. |
| **SEC-03** | Entire Backend (`backend/app/`) | Zero authentication, zero user/organization model, zero RBAC, and zero tenant isolation (`AssetRecord`, `VulnerabilityRecord`, `RiskEvaluationRecord`, `AuditLogRecord` have no `org_id` / `owner_user_id`). | Unsuitable for multi-organization SMB SaaS or any multi-user workflow; all endpoints are publicly readable/writable. |
| **SEC-04** | `backend/app/middleware/rate_limit.py` | In-memory `defaultdict(list)` keyed only by `request.client.host`, unbounded over time across unique IPs, and not shared across multiple Uvicorn workers (`--workers 2` in `backend/Dockerfile`). | Rate limits are bypassed across workers and reset on restart; memory grows unbounded under high IP churn. |
| **SEC-05** | `backend/app/api/routes/threat_intel.py` & `queue.py` | `ThreatIntelRecord` upserts on `cve_id` can accumulate duplicate rows if inserted concurrently (`cve_id` is indexed, not `unique=True`), and `AuditLogRecord` (`audit_logs` table) is never written by any endpoint (`0` rows). | No persistent backend audit trail of ingestion, assignment, status transitions, or risk changes. |

---

## 2. Broken / Incomplete Integrations & Data Gaps

### 2.1 Backend & Database Gaps
1. **Database Initialization Not Wired to App Startup (`backend/app/main.py` vs `db/init_db.py`)**:
   - `init_database()` is never invoked on FastAPI startup (`lifespan`). Deploying with a fresh DB without manually running `python -m backend.app.db.init_db` causes queries against empty tables or missing tables.
2. **Missing SQLAlchemy ORM Relationships**:
   - `VulnerabilityRecord`, `ThreatIntelRecord`, `AssetRecord`, and `VulnerabilityAssetMapping` define foreign keys on `cve_id` / `asset_id` without ORM `relationship()` definitions, leading to N+1 per-row queries in `queue.py::_build_queue_from_db()` (lines 40–43 execute 3 separate queries per mapping!).
3. **No Live NVD 2.0 Client in Runtime Backend**:
   - `README.md` mentions NVD API 2.0 integration, and `NVD_API_KEY` is listed as an env var, but `backend/app/api/routes/cve.py` **only queries the local `vulnerabilities` SQLite table** (currently 5 seeded CVEs). Any CVE not in those 5 rows returns `description: null, cvss_score: null`.
4. **Static CWE Mapping (`threat_intel.py` & `analyze.py`)**:
   - `threat_intel.py` uses a hardcoded 7-entry dict (`KNOWN_CVE_CWE_MAPPING`).
   - `analyze.py` line 142 falls back to `"CWE-78"` whenever `is_kev` is `True` and `cwe_id` is omitted, misclassifying non-command-injection KEVs!
5. **`/prioritization/benchmarks` Serves Superseded Artifact (`queue.py:30`)**:
   - Serves the Oct 11 120-CVE `reports/prioritization_benchmark_results.json` (which `research_audit.md` later identified as circular), rather than exposing the Oct 13 validated `ranking_baseline_comparison.csv` and `ablation_results.csv` (150-CVE cohort + 75/75 holdout). Kept intact in Phase 1 for backward compatibility with existing tests.
6. **Prioritization Score Formula Gap (`prioritization_engine.py:262`)**:
   - `composite_priority_score = (u_rank * 100.0) + (risk_score * 50.0) + (epss_score * 25.0) + (25.0 if is_kev else 0.0)` while comment on line 253 describes a different scale (`Urgency Rank * 1000 + ...`). `analyze.py:178` stores `composite_priority_score=risk_score` (`0..1`) in `RiskEvaluationRecord`, inconsistent with `PrioritizationEngine` (`100..575`).
7. **`PrioritizationExplainer.explain_priority` Hardcoded Bands (`ranking_explainer.py:151-152`)**:
   - Hardcodes `"urgency": "Immediate" if (is_kev or risk_score >= 0.8) else "High"` and `"risk_band": "CRITICAL" if risk_score >= 0.75 else "HIGH"`, ignoring `LOW`, `MODERATE`, `Medium`, `Planned`, and `Urgent`.
8. **Duplicate KEV Lookup Modules**:
   - Both `src/threat_intelligence/kev_client.py` and `src/risk_engine/kev_lookup.py` exist; `CyberSevInferencePipeline` uses `KEVLookup` while routes use `KEVClient`.

### 2.2 Frontend & API Contract Gaps
1. **Broken CVE Metadata Hydration in `AnalysisForm.tsx` (lines 44–46)**:
   - Calls `lookupCve(cveId)` and checks `data.vendor` / `data.product`, but `GET /api/v1/cve/{cve_id}` returns `cpe_vendor` and `cpe_product`, so vendor/product never auto-populate from CVE lookup. On error, `handleLoadCve` also falsely displays `[CACHED FALLBACK] Using local baseline` without updating fields.
2. **Hardcoded / Mocked Pages**:
   - `decisions/page.tsx`: Reads browser `localStorage` + 3 hardcoded demo records; ignores DB `risk_evaluations`.
   - `decisions/[id]/page.tsx`: Re-runs `POST /analyze` with a synthetic generic description (`apache/http_server`) and silently falls back to hardcoded `CVE-2023-25690` JSON on failure.
   - `intelligence/page.tsx`: Static 4-CVE array + 600ms `setTimeout` "Refresh Intelligence" button; ignores `/api/v1/threat-intelligence/{cve_id}`.
   - `health/page.tsx`: Hardcoded latency/request counts (`14.52 ms`, `1,420`, `0.00%`) instead of querying `/api/v1/metrics/json`.
   - `system/page.tsx`: Orphan page (missing from `Sidebar.tsx`), conflicting dark styling, outdated dataset split numbers (`8,000 / 1,796 / 1,655` vs actual `4,021 / 1,796 / 5,634`), and fakes `healthy` on error.
3. **Unused UI Components**:
   - `KpiCards.tsx`, `RecentAnalysesTable.tsx`, `RiskChart.tsx`, `SeverityChart.tsx`, `CveDetailDrawer.tsx` are orphaned and unreferenced.
4. **Missing SMB Workflow UI**:
   - No login/account/org pages, no Asset Management UI (`POST /assets` has no frontend page), no CVE/Scanner/SBOM import UI, no finding assignment, no SLA/evidence workflow, no live remediation analytics dashboard.
5. **Offline Build & Lint Failures**:
   - `next build` fails in offline/air-gapped environments because `layout.tsx` uses `next/font/google` (`Geist` / `Geist_Mono`) requiring live access to `fonts.googleapis.com`.
   - `npm run lint` reports **134 ESLint problems** (79 errors, 55 warnings), mostly `@typescript-eslint/no-explicit-any`, `react/no-unescaped-entities`, and unused imports.

---

## 3. Performance, Packaging & Reliability Concerns

1. **Slow Cold Startup (`scripts/run_offline_inference.py:37-46`)**:
   - `CyberSevInferencePipeline.__init__()` re-reads all 2016–2025 NVD raw JSON files and re-fits `TfidfVectorizer` and `OneHotEncoder` on every backend process startup instead of loading persisted vectorizer/encoder artifacts.
2. **Test Suite Writes to Production SQLite DB & Blocks on Stale EPSS Cache**:
   - `tests/` run directly against `data/cybersev.db` (which now contains 114 `risk_evaluations` rows from test runs).
   - `data/interim/epss_cache.json` has a 72h TTL; when offline or past TTL, synchronous `httpx.Client` requests wait up to 6s per uncached/expired CVE, inflating `pytest` runtime to ~52s.
3. **Broken `scripts/test_robustness_and_explainability.py` Offline Test 3**:
   - In offline mode, expired cache entries returned by `EPSSClient._fallback_response` omit the `"status"` key when the cached fixture lacked `"status"`, causing `KeyError: 'status'` at line 127.
4. **Packaging & Docker Issues (`requirements.txt`, `docker-compose.yml`, `backend/Dockerfile`)**:
   - `requirements.txt` is missing `sqlalchemy` (required by `backend/app/db/`), `pytest`, `matplotlib`, and `pandas` (used by scripts).
   - `docker-compose.yml` sets `NEXT_PUBLIC_API_BASE_URL=http://backend:8000/api/v1` at runtime (Next.js embeds `NEXT_PUBLIC_*` at build time, and browser clients cannot resolve Docker's `backend` DNS name), uses no persistent volume for `data/cybersev.db`, and runs `--workers 2` with SQLite + in-memory rate limits/metrics.
5. **No Database Migrations**:
   - Only `Base.metadata.create_all` exists; no Alembic migration history for evolving schemas safely.
