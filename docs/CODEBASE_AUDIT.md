# CYBERSEV-AI 2.0 — Phase 1: Codebase Audit

**Project Directory:** `CYBERSEV-AI` (repository root)<br>
**Academic Project Title:** Cyber Threat Severity Prediction Using Machine Learning  
**Web Application Name:** CYBERSEV-AI  
**Audit Date:** December 9, 2026  
**Status:** Verified against live source files, database schema, model registry, and automated test runs

---

## 1. Executive Summary

CYBERSEV-AI is an existing full-stack cybersecurity decision-support platform combining:
- A frozen time $t=0$ **Scikit-learn Logistic Regression** severity classifier (`exp3_lr_combined_balanced.joblib`),
- A **FastAPI** REST API (`backend/app/main.py`) with **SQLAlchemy + SQLite** persistence (`data/cybersev.db`),
- Threat intelligence enrichment clients (**FIRST EPSS**, **CISA KEV**, and local **CWE Registry**),
- A **Contextual Risk & SSVC Prioritization Engine** (`src/risk_engine/`),
- Dual-layer explainability (`src/explainability/linear_explainer.py` and `ranking_explainer.py`), and
- A **Next.js 16 (React 19, TypeScript, TailwindCSS v4)** web application (`frontend/`).

This document records the verified current architecture and module inventory prior to CYBERSEV-AI 2.0 product expansion.

---

## 2. Existing System Architecture

```mermaid
flowchart LR
    FE["Next.js 16 Frontend (frontend/src/app/*)"] -->|"HTTP JSON /api/v1/*"| API["FastAPI Backend (backend/app/main.py)"]
    API --> MW["Middleware: CORS, SecurityHeaders, RequestLogging, RateLimit"]
    API --> ML["CyberSevInferencePipeline (scripts/run_offline_inference.py)"]
    ML -->|"t=0 Text + CPE"| LR["Frozen LR Model (models/exp3_lr_combined_balanced.joblib)"]
    ML --> XAI1["LinearFeatureExplainer"]
    API --> TI["Threat Intel: EPSSClient, KEVClient, CWERegistry"]
    API --> RE["Risk & Queue: calculate_contextual_risk, PrioritizationEngine, RecommendationEngine"]
    RE --> XAI2["PrioritizationExplainer"]
    API --> PQC["PQCSubsystem (backend/app/services/pqc_service.py)"]
    API --> DB[("SQLite DB: data/cybersev.db")]
```

---

## 3. Repository & Module Inventory

### 3.1 Core Python Libraries (`src/`)
| Module | Responsibility | Verified Implementation Notes |
|---|---|---|
| `src/preprocessing/text_cleaner.py` | Minimal advisory normalization | `normalize_minimal` lowercases, cleans punctuation, preserves security tokens. |
| `src/preprocessing/encoder.py` | Target encoding & leakage assertions | `TARGET_MAP` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), `assert_zero_leakage`. |
| `src/preprocessing/pipeline.py` | NVD JSON loading & feature build | Loads 2016–2025 NVD samples (`11,451` usable records after filtering & cross-split dedup: `4,021` TRAIN / `1,796` VAL / `5,634` TEST). |
| `src/models/metrics.py` | Evaluation metrics | Accuracy, Balanced Accuracy, Macro-F1, Weighted-F1, Ordinal MAE. |
| `src/threat_intelligence/epss_client.py` | FIRST EPSS API client | `get_epss`, `get_score` alias, `get_batch_epss`; 72h TTL cache in `data/interim/epss_cache.json`; offline/error fallback (`0.01` or `FIRST_EPSS_EXPIRED_CACHE`). |
| `src/threat_intelligence/kev_client.py` | CISA KEV catalog client | Loads `data/raw/cisa_kev.json` (1,739 entries); optional `sync_catalog` (7-day refresh window). |
| `src/threat_intelligence/cwe_registry.py` | CWE guidance registry | Static `CWE_DATABASE` mapping top CWEs to category, description, and mitigations, with safe fallback for unknown IDs. |
| `src/asset_context/asset_model.py` | Enterprise asset context model | Pydantic `AssetContext` with `AssetType`, `EnvironmentType`, `BusinessCriticality`, and `calculate_asset_impact_factor()`. |
| `src/asset_context/demo_catalog.py` | Simulated enterprise demo assets | `DEMO_ASSET_INVENTORY` (5 archetypes, all marked `is_simulated_demo_data=True`). |
| `src/risk_engine/risk_score.py` | Contextual risk calculation | Implements $w_{\text{severity}} S + w_{\text{threat}} T + w_{\text{asset}} A$ across 4 policies (`DEFAULT_ENTERPRISE`, `THREAT_CENTRIC`, `ASSET_CENTRIC`, `EQUAL_WEIGHTS`). |
| `src/risk_engine/ssvc.py` | SSVC-inspired priority mapping | Maps risk/severity/EPSS/KEV/criticality to `ACT`, `ATTEND`, `TRACK*`, `TRACK`. |
| `src/risk_engine/prioritization_engine.py` | Backlog queue ranking & SLAs | Urgency tiers (`Immediate` 2d, `Urgent` 7d, `High` 14d, `Medium` 30d, `Planned` 90d), deterministic multi-key sorting, pairwise comparison, delayed impact statements. |
| `src/risk_engine/recommendations.py` | Remediation guidance engine | Generates primary actions, compensating controls (WAF/ACL/SIEM/hardening), and CWE mitigations. |
| `src/risk_engine/kev_lookup.py` | Legacy KEV wrapper | Thin wrapper delegating to `KEVClient`. |
| `src/explainability/linear_explainer.py` | Layer-1 ML token explainer | Exact linear attribution $\beta_{j,c} \cdot x_j$ for supporting (`+`) and counter (`-`) tokens. |
| `src/explainability/ranking_explainer.py` | Layer-2 triage explainer | Decomposes risk/urgency into escalating and mitigating factor cards + summary. |

### 3.2 Backend Application (`backend/app/`)
- **Entrypoint (`backend/app/main.py`)**: FastAPI app mounting CORS (explicit `ALLOWED_ORIGINS`), `SecurityHeadersMiddleware`, `RequestLoggingMiddleware`, `RateLimitMiddleware` (in-memory IP window, default 60 req / 60s), and custom exception handlers.
- **Configuration (`backend/app/core/config.py`)**: Pydantic `Settings` validating rate limits, CORS origins, and existence of `models/exp3_lr_combined_balanced.joblib`.
- **Leakage Guard (`backend/app/core/security.py`)**: `validate_no_forbidden_ml_inputs` rejects CVSS scores/vectors, `epss`, and `cisa_kev` on ML endpoints (`HTTP 400`, `FORBIDDEN_INPUT`).
- **ML Dependency (`backend/app/dependencies/model.py`)**: Singleton `get_inference_pipeline()` instantiating `scripts/run_offline_inference.CyberSevInferencePipeline`.
- **Observability (`backend/app/observability/metrics.py`)**: Thread-safe in-memory `MetricsCollector` exposing Prometheus text (`/metrics`) and JSON (`/metrics/json`, `/api/v1/metrics/json`).
- **PQC Service (`backend/app/services/pqc_service.py`)**: `PQCSubsystem` providing SHA-256 canonical hashing and simulated ML-DSA-65 / ML-KEM-768 interfaces.

#### Backend API Endpoints
| Router File | Endpoints | Purpose |
|---|---|---|
| `routes/health.py` | `GET /health`, `GET /api/v1/health` | Liveness and model-loaded check |
| `routes/readiness.py` | `GET /ready`, `GET /api/v1/ready` | Readiness probe for pipeline & config |
| `routes/metrics.py` | `GET /metrics`, `GET /metrics/json` (+ `/api/v1/*`) | Prometheus & JSON telemetry |
| `routes/prediction.py` | `POST /api/v1/predict` | $t=0$ ML severity prediction |
| `routes/explanation.py` | `POST /api/v1/explain` | Layer-1 linear token attribution |
| `routes/risk.py` | `POST /api/v1/risk`, `POST /api/v1/risk/calculate`, `GET /api/v1/risk/{cve_id}` | Contextual risk scoring |
| `routes/cve.py` | `GET /api/v1/cve/{cve_id}`, `GET /api/v1/cves/{cve_id}` | DB CVE metadata + live EPSS/KEV |
| `routes/analyze.py` | `POST /api/v1/analyze`, `POST /api/v1/cves/analyze` | Full end-to-end decision pipeline + DB persistence |
| `routes/audit.py` | `POST /api/v1/verify-audit` | Audit certificate hash/signature check |
| `routes/threat_intel.py` | `GET /api/v1/threat-intelligence/{cve_id}` | EPSS + KEV + static CWE mapping + DB upsert |
| `routes/assets.py` | `GET /api/v1/assets`, `GET /api/v1/assets/{asset_id}`, `POST /api/v1/assets` | Asset inventory CRUD (create/update/read) |
| `routes/queue.py` | `GET /api/v1/queue`, `POST /api/v1/queue/compare`, `GET /api/v1/prioritization/benchmarks` | Multi-vulnerability ranked queue, pairwise trade-offs, benchmark JSON |
| `routes/recommendations.py` | `GET /api/v1/recommendations/{cve_id}` | Actionable & compensating remediation guidance |
| `routes/models_info.py` | `GET /api/v1/models`, `GET /api/v1/models/comparison` | Registry & model comparison JSON |

### 3.3 Database Design (`backend/app/db/` & `data/cybersev.db`)
SQLAlchemy declarative models using SQLite (`data/cybersev.db` by default, configurable via `DATABASE_URL`):
1. `vulnerabilities` (`VulnerabilityRecord`): `cve_id` (PK), `description`, `vendor`, `product`, `cvss_score`, `cvss_severity`, `cwe_id`, `published_date`, `created_at`. Current rows: **5**.
2. `threat_intel` (`ThreatIntelRecord`): `id` (PK), `cve_id` (FK -> `vulnerabilities.cve_id`), `epss_score`, `epss_percentile`, `is_kev`, `kev_date_added`, `kev_due_date`, `ransomware_use`, `source`, `fetched_at`, `created_at`. Current rows: **5**.
3. `assets` (`AssetRecord`): `asset_id` (PK), `asset_name`, `asset_type`, `environment`, `criticality`, `internet_facing`, `contains_sensitive_data`, `business_criticality`, `affected_software` (comma-separated string), `owner_team`, `patch_available`, `operating_environment`, `is_demo`, `created_at`. Current rows: **5**.
4. `vulnerability_asset_mapping` (`VulnerabilityAssetMapping`): `id` (PK), `cve_id` (FK), `asset_id` (FK), `status` (`OPEN`, `IN_PROGRESS`, `REMEDIATED`, `MITIGATED`), `created_at`, unique index `idx_cve_asset`. Current rows: **5**.
5. `risk_evaluations` (`RiskEvaluationRecord`): `id` (PK), `cve_id`, `asset_id`, `predicted_severity`, `confidence`, `risk_score`, `risk_band`, `priority`, `urgency`, `sla_days`, `composite_priority_score`, `delayed_impact_statement`, `recommendations_json`, `created_at`. Current rows: **114** (accumulated from `/analyze` calls and test runs).
6. `audit_logs` (`AuditLogRecord`): `id` (PK), `event_type`, `cve_id`, `asset_id`, `details_json`, `timestamp`. Current rows: **0** (unused).

### 3.4 Frontend Architecture (`frontend/src/`)
Next.js 16.3.4 App Router (`output: "standalone"` in `next.config.ts`) with React 19.2.8, TypeScript 5, TailwindCSS v4, `lucide-react`, and `recharts`.

#### Active App Routes (`frontend/src/app/`)
| Route | Status / Data Source | Notes |
|---|---|---|
| `/` (`page.tsx`) | Static landing overview | Presents pipeline and static system evidence (`11,451`, `0.4842`, `0.4253`, `14.52 ms`). |
| `/analyze` (`analyze/page.tsx`) | Live API (`POST /api/v1/analyze`, `GET /api/v1/cve/{id}`) | Uses `AnalysisForm` + `DecisionResult`; saves results to browser `localStorage` only. |
| `/queue` (`queue/page.tsx`) | Live API (`GET /api/v1/queue`, `POST /api/v1/queue/compare`) | Policy switching, SLA cards, filters, Layer-2 XAI breakdown, pairwise comparator. |
| `/decisions` (`decisions/page.tsx`) | `localStorage` + 3 hardcoded demo records | Does not query backend DB `risk_evaluations`. |
| `/decisions/[id]` (`decisions/[id]/page.tsx`) | Calls `/analyze` with synthetic template + hardcoded fallback | Does not fetch persisted decision or real NVD description by ID. |
| `/intelligence` (`intelligence/page.tsx`) | Hardcoded array of 4 demo CVEs + simulated 600ms refresh | Does not call `/api/v1/threat-intelligence/{cve_id}`. |
| `/explainability` (`explainability/page.tsx`) | Live API (`POST /api/v1/explain`) with pre-seeded default view | Interactive form posts description + CPE to `/explain`. |
| `/risk` (`risk/page.tsx`) | Pure client-side formula sandbox | Re-implements formula in browser JS instead of calling `/api/v1/risk`. |
| `/audit` (`audit/page.tsx`) | 3 hardcoded records + `POST /api/v1/verify-audit` | Catch block masks backend error by returning `verified: true`. |
| `/health` (`health/page.tsx`) | Live `/health` & `/ready` + hardcoded telemetry metrics | Telemetry latencies/counts are hardcoded instead of reading `/metrics/json`. |
| `/system` (`system/page.tsx`) | Orphan dark-theme page (not in `Sidebar.tsx`) | Displays outdated split numbers (`8,000 / 1,796 / 1,655`) and fakes `healthy` on error. |

#### Unused Components Found
`frontend/src/components/dashboard/KpiCards.tsx`, `RecentAnalysesTable.tsx`, `RiskChart.tsx`, `SeverityChart.tsx`, and `frontend/src/components/cve/CveDetailDrawer.tsx` are not imported by any page in `frontend/src/`.

### 3.5 Machine Learning & Research Artifacts
- **Frozen Production Model:** `models/exp3_lr_combined_balanced.joblib` (Class-Weighted Logistic Regression on 10,000 Word TF-IDF `(1,2)` features + 267 One-Hot CPE vendor/product features = `10,267` features).
- **Verified Empirical Metrics ($N = 5,634$ test holdout):** Accuracy `62.34%`, Macro-F1 `0.4842`, Weighted-F1 `0.6187`, Balanced Accuracy `0.4670`, Ordinal MAE `0.4253`.
- **Research Artifacts:** `research_audit.md`, `research_findings.md`, `robustness_results.md`, `severity_model_comparison.csv`, `ranking_baseline_comparison.csv`, `ablation_results.csv`, `models/model_registry.json`, `reports/figures/01–12*.png`.

---

## 4. Verified Critical Bugs Corrected in Phase 1

During audit verification, the following concrete runtime defects were confirmed via `TestClient` and safely fixed without altering DB schema, ML models, or frontend design:
1. **`GET /api/v1/recommendations/{cve_id}` (`backend/app/api/routes/recommendations.py`)**: Previously crashed with `HTTP 500` (`AttributeError: 'ThreatIntelRecord' object has no attribute 'cwe_id'`) and passed `owner=` instead of `owner_team=` and `[]` instead of `str` for `affected_software`. Fixed to query `VulnerabilityRecord` for `cwe_id`/`predicted_severity` and construct `AssetContext` with `str(rec.affected_software or "unknown")` and `owner_team`.
2. **`POST /api/v1/analyze` (`backend/app/api/routes/analyze.py`)**: Passed `rec.affected_software or []` and `owner=rec.owner_team` when hydrating `AssetContext` from DB. Fixed to match `AssetContext` field types (`str`, `owner_team`).
3. **`POST /api/v1/assets` (`backend/app/api/routes/assets.py`)**: Previously crashed with `HTTP 500` (`sqlite3.InterfaceError`) because `payload.affected_software` (`List[str]`) was assigned directly to `AssetRecord.affected_software` (`String(255)`). Fixed by serializing to comma-separated string.
4. **`GET /api/v1/risk/{cve_id}` (`backend/app/api/routes/risk.py`)**: Previously crashed with `HTTP 500` (`AttributeError: 'RiskEvaluationRecord' object has no attribute 'epss_score'`) whenever a cached evaluation existed in `risk_evaluations`. Fixed to resolve EPSS from `ThreatIntelRecord` / `EPSSClient` and criticality from `AssetRecord`.
5. **`PrioritizationExplainer.explain_prioritization` (`src/explainability/ranking_explainer.py`)**: Previously crashed with `IndexError` when `escalating_factors` was empty (e.g., low-severity, non-KEV, internal dev asset). Added safe handling for zero-positive-factor cases.
