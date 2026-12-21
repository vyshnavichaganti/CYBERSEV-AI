# CYBERSEV-AI 2.0 — Phase 1: Implementation Plan

This plan defines the concrete engineering phases to evolve `<REPO_ROOT>` from an academic prototype into an SMB-first Vulnerability Management Platform without breaking existing ML models or research artifacts.

---

## Phase 1: Codebase Audit & Engineering Foundation (Completed)
- Inspect all backend routes, database models, ML pipeline, threat intelligence clients, risk/prioritization engines, frontend pages, Docker config, and tests.
- Run baseline tests, TypeScript checks, ESLint, and Next.js build checks.
- Fix verified critical 500 bugs (`recommendations.py`, `analyze.py`, `assets.py`, `risk.py`, `ranking_explainer.py`) with isolated regression tests.
- Deliver the 5 Phase 1 docs in `docs/`.

---

## Phase 2: Backend Foundation, Migrations, Auth & Real NVD Enrichment
### Database Changes (Introduce Alembic Migrations)
- Add `organizations` (`id`, `name`, `slug`, `created_at`) and `users` (`id`, `org_id`, `email`, `password_hash`, `role`, `is_active`, `created_at`).
- Add `org_id` foreign key to `assets`, `vulnerability_asset_mapping` (or new `findings` table), `risk_evaluations`, and `audit_logs`.
- Add unique constraint on `threat_intel.cve_id` and add `cwe_id`, `nvd_published_at`, `nvd_last_modified`, `cache_expires_at` to `vulnerabilities` / `threat_intel`.
- Add SQLAlchemy `relationship()` mappings to eliminate N+1 queries.

### Backend & ML Engineering Changes
- Serialize fitted TF-IDF + OneHotEncoder alongside `exp3_lr_combined_balanced.joblib` (maintaining identical `10,267` feature matrix and predictions) to drop startup latency from ~8–10s to <1s.
- Implement `NVDClient` (`src/threat_intelligence/nvd_client.py`) using NVD API 2.0 with `NVD_API_KEY` header support, rate limiting, local/DB caching, and CWE/CPE/CVSS metadata extraction.
- Implement JWT authentication & tenant scoping dependency (`get_current_user`, `require_role`) with backward-compatible demo org option when explicitly configured.
- Record all state-changing operations (`INGEST`, `ANALYZE`, `ASSIGN`, `EVIDENCE_SUBMIT`, `VERIFY`, `ASSET_CREATE`) into `audit_logs`.
- Add `sqlalchemy`, `alembic`, `pytest`, `pyjwt`/`passlib` (or standard stdlib/bcrypt) to `requirements.txt`.

### Testing
- Isolated temporary SQLite test fixture (`conftest.py`) so tests never mutate `data/cybersev.db`.
- Unit & API tests for auth, tenant isolation, NVD client mocking/fallback, and Alembic migrations.

---

## Phase 3: Asset Management & Multi-Source Vulnerability Ingestion
### Database Changes
- Add `ingestion_jobs` (`id`, `org_id`, `source_type` [`CVE_LOOKUP`, `TRIVY`, `SARIF`, `CYCLONEDX`, `SPDX`, `CSV`], `filename`, `items_imported`, `status`, `created_by`, `created_at`).
- Normalize asset software packages / CPEs (`asset_software_components` or JSON/normalized mapping) for automated matching during SBOM/scanner imports.

### API Changes
- Expand `/api/v1/assets`: `PUT /assets/{asset_id}`, `DELETE` (archive/soft-delete), software inventory filtering, and bulk asset import.
- Add `/api/v1/ingest/cve`, `/api/v1/ingest/scanner` (Trivy/SARIF/CSV), `/api/v1/ingest/sbom` (CycloneDX/SPDX) feeding: NVD enrichment -> EPSS + KEV -> ML $t=0$ prediction -> Risk & SSVC -> `findings` persistence.

### Frontend Pages
- Build `/assets` page for SMB asset CRUD, exposure flags, and criticality management.
- Build `/ingest` (or enhance `/analyze`) for CVE import, scanner upload, and SBOM upload with real-time enrichment status.
- Fix `AnalysisForm.tsx` (`cpe_vendor` / `cpe_product` mapping) and `intelligence/page.tsx` (connect to live DB + `/threat-intelligence/{cve_id}` + cache freshness timestamps).

### Testing
- Parser unit tests for Trivy, SARIF, CycloneDX, SPDX, and malformed uploads.
- Integration tests verifying imported findings appear ranked in `/api/v1/queue`.

---

## Phase 4: Finding Lifecycle, Assignment, SLAs & Remediation Evidence
### Database Changes
- Promote `vulnerability_asset_mapping` (or create `findings`) with: `org_id`, `cve_id`, `asset_id`, `status` (`OPEN`, `ASSIGNED`, `IN_PROGRESS`, `REMEDIATION_SUBMITTED`, `VERIFIED_RESOLVED`, `RISK_ACCEPTED`), `assigned_to_user_id`, `due_date`, `sla_status`, `resolved_at`.
- Add `remediation_evidence` (`id`, `finding_id`, `submitted_by_user_id`, `evidence_type`, `summary`, `artifact_ref`, `verification_status`, `verified_by_user_id`, `verified_at`, `created_at`).

### API Changes
- `GET /api/v1/findings`, `GET /api/v1/findings/{id}`, `PATCH /api/v1/findings/{id}/assign`, `PATCH /api/v1/findings/{id}/status`.
- `POST /api/v1/findings/{id}/evidence` and `POST /api/v1/findings/{id}/verify` (triggers re-evaluation / resolution confirmation and logs to `audit_logs`).
- Fix `PrioritizationExplainer.explain_priority` to preserve real urgency tier & risk band instead of hardcoding `Immediate`/`High`.

### Frontend Pages
- Upgrade `/queue` to support finding assignment, SLA countdown/breach badges, status transitions, and evidence submission/verification drawers.
- Upgrade `/decisions` and `/decisions/[id]` to read persisted DB records instead of `localStorage` and mock templates.
- Upgrade `/audit` to read `audit_logs` from backend and show real verification errors rather than faking `verified: true`.

### Testing
- End-to-end lifecycle tests: Ingest -> Prioritize -> Assign -> Submit Evidence -> Verify -> Audit Log verification.

---

## Phase 5: Analytics Dashboard, Automated Re-Scoring & Production Hardening
### Database & API Changes
- Add `risk_snapshots` (daily/periodic org risk summary) for historical trend charts.
- Add `/api/v1/analytics/summary` and `/api/v1/analytics/trends` computing real DB metrics (open by severity, SLA compliance %, MTTR, KEV exposure, risk reduction).
- Add validated research benchmark endpoint/fields exposing `ranking_baseline_comparison.csv` & `ablation_results.csv` alongside legacy `/prioritization/benchmarks`.
- Upgrade `PQCSubsystem` / audit signing to clearly distinguish real cryptographic signing (HMAC/Ed25519 or `liboqs`) vs. simulation, without hardcoded secret strings.

### Frontend Polish & Reliability
- Connect `/health` to `/api/v1/metrics/json`, reconcile or retire orphan `/system` page and unused dashboard components (wire `KpiCards`, `RiskChart`, `SeverityChart` to live analytics!).
- Self-host fonts (`next/font/local` or CSS font stack) so `next build` works offline/in Docker without external `fonts.googleapis.com` access.
- Resolve all ESLint errors (`79` errors, `55` warnings) and fix `DemoCatalog` Pydantic `.model_copy()` deprecation warnings.
- Fix `docker-compose.yml` (`NEXT_PUBLIC_API_URL` build arg / Next.js rewrites proxy, SQLite volume or PostgreSQL service, worker-safe rate limiting).

### Final QA Gate
- Full `pytest`, TypeScript `tsc --noEmit`, `eslint`, `next build`, Docker Compose smoke test, and live API E2E suite passing.
