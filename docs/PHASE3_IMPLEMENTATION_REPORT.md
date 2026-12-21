# CYBERSEV-AI Phase 3 — Implementation Report

## 1. Summary
Phase 3 upgrades CYBERSEV-AI from a Phase 2 hardened CVE triage engine into a multi-tenant SMB **Enterprise Asset Management & Real Vulnerability Ingestion** platform while preserving every Phase 1 and Phase 2 capability and leaving the frozen ML severity model (`models/exp3_lr_combined_balanced.joblib`) unchanged.

## 2. Deliverables & Files Changed / Created

### Database & Migrations
- `backend/app/db/models.py`: Expanded `AssetRecord` (`hostname`, `ip_address`, `operating_system`, `owner`, `business_unit`, `location`, `description`, `tags_json`, `status`, `updated_at`, `last_discovered_at`) and added `IngestionJobRecord`, `SBOMDocumentRecord`, `SBOMComponentRecord`, and `FindingRecord` (with `uq_findings_org_corr_key`).
- `backend/alembic/versions/0002_phase3_assets_ingestion.py`: Reversible SQLite-compatible migration (`upgrade` & `downgrade`) backed up at `data/cybersev.db.bak.phase3`.

### Ingestion Parsers, Correlation & Security Services
- `src/asset_context/asset_model.py`: Added expanded enterprise `AssetType` values (`Server`, `Workstation`, `Laptop`, `Cloud instance`, `Container`, `Network device`, `Database`, `Application`, `Other`) and `EnvironmentType.TESTING`.
- `src/ingestion/trivy_parser.py`: Real Trivy JSON parser (`parse_trivy_report`).
- `src/ingestion/grype_parser.py`: Real Grype JSON parser (`parse_grype_report`).
- `src/ingestion/sbom_parser.py`: CycloneDX (`parse_cyclonedx_sbom`) and SPDX (`parse_spdx_sbom`) JSON parsers plus `parse_purl` / `parse_cpe`.
- `src/ingestion/correlation.py`: Deterministic correlation (`compute_correlation_key`, `resolve_asset_for_ingestion`, `match_sbom_component_to_vulnerabilities`, `merge_finding_provenance`).
- `backend/app/services/upload_security.py`: Validates `.json` extension, MIME type, byte limit, UTF-8 decoding, JSON nesting depth (`<= 32`), SHA-256 hash, and controlled per-org storage under `data/uploads/<org_id>/`.
- `backend/app/services/ingestion_service.py`: Background execution (`execute_scan_ingestion_job`, `execute_sbom_ingestion_job`), NVD/EPSS/KEV enrichment, strict ML advisory eligibility enforcement (`>= 20` chars), contextual risk / SSVC prioritization, and `recalculate_finding_context`.

### Backend Schemas & Routers (`/api/v1`)
- `backend/app/schemas/asset.py`, `backend/app/api/routes/assets.py`: Full org-scoped Asset CRUD, search/filter/pagination/sort, duplicate prevention (`409`), soft archival (`status='ARCHIVED'`), and detail + audit history.
- `backend/app/schemas/ingestion.py`, `backend/app/api/routes/scans.py`, `backend/app/api/routes/sbom.py`: Authenticated upload (`202` + `BackgroundTasks`), job history, rejected-record error diagnostics, retry recovery, and SBOM component inspection.
- `backend/app/schemas/finding.py`, `backend/app/api/routes/findings.py`: Normalized findings list/filters/sort, finding detail with full provenance/explainability/recommendations, manual asset mapping (`PATCH /findings/{id}/assign-asset`), and asset-scoped findings (`GET /assets/{id}/findings`).
- `backend/app/main.py`, `backend/Dockerfile`, `requirements.txt`: Registered new routers, added `python-multipart>=0.0.9`, and ensured `/app/data/uploads` exists in container image builds.

### Frontend Pages & Client Updates
- `frontend/src/types/api.ts`, `frontend/src/lib/api.ts`: Phase 3 TypeScript contracts, `ApiError`, JWT bearer headers on multipart uploads, and auth/asset/scan/SBOM/finding API methods.
- `frontend/src/components/common/AuthOrErrorBanner.tsx`, `frontend/src/components/layout/Sidebar.tsx`, `frontend/src/components/layout/Header.tsx`, `frontend/src/app/login/page.tsx`: Shared 401/error banner, updated navigation, header user indicator/sign-out, and `/login` workspace sign-in/registration page.
- `frontend/src/app/assets/page.tsx`: `/assets` inventory management UI + detail drawer.
- `frontend/src/app/scans/page.tsx`: `/scans` Trivy & Grype report upload, job history, diagnostics, and retry UI.
- `frontend/src/app/sbom/page.tsx`: `/sbom` CycloneDX & SPDX upload, document summary, and component resolution UI.
- `frontend/src/app/findings/page.tsx`, `frontend/src/app/findings/[id]/page.tsx`: `/findings` filterable table and `/findings/[id]` detailed explainability, provenance, and manual asset mapping UI.

### Documentation & Automated Tests
- `tests/test_phase3_assets_and_ingestion.py`: Isolated end-to-end test coverage.
- `docs/{ASSET_MANAGEMENT,SCANNER_INTEGRATION,SBOM_INGESTION,FINDING_CORRELATION,PHASE3_TEST_RESULTS,PHASE3_IMPLEMENTATION_REPORT}.md`.

## 3. Known Limitations & Scope Boundaries
1. **No server-side scanner execution:** CYBERSEV-AI parses uploaded Trivy/Grype JSON and CycloneDX/SPDX JSON reports; running scanners remains an external CI/CD or CLI responsibility.
2. **SBOM CVE matching depends on cached intelligence:** Component correlation relies on the local `vulnerabilities` catalog (populated via NVD 2.0 lookups/ingestion) and CISA KEV catalog rather than an external PyPI/Maven advisory feed such as OSV. Components with clean cached matches disclose that offline/partial CVE databases cannot prove total vulnerability absence.
3. **NVD/EPSS live enrichment in offline environments:** In air-gapped environments (or when rate-limited), NVD/EPSS fallback behavior degrades explicitly in `provenance_json` while leaving CVSS/EPSS null rather than fabricating scores.
4. **Remediation workflow (Phase 4):** Finding assignment to engineers, evidence attachments, verification workflows, and MTTR analytics are intentionally deferred to Phase 4.

## 4. Manual Setup Notes
- Existing SQLite databases must have `alembic upgrade head` executed inside the repository root before starting the backend (already executed cleanly on `data/cybersev.db`).
- Run backend (`python -m uvicorn backend.app.main:app --reload`) and frontend (`npm --prefix frontend run dev`), then visit `/login` to create or sign in to an organization account (`ADMIN` role to register assets; `ADMIN` or `SECURITY_ANALYST` to upload scans/SBOMs).
