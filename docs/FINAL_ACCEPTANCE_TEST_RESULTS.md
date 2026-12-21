# CYBERSEV-AI — Final Capstone Acceptance Test Results

**Execution Date:** `2026-12-09`  
**Isolated Test Guarantee:** All DB-mutating backend and browser tests ran against temporary `IsolatedTestDatabase` / `sqlite3.backup()` clones and temporary upload storage; `data/cybersev.db` remained unmodified.

---

## 1. Backend Compilation & Automated `pytest` Results

| Command | Result | Details |
| :--- | :---: | :--- |
| `.venv/Scripts/python.exe -m compileall -q backend scripts src tests` | **PASS (`exit 0`)** | `0` syntax errors |
| `.venv/Scripts/python.exe -m pytest tests/ --ignore=tests/test_research_validation.py -v --tb=short` | **PASS (`exit 0`)** | **`138 passed, 0 failed, 0 skipped`** in `208.38s` (`1` non-fatal `StarletteDeprecationWarning`) |
| `<PYTHON310_EXE> -m pytest tests/test_research_validation.py -v --tb=short` | **PASS (`exit 0`)** | **`6 passed, 0 failed`** in `2.39s` (`matplotlib` helper dependency present in Py3.10) |
| **Combined Backend Test Total** | **PASS** | **`144 / 144` passed (`0` failures, `0` skipped)** |

---

## 2. ML Compatibility & Artifact Verification

- **Artifact Checksums (`models/artifacts_manifest.json`):**
  - `exp3_lr_combined_balanced.joblib`: `True` (`329,463` bytes, SHA-256 verified)
  - `preprocessing_pipeline.joblib`: `True` (`164,968` bytes, SHA-256 verified)
- **Active `.venv` Versions:** Python `3.11.9`, `scikit-learn 1.7.2`, `numpy 2.2.6`, `scipy 1.15.3`, `joblib 1.5.2`
- **`InconsistentVersionWarning` Count:** **`0`** (`0` total warnings on load + 5-case inference across `CRITICAL_RCE`, `HIGH_PRIVESC`, `MEDIUM_XSS`, `LOW_INFO`, `OOD_SHORT`, exact match to `Python 3.10.9 / sklearn 1.7.2`).

---

## 3. Frontend TypeScript, ESLint & Standalone Build (`frontend/`)

| Check | Result | Details |
| :--- | :---: | :--- |
| `npx tsc --noEmit` | **PASS (`exit 0`)** | `0` errors (works cleanly with or without pre-existing `.next/types`) |
| `npm run lint` | **PASS (`exit 0`)** | `0` errors, `0` warnings |
| `npm run build` | **PASS (`exit 0`)** | Next.js `16.5.1` Turbopack; `25/25` app routes + dynamic `/api/v1/[...path]` compiled (`32s`) |

---

## 4. End-to-End API Proxy & Headless Microsoft Edge CDP Validation (`task-1962`)

Executed against isolated runtime pair (`uvicorn` `127.0.0.1:8012`, `start-standalone.mjs` `127.0.0.1:3012`, headless Edge CDP port `9234`):

- **HTTP Status & Proxy Fidelity:**
  - `GET /api/v1/health` -> `200`, `HEAD /api/v1/health` -> `405` (preserved from FastAPI `@router.get`)
  - `GET /api/v1/sbom` (unauthenticated) -> `401`
  - `GET /api/v1/audit-logs` (`VIEWER` role) -> `403`
  - `GET /api/v1/findings/fnd-doesnotexist` -> `404`
  - `GET /api/v1/assets/{orgA_id}` (using Org B JWT) -> `404` (tenant isolation)
  - `POST /api/v1/scans/trivy` (`bad.txt`) -> `400`
  - `POST /api/v1/findings/{id}/transition` (`CLOSED` without verification) -> `400`
  - `POST /api/v1/predict` (`>2MB` body) -> `413`
  - `POST /api/v1/predict` (description `"a"`) -> `422`
  - `OPTIONS /api/v1/sbom` (`Origin: http://localhost:3012`) -> `200` with `Access-Control-Allow-Origin: http://localhost:3012`
  - `DELETE /api/v1/assets/{id}` -> `200`
- **Workflows Verified End-to-End via Proxy:**
  - `Trivy` + `Grype` scan uploads, `CycloneDX` + `SPDX` SBOM uploads, normalized findings correlation, SLA policy `PUT`, remediation assignment + evidence upload + manual verification + `CLOSED` transition, live `POST /analyze` -> `GET /decisions`, and `PDF` (`2,071` B, `%PDF` header), `CSV` (`503` B, `=CMD` neutralized to `'=CMD`), `JSON` (`4,605` B) report downloads.
- **Browser Audit (`25` Routes: `22` App Pages + `3` Dynamic Detail Routes):**
  - Desktop (`1440x900`): `desktop_failed_routes: []` (`0` `"Failed to fetch"`, `0` console errors/exceptions, `0` failed requests, `0` `>=500` responses, `0` broken images, `0` horizontal overflow).
  - Mobile (`390x844` across `12` primary routes): `mobile_overflow_issues: []`, mobile navigation drawer `open: true`.
  - Clean logs: `backend_has_ml_warning: false`, `backend_has_jwt_warning: false`, `frontend_has_standalone_warning: false`.

---

## 5. Database Integrity Verification (`data/cybersev.db`)

- `PRAGMA integrity_check`: `[('ok',)]`
- Row counts before & after full validation (exact match): `alembic_version: 1`, `assets: 5`, `audit_logs: 2`, `findings: 0`, `organizations: 2`, `risk_evaluations: 122`, `threat_intel: 5`, `users: 1`, `vulnerabilities: 5`, `vulnerability_asset_mapping: 5`.
