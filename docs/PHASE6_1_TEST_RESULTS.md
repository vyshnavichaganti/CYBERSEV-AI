# CYBERSEV-AI — Phase 6.1 Test, Audit & Benchmark Results

All checks below ran after the final Phase 6.1 code & dependency updates against isolated temporary SQLite databases (`IsolatedTestDatabase`) and isolated temp upload storage (`data/cybersev.db` untouched).

---

## 1. Backend Regression Suite (`pytest`)
- **Command:** `python -m pytest tests/ -v --tb=short`
- **Result:** **`139 passed, 0 failed, 0 skipped`** in `126.80s` (exit code `0`).
- **Warning Note:** Emits 1 non-fatal `StarletteDeprecationWarning` (`starlette 1.7.0` advising `httpx2` for `TestClient`). Zero `PyFPDF` / `fpdf2` warnings remain.
- **Suites Covered:**
  - `test_phase1_critical_fixes.py` (4), `test_phase2_foundation.py` (9), `test_phase3_assets_and_ingestion.py` (6), `test_phase4_remediation_lifecycle.py` (5), `test_phase5_analytics_and_reporting.py` (6), `test_phase6_production_audit.py` (6), `test_phase6_suite.py` (20), `test_phase7_suite.py` (35), `test_phase9_integration.py` (9), `test_phase10_suite.py` (6), `test_preprocessing.py` (9), `test_research_validation.py` (6), `test_threat_intel_and_prioritization.py` (18).

---

## 2. Frontend Security Audit, TypeScript, ESLint & Build
- **Upgraded Packages:** `next@16.5.1`, `eslint-config-next@16.5.1`, transitive dependencies updated via `npm audit fix`.
- **`npm --prefix frontend audit`:** Exit code `0` — **`found 0 vulnerabilities`** (resolved prior `13` advisories across Next.js, `@typescript-eslint/*`, `cross-spawn`, `sharp`, `source-map-js`, `brace-expansion`, `minimatch`, `zod`).
- **`npm --prefix frontend audit --omit=dev`:** Exit code `0` — **`found 0 vulnerabilities`**.
- **TypeScript (`.\frontend\node_modules\.bin\tsc.cmd -p frontend\tsconfig.json --noEmit`):** Exit code `0`, `0` errors.
- **ESLint (`npm --prefix frontend run lint`):** Exit code `0`, `0` errors, `0` warnings.
- **Next.js Production Build (`npm --prefix frontend run build`):** Exit code `0`, all `25` routes compiled cleanly under Next.js `16.5.1` (Turbopack).
- **Python Syntax (`py_compile` across `backend/app`, `src`, `tests`, `scripts`):** Exit code `0` (`PY_COMPILE_OK`).

---

## 3. Python Supply-Chain Audit (`pip-audit 2.10.1`)
- **`python -m pip_audit -r requirements.txt`:**
  - Before upgrades: `49` advisories across `2` packages (`cryptography`, `pillow`).
  - After upgrading (`cryptography 51.0.1`, `fastapi 0.162.5`, `starlette 1.7.0`, `python-multipart 0.0.32`, `anyio 4.16.0`, `psycopg 3.3.10`): **`0` advisories on `cryptography`, `fastapi`, `starlette`, `python-multipart`, `anyio`, `psycopg`**. Remaining `42` advisories affect only `pillow 12.3.0` on Python `3.10.9` because `pillow 13.0.0` requires Python `>=3.11`; `requirements.txt` pins `pillow>=13.0.0; python_version >= "3.11"` for the `python:3.11-slim` production container.

---

## 4. Analytics Optimization Before-vs-After Benchmark (`scripts/run_phase6_perf_benchmark.py`)
Identical `320`-request cohort (`10` assets, `200` findings, `100` SBOM components; `0.0%` error rate before and after):

| Benchmark Metric (`GET /api/v1/analytics/overview`, 8 concurrent workers, 80 reqs) | Before (Baseline) | After Optimization | Change |
| :--- | :---: | :---: | :---: |
| **Throughput (requests/sec)** | `5.75 rps` | **`13.30 rps`** | **`+131.3%` (2.31x faster)** |
| **p50 Latency** | `1421.66 ms` | **`585.30 ms`** | **`-58.8%`** |
| **p95 Latency** | `1822.20 ms` | **`864.21 ms`** | **`-52.6%`** |
| **Mean Latency** | `1359.62 ms` | **`587.25 ms`** | **`-56.8%`** |
| **Sequential `/analytics/overview` p50 / p95** | `124.41 ms` / `215.85 ms` | **`75.26 ms` / `108.99 ms`** | **`-39.5%` / `-49.5%`** |
| **Total Suite Process CPU / Peak Heap** | `36.594s` / `75.50 MB` | **`27.016s` / `68.87 MB`** | **`-26.2%` CPU / `-8.8%` peak RAM** |

---

## 5. PostgreSQL & Docker Status
- **PostgreSQL Static DDL Check:** All `23` ORM tables (`545` DDL lines) compile cleanly to `postgresql.dialect()` with zero SQLite `AUTOINCREMENT` or integer Boolean defaults.
- **Live PostgreSQL 16 Server:** Running on `127.0.0.1:5432` (`pg_isready` accepting connections), blocked from automated validation by password auth (`fe_sendauth: no password supplied`) → **`NOT TESTED`** (`scripts/validate_postgresql.py` prepared for one-command run with credentials).
- **Docker Engine:** CLI `29.7.2` installed and `docker compose config -q` passes for both Compose files, but Docker Desktop / `docker_engine` daemon is not installed/running locally → live container builds **`NOT TESTED`**.
