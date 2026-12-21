# CYBERSEV-AI — Final Capstone Acceptance Audit

**Project Title:** Cyber Threat Severity Prediction Using Machine Learning  
**Application:** CYBERSEV-AI  
**Repository:** `CYBERSEV-AI` (repository root)  
**Audit Date:** `2026-12-09`

---

## 1. Executive Scorecard

| Domain / Requirement | Status | Summary |
| :--- | :---: | :--- |
| Frozen ML Artifact Compatibility (`1.7.2`) | **PASS** | SHA-256 checksums unchanged; `0` `InconsistentVersionWarning` warnings in `.venv` (`Python 3.11.9`); exact 5-case probability parity |
| Same-Origin Runtime `/api/v1` Proxy & CORS | **PASS** | Runtime Next.js App Router proxy (`route.ts`) + outermost FastAPI `CORSMiddleware`; `0` `"Failed to fetch"` errors across `25` routes |
| Next.js Standalone Build & Startup | **PASS** | `start-standalone.mjs` syncs `.next/static` & `public/` and starts `.next/standalone/server.js`; `0` standalone warnings |
| Authentication, RBAC & Org Isolation | **PASS** | AST-verified auth dependencies on all non-public routes; `401`/`403`/cross-org `404` verified through proxy & pytest |
| Core Workflows (Analyze, Assets, Scans, SBOM, Findings, Remediation, Reports, Decisions, Threat Intel, Audit) | **PASS** | Verified end-to-end against isolated SQLite DB clone via proxy + Edge CDP |
| Security & Data-Honesty Audit | **PASS** | Replaced false `ML-DSA-65`/FIPS 204 claims and Home page `14.52 ms` latency claim; separated `ML`, `CVSS`, `EPSS`, `KEV`, `Contextual Risk`, and `SSVC`; CSV formula injection verified blocked |
| Navigation, Shell, Breadcrumbs & Mobile UX | **PASS** | `<Shell>` on all interactive routes, `<BreadcrumbsBar>` + `Back` button, `history.back()/forward()`, `0` horizontal overflow at desktop (`1440x900`) & mobile (`390x844`), working mobile drawer |
| Database Integrity & Preservation (`data/cybersev.db`) | **PASS** | `PRAGMA integrity_check -> [('ok',)]`; baseline row counts strictly preserved |
| Docker & Live PostgreSQL Runtime | **NOT TESTED** | Out of scope for this local SQLite runtime acceptance phase |

---

## 2. Independent Verification & Defects Found / Fixed

Across static analysis, AST/security scans, API proxy probing, and headless Microsoft Edge CDP auditing:

### Fixed in Final Acceptance Phase
1. **Unverified Static Metric on Home Page (`P2` — `frontend/src/app/page.tsx`):**
   - **Defect:** The Home page `"System Evidence"` section displayed `"14.52 ms — Average API latency"` alongside offline ML metrics without clarifying offline scope.
   - **Fix:** Replaced with the verified offline holdout test accuracy from `models/model_registry.json` (`0.6234` across `5,634` test CVEs) and clarified the heading as `"System Evidence (Frozen Offline Capstone Evaluation)"`.
2. **Runtime Proxy Timeout & Method Completeness (`P2` — `frontend/src/app/api/v1/[...path]/route.ts`):**
   - **Defect:** Upstream `fetch()` had no abort timeout and omitted `HEAD`.
   - **Fix:** Added `AbortSignal.timeout(55000)` returning `504 Gateway Timeout` JSON cleanly and added the `HEAD` handler export.
3. **TypeScript `next typegen` Coupling (`P2` — `frontend/src/app/layout.tsx`):**
   - **Defect:** `RootLayout` used `LayoutProps<"/">`, causing `npx tsc --noEmit` to fail whenever `.next/types/` had not been pre-generated.
   - **Fix:** Typed `RootLayout({ children }: { children: React.ReactNode })` so `tsc --noEmit` always succeeds independently.
4. **Raw LaTeX Delimiters in Plain JSX Text (`P3` — `frontend/src/app/system/page.tsx`, `frontend/src/app/explainability/page.tsx`):**
   - **Defect:** Literal `$t=0$` and `$[1,2]$` appeared verbatim in non-math UI copy.
   - **Fix:** Replaced with clean `t=0` and `[1,2]`.

### Verified Prior Audit Fixes (Confirmed Intact)
- ML dependency alignment (`scikit-learn==1.7.2`, `numpy==2.2.6`, `scipy==1.15.3`, `joblib==1.5.2`) in [requirements.txt](../requirements.txt) & `.venv`.
- Standalone launcher [start-standalone.mjs](../frontend/scripts/start-standalone.mjs) and runtime proxy [route.ts](../frontend/src/app/api/v1/%5B...path%5D/route.ts).
- Outermost `CORSMiddleware` ordering in [main.py](../backend/app/main.py), dev `RATE_LIMIT_REQUESTS=240`, and auto-loaded gitignored `.env` `JWT_SECRET_KEY` in [config.py](../backend/app/core/config.py) (`CYBERSEV_SKIP_STARTUP_INIT=1` exempt during pytest).
- Persisted `GET /api/v1/decisions*` ([decisions.py](../backend/app/api/routes/decisions.py)), `GET /api/v1/threat-intelligence/overview` ([threat_intel.py](../backend/app/api/routes/threat_intel.py)), honest SHA-256 / domain-separated SHA-512 integrity labeling ([pqc_service.py](../backend/app/services/pqc_service.py)), and clean [health/page.tsx](../frontend/src/app/health/page.tsx).
- All `25` discovered Next.js routes checked via static link/handler scan (`0` missing href targets, `0` dead `onClick` placeholders) and AST backend route auth check (`only health, ready, metrics, metrics/json, auth/login, auth/register` omit `get_current_user`).
- Protected files `AnalysisForm.tsx` and `DecisionResult.tsx` were preserved without edits.
