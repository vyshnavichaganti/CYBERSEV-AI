# CYBERSEV-AI — Demo Data Population & Showcase Implementation Report

**Project:** Cyber Threat Severity Prediction Using Machine Learning (**CYBERSEV-AI**)  
**Target Organization:** `CYBERSEV Demo Organization` (`org_id="org-cybersev-demo"`, `slug="cybersev-demo"`)  
**Database Revision:** `0009_fm14_remove_epss_server_default` (`PRAGMA integrity_check = ok`, `PRAGMA foreign_key_check = []`)  
**Status:** Verified & Complete (Showcases live application workflows with zero hardcoded credentials and zero unrelated-tenant modifications)

---

## 1. Safety Backup & Isolation Controls

Before populating any showcase data, a WAL-consistent online SQLite backup was taken using `sqlite3.Connection.backup()`:
- **Backup file:** `data/cybersev.db.bak.pre_demo_20261227`
- **Isolation guarantees:**
  - All assets, ingestion jobs, SBOM documents/components, findings, remediation workflows, ML risk evaluations, audit certificates/logs, reports, and schedules belong exclusively to `org-cybersev-demo` (`CYBERSEV Demo Organization`).
  - Existing organizations (`14` total organizations preserved in `data/cybersev.db`), users, and prior research/application records remain untouched.
  - Shared `threat_intel_records` rows use global CVE enrichment records, and cleanup (`--cleanup`) leaves shared CVE cache records and unrelated organizations intact.
  - **No hardcoded credentials:** Neither [`demo_seed_service.py`](../backend/app/services/demo_seed_service.py) nor [`seed_demo_data.py`](../scripts/seed_demo_data.py) embeds any password, JWT, or secret key. Optional demo admin creation requires runtime input via `CYBERSEV_DEMO_ADMIN_PASSWORD` or interactive `getpass`.
  - **Frozen ML artifacts & research dataset unchanged:** Confirmed SHA-256 parity (`model_hash_ok: True`, `preproc_hash_ok: True`).

---

## 2. Demo Organization & Synthetic Enterprise Assets

Eight clearly marked (`[DEMO DATA]` / `demo-data`) synthetic enterprise assets were seeded using RFC 5737 `TEST-NET-1` (`192.0.2.0/24`) and RFC 1918 (`10.240.0.0/16`) documentation ranges:

| Asset ID | Name | Type | Environment | Criticality | Internet Facing | Sensitive Data | Hostname | IP Address |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| `PROD-WEB-01` | Public Edge Web & Ingress Server | Web Server | Production | `0.95` | Yes | No | `prod-web-01.demo.internal` | `192.0.2.10` |
| `PROD-API-01` | Core Enterprise API Server | Application Server | Production | `0.92` | Yes | Yes | `prod-api-01.demo.internal` | `192.0.2.20` |
| `PROD-DB-01` | Production Financial Records Database | Database | Production | `0.94` | No | Yes | `prod-db-01.demo.internal` | `10.240.10.15` |
| `CLOUD-APP-01` | Cloud Microservices Container Workload | Cloud Workload | Production | `0.82` | Yes | Yes | `cloud-app-01.demo.internal` | `10.240.20.30` |
| `DEV-BUILD-01` | CI/CD Development Build Server | Development System | Development | `0.25` | No | No | `dev-build-01.demo.internal` | `10.240.90.40` |
| `AUTH-SRV-01` | Enterprise Identity & VPN Gateway | Network device | Production | `0.96` | Yes | Yes | `auth-srv-01.demo.internal` | `192.0.2.5` |
| `STORAGE-01` | Managed File Transfer & Storage Node | Server | Production | `0.85` | Yes | Yes | `storage-01.demo.internal` | `192.0.2.50` |
| `MONITOR-01` | Internal Observability & Telemetry Server | Application Server | Staging | `0.50` | No | No | `monitor-01.demo.internal` | `10.240.40.18` |

---

## 3. Verified Public CVEs, Frozen ML Predictions & Findings Portfolio

All 12 seeded findings come from authentic public CVEs enriched via NVD, FIRST EPSS, and CISA KEV metadata, paired with real inference from the frozen TF-IDF + One-Hot CPE `CyberSevInferencePipeline`. Together they cover all four ML severity classes (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`):

| Asset | CVE ID | CVSS Base & Severity | ML Prediction (Confidence) | EPSS | KEV | Risk Band | Priority | Lifecycle Status |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| `AUTH-SRV-01` | `CVE-2024-3400` | `10.0 CRITICAL` | `HIGH` (`0.4268`) | `0.99999` | Yes | `CRITICAL` | `ACT` | `ASSIGNED` |
| `PROD-API-01` | `CVE-2021-44228` | `10.0 CRITICAL` | `HIGH` (`0.5332`) | `0.99999` | Yes | `CRITICAL` | `ACT` | `DISCOVERED` |
| `STORAGE-01` | `CVE-2023-34362` | `9.8 CRITICAL` | `CRITICAL` (`0.6234`) | `0.99934` | Yes | `CRITICAL` | `ACT` | `IN_PROGRESS` |
| `PROD-WEB-01` | `CVE-2023-25690` | `9.8 CRITICAL` | `HIGH` (`0.4559`) | `0.83968` | No | `CRITICAL` | `ACT` | `VERIFICATION_PENDING` |
| `PROD-WEB-01` | `CVE-2023-44487` | `7.5 HIGH` | `HIGH` (`0.6607`) | `0.99999` | Yes | `CRITICAL` | `ACT` | `DISCOVERED` |
| `DEV-BUILD-01` | `CVE-2024-3094` | `10.0 CRITICAL` | `HIGH` (`0.4348`) | `0.90900` | No | `CRITICAL` | `ACT` | `CLOSED` |
| `CLOUD-APP-01` | `CVE-2024-1086` | `7.8 HIGH` | `HIGH` (`0.7959`) | `0.28455` | Yes | `HIGH` | `ACT` | `DISCOVERED` |
| `CLOUD-APP-01` | `CVE-2024-21626` | `8.6 HIGH` | `HIGH` (`0.5450`) | `0.19076` | No | `HIGH` | `ATTEND` | `VERIFIED` |
| `MONITOR-01` | `CVE-2024-11846` | `6.1 MEDIUM` | `MEDIUM` (`0.8370`) | `0.00396` | No | `MODERATE` | `TRACK` | `DISCOVERED` |
| `MONITOR-01` | `CVE-2024-11357` | `5.9 MEDIUM` | `MEDIUM` (`0.7102`) | `0.00350` | No | `MODERATE` | `TRACK` | `DISCOVERED` |
| `PROD-DB-01` | `CVE-2022-21247` | `2.7 LOW` | `LOW` (`0.9375`) | `0.00708` | No | `MODERATE` | `TRACK*` | `DISCOVERED` |
| `PROD-DB-01` | `CVE-2024-20910` | `3.0 LOW` | `LOW` (`0.5406`) | `0.00330` | No | `MODERATE` | `TRACK*` | `DISCOVERED` |

### Standalone `/analyze` Evaluations & Signed Audit Certificates

Four standalone `RiskEvaluationRecord` analyses + HMAC-SHA512 `AuditCertificateRecord` entries were executed across all 4 ML classes:
1. `CVE-2023-34362` on `STORAGE-01`: ML `CRITICAL` (`0.6562`), Band `CRITICAL`, Priority `ACT`
2. `CVE-2021-44228` on `PROD-API-01`: ML `HIGH` (`0.6309`), Band `CRITICAL`, Priority `ACT`
3. `CVE-2024-11846` on `MONITOR-01`: ML `MEDIUM` (`0.8714`), Band `MODERATE`, Priority `TRACK`
4. `CVE-2022-21247` on `PROD-DB-01`: ML `LOW` (`0.8956`), Band `MODERATE`, Priority `TRACK*`

---

## 4. Scanner Ingestion, Cross-Scanner Deduplication & SBOM Correlation

### Scanner Ingestion (`11` jobs: `7` Trivy + `4` Grype)
- **Trivy (`7` files):** `demo-trivy-prod-web.json`, `demo-trivy-prod-api.json`, `demo-trivy-auth-srv.json`, `demo-trivy-cloud-app.json`, `demo-trivy-dev-build-initial.json`, `demo-trivy-dev-build-verify.json` (clean follow-up scan showing `xz-utils` patched from `5.6.0` to `5.6.1`), and `demo-trivy-monitor.json`.
- **Grype (`4` files):** `demo-grype-prod-web.json`, `demo-grype-storage.json`, `demo-grype-cloud-app.json`, and `demo-grype-prod-db.json`.
- **Cross-scanner deduplication:** `CVE-2023-25690` (`apache2 2.4.55-1` on `PROD-WEB-01`) was ingested via both `demo-trivy-prod-web.json` and `demo-grype-prod-web.json` and cleanly deduplicated into a single `FindingRecord` (`VERIFICATION_PENDING`).

### SBOM Ingestion (`2` documents, `7` components)
- **CycloneDX 1.5 (`demo-cyclonedx-prod-api.json`, `PROD-API-01`):** `log4j-core 2.14.1` -> `MATCHED_VULNERABLE` (`EXACT_CPE_VERSION`); `spring-boot-starter-web 3.2.0` & `requests 2.32.3` -> `UNRESOLVED` (`CPE_PURL_LOCAL_LOOKUP`); `demo-internal-telemetry-sdk 1.0.0` -> `UNRESOLVED` (`NONE`, custom internal library).
- **SPDX 2.3 (`demo-spdx-cloud-app.json`, `CLOUD-APP-01`):** `runc 1.1.11`, `openssl 3.0.13`, `prometheus-client 0.20.0` -> `UNRESOLVED` (`CPE_PURL_LOCAL_LOOKUP`).

---

## 5. Remediation Lifecycle, Reporting & Persisted Demo Counts

### Persisted Row Counts (`get_demo_summary`)
- `users`: `1` (ephemeral showcase user attached at runtime; no password stored in repo)
- `assets`: `8` (`Production: 6`, `Development: 1`, `Staging: 1`)
- `ingestion_jobs`: `13` (`11` scan + `2` SBOM)
- `sbom_documents`: `2`
- `sbom_components`: `7` (`6` unresolved)
- `findings`: `12` (`10` active/open across `DISCOVERED`, `ASSIGNED`, `IN_PROGRESS`, `VERIFICATION_PENDING`, `VERIFIED`; `1` `CLOSED` via automated clean Trivy verification on `DEV-BUILD-01`)
- `remediation_assignments`: `5`
- `remediation_evidence`: `3`
- `verification_records`: `2` (`1` manual `VERIFIED_FIXED` on `CLOUD-APP-01`, `1` scanner-verified `CLOSED` on `DEV-BUILD-01`)
- `risk_evaluations`: `4`
- `audit_certificates`: `4`
- `audit_logs`: `39`
- `generated_reports`: `3` (`EXECUTIVE_SECURITY_POSTURE` PDF, `VULNERABILITY_ASSESSMENT` CSV, `REMEDIATION_SLA_PERFORMANCE` JSON)
- `report_schedules`: `1` (`[DEMO DATA] Weekly Executive Security Posture`, `WEEKLY`, `PDF`)
- `notifications`: `5`

### Analytics Security Posture KPI Parity (`GET /api/v1/analytics/security-posture`)
- `total_assets: 8`, `active_assets: 8`, `total_findings: 12`, `open_findings: 10`, `critical_findings: 4` (active), `total_critical_findings: 5`, `high_risk_findings: 6`, `kev_listed_findings: 5`, `high_epss_findings: 6`, `overdue_remediation_items: 0`, `sla_breaches: 0`, `verified_fixes: 2`, `resolved_findings: 2`, `closed_findings: 1`, `unresolved_sbom_components: 6`, `total_ingestion_jobs: 13`.

### Idempotency Verification
Running `scripts/seed_demo_data.py --seed` a second time immediately after initial seeding returned:
- `assets_created=0`, `scan_jobs_executed=0`, `sbom_jobs_executed=0`, `remediation_actions=0`, `evaluations_created=0`, `reports_created=0`, `schedules_created=0` (`0` duplicate records created).

---

## 6. Showcase Fixes Discovered & Resolved During Visual Audit

1. **Asset Inventory Finding Counts (`frontend/src/app/assets/page.tsx`, `frontend/src/types/api.ts`):** Asset rows and detail drawers previously read `finding_count` / `kev_finding_count` / `ingestion_job_count`, displaying `0` even when `Max Risk > 0`. Updated to consume the canonical backend keys (`open_findings_count ?? finding_count ?? vulnerability_count ?? 0`, `kev_findings_count ?? kev_finding_count ?? 0`, `scan_count ?? ingestion_job_count ?? 0`).
2. **Prioritization Queue Data Source (`backend/app/api/routes/queue.py`):** `_build_queue_from_db()` previously queried only legacy `VulnerabilityAssetMapping` rows, leaving `/queue` empty (`0` items) for scanner/SBOM `FindingRecord` data. Updated `_build_queue_from_db()` to query active `FindingRecord` rows scoped to `org_id` alongside un-duplicated legacy mappings; `/queue` now displays all `10` active demo findings (`Immediate: 6`, `Medium: 4`).
3. **Reports Layout Overflow (`frontend/src/app/reports/page.tsx`):** Fixed `Asset / Severity` grid wrapper (`md:grid-cols-6`, `min-w-0`) so `/reports` stays within `1440px` without horizontal overflow.
4. **Decisions API Hint Formatting (`frontend/src/app/decisions/page.tsx`):** Removed literal markdown backticks rendered in the empty/helper text.

---

## 7. Verification Evidence

### Automated Test & Build Results
- **Isolated Seeder & Cleanup Integration Test (`tests/test_demo_seed.py`):** `1 passed in 14.34s` (verified idempotency, 4 ML classes, remediation states, Trivy+Grype deduplication, analytics parity, HMAC-SHA512 verification, and reversible cleanup preserving unrelated orgs and shared CVEs).
- **Full Backend Regression Suite (`.venv` Python 3.11.9):** `277 passed, 1 warning, 27 subtests passed in 148.03s` (exit code `0`).
- **Frozen Research Validation Suite (Python 3.10.9, `tests/test_research_validation.py`):** `6 passed in 2.21s` (exit code `0`).
- **TypeScript (`npx tsc --noEmit`) & ESLint (`npm run lint`):** Passed with `0` errors (exit code `0`).
- **Frontend Production Build (`NODE_ENV=production npm run build`):** Passed in `36s` (exit code `0`; `Compiled successfully in 3.0s`, `Finished TypeScript in 15.3s`, `Generating static pages using 11 workers (23/23) in 2.5s`).

### Live Full-Stack & Chromium CDP Showcase Verification
- **Console / Runtime / Network Errors:** `console_errors: 0`, `runtime_exceptions: 0`, `network_errors: 0`.
- **Desktop (`1440x900`) — 15 routes checked (`overflow: false`, `scrollW <= 1440`):** `/dashboard`, `/assets`, `/scans`, `/sbom`, `/analyze`, `/decisions`, `/findings`, `/queue`, `/intelligence`, `/remediation`, `/analytics`, `/analytics/remediation`, `/reports`, `/audit`, `/health`.
- **Mobile (`390x844`) — 6 routes checked (`overflow: false`, `scrollW == 390`):** `/dashboard`, `/assets`, `/findings`, `/remediation`, `/analytics`, `/health`.
- **Cross-Organization Isolation (`404` enforced):** Cross-org access from a separate organization returned `404` on demo asset, finding, and report endpoints.
- **Report Export Downloads (`200 OK`):** JSON (`6183 B`), CSV (`2318 B`), PDF (`2759 B`).
- **Visual Showcase Screenshots Captured (16 artifacts):**
  - Desktop: `demo_dashboard_desktop.png`, `demo_assets_desktop.png`, `demo_scans_desktop.png`, `demo_sbom_desktop.png`, `demo_analyze_desktop.png`, `demo_decisions_desktop.png`, `demo_findings_desktop.png`, `demo_queue_desktop.png`, `demo_intelligence_desktop.png`, `demo_remediation_desktop.png`, `demo_analytics_desktop.png`, `demo_reports_desktop.png`, `demo_audit_desktop.png`, `demo_health_desktop.png`
  - Mobile (`390x844`): `demo_dashboard_mobile390.png`, `demo_findings_mobile390.png`

---

## 8. Operator Usage: Seeding, Showcase Access & Cleanup

### Seed Idempotently (Without Creating an Admin Account)
```powershell
.\.venv\Scripts\python.exe scripts\seed_demo_data.py --seed
```

### Seed With a Runtime Admin Account (Password Prompted or Provided via Env Var)
```powershell
.\.venv\Scripts\python.exe scripts\seed_demo_data.py --seed --create-admin --admin-email demo.admin@example.local --admin-name "Demo Security Admin"
```
Log in at `http://127.0.0.1:3000/login` using the runtime email and password you supplied, or register a fresh user on `/login`.

### Inspect Current Demo Organization Counts
```powershell
.\.venv\Scripts\python.exe scripts\seed_demo_data.py --summary
```

### Reversible Org-Scoped Cleanup
Remove all demo assets, ingestion jobs, SBOM records, findings, remediation history, risk evaluations, audit records, reports, and schedules for `org-cybersev-demo` while keeping unrelated organizations and shared CVE cache records intact:
```powershell
# Keep CYBERSEV Demo Organization shell & users, wipe all demo artifacts:
.\.venv\Scripts\python.exe scripts\seed_demo_data.py --cleanup

# Also delete CYBERSEV Demo Organization & its demo user accounts:
.\.venv\Scripts\python.exe scripts\seed_demo_data.py --cleanup --delete-org
```

---

## 9. Known Limitations & Transparent Disclosures

1. **Prioritization Queue Badge Label (`frontend/src/app/queue/page.tsx`):** `queue/page.tsx` currently displays the label `ML: <predicted_severity>`, whereas [`backend/app/api/routes/queue.py`](../backend/app/api/routes/queue.py) sets `predicted_severity` using authoritative published CVSS severity first when available (falling back to ML severity only when CVSS is absent). Left unchanged to avoid altering existing `/queue` API response contracts during demo preparation.
2. **KEV Status (`CACHED_UNSYNCED`):** When the local environment boots offline or without a fresh admin sync trigger, KEV readiness reports cached catalog freshness until an operator runs a KEV catalog sync on `/intelligence`.
3. **Demo vs. Production Separation:** Every demo asset uses `[DEMO DATA]` descriptions, `demo-data` tags, `.demo.internal` hostnames, and RFC test/private IP ranges so evaluators can unmistakably separate showcase records from real tenant data.
