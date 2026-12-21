# CYBERSEV-AI 2.0 — Phase 1: Feature Roadmap

**Product Target:** SMB-First Vulnerability Management & Contextual Risk Prioritization Platform  
**Guiding Principle:** Preserve all validated ML/risk/research capabilities while incrementally replacing prototype/hardcoded gaps with real multi-tenant, real-data workflows.

---

## 1. Existing Verified Capabilities (Preserve & Harden)

- Time $t=0$ ML severity classification (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) with leakage shield (`exp3_lr_combined_balanced.joblib`).
- Layer-1 token attribution (`LinearFeatureExplainer`) and Layer-2 triage explanation (`PrioritizationExplainer`).
- FIRST EPSS live + cached client (`epss_client.py`) and CISA KEV catalog client (`kev_client.py`).
- Contextual Risk Engine with 4 configurable policies (`DEFAULT_ENTERPRISE`, `THREAT_CENTRIC`, `ASSET_CENTRIC`, `EQUAL_WEIGHTS`).
- SSVC operational mapping (`ACT`, `ATTEND`, `TRACK*`, `TRACK`) and SLA urgency tiers (`Immediate`, `Urgent`, `High`, `Medium`, `Planned`).
- Remediation queue & pairwise trade-off comparison (`/api/v1/queue`, `/api/v1/queue/compare`).
- Remediation recommendation & compensating controls engine (`RecommendationEngine`).
- Prometheus & JSON telemetry (`/metrics`, `/metrics/json`).

---

## 2. Existing Features to Improve (High Priority)

| Feature | Current State | Target 2.0 Improvement |
|---|---|---|
| **NVD / CVE Enrichment** | Local DB lookup across 5 seeded CVEs only. | Real NVD API 2.0 client with persistent SQLite/DB cache, rate-limit handling, `NVD_API_KEY` support, CWE extraction, and provenance timestamps. |
| **Inference Startup & Artifacts** | Re-parses 2016–2025 NVD JSON and re-fits TF-IDF/OHE on startup. | Serialize fitted `word_vec` and `cpe_enc` artifacts (or `Pipeline`) once while keeping exact `10,267` feature parity. |
| **DB Initialization & Migrations** | Manual `init_db.py`, no Alembic migrations, N+1 queries in queue. | Automatic startup schema/migration check (Alembic), eager SQLAlchemy joins, optional demo seeding strictly flagged `is_simulated_demo_data=True`. |
| **Audit Verification & Integrity** | Simulated SHA-512 string-secret PQC + silent `verified: true` fallback in UI; `audit_logs` unused. | Honest cryptographic signing (HMAC-SHA256 / Ed25519 or real `liboqs` when enabled, never mislabeled), real `audit_logs` persistence on all state mutations, strict UI failure states. |
| **Frontend Data Connectivity** | `/decisions`, `/intelligence`, `/health`, `/audit` use mock/localStorage data; `AnalysisForm` vendor/product mismatch. | Wire every page to real backend DB & `/metrics/json` endpoints; remove silent error-faking fallbacks; fix ESLint errors and self-host fonts for offline builds. |
| **Benchmark Transparency** | `/prioritization/benchmarks` serves legacy Oct 11 120-CVE JSON. | Keep backward-compatible fields while exposing validated Oct 13 150-CVE + 75/75 holdout & ablation results (`ranking_baseline_comparison.csv`, `ablation_results.csv`). |

---

## 3. New SMB-First Product Features to Implement

| Priority | Feature | Description | Dependencies |
|---|---|---|---|
| **P0** | **Multi-Tenant Auth & Organizations** | Organization signup/login, JWT/session auth, API-key support, roles (`Admin`, `Security Analyst`, `Engineer`), strict `org_id` isolation on assets, findings, evaluations, and audit logs. | Alembic migrations, password hashing, auth middleware. |
| **P0** | **Full Asset Management (CRUD + Grouping)** | Create, edit, archive, tag, and filter organizational assets in UI & API; associate software/CPE inventory and exposure attributes. | Auth/Org context, `assets` schema updates. |
| **P0** | **Vulnerability Ingestion Pipelines** | 1) Live CVE lookup/import (NVD 2.0), 2) Scanner imports (Trivy JSON, Grype JSON, SARIF, generic CSV), 3) SBOM imports (CycloneDX / SPDX JSON) mapped to org assets. | NVD 2.0 client, parser modules, deduplication logic. |
| **P1** | **Finding Lifecycle, Assignment & SLA Tracking** | Persistent `Finding` entity linking CVE + Asset + Org with status (`OPEN`, `ASSIGNED`, `IN_PROGRESS`, `REMEDIATION_SUBMITTED`, `VERIFIED_RESOLVED`, `ACCEPTED_RISK`), owner assignment, due dates, and SLA breach calculation. | Auth/Users, Asset-CVE mapping refactor. |
| **P1** | **Remediation Evidence & Verification Workflow** | Engineers submit remediation proof (patch version, PR/ticket link, scan output, notes); analysts/re-scans verify resolution before closing finding; full `audit_logs` trail. | Finding lifecycle, audit logging. |
| **P1** | **Live Analytics & Risk Reduction Dashboard** | Real-time KPIs computed from DB: open findings by severity/urgency, SLA compliance %, mean time to remediate (MTTR), KEV exposure count, and risk score trend over time. | Finding lifecycle, historical risk snapshots. |
| **P2** | **Automated Intelligence Refresh & Alerts** | Background scheduler/CLI job to refresh EPSS & CISA KEV caches, re-score affected org findings, and detect SLA/KEV escalations. | EPSS/KEV clients, finding re-evaluation service. |
| **P2** | **Production Packaging & Deployment Hardening** | Complete `requirements.txt`, Alembic-ready Dockerfiles, fixed Next.js runtime API proxy/URL config, persistent volumes, PostgreSQL compatibility via `DATABASE_URL`. | All backend/frontend services. |

---

## 4. Prioritization & Dependency Graph

```mermaid
flowchart TD
    P1["Phase 1: Audit & Critical Fixes (Done)"] --> P2["Phase 2: Foundation Hardening (DB Migrations, NVD 2.0, Artifact Serialization, Auth/Orgs)"]
    P2 --> P3["Phase 3: Asset Management & Ingestion (Asset CRUD UI, Scanner/SBOM Parsers, Enrichment Pipeline)"]
    P3 --> P4["Phase 4: Triage Workflow & Remediation (Finding Assignment, SLAs, Evidence & Verification, Audit Logs)"]
    P4 --> P5["Phase 5: Analytics, Alerts & Production Hardening (Live Dashboards, Font/Lint/Docker Fixes, Full QA)"]
```
