# Cyber Threat Severity Prediction Using Machine Learning

**Web Application:** CYBERSEV-AI (CYBERSEV-AI 2.0)  
**Repository:** `CYBERSEV-AI` (repository root)  
**Document Type:** Final Academic Capstone Project Report  
**Report Date:** December 9, 2026  

---

## Abstract

Vulnerability management teams face severe remediation bottlenecks as annual Common Vulnerabilities and Exposures (CVE) disclosures grow rapidly while Common Vulnerability Scoring System (CVSS) base scores frequently lag initial public disclosure and remain blind to real-world exploitation likelihood and organizational asset criticality. This project—**Cyber Threat Severity Prediction Using Machine Learning**, realized through the **CYBERSEV-AI** platform—investigates and implements a decoupled, explainable, and enterprise-ready vulnerability decision intelligence architecture.

First, a leakage-free supervised Natural Language Processing (NLP) model operating strictly at advisory disclosure time ($t = 0$) classifies textual vulnerability descriptions and Common Platform Enumeration (CPE) vendor/product metadata into four CVSS v3.1 severity tiers (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`). Across 10 candidate model baselines and controlled feature ablations evaluated on an untouched temporal holdout partition (`TEST` 2023–2025, $N = 5,634$), the frozen production **Class-Weighted Logistic Regression (Word TF-IDF $[1,2]$ + One-Hot CPE, $10,267$ features)** model (`exp3_lr_combined_balanced`) achieves **62.34% accuracy**, **0.4842 Macro-F1**, **0.6187 Weighted-F1**, **0.4670 Balanced Accuracy**, and **0.4253 Ordinal MAE** (selected via **0.5017 Validation Macro-F1** on 2022 disclosures), while emitting zero target-leakage warnings and providing exact mathematical feature-token attributions ($\beta_{j,c} \cdot x_j$).

Second, separating intrinsic severity from operational threat and asset posture enables downstream enrichment with **NVD API 2.0**, **FIRST EPSS** (30-day exploitation probability), and **CISA KEV** (confirmed active exploitation), unified inside a deterministic multi-policy **Contextual Risk Engine** and **Stakeholder-Specific Vulnerability Categorization (SSVC)** triage layer. On an audited $150$-CVE prioritization benchmark cohort mapped across enterprise asset archetypes, contextual prioritization achieves **0.8887 Policy NDCG@10** and **0.8000 Precision@10** while capturing **10/10** KEV vulnerabilities in the top 10—outperforming CVSS-only (**0.4680 NDCG@10**, **5/10** KEV) and asset-blind CISA rule-based promotion (**0.6807 NDCG@10**); removing asset context degrades NDCG@10 by **$-0.1325$**.

Third, the academic ML engine is integrated into a full-stack multi-tenant platform built with **FastAPI**, **SQLAlchemy** (`23` normalized tables across `4` reversible Alembic revisions), and **Next.js 16.5.1 (React 19, TypeScript, Tailwind CSS v4)** supporting JWT authentication (`bcrypt`), Role-Based Access Control (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`), Trivy/Grype scanner ingestion, CycloneDX/SPDX SBOM parsing, a 13-state remediation lifecycle with SLA tracking and verification rules, live analytics, PDF/CSV/JSON reporting, and tamper-evident audit logging. End-to-end validation passes **144 / 144 automated backend tests**, TypeScript/ESLint/production standalone builds across all **25 frontend routes**, and headless Microsoft Edge CDP verification with zero console or proxy fetch errors.

---

## 1. Introduction

Modern software ecosystems rely on layered open-source packages, cloud workloads, and containerized infrastructure. Whenever a new CVE is published by a CVE Numbering Authority (CNA) or the National Vulnerability Database (NVD), Security Operations Centers (SOCs) and Product Security teams must decide rapidly which vulnerabilities demand emergency out-of-band patching (`ACT`), scheduled maintenance (`ATTEND`), or routine monitoring (`TRACK` / `TRACK*`).

However, relying solely on numeric CVSS base scores causes systematic triage distortion:
1. **Scoring Latency at $t = 0$:** Newly disclosed advisories frequently appear with unstructured prose descriptions and target CPE metadata before formal NVD CVSS analyst vectors are finalized.
2. **Severity $\neq$ Exploitability $\neq$ Business Risk:** Empirical vulnerability research (Jacobs et al., ACM DTRAP 2021; Spring et al., CMU SEI/CERT-CC 2021; Koscinski et al., ACM CCS / arXiv:2508.13644, 2025) establishes that intrinsic CVSS severity, 30-day exploitation probability (EPSS), and stakeholder triage actionability (SSVC) measure distinct dimensions and frequently diverge in real-world triage.
3. **Lack of Asset Context and Workflow Traceability:** Asset-blind scanners routinely generate duplicate alerts across tools and escalate severe-on-paper flaws located in isolated test sandboxes above actively targeted vulnerabilities on internet-facing production databases.

**CYBERSEV-AI** resolves these gaps by cleanly decoupling:
1. **$t = 0$ ML Severity Prediction & Local Linear XAI** (advisory text + CPE metadata only, verified zero leakage),
2. **Live Threat Intelligence Enrichment** (NVD API 2.0, FIRST EPSS, CISA KEV with explicit `LIVE` / `CACHED` / `STALE` / `UNAVAILABLE` provenance),
3. **Policy-Configurable Contextual Risk & SSVC Prioritization**, and
4. **Enterprise Vulnerability Operations** (Asset Inventory, Scanner/SBOM Ingestion, Finding Correlation, 13-state Remediation Lifecycle, SLA Engine, Multi-Format Reporting, and Organization-Isolated RBAC).

---

## 2. Problem Statement

Conventional vulnerability triage workflows fail small-to-midsize security teams and academic prototypes alike due to five structural failures:
1. **Disclosure-Time Blind Spots:** Before NVD analysts assign a structured CVSS v3.1 vector, raw security advisories contain no numerical severity rating.
2. **Conflation of Severity, Likelihood, and Risk:** Treating a high CVSS score—or even an asset-blind KEV flag—as universal remediation priority wastes finite engineering hours on non-exposed systems.
3. **Circular and Opaque Evaluation:** Academic severity models frequently leak post-triage attributes (CVSS sub-scores, vectors, reference URLs, or EPSS/KEV) into training features or use black-box models without token-level analyst explainability.
4. **Disconnected Academic Notebooks:** Published vulnerability classifiers rarely bridge model evaluation to persistent multi-tenant workflows covering scanner ingestion, SBOM dependency resolution, SLA governance, verification gates, and audit compliance.

---

## 3. Objectives

1. **Zero-Leakage $t = 0$ Severity Classification:** Train, compare, and serialize an auditable ML pipeline using strictly disclosure-time advisory text and CPE vendor/product context under strict temporal partitioning (`TRAIN` 2016–2021 $\rightarrow$ `VAL` 2022 $\rightarrow$ `TEST` 2023–2025).
2. **Faithful Dual-Layer Explainability:** Provide exact linear token contributions ($\beta_{j,c} \cdot x_j$) for ML severity predictions alongside factor-level prioritization decomposition for triage analysts.
3. **Context-Aware Multi-Policy Prioritization:** Fuse ML severity, FIRST EPSS probability, CISA KEV status, and environmental asset posture into deterministic contextual risk scoring (`[0.0, 1.0]`, UI `0–100`) and SSVC decisions (`ACT`, `ATTEND`, `TRACK*`, `TRACK`), validated via non-circular benchmarks and controlled ablations.
4. **Full-Stack SMB Vulnerability Management Platform:** Implement multi-tenant authentication, RBAC, asset inventory, Trivy/Grype and CycloneDX/SPDX ingestion, finding deduplication, a verified remediation lifecycle with configurable SLAs, real-data analytics, and PDF/CSV/JSON reporting.
5. **Scientific Honesty & Reproducibility:** Report exact holdout metrics—including minority-class weaknesses (`LOW` severity) and infrastructure boundaries (`NOT TESTED` live Docker/PostgreSQL runtimes)—without metric inflation or synthetic dashboard fabrication.

---

## 4. Literature Review

A verification audit of relevant peer-reviewed cybersecurity, threat intelligence, severity prediction, and XAI works (superseding unverified entries in the earlier Phase 1 literature note [literature_review.md](literature_review.md)) grounds the design of CYBERSEV-AI:

| # | Authors & Venue (Verified) | Core Contribution | Gap Addressed by CYBERSEV-AI |
|---|---|---|---|
| 1 | **Jacobs et al. (ACM DTRAP, 2021)** — *Exploit Prediction Scoring System (EPSS)* (`10.1145/3436242`) | Introduces data-driven exploitation probability modeling for CVEs (originally modeling a 12-month exploitation window post-disclosure; later extended to 30-day updates). | Models exploitation probability only; omits intrinsic $t = 0$ severity and internal asset context. |
| 2 | **Jacobs et al. (WEIS / IEEE EuroS&PW, 2023)** — *EPSS v3* | Expands EPSS with community OSINT/CISA KEV/telemetry inputs across ~1,500 features (`82%` performance gain over prior EPSS iteration). | Likelihood scores remain independent of internal organizational host exposure. |
| 3 | **Spring et al. (CMU SEI / CERT-CC, WEIS, 2021)** — *SSVC* | Introduces Stakeholder-Specific Vulnerability Categorization decision trees mapping exploitation & exposure into actionable tiers (`Act`, `Attend`, `Track*`, `Track`). | Decision framework without built-in NLP severity estimation or automated multi-scanner database workflows. |
| 4 | **Koscinski et al. (ACM CCS / arXiv:2508.13644, 2025)** — *Conflicting Scores, Confusing Signals* | Empirical study across `600` Microsoft Patch Tuesday CVEs comparing CVSS, SSVC, EPSS, and Exploitability Index, exposing triage divergence across frameworks. | Empirical comparison study without a deployable asset-aware triage platform. |
| 5 | **Han et al. (IEEE ICSME, 2017)** — *Learning to Predict Severity of Software Vulnerability Using Only Vulnerability Description* | Uses natural-language CVE descriptions with deep neural representations to predict vulnerability severity levels directly from prose. | Static severity modeling without real-time EPSS/KEV intelligence, asset exposure, or token-level audit trails. |
| 6 | **Spanos & Angelis (J. Systems & Software, 2018)** (`10.1016/j.jss.2018.09.039`) | Multi-target text-mining classification estimating CVSS vulnerability characteristics and derived severity across `99,091` NVD records. | Focuses on static NVD descriptions without operational exploitability or remediation SLA governance. |
| 7 | **Elbaz, Rilling, & Morin (ARES, 2020)** — *Fighting N-Day Vulnerabilities with Automated CVSS Vector Prediction at Disclosure* | Automates CVSS vector prediction directly from human-readable advisory descriptions at disclosure time. | Predicts CVSS components without integrating organization asset posture, SBOMs, or remediation verification. |
| 8 | **Vasireddy, Dale, & Li (IEEE RWS, 2023)** — *CVSS Base Score Prediction Using an Optimized ML Scheme* | Applies Doc2Vec and Bayesian-optimized neural networks to predict CVSS Base Scores from vulnerability text. | Static scoring prediction without asset-context prioritization or SOC remediation lifecycle. |
| 9 | **Lim & Kim (IEEE Access Vol. 13, 2025)** — *Multi-Modal ML for Automated CVSS Severity Prediction* | Combines GraphCodeBERT, TF-IDF fusion, and LightGBM/ordinal regression (`66.6%` accuracy, `78.0%` CRITICAL F1) for conservative severity classification. | Requires source code context and lacks multi-tenant scanner/SBOM ingestion and remediation workflows. |
| 10 | **Lundberg & Lee (NeurIPS, 2017)** — *A Unified Approach to Interpreting Model Predictions* (SHAP) | Unifies additive feature attribution frameworks using game-theoretic Shapley properties for transparent ML explanation. | General-purpose XAI formalism; CYBERSEV-AI implements exact analytical linear weights ($\beta_{j,c} \cdot x_j$) alongside factor-level prioritization cards. |

*(Methodological Note: Prior research such as Lim & Kim (2025) and Spanos & Angelis (2018) evaluated different NVD timeframes, target formulations, or source-code modalities, whereas CYBERSEV-AI enforces strict leak-free $t = 0$ text+CPE temporal splits across `2016–2025` with cross-split duplicate purging.)*

---

## 5. Existing System vs. Proposed System

### 5.1 Limitations of Traditional / Existing Systems
- **CVSS-Only Triage:** Treats theoretical maximum impact/exploitability as immediate patch urgency; misses 50% of active KEVs in Top-10 capacity benchmarks (`0.4680` Policy NDCG@10).
- **Rule-Based CISA KEV Promotion Alone:** Escalates any KEV vulnerability regardless of network exposure, data sensitivity, or dev/sandbox isolation (`0.6807` Policy NDCG@10).
- **Unstructured Scanner Silos:** Raw Trivy/Grype JSON outputs and CycloneDX/SPDX SBOMs remain siloed, creating duplicate work items without organization isolation, SLA enforcement, or verification evidence.
- **Unexplained Academic Prototypes:** Prior academic codebases stopped at Jupyter scripts or unauthenticated single-page forms without RBAC, database migrations, or live runtime verification.

### 5.2 Proposed System (CYBERSEV-AI 2.0)
CYBERSEV-AI provides a cohesive pipeline:
1. **Strict $t = 0$ ML Prediction Layer:** Evaluates advisory text + CPE vendor/product through frozen `exp3_lr_combined_balanced` (`10,267` sparse features) with SHA-256 integrity checks and Forbidden Metric Injection protection.
2. **Real-Time & Cached Intelligence Layer:** Enriches CVEs via NVD API 2.0, FIRST EPSS, and CISA KEV (`1,739` baseline catalog entries; live sync supported) with explicit freshness provenance (`LIVE`, `CACHED`, `STALE`, `UNAVAILABLE`).
3. **Contextual Risk & SSVC Engine:** Combines ML severity, EPSS + KEV threat factor, and composite Asset Impact ($0.05\text{--}1.00$) under 4 configurable policies (`DEFAULT_ENTERPRISE`, `THREAT_CENTRIC`, `ASSET_CENTRIC`, `EQUAL_WEIGHTS`).
4. **Enterprise Ingestion & Correlation:** Normalizes Trivy JSON, Grype JSON, CycloneDX JSON, and SPDX JSON uploads via deterministic `correlation_key` deduplication (`uq_findings_org_corr_key`).
5. **Verified Remediation Lifecycle & Analytics:** Enforces a 13-state transition graph, immutable SHA-256 evidence uploads, scanner/manual verification gates before `CLOSED`, formal `ADMIN`-approved risk acceptance, org-scoped analytics, and PDF/CSV/JSON report generation.

---

## 6. Requirements Specification

### 6.1 Functional Requirements
- **FR1 — CVE & Advisory Analysis:** Support single-CVE NVD lookup (`GET /api/v1/cve/{cve_id}`), $t = 0$ ML severity inference (`POST /api/v1/predict`, `POST /api/v1/analyze`), and persisted decision history (`GET /api/v1/decisions`).
- **FR2 — Dual-Layer Explainability:** Output top supporting (`+`) and counter (`-`) feature tokens (`POST /api/v1/explain`) and queue-level escalating/mitigating risk cards (`GET /api/v1/queue`, `POST /api/v1/queue/compare`).
- **FR3 — Organization-Scoped Asset Inventory:** Create, inspect, update, filter, search, paginate, and soft-archive assets (`GET/POST/PATCH/DELETE /api/v1/assets`) with duplicate prevention (`409`).
- **FR4 — Scanner & SBOM Ingestion:** Upload, validate, asynchronously parse, and retry Trivy, Grype, CycloneDX, and SPDX JSON files (`POST /api/v1/scans/{trivy,grype}`, `POST /api/v1/sbom/{cyclonedx,spdx}`) without fabricating unverified CVE matches.
- **FR5 — Remediation & Governance:** Assign findings, compute and pause/resume org-configurable SLAs (`CRITICAL: 24h`, `HIGH: 7d`, `MEDIUM: 30d`, `LOW: 90d`), submit immutable evidence attachments, enforce verification outcomes (`VERIFIED_FIXED`, `STILL_VULNERABLE`, `INSUFFICIENT_EVIDENCE`, `FALSE_POSITIVE_CONFIRMED`), approve expiring risk acceptances, and generate notifications.
- **FR6 — Analytics & Reporting:** Compute org-scoped security posture KPIs, risk trends, SBOM exposure, threat intel freshness, and export PDF (`fpdf2`), formula-safe CSV, and JSON reports alongside saved schedules.

### 6.2 Non-Functional & Security Requirements
- **Tenant Isolation:** Every business query strictly filters by authenticated `current_user.org_id` extracted from HS256 JWT + DB active verification.
- **Role-Based Access Control (RBAC):** Three enforced backend roles (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`).
- **Target Leakage Immunity:** ML endpoints reject forbidden post-triage fields (`cvss*`, `epss`, `cisa_kev`) with `HTTP 400`.
- **Upload & Export Security:** `.json` and evidence files undergo extension, MIME, byte-limit, JSON depth (`<= 32`), magic-byte signature, `os.path.commonpath` path-jail, and SHA-256 checks; CSV exports neutralize leading formula characters (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **Production Configuration Safety:** `ENVIRONMENT=production` fails startup if `JWT_SECRET_KEY` is weak/default, CORS contains `*`, or Swagger docs remain enabled without opt-in.

---

## 7. System Architecture & Technology Stack

### 7.1 Technology Stack (Verified)
- **Frontend:** Next.js `16.5.1` (`output: "standalone"`, Turbopack), React `19.2.8`, TypeScript `5`, Tailwind CSS v4, Recharts `3.10.1`, Lucide React `1.39.0`.
- **Same-Origin Runtime Proxy:** Next.js App Router dynamic handler [route.ts](../frontend/src/app/api/v1/%5B...path%5D/route.ts) forwarding `GET/POST/PUT/PATCH/DELETE/OPTIONS/HEAD` to `BACKEND_INTERNAL_URL` (default `http://127.0.0.1:8000`) with `55s` abort timeout and HTTP status/cookie preservation.
- **Backend:** Python `3.11.9`, FastAPI `0.162.5`, Starlette `1.7.0`, Uvicorn, Pydantic v2, PyJWT, bcrypt, `python-multipart`, `fpdf2 2.8.9`.
- **Database & Migrations:** SQLAlchemy ORM + Alembic (`0001_phase2_foundation` $\rightarrow$ `0004_phase5_reporting`), SQLite (`WAL` mode + `PRAGMA foreign_keys=ON`) in development, PostgreSQL `psycopg[binary] 3.3.10` DDL & connection-pool ready.
- **Machine Learning:** `scikit-learn==1.7.2`, `numpy==2.2.6`, `scipy==1.15.3`, `joblib==1.5.2` (strictly pinned to match frozen model serialization).

### 7.2 High-Level Architecture Diagram

```mermaid
flowchart LR
    User["Security Analyst / Admin / Viewer Browser"] -->|"Same-Origin /api/v1/* & SSR"| Next["Next.js 16.5.1 Standalone UI (25 Routes + Runtime Proxy)"]
    Next -->|"HTTP JSON / Multipart + Bearer JWT"| MW["FastAPI Middleware: CORSMiddleware -> RateLimit -> RequestLogging -> SecurityHeaders"]
    MW --> Auth["Auth & RBAC Guard (bcrypt + PyJWT HS256)"]
    Auth --> API["24 FastAPI Routers (/api/v1/*)"]

    API --> ML["CyberSevInferencePipeline (Frozen sklearn 1.7.2 + SHA-256 Checksum)"]
    ML --> XAI1["LinearFeatureExplainer (Layer-1 Token Attribution)"]

    API --> Ing["Parsers: Trivy, Grype, CycloneDX, SPDX + Correlation Engine"]
    API --> TI["Threat Intel: NVD 2.0, FIRST EPSS, CISA KEV, CWE Registry"]
    API --> Risk["Contextual Risk & SSVC Engine + PrioritizationExplainer"]
    API --> Rem["Remediation Lifecycle, SLA Engine, Evidence & Verification"]
    API --> Rep["Analytics & fpdf2/CSV/JSON Reporting + Audit Service"]

    ML --> DB[("SQLite / PostgreSQL (23 Normalized Tables, org_id Scoped)")]
    Ing --> DB
    TI --> DB
    Risk --> DB
    Rem --> DB
    Rep --> DB
```

---

## 8. UML Diagrams

### 8.1 Use Case Diagram

```mermaid
flowchart LR
    Viewer(["VIEWER"])
    Analyst(["SECURITY_ANALYST"])
    Admin(["ADMIN"])

    Viewer --> UC1["View Dashboard, Posture Analytics & Remediation Analytics"]
    Viewer --> UC2["Inspect Assets, Findings, Threat Intel & Risk Explanations"]
    Viewer --> UC3["Download Org-Scoped PDF / CSV / JSON Reports"]

    Analyst --> UC4["Analyze CVEs via ML + NVD/EPSS/KEV & Compare Policies"]
    Analyst --> UC5["Upload Trivy / Grype Scans & CycloneDX / SPDX SBOMs"]
    Analyst --> UC6["Triage, Assign, Submit Evidence & Verify Findings"]
    Analyst -.->|"Inherits Read Access"| Viewer

    Admin --> UC7["Register Org, Create Users & Manage RBAC Roles"]
    Admin --> UC8["Create / Archive Assets & Configure Org SLA Policies"]
    Admin --> UC9["Approve / Reject Risk Acceptance & View Audit Logs"]
    Admin -.->|"Inherits Analyst Access"| Analyst
```

### 8.2 Analysis & Prioritization Sequence Diagram (`POST /api/v1/analyze`)

```mermaid
sequenceDiagram
    autonumber
    actor Analyst
    participant UI as Next.js Proxy (/api/v1/analyze)
    participant API as FastAPI analyze.py
    participant Guard as validate_no_forbidden_ml_inputs
    participant ML as CyberSevInferencePipeline (t=0)
    participant TI as EPSSClient & KEVClient
    participant Risk as Risk & SSVC Engine
    participant PQC as PQCSubsystem & AuditService
    participant DB as SQLite/PostgreSQL

    Analyst->>UI: Submit advisory text, optional CPE & asset_id
    UI->>API: POST /api/v1/analyze (Bearer JWT)
    API->>Guard: Check payload for leaked CVSS/EPSS/KEV metrics
    Guard-->>API: Validated (or HTTP 400 FORBIDDEN_INPUT)
    API->>ML: predict_advisory(description, vendor, product)
    ML-->>API: Predicted severity, probs, top +/- tokens (~3.56 ms warm ML)
    API->>TI: Fetch EPSS score + check CISA KEV catalog
    TI-->>API: EPSS + KEV + explicit provenance (LIVE/CACHED/STALE/UNAVAILABLE)
    API->>Risk: calculate_contextual_risk + SSVC + SLA + recommendations
    Risk-->>API: Score [0.0, 1.0], ACT/ATTEND/TRACK*/TRACK, SLA days
    API->>PQC: Generate canonical SHA-256 & domain-separated SHA-512 integrity payload
    API->>DB: Persist VulnerabilityRecord, ThreatIntelRecord, RiskEvaluationRecord, AuditLogRecord
    API-->>UI: DecisionResponse JSON
    UI-->>Analyst: Render prediction, XAI chart, SSVC, recommendations & audit cert
```

### 8.3 Finding Remediation Lifecycle State Diagram

```mermaid
stateDiagram-v2
    [*] --> DISCOVERED: Scan / SBOM Ingestion
    DISCOVERED --> TRIAGED
    DISCOVERED --> ASSIGNED
    DISCOVERED --> BLOCKED
    DISCOVERED --> DEFERRED
    DISCOVERED --> ACCEPTED_RISK
    DISCOVERED --> FALSE_POSITIVE
    TRIAGED --> ASSIGNED
    TRIAGED --> IN_PROGRESS
    TRIAGED --> BLOCKED
    ASSIGNED --> IN_PROGRESS
    IN_PROGRESS --> FIX_SUBMITTED
    IN_PROGRESS --> VERIFICATION_PENDING
    IN_PROGRESS --> DEFERRED: Pauses SLA Timer
    DEFERRED --> IN_PROGRESS: Resumes & Shifts SLA Due Date
    BLOCKED --> IN_PROGRESS
    FIX_SUBMITTED --> VERIFICATION_PENDING
    VERIFICATION_PENDING --> VERIFIED: Requires SCANNER or MANUAL Verification Record
    VERIFICATION_PENDING --> IN_PROGRESS: STILL_VULNERABLE / INSUFFICIENT_EVIDENCE
    VERIFIED --> CLOSED
    CLOSED --> REOPENED
    REOPENED --> TRIAGED
    ACCEPTED_RISK --> REOPENED: Auto-Reopened on Expiration
```

---

## 9. Database Design

CYBERSEV-AI uses **23 normalized SQLAlchemy ORM models** ([backend/app/db/models.py](../backend/app/db/models.py)) managed across **4 reversible Alembic revisions** (`0001_phase2_foundation` through `0004_phase5_reporting`):

| Domain | Tables (`__tablename__`) | Key Constraints, Foreign Keys & Indexes |
|---|---|---|
| **Multi-Tenancy & Auth** | `organizations`, `users` | Unique `organizations.slug`, unique `users.email`, FK `users.org_id -> organizations.id`, role enum (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`). |
| **CVE & Threat Intel** | `vulnerabilities`, `threat_intel` | PK `cve_id`, `threat_intel.cve_id -> vulnerabilities.cve_id`, fetched timestamp & source provenance (`LIVE`, `CACHED`, `STALE`). |
| **Asset Management** | `assets`, `vulnerability_asset_mapping` | `assets.org_id -> organizations.id`, composite indexes on `org_id`, `environment`, `criticality`, `status`, unique `idx_cve_asset_org`. |
| **Ingestion & SBOM** | `ingestion_jobs`, `sbom_documents`, `sbom_components`, `findings` | Org-scoped scan/SBOM provenance; unique finding correlation constraint `uq_findings_org_corr_key` on `(org_id, correlation_key)`; index `idx_findings_org_first_seen`. |
| **Decisions & Audits** | `risk_evaluations`, `audit_logs` | Org-scoped decision persistence (`recommendations_json`, `sla_days`, `priority`); append-only read-only `audit_logs` with recursive secret redaction. |
| **Remediation & SLAs** | `remediation_assignments`, `remediation_activities`, `remediation_comments`, `remediation_evidence`, `verification_records`, `risk_acceptance_requests`, `sla_policies`, `sla_history`, `notifications` | Optimistic concurrency column `findings.version`; immutable SHA-256 evidence records (`previous_evidence_id`); unique org-tier SLA policy `(org_id, severity_tier)`. |
| **Reporting & Scheduling** | `report_schedules`, `generated_reports` | Saved report filters, schedule cadence (`ON_DEMAND`, `WEEKLY`, `MONTHLY`), and org-isolated generated artifact file paths (`data/uploads/<org_id>/reports/`). |

*(All 23 ORM tables cleanly compile to both SQLite WAL mode and PostgreSQL `postgresql.dialect()`, with `sa.true()` / `sa.false()` boolean defaults and PostgreSQL connection pooling in [session.py](../backend/app/db/session.py).)*

---

## 10. Methodology, Dataset, Preprocessing & Feature Engineering

### 10.1 Dataset Lineage & Temporal Split Protocol
- **Source:** NVD API 2.0 historical JSON feeds sampled across **2016–2025** (`data/raw/nvd_api_{2016..2025}_sample.json`).
- **Filtering & Lineage Reconciliation:** Of **19,064** raw NVD sample records examined across 2016–2025, excluding records without explicit CVSS v3.1 Base Severity (such as CVSS v3.0-only, CVSS v2.0-only, unscored, `REJECT`, or `DISPUTED` entries) yields **11,525** valid ground-truth records (`NVD_Primary_v31` prioritized over `CNA_Secondary_v31`). *(Note: An intermediate Phase 3B snapshot doc [final_dataset_specification.md](final_dataset_specification.md) counted 16,724 v3.x records prior to strict v3.1 + deduplication enforcement; [data_lineage_audit.md](data_lineage_audit.md) and [manifest.json](../data/processed/manifest.json) record the authoritative finalized pipeline counts.)*
- **Cross-Split Duplicate Purging:** Removing **14** duplicate text descriptions in `VAL` (already in `TRAIN`) and **60** duplicates in `TEST` (already in `TRAIN`/`VAL`) yields **11,451 finalized usable records**:

| Partition | Date Range (`published`) | LOW | MEDIUM | HIGH | CRITICAL | Total (% of Usable) |
|---|---|---:|---:|---:|---:|---:|
| **TRAIN** | `2016-01-02` to `2021-02-02` | 67 (1.7%) | 1,659 (41.3%) | 1,722 (42.8%) | 573 (14.3%) | **4,021 (35.1%)** |
| **VAL** | `2022-01-01` to `2022-01-28` | 64 (3.6%) | 846 (47.1%) | 686 (38.2%) | 200 (11.1%) | **1,796 (15.7%)** |
| **TEST** | `2023-01-01` to `2025-01-14` | 99 (1.8%) | 2,506 (44.5%) | 2,105 (37.4%) | 924 (16.4%) | **5,634 (49.2%)** |
| **TOTAL** | **2016–2025** | **230 (2.0%)** | **5,011 (43.8%)** | **4,513 (39.4%)** | **1,697 (14.8%)** | **11,451 (100%)** |

Temporal ordering holds strictly ($\max(\text{TRAIN}) < \min(\text{VAL})$ and $\max(\text{VAL}) < \min(\text{TEST})$), preventing future-to-past data leakage.

### 10.2 Text Normalization & Feature Engineering
Implemented in [text_cleaner.py](../src/preprocessing/text_cleaner.py) and [pipeline.py](../src/preprocessing/pipeline.py):
- **Minimal Normalization (`normalize_minimal`):** Unicode NFKD normalization, lowercasing, stripping `http(s)://` and `ftp://` URLs to prevent post-disclosure advisory link leakage, and whitespace collapsing while keeping compound security terms intact (e.g., `out-of-bounds`, `cross-site-scripting`, `use-after-free`).
- **Train-Only Vectorizers & Encoders:**
  - **Config A (Word TF-IDF):** `ngram_range=(1, 2)`, `min_df=3`, `max_df=0.90`, `sublinear_tf=True`, `max_features=10000` $\rightarrow$ **10,000** features.
  - **Config B (Char TF-IDF):** `analyzer='char'`, `ngram_range=(3, 5)`, `min_df=5`, `max_df=0.90`, `max_features=15000` $\rightarrow$ **15,000** features.
  - **Structured CPE Features:** `OneHotEncoder(handle_unknown='ignore', min_frequency=5)` over `[cpe_vendor, cpe_product]` $\rightarrow$ **267** binary features.
  - **Config C (Combined Production Feature Matrix):** `sparse.hstack([Word TF-IDF, CPE])` = **10,267** features.
- **Target Leakage Guard:** `assert_zero_leakage(feature_names)` ([encoder.py](../src/preprocessing/encoder.py)) and runtime guard `validate_no_forbidden_ml_inputs` verify complete exclusion of CVSS scores, vector strings, EPSS, and KEV flags from ML inputs.

---

## 11. Model Training, Evaluation & Experimental Results

### 11.1 Validation Model Selection (`models/model_registry.json`, `VAL` $N = 1,796$)

| Experiment ID | Classifier & Features | Val Acc | Val Macro-F1 | Val Bal Acc | Val Ordinal MAE |
|---|---|---:|---:|---:|---:|
| **`exp3_lr_combined_balanced`** *(Winner)* | **Logistic Regression (`class_weight='balanced'`, Config C)** | **0.5958** | **0.5017** | 0.5058 | 0.4482 |
| `exp6_lgb_combined` | LightGBM Classifier (Config C) | 0.5546 | 0.4968 | 0.4921 | 0.4983 |
| `exp1b_lr_word_balanced` | Logistic Regression (`balanced`, Word TF-IDF `(1,2)`) | 0.5685 | 0.4876 | **0.5242** | 0.4933 |
| `exp7_ordinal_regressor` | Ordinal Thresholding Regressor (Config C) | 0.5924 | 0.4852 | 0.4715 | 0.4393 |
| `exp2_lr_char_balanced` | Logistic Regression (`balanced`, Char TF-IDF `(3,5)`) | 0.5746 | 0.4834 | 0.5232 | 0.4905 |
| `exp5a_xgb_word` | XGBoost Classifier (Word TF-IDF `(1,2)`) | 0.5323 | 0.4786 | 0.5115 | 0.5523 |
| `exp5b_xgb_combined` | XGBoost Classifier (Config C) | 0.5295 | 0.4763 | 0.5075 | 0.5462 |
| `exp1a_lr_word_unweighted` | Logistic Regression (Unweighted, Word TF-IDF) | **0.6342** | 0.4342 | 0.4288 | **0.3959** |
| `exp4_rf_combined` | Random Forest Classifier (Config C) | 0.5329 | 0.3990 | 0.4150 | 0.4939 |
| `exp0_dummy_majority` | Dummy Majority Class Baseline | 0.3820 | 0.1382 | 0.2500 | 0.6537 |

**Why Unweighted LR was Rejected:** Although `exp1a` scored higher raw validation accuracy (`0.6342`), its `LOW`-class recall collapsed to **`0.0000`** (`LOW F1 = 0.0000`), making `Macro-F1` the scientifically appropriate selection criterion.

### 11.2 Controlled NLP Holdout Comparison (`TEST` 2023–2025, $N = 5,634$)
From [severity_model_comparison.csv](../severity_model_comparison.csv) & [model_registry.json](../models/model_registry.json):

| Model ID | Features | Val Macro-F1 | Test Acc | Test Macro-F1 | Test Bal Acc | Test Ordinal MAE | Test LOW F1 |
|---|---|---:|---:|---:|---:|---:|---:|
| **`lr_combined_bigram_balanced` (`exp3`, Frozen)** | TF-IDF `(1,2)` + CPE | **0.5017** | 0.6234 | 0.4842 | 0.4670 | 0.4253 | 0.1575 |
| `lr_word_unigram_balanced` | TF-IDF `(1,1)` | 0.4803 | 0.6262 | 0.5061 | 0.5225 | 0.4326 | 0.1585 |
| `lr_word_bigram_balanced` | TF-IDF `(1,2)` | 0.4876 | 0.6280 | **0.5119** | **0.5263** | 0.4301 | **0.1783** |
| `svm_word_unigram_balanced` | TF-IDF `(1,1)` | 0.4940 | 0.6189 | 0.4824 | 0.4811 | 0.4340 | 0.1103 |
| `svm_word_bigram_balanced` | TF-IDF `(1,2)` | 0.4751 | **0.6372** | 0.5021 | 0.5028 | **0.4173** | 0.1143 |
| `svm_combined_bigram_balanced` | TF-IDF `(1,2)` + CPE | 0.4910 | 0.6154 | 0.4647 | 0.4564 | 0.4349 | 0.0806 |

**Frozen Production Model (`exp3_lr_combined_balanced`) Per-Class Test Performance ($N = 5,634$):**
- **LOW** ($n = 99$): Precision `0.3571`, Recall `0.1010`, F1 `0.1575`
- **MEDIUM** ($n = 2,506$): Precision `0.7124`, Recall `0.7107`, F1 `0.7115`
- **HIGH** ($n = 2,105$): Precision `0.5589`, Recall `0.6309`, F1 `0.5927`
- **CRITICAL** ($n = 924$): Precision `0.5384`, Recall `0.4253`, F1 `0.4752`

**Scientific Discussion — CPE Generalization vs. Text-Only Generalization:** Selecting `exp3` (`LogisticRegression(C=1.5, class_weight='balanced', max_iter=1000, random_state=42)`) strictly on 2022 Validation Macro-F1 (`0.5017`) preserved methodological integrity against test-set peeking. On 2023–2025 disclosures, newly emerging software vendors/products fell outside the 2016–2021 267-feature CPE vocabulary (`min_frequency=5`), giving text-only bigram LR (`0.5119` Test Macro-F1) slightly stronger temporal transfer. Warm CPU inference in `.venv` (`scipy.sparse`) measures `3.56 ms` mean per advisory (`min 2.64 ms`, `max 5.88 ms`; HTTP `POST /api/v1/predict` `p50 34.51 ms` in `reports/phase6_perf_benchmark.json`), and serialized preprocessing (`models/preprocessing_pipeline.joblib` + `models/artifacts_manifest.json`) loads cleanly under pinned `scikit-learn==1.7.2` with `0` `InconsistentVersionWarning`s.

---

## 12. Contextual Risk, SSVC Prioritization & Benchmark Ablation

### 12.1 Risk Formula & SSVC Mapping
Implemented in [risk_score.py](../src/risk_engine/risk_score.py), [asset_model.py](../src/asset_context/asset_model.py), and [ssvc.py](../src/risk_engine/ssvc.py):
$$\text{Risk Score} = w_{\text{sev}} \cdot S_{\text{ML}} + w_{\text{threat}} \cdot T + w_{\text{asset}} \cdot A \in [0.0, 1.0]$$
- $S_{\text{ML}} \in \{0.25, 0.50, 0.75, 1.00\}$ (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
- $T = \min(1.0,\; \text{EPSS} + 0.15 \times \mathbb{I}_{\text{is\_kev}})$ (when `is_kev=True`, boosted `threat_likelihood` is used; otherwise `EPSS` clipped to `[0.0, 1.0]`)
- $A = 0.40 \cdot \text{Criticality} + 0.25 \cdot \text{Exposure} + 0.20 \cdot \text{SensitiveData} + 0.15 \cdot \text{EnvMultiplier} \in [0.05, 1.00]$
- Engine bands ([risk_score.py](../src/risk_engine/risk_score.py)): `LOW` (`<0.25`), `MODERATE` (`<0.50`), `HIGH` (`<0.75`), `CRITICAL` (`>=0.75`); analytics `high_risk_findings` flags `HIGH`/`CRITICAL` or score `>=0.65`, and UI gauges multiply `[0.0, 1.0]` by `100` (`0–100`).
- Default Enterprise weights: $(0.40, 0.35, 0.25)$ (plus `THREAT_CENTRIC`, `ASSET_CENTRIC`, `EQUAL_WEIGHTS`).
- SSVC decisions (`determine_ssvc_priority`): **`ACT`** (`KEV` on high-value asset `>=0.70`, or `Risk >= 0.75`, or `CRITICAL` + active threat), **`ATTEND`** (`Risk >= 0.50` or `HIGH`/`CRITICAL` or active threat), **`TRACK*`** (`asset_criticality >= 0.70` or `EPSS >= 0.10`), otherwise **`TRACK`**.

### 12.2 Prioritization Benchmark & Ablation Results ($N = 150$, Audited Non-Circular Cohort)
On 150 unique CVEs (130 NVD 2023–2025 + 20 verified historical KEV CVEs, mapped round-robin across 5 simulated asset archetypes with `is_simulated_demo_data = True`). **Implementation Disclosure:** In [audit_and_correct_research_validation.py](../scripts/audit_and_correct_research_validation.py), Strategy D passes each cohort item's ground-truth `cvss_severity` into `PrioritizationEngine.evaluate_vulnerability(predicted_severity=...)` so that ranking & asset-context ablations are evaluated cleanly without conflating NLP error with environmental triage weighting (whereas runtime `/analyze` passes `exp3` ML severity):

| Strategy / Ablation ([ranking_baseline_comparison.csv](../ranking_baseline_comparison.csv), [ablation_results.csv](../ablation_results.csv)) | KEV@10 | Policy NDCG@10 | Policy Precision@10 | Policy Recall@10 | NDCG Shift |
|---|---:|---:|---:|---:|---:|
| **A. CVSS-Only Baseline** | 5 / 10 | 0.4680 | 0.5000 | 0.2381 | -0.4207 |
| **B. EPSS-Only Baseline** | 10 / 10 | 0.8516 | 0.8000 | 0.3810 | -0.0371 |
| **C. CVSS + EPSS + KEV (Rule-Based)** | 10 / 10 | 0.6807 | 0.5000 | 0.2381 | -0.2080 |
| **D. Proposed Full Contextual Model** | **10 / 10** | **0.8887** | **0.8000** | **0.3810** | Baseline |
| *Ablation: Without Asset Context* | 10 / 10 | 0.7562 | 0.6000 | — | **-0.1325** |
| *Ablation: Without Exposure Flags* | 10 / 10 | 0.8292 | 0.7000 | — | **-0.0595** |
| *Ablation: Without CISA KEV* | **0 / 10** | 0.8837 | 0.8000 | — | -0.0050 |

*(Disjoint CVE Holdout validation $N = 75 / N = 75$: Default policy reached `0.8700` NDCG@10 and Asset-Centric policy reached `0.9077` NDCG@10; an earlier unpartitioned `1.0000` figure was audited and explicitly refuted as exploratory.)*

### 12.3 Explicit Distinction of Scores, Metrics & Decision Tiers
To prevent conflating evaluation benchmarks with runtime intelligence or triage tiers, CYBERSEV-AI keeps seven distinct constructs strictly separate:

| Construct | Scope / Source | Output Domain | Role in CYBERSEV-AI |
|---|---|---|---|
| **Offline Model Holdout Accuracy** | Frozen `TEST` partition (2023–2025, $N = 5,634$) | `62.34%` Acc (`0.4842` Macro-F1, `0.4253` MAE) | Static benchmark of `exp3_lr_combined_balanced` generalization—never a live dashboard metric. |
| **Live Application Inference** | Runtime `CyberSevInferencePipeline` (`POST /predict`, `/analyze`, ingestion) | `LOW` / `MEDIUM` / `HIGH` / `CRITICAL` + probabilities (`3.56 ms` warm ML; `34.51 ms` `p50` HTTP `/predict`) | Evaluates single-CVE or finding $t = 0$ text + CPE inputs using frozen weights (zero CVSS/EPSS/KEV input). |
| **CVSS (Base Severity / Score)** | Authoritative NVD API 2.0 / CNA analyst vector (or scanner metadata) | `0.0–10.0` + 4 bands | Ground-truth training label and downstream analyst reference; displayed separately from ML severity. |
| **EPSS** | FIRST.org EPSS API (`LIVE` / `CACHED` / `STALE` / `UNAVAILABLE`) | $P(\text{exploit in 30d}) \in [0, 1]$ | Measures real-world exploitation probability (threat dimension $T$), not technical impact. |
| **CISA KEV** | CISA Known Exploited Vulnerabilities catalog | Boolean `is_kev` + due date + ransomware flag | Confirms observed active exploitation; triggers escalation in $T$ and SSVC without altering ML weights. |
| **Contextual Risk** | `src/risk_engine/risk_score.py` | Bounded `[0.0, 1.0]` (`LOW`, `MODERATE`, `HIGH`, `CRITICAL`; UI `0–100`) | Policy-weighted fusion of severity $S$, threat signal $T$, and organization Asset Impact $A$. |
| **Operational Priority (SSVC)** | `src/risk_engine/ssvc.py` | `ACT` / `ATTEND` / `TRACK*` / `TRACK` | Actionable remediation cadence and SLA trigger translating risk & asset posture into SOC workflow. |

---

## 13. Application Implementation

The web platform spans **24 FastAPI route modules** and **25 Next.js App Router pages**:
- **Authentication & Multi-Tenancy:** `/login`, `POST /api/v1/auth/{register,login}`, `/auth/users`, strict `org_id` database scoping, and RBAC (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`).
- **Triage, XAI & Legacy/Decision Views:** `/analyze`, `/decisions`, `/decisions/[id]`, `/explainability`, `/risk`, `/queue`, `/intelligence`.
- **Enterprise Ingestion & Correlation:** `/assets` (full CRUD + archive), `/scans` (Trivy/Grype JSON validation, background ingestion, retry), `/sbom` (CycloneDX/SPDX component inventory & non-fabricated CVE correlation), `/findings` & `/findings/[id]`.
- **Remediation Governance:** `/remediation`, `/remediation/[id]` (13-state transitions, optimistic version locks, SLA pause/resume, SHA-256 evidence upload, scanner/manual verification gates, `ADMIN` risk acceptance approvals), `/notifications`.
- **Enterprise Analytics & Reporting:** `/dashboard`, `/analytics`, `/analytics/remediation`, `/reports` (PDF via `fpdf2`, formula-safe CSV, JSON), `/reports/schedules`, `/audit`, `/health`, `/system`.

---

## 14. Security Analysis & Integrity Boundaries

1. **Authentication & RBAC Enforcement:** `bcrypt` password hashing (`rounds=12`), `PyJWT` `HS256` tokens, active user/org DB verification per request, and AST-verified auth dependencies on all business endpoints.
2. **Middleware & Transport Controls:** Outermost `CORSMiddleware` (explicit origins, zero `*`), `SecurityHeadersMiddleware` (`X-Frame-Options`, `X-Content-Type-Options`, `Content-Security-Policy`, `Referrer-Policy`, `Permissions-Policy`, plus `Strict-Transport-Security` when `ENABLE_HSTS=true` or HTTPS `production`), `RateLimitMiddleware` (anti-spoofing `TRUST_PROXY_HEADERS`), and `Content-Length` enforcement (`413`).
3. **Upload & Report Safety:** JSON depth guard (`<= 32`), magic-byte MIME verification for evidence attachments, `os.path.commonpath` storage isolation under `data/uploads/<org_id>/`, and CSV leading-character formula injection escaping (`'=CMD...`).
4. **Honest Audit Integrity Disclosure:** [pqc_service.py](../backend/app/services/pqc_service.py) computes canonical **SHA-256 payload hashes + domain-separated SHA-512 integrity digests** (`hashlib.sha512(f"CYBERSEV-INTEGRITY-TAG:{report_hash}")`, `is_post_quantum_signature: false`) and is explicitly labeled across UI and API payloads as a simulated FIPS 203/204 placeholder interface—not keyed `hmac` cryptography or native FIPS 204 ML-DSA-65 / FIPS 203 ML-KEM-768 `liboqs` signatures.

---

## 15. Testing & Validation Summary

All verification commands ran post-final-edit against isolated test databases without modifying `data/cybersev.db` or frozen `models/*.joblib` artifacts ([FINAL_ACCEPTANCE_TEST_RESULTS.md](FINAL_ACCEPTANCE_TEST_RESULTS.md)):
- **Python Compilation:** `compileall -q backend scripts src tests` $\rightarrow$ `exit 0` (`0` syntax errors).
- **Automated Backend Tests:** `138 passed, 0 failed` in `.venv` (`pytest tests/ --ignore=tests/test_research_validation.py`) + `6 passed, 0 failed` in `Python 3.10.9` (`test_research_validation.py`) = **`144 / 144` passed (`0` failures, `0` skipped)**.
- **ML Runtime Check:** `0` `InconsistentVersionWarning` warnings under `scikit-learn 1.7.2`, exact SHA-256 matches, exact 5-case inference parity.
- **Frontend Build & Quality:** `npx tsc --noEmit` (`0` errors), `npm run lint` (`0` errors, `0` warnings), `npm run build` (`25/25` app routes + dynamic proxy compiled).
- **Headless Microsoft Edge CDP & Proxy E2E Validation:** All `25` routes passed at `1440x900` desktop and `12` primary routes passed at `390x844` mobile with `0` `"Failed to fetch"` errors, `0` JS console errors, `0` horizontal overflow, and verified `400`/`401`/`403`/`404`/`405`/`413`/`422` HTTP behavior.
- **Analytics Concurrency Profiling (Phase 6.1):** Concurrent `/analytics/overview` (8 threads) improved from `5.75 rps` (`p95 1822.20 ms`) to **`13.30 rps` (`p95 864.21 ms`, `0.0%` errors)** via KEV mtime caching and SQL column projections.
- **Database Integrity:** `PRAGMA integrity_check -> [('ok',)]`; baseline SQLite row counts strictly unchanged.

---

## 16. Limitations & Scope Boundaries

1. **ML Minority Class (`LOW`) Scarcity:** Only ~2% of usable disclosures belong to `LOW` (`1.8%` test split), yielding `0.1010` recall on `exp3`; mitigation requires downstream SSVC/asset context rather than raw ML trust alone.
2. **Untested Live Docker & PostgreSQL Server:** Compose files and 23-table PostgreSQL DDL/pooling compile cleanly, and `scripts/validate_postgresql.py` is authored, but live container startup (no Docker Engine daemon locally) and live PostgreSQL 16 execution (`fe_sendauth: no password supplied`) remain **`NOT TESTED`**.
3. **Simulated Benchmark Asset Fleet:** The 150-CVE ranking benchmark maps CVEs round-robin across 5 representative simulated asset archetypes (`is_simulated_demo_data = True`) rather than empirical breach telemetry from multiple live enterprises.
4. **SBOM External Advisory Coverage & Scanner Invocation:** The app parses user-supplied Trivy/Grype/CycloneDX/SPDX JSON reports rather than executing CLI scanners or querying live external OSV package feeds directly.
5. **Scheduling & PQC Boundaries:** Scheduled reports persist files locally for authenticated download without SMTP/SMS dispatch; PQC audit verification uses canonical SHA-256 + domain-separated SHA-512 integrity digests (`is_post_quantum_signature: false`).

---

## 17. Future Enhancements & Conclusion

### Future Enhancements
1. Execute `scripts/validate_postgresql.py` against an authenticated PostgreSQL 16 server and deploy `docker-compose.prod.yml` with TLS termination.
2. Expand SBOM matching to live OSV/GHSA ecosystem APIs (`PyPI`, `npm`, `Maven`, `Go`) alongside NVD CPE/CVE matching.
3. Evaluate hierarchical ordinal losses or domain-adapted SecBERT/RoBERTa fine-tuning on multi-year $t=0$ text without CPE drift, preserving TF-IDF fallback interpretability.
4. Integrate optional native `liboqs` bindings when FIPS 204/203 C-runtime dependencies are provisioned, and connect an external task queue (e.g., Celery/Redis) for distributed rate limiting and SMTP delivery.

### Conclusion
**Cyber Threat Severity Prediction Using Machine Learning (CYBERSEV-AI)** demonstrates empirically and operationally that combining leak-free $t = 0$ NLP severity prediction (`62.34%` test accuracy, `0.4842` Macro-F1 across 5,634 holdout CVEs), linear token explainability, live/cached threat intelligence (NVD, EPSS, KEV), and asset-aware contextual risk prioritization (`0.8887` Policy NDCG@10, `+0.4207` over CVSS-only) resolves the core triage bottlenecks of conventional CVSS-only scoring—wrapped inside a tested, multi-tenant, enterprise vulnerability lifecycle platform.

---

## 18. References

1. Jacobs, J., Romanosky, S., Edwards, B., Roytman, M., & Adjerid, I. (2021). *Exploit Prediction Scoring System (EPSS).* ACM Digital Threats: Research and Practice (DTRAP), 2(3), 1–15. DOI: `10.1145/3436242`.
2. Jacobs, J., Romanosky, S., Suciu, O., Edwards, B., & Sarabi, A. (2023). *Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights.* IEEE European Symposium on Security and Privacy Workshops (EuroS&PW) / WEIS 2023.
3. Spring, J., Hatleback, E., Householder, A. D., Manion, A., & Shick, D. (2021). *Prioritizing Vulnerability Response: A Stakeholder-Specific Vulnerability Categorization.* Software Engineering Institute (CMU SEI) / CERT-CC (WEIS).
4. Koscinski, V., Nelson, M., Okutan, A., Falso, R., & Mirakhorli, M. (2025). *Conflicting Scores, Confusing Signals: An Empirical Study of Vulnerability Scoring Systems.* Proceedings of the ACM SIGSAC Conference on Computer and Communications Security (CCS) / arXiv:2508.13644.
5. Han, Z., Li, X., Xing, Z., Liu, H., & Feng, Z. (2017). *Learning to Predict Severity of Software Vulnerability Using Only Vulnerability Description.* Proceedings of the 2017 IEEE International Conference on Software Maintenance and Evolution (ICSME).
6. Spanos, G., & Angelis, L. (2018). *A multi-target approach to estimate software vulnerability characteristics and severity scores.* Journal of Systems and Software, 146, 152–166. DOI: `10.1016/j.jss.2018.09.039`.
7. Elbaz, C., Rilling, L., & Morin, C. (2020). *Fighting N-Day Vulnerabilities with Automated CVSS Vector Prediction at Disclosure.* Proceedings of ARES 2020.
8. Vasireddy, D. T., Dale, D. S., & Li, Q. (2023). *CVSS Base Score Prediction Using an Optimized Machine Learning Scheme.* Proceedings of the 2023 Resilience Week (RWS).
9. Lim, S.-C., & Kim, J.-C. (2025). *Multi-Modal Machine Learning for Automated CVSS Severity Prediction for Conservative Vulnerability Assessment.* IEEE Access, Vol. 13.
10. Lundberg, S. M., & Lee, S.-I. (2017). *A Unified Approach to Interpreting Model Predictions.* Advances in Neural Information Processing Systems (NeurIPS 2017).
11. National Institute of Standards and Technology (NIST). *National Vulnerability Database (NVD) API 2.0 & CVSS v3.1 Specification.*
12. FIRST.org & Cybersecurity and Infrastructure Security Agency (CISA). *EPSS API & Known Exploited Vulnerabilities (KEV) Catalog.*
