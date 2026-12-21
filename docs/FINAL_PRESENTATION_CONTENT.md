# CYBERSEV-AI — Final Capstone Technical Presentation Content (18 Slides)

**Official Project Title:** Cyber Threat Severity Prediction Using Machine Learning  
**Application Name:** CYBERSEV-AI  
**Duration:** ~10–12 minutes (approx. 35–45 seconds per slide)  
**Visual Note:** Verified repository chart figures live under [`reports/figures/`](../reports/figures); live UI screenshots can be captured from the running `http://localhost:3000` standalone frontend during rehearsal (see Slide 14 capture cues).

---

## Slide 1 — Title Slide
- **Title:** **Cyber Threat Severity Prediction Using Machine Learning**
- **Subtitle:** **CYBERSEV-AI: An Explainable, Context-Aware Vulnerability Management & Prioritization Platform**
- **Metadata Placeholders:** Student Name(s), Roll Number / University ID, Department & Institution, Faculty Guide, Academic Year `2026`
- **Presenter Note:** State the official project title cleanly, introduce CYBERSEV-AI as a real-data-driven full-stack platform, and summarize the core thesis: separating disclosure-time ($t = 0$) ML severity from real-world exploitation intelligence (EPSS, CISA KEV) and asset exposure.

---

## Slide 2 — Introduction
- **Growth of CVE Volume:** NVD disclosures accelerate annually while formal CVSS analyst scoring lags initial public advisories.
- **Core Operational Gap:** Security teams must answer three distinct questions immediately upon disclosure:
  1. *How severe is the flaw semantically at $t = 0$?* (**ML Classifier**)
  2. *Is it actively weaponized in the wild?* (**EPSS + CISA KEV**)
  3. *What internal asset does it expose?* (**Asset Context & SSVC**)
- **CYBERSEV-AI Solution:** Bridges academic leakage-free NLP research with an end-to-end multi-tenant vulnerability remediation platform.

---

## Slide 3 — Problem Statement
1. **$t = 0$ Scoring Latency:** Newly published CVE advisories lack CVSS vectors when SOC triage begins.
2. **CVSS-Only Blindness:** Empirical vulnerability studies (Jacobs et al., ACM DTRAP 2021; Koscinski et al., ACM CCS / arXiv:2508.13644, 2025) confirm that intrinsic severity, exploitation likelihood (EPSS), and SSVC decisions diverge; CVSS-only triage misses 50% of active KEV threats in top-10 capacity (`0.4680` Policy NDCG@10).
3. **Asset-Blind Escalation:** Naive rule-based KEV promotion prioritizes dev sandboxes over internet-facing production databases (`0.6807` Policy NDCG@10).
4. **Target Leakage & Disconnected Notebooks:** Prior models often leak post-triage metadata or lack token-level explainability, persistent DB state, RBAC, and SLA remediation workflows.

---

## Slide 4 — Objectives
1. Build a **leakage-free $t = 0$ NLP classifier** trained strictly on historical CVSS v3.1 NVD partitions (`2016–2021` $\rightarrow$ `2022` $\rightarrow$ `2023–2025`).
2. Implement **faithful Dual-Layer Explainability** (Layer-1 linear token attribution $\beta_{j,c} \cdot x_j$ + Layer-2 prioritization factor decomposition).
3. Fuse **ML severity + NVD 2.0 + FIRST EPSS + CISA KEV + Asset Context** inside a deterministic Contextual Risk & SSVC prioritization engine.
4. Deliver an **SMB-first enterprise platform** supporting multi-tenancy, RBAC, Trivy/Grype scans, CycloneDX/SPDX SBOMs, 13-state remediation + SLA/verification gates, analytics, and PDF/CSV/JSON reporting.
5. Enforce **strict scientific honesty**—reporting exact empirical metrics, class weaknesses, and untested infrastructure explicitly.

---

## Slide 5 — Existing System vs. Proposed System

| Dimension | Existing / Traditional Systems | Proposed CYBERSEV-AI 2.0 |
|---|---|---|
| **Severity Estimation** | Manual CVSS delay or leaky post-triage features | Frozen $t = 0$ TF-IDF `[1,2]` + CPE Logistic Regression (`3.56 ms` warm ML; HTTP `p50 34.51 ms`) |
| **Exploit Intelligence** | Static CVSS scores only | NVD API 2.0 + FIRST EPSS + CISA KEV with explicit provenance |
| **Asset Awareness** | Asset-blind global sorting | 4 policies (`DEFAULT_ENTERPRISE`, `THREAT`, `ASSET`, `EQUAL`) + asset impact factor |
| **Explainability** | Black-box probabilities | Exact linear `+` / `-` tokens + risk/SSVC rationale cards |
| **Workflow & Security** | Unauthenticated notebooks / CSV spreadsheets | Multi-tenant JWT/RBAC, 23 SQLAlchemy tables, 13-state remediation + verification gate |

---

## Slide 6 — System Architecture
- **Decoupled 4-Layer Architecture:**
  1. **Presentation Layer:** Next.js `16.5.1` standalone App Router (`25` routes) + same-origin `/api/v1/[...path]` runtime proxy (`55s` timeout).
  2. **API & Security Gateway:** FastAPI with outermost `CORSMiddleware`, `RateLimitMiddleware`, `SecurityHeadersMiddleware`, and `bcrypt`/`HS256` JWT RBAC (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`).
  3. **Intelligence & Decision Core:** Frozen ML Pipeline (`sklearn 1.7.2`), `LinearFeatureExplainer`, NVD/EPSS/KEV clients, Contextual Risk & SSVC engine, Trivy/Grype/SBOM parsers, SLA & Remediation Lifecycle services.
  4. **Persistence Layer:** `23` SQLAlchemy ORM tables via `4` Alembic revisions (`SQLite WAL` dev / PostgreSQL dialect-verified).

---

## Slide 7 — Technology Stack
- **Frontend:** Next.js `16.5.1` (Turbopack, `output: "standalone"`), React `19.2.8`, TypeScript `5`, Tailwind CSS v4, Recharts `3.10.1`, Lucide React.
- **Backend & Security:** Python `3.11.9`, FastAPI `0.162.5`, Starlette `1.7.0`, Uvicorn, Pydantic v2, `PyJWT`, `bcrypt`, `python-multipart`, `fpdf2 2.8.9`.
- **ML & Data:** `scikit-learn==1.7.2`, `numpy==2.2.6`, `scipy==1.15.3`, `joblib==1.5.2`.
- **Database & Tooling:** SQLAlchemy, Alembic (`0001`–`0004`), SQLite WAL / `psycopg[binary] 3.3.10`, `pytest` (`144` tests), ESLint, `tsc`, Docker Compose manifests.

---

## Slide 8 — Dataset & Temporal Split Integrity
- **Source:** NVD API 2.0 historical JSON records (`2016–2025`): `19,064` raw records examined $\rightarrow$ `11,525` strict CVSS v3.1 ground-truth records (`NVD_Primary_v31` preferred over `CNA_Secondary_v31`).
- **Cross-Split Duplicate Purge:** Removed `14` `VAL` and `60` `TEST` duplicate descriptions $\rightarrow$ **`11,451` finalized usable records**.
- **Strict Non-Overlapping Temporal Partitions:**
  - `TRAIN` (`2016–2021`): **`4,021`** (`35.1%`) — `67` LOW, `1,659` MED, `1,722` HIGH, `573` CRIT
  - `VAL` (`2022`): **`1,796`** (`15.7%`) — `64` LOW, `846` MED, `686` HIGH, `200` CRIT
  - `TEST` (`2023–2025`): **`5,634`** (`49.2%`) — `99` LOW, `2,506` MED, `2,105` HIGH, `924` CRIT
- **Verified Repo Figures:** [`01_severity_distribution_splits.png`](../reports/figures/01_severity_distribution_splits.png) and [`02_description_length_boxplot.png`](../reports/figures/02_description_length_boxplot.png).

---

## Slide 9 — ML Methodology & Leakage Guard
- **Minimal Normalization (`normalize_minimal`):** Lowercasing + NFKD + URL stripping (`http`/`ftp`) while preserving domain tokens (`cross-site-scripting`, `out-of-bounds`, versions).
- **Train-Only Fitting Pipeline (`pipeline.py` & `serialize_preprocessing.py`):**
  - Word TF-IDF `(1, 2)`: `min_df=3`, `max_df=0.90`, `sublinear_tf=True`, capped at `10,000` features.
  - One-Hot CPE `[cpe_vendor, cpe_product]`: `min_frequency=5`, `handle_unknown='ignore'` $\rightarrow$ `267` binary features.
  - Combined Config C matrix = **`10,267` sparse features**.
- **Zero Target Leakage Guarantee:** `assert_zero_leakage` and runtime shield (`validate_no_forbidden_ml_inputs`) block CVSS base scores, vectors, subscores, EPSS, and KEV flags from ML inference (`HTTP 400`).
- **Artifact Integrity:** SHA-256 verified startup loading (`preprocessing_pipeline.joblib`, `exp3_lr_combined_balanced.joblib`) with zero runtime refitting and `0` `InconsistentVersionWarning` warnings.

---

## Slide 10 — Model Evaluation & Baseline Comparison
- **10 Experiments Tracked (`exp0`–`exp7` + Controlled LinearSVC & N-gram Study):**
  - Unweighted LR (`exp1a`) hit higher raw Val accuracy (`0.6342`) by sacrificing `LOW` entirely (`0.0000` LOW recall) $\rightarrow$ **Macro-F1** chosen as selection metric.
  - **Frozen Production Winner (`exp3_lr_combined_balanced`):** `0.5017` Val Macro-F1; on untouched **`TEST` ($N = 5,634$)**:
    - **Accuracy:** `62.34%` | **Macro-F1:** `0.4842` | **Weighted-F1:** `0.6187` | **Balanced Acc:** `0.4670` | **Ordinal MAE:** `0.4253`
  - **Temporal Transfer Discovery:** Pure Word TF-IDF `(1,2)` LR achieved `0.5119` Test Macro-F1 vs `0.4842` with CPE because unseen 2023–2025 vendors created CPE drift outside 2016–2021 vocabulary.
- **Verified Repo Figures:** [`09_severity_models_confusion_matrices.png`](../reports/figures/09_severity_models_confusion_matrices.png), [`10_unigram_vs_bigram_comparison.png`](../reports/figures/10_unigram_vs_bigram_comparison.png), [`07_low_class_error_analysis.png`](../reports/figures/07_low_class_error_analysis.png).

---

## Slide 11 — Feature Engineering & Dual Explainability
- **Layer 1 — Exact Linear ML Token Attribution (`LinearFeatureExplainer`):**
  - Computes $\text{Contrib}(j, c) = \beta_{j,c} \cdot x_j$ directly from Logistic Regression coefficients without approximation noise.
  - Highlights supporting (`+`) tokens (e.g., *remote code execution*, *unauthenticated*) and mitigating (`-`) tokens (e.g., *local*, *authenticated*).
- **Layer 2 — Contextual Prioritization Explainability (`PrioritizationExplainer`):**
  - Breaks down escalating vs. mitigating triage drivers (KEV flag, EPSS spike, internet exposure, production DB criticality vs. isolated dev sandbox).
- **Verified Repo Figures:** [`04_global_feature_importance.png`](../reports/figures/04_global_feature_importance.png), [`05_class_feature_attributions.png`](../reports/figures/05_class_feature_attributions.png).

---

## Slide 12 — Threat Intelligence Integration
- **Downstream Enrichment Only (Strict Separation from ML Features):**
  - **NVD API 2.0 (`NVDClient`):** Real CVE lookup & pagination, rate-limit backoff, DB caching.
  - **FIRST EPSS (`EPSSClient`):** 30-day exploitation probability with 72h cache TTL + retries.
  - **CISA KEV (`KEVClient`):** Confirmed wild exploitation catalog (`1,739` baseline catalog / `1,815` live-synced count) with mtime caching & 7-day sync window.
  - **CWE Registry:** Structured weakness guidance fallback.
- **Data Provenance Honesty:** Every response labels data cleanly as **`LIVE`**, **`CACHED`**, **`STALE`**, or **`UNAVAILABLE`**—cached data is never misrepresented as live.

---

## Slide 13 — Risk Scoring, SSVC Prioritization & Benchmarks
- **Deterministic Risk Formula (`[0.0, 1.0]`, UI displays `0–100`):**
  $$\text{Risk} = w_s S_{\text{ML}} + w_t T + w_a A_{\text{asset}} \in [0.0, 1.0]$$
  *(Where $T = \min(1.0, \text{EPSS} + 0.15\mathbb{I}_{\text{KEV}})$ if KEV-listed else $\text{EPSS}$; Strategy D in `audit_and_correct_research_validation.py` passes cohort `cvss_severity` to isolate asset-context triage.)*
- **SSVC Operational Tiers:** **`ACT`** (Immediate) $\cdot$ **`ATTEND`** (Scheduled SLA) $\cdot$ **`TRACK*`** (Close Monitor) $\cdot$ **`TRACK`** (Routine).
- **Audited Non-Circular Benchmark ($N = 150$ CVEs, 5 Simulated Asset Archetypes):**
  - **Proposed Contextual Model:** **`0.8887` Policy NDCG@10**, **`0.8000` P@10**, **`10/10` KEV@10**
  - **CVSS-Only Baseline:** `0.4680` NDCG@10, `0.5000` P@10, `5/10` KEV@10
  - **CISA Rule-Based:** `0.6807` NDCG@10 (dev sandboxes over critical prod assets)
  - **Ablation (Remove Asset Context):** **`-0.1325` NDCG@10 drop** (`0.8887` $\rightarrow$ `0.7562`)
  - **Disjoint $75/75$ Holdout:** Default `0.8700`, Asset-Centric `0.9077` NDCG@10.
- **Verified Repo Figures:** [`11_prioritization_baseline_metrics_comparison.png`](../reports/figures/11_prioritization_baseline_metrics_comparison.png), [`12_ablation_study_ndcg_comparison.png`](../reports/figures/12_ablation_study_ndcg_comparison.png).

---

## Slide 14 — Live Application Demonstration Highlights
*(Capture live screenshots from `http://localhost:3000` before presentation day for slides 14a–14d):*
1. **Security Posture Dashboard (`/dashboard`) & Posture Analytics (`/analytics`):** Org-scoped KPIs, risk/EPSS Recharts distributions, freshness banners.
2. **Asset Inventory (`/assets`), Scans (`/scans`) & SBOM (`/sbom`):** Multi-tenant asset CRUD, Trivy/Grype JSON upload, CycloneDX/SPDX parsing without fake CVEs.
3. **CVE Analysis (`/analyze`) & Normalized Findings (`/findings/[id]`):** Real-time ML severity, `+`/`-` token bars, SSVC badge, remediation guidance, audit hash certificate.
4. **Remediation Desk (`/remediation/[id]`), Audit Log (`/audit`) & Reports (`/reports`):** 13-state transitions, SHA-256 evidence, verification gate, SLA breach/compliance metrics, PDF/CSV/JSON exports.

---

## Slide 15 — Security Controls & Comprehensive Testing
- **Security Hardening:**
  - `bcrypt` (`rounds=12`) + `HS256` JWT RBAC (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`) + DB `org_id` isolation (`401`/`403`/cross-org `404`).
  - Leakage Shield (`HTTP 400`), upload magic-byte + depth (`<= 32`) + path-jail guards, CSV formula neutralization (`'=...`), audit metadata secret redaction.
- **Verified Test Results (Post-Final Edit):**
  - Backend: **`144 / 144` pytest tests passed** (`138` `.venv` + `6` research validation, `0` failed/skipped).
  - Frontend: `tsc --noEmit` (`0` err), `eslint` (`0` err), `npm run build` (`25` routes), Edge CDP audit across all `25` routes (`0` `"Failed to fetch"`, `0` console errors, `0` overflow on `1440x900` & `390x844`).
  - Concurrency Profiling: `/analytics/overview` improved from `5.75 rps` to **`13.30 rps` (`p95 864.21 ms`)**.

---

## Slide 16 — Summary of Key Empirical Results

| Evaluation Dimension | Key Verified Result | Boundary / Context |
|---|---|---|
| **ML Test Performance (`exp3`)** | **62.34%** Acc, **0.4842** Macro-F1, **0.4253** MAE | Untouched `TEST` 2023–2025 ($N = 5,634$), strict $t = 0$ features |
| **Inference Latency & Clean Load** | **`3.56 ms` warm ML** (HTTP `p50 34.51 ms`), **`0` warnings** (`sklearn 1.7.2`) | Byte-for-byte SHA-256 artifact parity verified |
| **Contextual Prioritization** | **0.8887** Policy NDCG@10 (**`+0.4207`** vs CVSS-only) | $N = 150$ audited cohort; `10/10` KEV capture |
| **Engineering Verification** | **144 / 144** pytest, **25 / 25** UI routes verified | Local SQLite WAL runtime + Edge CDP validation |

---

## Slide 17 — Limitations & Future Scope
- **Honest Limitations:**
  1. `LOW` severity class imbalance (~`2%` dataset share $\rightarrow$ `0.1010` recall on `exp3`).
  2. Live **Docker Engine** & live **PostgreSQL 16 server execution** remain **`NOT TESTED`** locally (`23`-table PostgreSQL DDL & pooling verified; Compose syntax valid).
  3. Benchmark asset fleet uses 5 simulated enterprise archetypes (`is_simulated_demo_data = True`).
  4. PQC module computes canonical **SHA-256 hash + domain-separated SHA-512 integrity digest** (`is_post_quantum_signature: false`), not native FIPS 204 `ML-DSA-65` or `liboqs`.
  5. SBOM CVE correlation queries cached/ingested NVD + KEV catalogs (no live OSV feed or SMTP scheduler).
- **Future Enhancements:** Live PostgreSQL/Docker deployment with TLS, live OSV package feed integration, domain-adapted transformer comparison, native `liboqs` signing, and Redis/Celery workers.

---

## Slide 18 — Conclusion & Q&A
- **Key Takeaway:** Effective vulnerability management requires **decoupling** $t = 0$ semantic severity (ML), real-world exploitation (EPSS + KEV), and asset context inside a transparent, auditable workflow.
- **Outcome:** Delivered both **rigorous non-circular academic research** and a **tested 25-route full-stack platform** ready for evaluation.
- **Thank You — Ready for Live Demonstration & Viva Questions.**
