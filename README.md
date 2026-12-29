# Cyber Threat Severity Prediction Using Machine Learning

**Web Application:** **CYBERSEV-AI** (`CYBERSEV-AI 2.0`)

> **Core Purpose:** Transform raw disclosure-time vulnerability advisories, scanner outputs (Trivy/Grype), and SBOMs (CycloneDX/SPDX) into explainable, context-aware, audit-logged remediation decisions.

---

## 1. System Architecture

CYBERSEV-AI operates a decoupled full-stack architecture connecting a **Next.js 16.5.1** standalone frontend (`output: "standalone"`, same-origin `/api/v1/[...path]` runtime proxy) with a **FastAPI** multi-tenant backend (`24` route modules / `27` mounted router registrations, `24` SQLAlchemy ORM tables — `25` PostgreSQL tables including `alembic_version` — across `9` Alembic revisions `0001`–`0009`) and a frozen $t = 0$ Machine Learning severity classifier:

```mermaid
flowchart LR
    A["Advisory Text + CPE Metadata (t=0) / Scanner & SBOM JSON"] --> B["Next.js 16.5.1 Standalone Proxy (/api/v1/*)"]
    B --> C["FastAPI API (Auth JWT/RBAC, Org Isolation, Leakage Guard)"]
    C --> D["Frozen ML Severity Classifier (exp3_lr_combined_balanced)"]
    C --> E["Layer-1 Linear XAI (Exact Token Attributions + / -)"]
    D --> F["Contextual Risk Engine ([0.0, 1.0], UI 0-100)"]
    F --> G["Downstream Intelligence (NVD 2.0, FIRST EPSS, CISA KEV)"]
    G --> H["SSVC Operational Priority (ACT / ATTEND / TRACK* / TRACK)"]
    H --> I["13-State Remediation, SLAs, Verification & Reports"]
    I --> J["HMAC-SHA512 + RFC 8785 Integrity Certificates"]
```

---

## 2. Offline ML Evaluation vs. Live Application Inference

CYBERSEV-AI maintains strict separation between **static offline evaluation metrics** and **live operational risk/intelligence signals**:
- **ML Severity Model (`exp3_lr_combined_balanced.joblib`):** Predicts disclosure-time CVSS severity class (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) strictly from $t = 0$ advisory prose and CPE `(vendor, product)` tokens (`10,267` sparse features under `scikit-learn==1.7.2`, verified SHA-256 checksums, zero `InconsistentVersionWarning`). Downstream NVD CVSS vectors, FIRST EPSS, and CISA KEV **never** enter ML inference inputs.
- **CVSS, EPSS, KEV, Contextual Risk & SSVC Priority:** Tracked separately per finding/advisory so authoritative published CVSS severities, ML fallback predictions, exploitation probability, and organizational criticality are never overwritten into a single opaque metric.

### Frozen Offline Model Holdout Performance (`TEST` 2023–2025, $N = 5,634$)
From [models/model_registry.json](models/model_registry.json) & [severity_model_comparison.csv](severity_model_comparison.csv):
- **Dataset Splits (Deduplicated Final Pipeline, $N = 11,451$):** `TRAIN` 2016–2021 (`4,021`), `VAL` 2022 (`1,796`), `TEST` 2023–2025 (`5,634`).
- **Frozen Production Model:** `models/exp3_lr_combined_balanced.joblib` (`LogisticRegression(C=1.5, class_weight='balanced')`, selected via Validation Macro-F1 `0.5017`)
- **Test Accuracy:** **`62.34%`** (`0.6234`)
- **Test Macro F1:** **`0.4842`** (`LOW`: `0.1575` [`10.10%` recall], `MEDIUM`: `0.7115`, `HIGH`: `0.5927`, `CRITICAL`: `0.4752`)
- **Test Weighted F1:** **`0.6187`**
- **Test Balanced Accuracy:** **`0.4670`**
- **Test Ordinal MAE:** **`0.4253`**

### Measured Runtime Latency (Distinct from Offline Holdout Accuracy)
- **Warm In-Process ML Pipeline (`.venv` CPU):** Mean **`3.56 ms`** per advisory (`min 2.64 ms`, `max 5.88 ms`).
- **HTTP Endpoint Benchmark:** `POST /api/v1/predict` `p50 34.51 ms` (`p95 46.52 ms`); `POST /api/v1/analyze` `p50 56.78 ms` (`p95 74.31 ms`).

> **Scientific Integrity Note:** Unseen CVE text displays natural ambiguity and severe `LOW`-class scarcity (~`2%` of usable NVD disclosures), so offline accuracy is reported honestly (`62.34%`, Macro-F1 `0.4842`, `LOW` recall `10.10%`). Benchmark fleet profiles carry `is_simulated_demo_data = True`.

---

## 3. Threat Intelligence Integration (NVD 2.0, EPSS, KEV)

1. **NIST NVD API 2.0 (`src/threat_intelligence/nvd_client.py`):** Retrieves live CVEs, CVSS scores, CWEs, and multi-vendor CPE match criteria with thread-safe synchronized rate-limit handling, SQLite caching, and `SEED` cooldown protection.
2. **FIRST EPSS API (`https://api.first.org/data/v1/epss`):** 30-day exploitation probability with atomic JSON cache writes (`data/interim/epss_cache.json`), explicit missing/unavailable handling (`None` rather than a fabricated default score; SQLite/PostgreSQL `epss_score` is nullable with no server default per migration `0009`), and explicit provenance (`LIVE`, `CACHED`, `STALE_CACHE_FALLBACK`, `NOT_FOUND`, `INVALID_INPUT`, `UNAVAILABLE`).
3. **CISA KEV Catalog (`data/raw/cisa_kev.json`, live sync supported):** Confirms active wild exploitation and separates catalog release age (`dateReleased`) from local sync freshness (`last_synced_at`) without labeling stale caches as live.

---

## 4. Dual-Layer Explainability, Contextual Risk & SSVC Prioritization

- **Layer-1 ML XAI (`LinearFeatureExplainer`):** Computes exact linear feature contributions $\beta_{j,c} \cdot x_j$ highlighting positive (`+`) and negative (`-`) token drivers.
- **Layer-2 Triage XAI (`PrioritizationExplainer`):** Explains escalating vs. mitigating operational drivers (KEV flag, EPSS likelihood, internet exposure, sensitive data, production criticality).
- **Contextual Risk Formula (`src/risk_engine/risk_score.py`):** Bounded within **`[0.0, 1.0]`** (`LOW` `<0.25`, `MODERATE` `<0.50`, `HIGH` `<0.75`, `CRITICAL` `>=0.75`; UI displays `0–100` percentage scaling):

$$\text{Risk Score} = w_{\text{severity}} \cdot S_{\text{ML}} + w_{\text{threat}} \cdot T + w_{\text{asset}} \cdot A \in [0.0, 1.0]$$

Where $S_{\text{ML}} \in \{0.25, 0.50, 0.75, 1.00\}$, $T = \min(1.0, \text{EPSS} + 0.15 \times \mathbb{I}_{\text{is\_kev}})$ when KEV-listed (else available $\text{EPSS}$, or missing-EPSS fallback weighting), and $A \in [0.05, 1.00]$ combines asset criticality, exposure, data sensitivity, and environment multiplier across 4 configurable policies (`DEFAULT_ENTERPRISE`, `THREAT_CENTRIC`, `ASSET_CENTRIC`, `EQUAL_WEIGHTS`).

- **SSVC Operational Priority Tiers:**

| Priority | Meaning | Primary Trigger Condition | Target SLA Guidance |
|---|---|---|---|
| **ACT** | Emergency Remediation | KEV on high-value asset (`>=0.70`), or `Risk >= 0.75`, or `CRITICAL` + active threat | Immediate emergency remediation (`24h` SLA default for `CRITICAL` findings) |
| **ATTEND** | Scheduled Priority | `Risk >= 0.50`, or `HIGH`/`CRITICAL` severity, or active threat | Scheduled SLA remediation (`7d` HIGH / `30d` MEDIUM default) |
| **TRACK\*** | Close Monitoring | High asset value (`>=0.70`) or elevated EPSS (`>=0.10`) | Monitor threat state closely (`30d`–`90d`) |
| **TRACK** | Standard Lifecycle | Low severity, low threat, and low exposure (`<0.50`) | Routine patch cycle (`90d` default) |

---

## 5. Audit Integrity & Defensive Security Controls

- **Authenticated Audit Integrity Subsystem (`backend/app/services/pqc_service.py`):** Generates a canonical JSON **SHA-256 report digest** using **strict RFC 8785 JCS** (`rfc8785-jcs-v1`, retaining `legacy-json-v1` only for backward verification of historical v2 records) paired with **keyed `HMAC-SHA512`** signatures (`AUDIT_HMAC_KEY`, supporting key rotation via `AUDIT_HMAC_KEY_ID` and `AUDIT_HMAC_PREVIOUS_KEYS`) bound to immutable `audit_certificates` and `risk_evaluations` metadata (`org_id`, `evaluation_id`, `cve_id`, `eval_fingerprint`) and validated via `/api/v1/verify-audit`. This subsystem explicitly sets `is_post_quantum_signature: false` as a non-PQC symmetric MAC placeholder — it does **not** use native FIPS 204 `ML-DSA-65`, FIPS 203 `ML-KEM-768`, or `liboqs`.
- **Auth, RBAC & Multi-Tenant Isolation:** `bcrypt` (`rounds=12`) password hashing, `PyJWT` `HS256` tokens, RBAC (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`), strict `org_id` query filtering, composite tenant-scoped asset uniqueness (`0007`), and recursive secret redaction in `audit_logs`.
- **Proxy, Input & Upload Defenses:** `validate_no_forbidden_ml_inputs` blocks CVSS/EPSS/KEV fields on `/predict`, `/explain`, `/analyze` (`HTTP 400`); right-to-left `TRUSTED_PROXY_CIDRS` client IP extraction; JSON nesting depth (`<=32`), magic-byte checks, `os.path.commonpath` upload jails, CSV formula neutralization (including leading whitespace and control characters), explicit CORS allowlist, and rate limiting.

---

## 6. Local Setup & Verification Instructions

```bash
# 1. Create/activate virtual environment & install pinned backend dependencies
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# 2. Configure local environment (.env is gitignored; set strong secrets)
cp .env.example .env

# 3. Verify database schema migrations (Alembic head: 0009_fm14_remove_epss_server_default)
python -m alembic upgrade head

# 4. Launch FastAPI backend server (Port 8000)
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# 5. Build & launch Next.js standalone frontend (Port 3000)
cd frontend
npm ci
npm run build
npm run start        # Launches scripts/start-standalone.mjs -> .next/standalone/server.js
# Or for hot-reload development: npm run dev
```

*(Note: Because `frontend/next.config.ts` uses `output: "standalone"`, run `npm run start`—which invokes `scripts/start-standalone.mjs`—rather than raw `next start`.)*

### Docker & PostgreSQL Validation Status
Container manifests ([backend/Dockerfile](backend/Dockerfile), [frontend/Dockerfile](frontend/Dockerfile), [docker-compose.yml](docker-compose.yml), [docker-compose.prod.yml](docker-compose.prod.yml)), Render blueprint ([render.yaml](render.yaml)), and reverse proxy rules ([deploy/nginx.conf](deploy/nginx.conf)) are backed by live validation against isolated local environments:
- **PostgreSQL 16 Integration ([scripts/validate_postgresql.py](scripts/validate_postgresql.py)):** Validated against isolated PostgreSQL `16.16` — `alembic upgrade head` (`0001`–`0009`) created all `25` tables cleanly (`threat_intel.epss_score` nullable with no SQL default), reversible `downgrade base` / `upgrade head` succeeded, and all 12 runtime API/DB steps passed (`exit 0`).
- **Production Docker Images & Containers:** Built `backend` and `frontend` production images and passed `9/9` isolated Compose smoke tests (PostgreSQL health, Alembic `0009` migration, `/health` & `/ready`, proxy routing, auth/ML/Trivy scan/PDF report persistence across restarts, graceful shutdown). `reverse_proxy` (`nginx:1.27-alpine` port `80`) was validated statically (`nginx -t` / `docker-compose config -q`) and was intentionally skipped in the live port-80 container bind test.

---

## 7. Environment Variables Classification

| Variable | Classification | Purpose | Default / Example |
|---|---|---|---|
| `JWT_SECRET_KEY` | **REQUIRED (Prod)** | Signs HS256 JWT tokens (`>=32` random chars in prod) | Ephemeral dev secret if unset |
| `AUDIT_HMAC_KEY` | **REQUIRED (Prod)** | Signs HMAC-SHA512 audit integrity certificates (`>=32` chars; supports `AUDIT_HMAC_KEY_ID` & `AUDIT_HMAC_PREVIOUS_KEYS`) | Domain-separated dev fallback if unset |
| `BACKEND_INTERNAL_URL` | **REQUIRED (Proxy)** | Upstream FastAPI URL used by runtime Next.js proxy | `http://127.0.0.1:8000` |
| `NEXT_PUBLIC_API_URL` | **OPTIONAL** | Frontend browser API base URL (`/api/v1` proxy or direct `https://<backend>/api/v1`; absolute origins auto-append `/api/v1`) | `/api/v1` |
| `DATABASE_URL` | **REQUIRED (Prod)** | SQLAlchemy DSN (SQLite WAL dev / normalized `postgresql+psycopg://` prod; Render ephemeral SQLite is unsafe for persistence) | `sqlite:///./data/cybersev.db` |
| `CORS_ALLOWED_ORIGINS` | **OPTIONAL** | Explicit comma-separated origin allowlist (no `*`; explicitly includes `https://cybersev-ai.vercel.app`) | `http://localhost:3000,http://127.0.0.1:3000,https://cybersev-ai.vercel.app` |
| `ALLOWED_HOSTS` | **OPTIONAL** | Trusted `Host` header allowlist | Localhost / service hosts |
| `TRUSTED_PROXY_CIDRS` | **OPTIONAL** | Trusted proxy CIDRs for right-to-left `X-Forwarded-For` parsing | `127.0.0.1/32,::1/128` |
| `ENVIRONMENT` | **OPTIONAL** | `development` or `production` (strict safety checks) | `development` |
| `RATE_LIMIT_REQUESTS` | **OPTIONAL** | Requests per IP window (`240` dev / `120` prod) | `240` / `120` |
| `NVD_API_KEY` | **OPTIONAL** | NVD 2.0 API key for elevated query rate limits | *(Optional)* |
| `EPSS_FEED_URL` / `CISA_KEV_CATALOG_URL` | **OPTIONAL** | Public FIRST EPSS & CISA KEV endpoints | Official public URLs |

---

## 8. Research Reproducibility & Documentation Index

```bash
# 1. Reproduce NLP Severity Prediction Experiments (LR vs SVM, Unigrams vs Bigrams)
python scripts/experiment_nlp_models.py

# 2. Reproduce Prioritization Benchmarks & Ablations (N=150 & 75/75 holdout; uses cohort cvss_severity)
python scripts/audit_and_correct_research_validation.py

# 3. Reproduce Robustness & Explainability Suite
python scripts/test_robustness_and_explainability.py

# 4. Run Automated Backend Runtime & Workflow Suite (282 tests, 27 subtests passed in .venv)
pytest tests/ --ignore=tests/test_research_validation.py -v

# 5. Run Research Validation Suite (6 tests passed in Python 3.10.9 with matplotlib)
pytest tests/test_research_validation.py -v

# 6. Populate Local or Persistent PostgreSQL Demo Organization (Zero Hardcoded Passwords)
python scripts/seed_demo_data.py --seed --create-admin --admin-email demo.admin@example.local
# Or for deployed PostgreSQL + persistent-disk environments via public HTTPS API:
python scripts/seed_production_demo_api.py --base-url https://<your-backend>.onrender.com --admin-email demo.admin@example.local
```

> **Cloud Persistence Requirement:** Before running `scripts/seed_production_demo_api.py` on Render, attach Managed PostgreSQL (`DATABASE_URL`), mount a Persistent Disk at `/var/data/cybersev` (`UPLOAD_STORAGE_DIR`, `KEV_CACHE_PATH`, `EPSS_CACHE_PATH`), and set `ENVIRONMENT=production`. See [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md) for the complete Render + Vercel walkthrough.

### Authoritative Project & Capstone Documents
- **Final Academic Project Report:** [docs/FINAL_PROJECT_REPORT.md](docs/FINAL_PROJECT_REPORT.md)
- **Strict Fact-Check Audit:** [docs/FINAL_REPORT_FACT_CHECK.md](docs/FINAL_REPORT_FACT_CHECK.md)
- **Presentation, Viva & Demo:** [FINAL_PRESENTATION_CONTENT.md](docs/FINAL_PRESENTATION_CONTENT.md), [FINAL_VIVA_QUESTION_BANK.md](docs/FINAL_VIVA_QUESTION_BANK.md), [FINAL_DEMO_SCRIPT.md](docs/FINAL_DEMO_SCRIPT.md)
- **Runtime Acceptance & Limitations:** [FINAL_ACCEPTANCE_AUDIT.md](docs/FINAL_ACCEPTANCE_AUDIT.md), [FINAL_ACCEPTANCE_TEST_RESULTS.md](docs/FINAL_ACCEPTANCE_TEST_RESULTS.md), [FINAL_KNOWN_LIMITATIONS.md](docs/FINAL_KNOWN_LIMITATIONS.md)
- **Dataset & Startup Guides:** [docs/dataset.md](docs/dataset.md), [docs/FINAL_LOCAL_STARTUP_GUIDE.md](docs/FINAL_LOCAL_STARTUP_GUIDE.md)
- **Verified Empirical Research Reports:** [research_findings.md](research_findings.md), [research_audit.md](research_audit.md), [robustness_results.md](robustness_results.md)

*(Snapshot Clarification: The December 9 Capstone Acceptance reports above and earlier tracked `docs/PHASE*` / `POSTGRESQL_VALIDATION.md` files preserve historical pre-hardening milestone snapshots — `23` ORM tables / Alembic `0004`, `138`–`144` pytest cases, `25` routes, pre-HMAC SHA-512 tag, and pre-Docker-daemon checks — whereas Sections 1–7 of this README reflect the latest hardened repository baseline: `24` ORM / `25` PG tables, `0009`, `HMAC-SHA512` + `RFC 8785`, `261 + 6` tests, live isolated PostgreSQL `16.16` + Docker container pass, and simplified UI.)*

---

## 9. License & Third-Party Data Attribution

- **Project Software License:** Original CYBERSEV-AI source code and project documentation are licensed under the **[MIT License](LICENSE)** (`Copyright (c) 2026 Chaganti Vyshnavi`).
- **Third-Party Vulnerability Intelligence & Dataset Attribution:** External threat intelligence feeds, vulnerability advisories, and catalogs referenced or cached by CYBERSEV-AI are **not owned by the repository author** and remain the property or public works of their respective maintainers:
  - **NIST National Vulnerability Database (NVD):** CVE descriptions, CVSS scores/vectors, CWE identifiers, and CPE match criteria are sourced from the NIST NVD API 2.0 (`https://nvd.nist.gov/`). *This product uses data from the NVD API but is not endorsed or certified by the NVD.*
  - **FIRST.org Exploit Prediction Scoring System (EPSS):** 30-day exploitation probability estimates and percentiles are retrieved from FIRST.org, Inc. (`https://www.first.org/epss/` / `https://api.first.org/data/v1/epss`).
  - **CISA Known Exploited Vulnerabilities (KEV) Catalog:** Active exploitation advisories (`data/raw/cisa_kev.json`) are sourced from the U.S. Cybersecurity and Infrastructure Security Agency (`https://www.cisa.gov/known-exploited-vulnerabilities-catalog`).
  - **Third-Party Libraries & Specifications:** Scanner schemas (Trivy, Grype), SBOM standards (CycloneDX, SPDX), and Python/Node.js packages remain subject to their respective upstream open-source licenses.
