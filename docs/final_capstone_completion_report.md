# CYBERSEV-AI — Academic Completion Summary (Synchronized Snapshot)

**Official Academic Project Title:** Cyber Threat Severity Prediction Using Machine Learning<br>
**Application Name:** CYBERSEV-AI<br>
**Superseding Authoritative Report:** [FINAL_PROJECT_REPORT.md](FINAL_PROJECT_REPORT.md) | [FINAL_REPORT_FACT_CHECK.md](FINAL_REPORT_FACT_CHECK.md)

> *Note: Earlier prototype completion figures (`Weighted F1: 0.6120`, `Balanced Accuracy: 0.5410`, `9.27 ms`, and native `ML-DSA-65` / `Open Quantum Safe` claims) were corrected during repository-wide verification against [model_registry.json](../models/model_registry.json), [severity_model_comparison.csv](../severity_model_comparison.csv), and [pqc_service.py](../backend/app/services/pqc_service.py).*

---

## 1. Core Architecture & Technology Stack
- **Frontend Workspace:** Next.js `16.5.1` (`output: "standalone"`, `25` routes) + React `19.2.8` + TypeScript `5` + Tailwind CSS v4 + same-origin `/api/v1/[...path]` runtime proxy.
- **Backend API Server:** FastAPI + Uvicorn + Pydantic v2 + SQLAlchemy (`23` tables across `4` Alembic revisions).
- **Machine Learning Core:** Frozen Class-Weighted Logistic Regression (`models/exp3_lr_combined_balanced.joblib`, `scikit-learn==1.7.2`, `10,267` Word TF-IDF `[1,2]` + One-Hot CPE features).
- **Threat Intelligence:** NIST NVD API 2.0 + FIRST EPSS + CISA KEV catalog (`1,739` baseline entries) with explicit `LIVE`, `CACHED`, `STALE`, or `UNAVAILABLE` provenance.
- **Tamper-Evident Audit Integrity:** Canonical SHA-256 JSON payload hash + domain-separated SHA-512 integrity digest (`is_post_quantum_signature: false`, simulated FIPS 203/204 placeholder—no native `liboqs`).

---

## 2. Verified Offline Holdout Metrics (`TEST` 2023–2025, $N = 5,634$)

| Metric | Verified Value | Artifact Source |
|---|---|---|
| **Accuracy** | **`0.6234` (`62.34%`)** | `models/model_registry.json` |
| **Macro F1 Score** | **`0.4842`** | `models/model_registry.json` (`LOW` F1: `0.1575`) |
| **Weighted F1 Score** | **`0.6187`** | `models/model_registry.json` |
| **Balanced Accuracy** | **`0.4670`** | `models/model_registry.json` |
| **Ordinal MAE** | **`0.4253`** | `models/model_registry.json` |
| **Warm In-Process ML Latency** | **`3.56 ms` mean** | Measured `.venv` CPU inference (`min 2.64 ms`, `max 5.88 ms`) |
| **HTTP `/api/v1/predict` `p50` / `p95`** | **`34.51 ms` / `46.52 ms`** | `reports/phase6_perf_benchmark.json` |

---

## 3. Verified Validation & Scope Boundaries
- **Backend Automated Tests:** `144 / 144` passed (`138` `.venv` + `6` research validation).
- **Frontend Build & E2E CDP:** `tsc`, `eslint`, `next build` (`25` routes), desktop (`1440x900`) & mobile (`390x844`) CDP checks passed (`0` console/fetch errors).
- **Infrastructure Boundaries (`NOT TESTED` Locally):** Live Docker Engine container execution and live PostgreSQL 16 runtime remain `NOT TESTED` locally (SQLite WAL verified; PostgreSQL DDL/pooling compiled cleanly).
