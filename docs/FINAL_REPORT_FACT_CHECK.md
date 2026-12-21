# CYBERSEV-AI — Academic & Technical Fact-Check Audit of `docs/FINAL_PROJECT_REPORT.md`

**Official Academic Project Title:** Cyber Threat Severity Prediction Using Machine Learning  
**Application Name:** CYBERSEV-AI  
**Audited Document:** [`docs/FINAL_PROJECT_REPORT.md`](FINAL_PROJECT_REPORT.md)  
**Audit Date:** December 9, 2026  
**Final Verdict:** **`PASS WITH LIMITATIONS`**

---

## 1. Executive Summary

A strict line-by-line academic and technical audit was conducted on [`docs/FINAL_PROJECT_REPORT.md`](FINAL_PROJECT_REPORT.md) against repository source code, Alembic migrations, serialized ML artifacts, CSV/JSON experiment outputs, runtime latency benchmarks, automated test reports, and external bibliographic sources.

The core ML pipeline, dataset partitions, `exp0`–`exp7` + `LinearSVC` comparisons, 23-table SQLAlchemy database schema, security controls, and test execution claims are grounded in verified repository evidence. However, **seven factual/citation inaccuracies** (primarily inherited from legacy `docs/literature_review.md`, benchmark script nuances in `scripts/audit_and_correct_research_validation.py`, and simplified descriptions of risk scaling, `pqc_service.py`, UML state transitions, and inference latency) were identified and **corrected directly in [`docs/FINAL_PROJECT_REPORT.md`](FINAL_PROJECT_REPORT.md)**. Application source code, `data/cybersev.db`, and frozen `models/*.joblib` files remained untouched.

---

## 2. Audit Scorecard Across Required Verification Checks

| # | Audit Dimension | Status | Summary Finding |
|---|---|---|---|
| 1 | Dataset counts, splits, metrics, model names & feature counts | **PASS** | `19,064` raw NVD samples $\rightarrow$ `11,525` valid CVSS v3.1 $\rightarrow$ `11,451` deduplicated (`4,021` / `1,796` / `5,634`); `10,267` features (`4, 10267` coef shape) verified in `manifest.json`, `pipeline.py`, and `exp3_lr_combined_balanced.joblib`. |
| 2 | `exp0`–`exp7` and `LinearSVC` experiment reproducibility | **PASS** | All `10` registry IDs verified in `baseline_results.json`, `advanced_results.json`, `model_registry.json`; all `6` controlled N-gram/SVM runs verified in `severity_model_comparison.csv` & `experiment_nlp_models.py`. |
| 3 | Prioritization benchmark & ablation reproducibility | **PASS *(Corrected)*** | Reproducible in `audit_and_correct_research_validation.py`, `ranking_baseline_comparison.csv`, `ablation_results.csv`; corrected to disclose Strategy D passes cohort `cvss_severity` (not runtime ML) inside that isolated ranking benchmark. |
| 4 | Architecture diagrams & 23-table DB schema | **PASS *(Corrected)*** | `23` ORM tables in `backend/app/db/models.py`, `4` Alembic revisions, `24` FastAPI routers, `25` Next.js routes, and `app.user_middleware` order confirmed; added missing `BLOCKED` state to UML state diagram. |
| 5 | Auth, RBAC, org isolation, audit integrity & remediation | **PASS *(Corrected)*** | JWT/bcrypt, RBAC (`ADMIN`/`SECURITY_ANALYST`/`VIEWER`), cross-org isolation, 13-state gate, SLAs, CSV formula neutralization verified; corrected PQC wording from "keyed HMAC-SHA512" to exact `hashlib.sha512` domain-separated digest. |
| 6 | Citations & references | **PASS *(Corrected)*** | Replaced misattributed/unverified entries inherited from `docs/literature_review.md` (`10.1145/3436908`, `"Kudugunte"`, `"Mokhtari"`, `"Alqahtani"`, `"Venkatesh"`, `"Spring 140k / r=0.23"`, `"Han TOSEM 2024"`) with verified real papers and DOIs. |
| 7 | Offline evaluation vs. live inference vs. CVSS/EPSS/KEV/risk/SSVC | **PASS *(Corrected)*** | Section `12.3` cleanly separates all 7 constructs; risk score domain corrected to `[0.0, 1.0]` (`LOW`, `MODERATE`, `HIGH`, `CRITICAL`) matching `src/risk_engine/risk_score.py` (with `0–100` UI scaling noted). |
| 8 | Limitations honesty | **PASS** | `LOW`-class `10.10%` recall, untested live Docker/PostgreSQL 16, simulated 5-asset benchmark fleet, SHA-512 PQC placeholder, cached SBOM CVE matching, and download-only report schedules honestly disclosed. |

---

## 3. Verified Claims (Confirmed Against Direct Evidence)

1. **Raw & Deduplicated Dataset Lineage:** Inspection of `data/raw/nvd_api_{2016..2025}_sample.json` summed exactly **`19,064` raw records** (`2016: 1064`, `2017–2025: 2000 each`). [data_lineage_audit.md](data_lineage_audit.md) and [manifest.json](../data/processed/manifest.json) verify `11,525` CVSS v3.1 ground-truth records purged by `14` `VAL` and `60` `TEST` cross-split duplicates $\rightarrow$ **`11,451` finalized usable records** (`TRAIN`: `4,021`, `VAL`: `1,796`, `TEST`: `5,634`).
2. **CISA KEV Baseline Catalog Count:** Direct inspection of `data/raw/cisa_kev.json` verified **`1,739` entries**.
3. **Production Model Parameters & Dimensions:** Direct deserialization of `models/exp3_lr_combined_balanced.joblib` and `models/preprocessing_pipeline.joblib` confirmed `LogisticRegression(C=1.5, class_weight='balanced', max_iter=1000, random_state=42, solver='lbfgs', penalty='l2')`, coefficient shape `(4, 10267)`, and `10,000` Word TF-IDF `(1,2)` + `267` CPE (`min_frequency=5`) = **`10,267` features**.
4. **Validation Leaderboard (`exp0`–`exp7`) & Controlled Test Holdout (`N = 5,634`):** All validation metrics (`exp3` Val Macro-F1 `0.5017`, `exp6` `0.4968`, `exp1b` `0.4876`, `exp7` `0.4852`, `exp2` `0.4834`, `exp5a` `0.4786`, `exp5b` `0.4763`, `exp1a` `0.4342`, `exp4` `0.3990`, `exp0` `0.1382`) match `models/model_registry.json`, `baseline_results.json`, and `advanced_results.json` verbatim. All `TEST` metrics for `exp3` (`Accuracy: 0.6234`, `Macro-F1: 0.4842`, `Weighted-F1: 0.6187`, `Balanced Acc: 0.4670`, `Ordinal MAE: 0.4253`; LOW/MED/HIGH/CRIT F1: `0.1575` / `0.7115` / `0.5927` / `0.4752`) and Text-Only Bigram LR (`0.5119` Test Macro-F1) match `severity_model_comparison.csv` verbatim.
5. **Prioritization Metrics (`N = 150` & Disjoint `75/75` Holdout):** `ranking_baseline_comparison.csv` and `ablation_results.csv` confirm Proposed `0.8887` Policy NDCG@10 (`0.8000` P@10, `10/10` KEV@10), CVSS-only `0.4680`, EPSS-only `0.8516`, Rule-based `0.6807`, without-asset ablation `0.7562` (`-0.1325`), without-exposure `0.8292` (`-0.0595`), and `75/75` holdout `0.8700` (Default) / `0.9077` (Asset-Centric).
6. **Backend Architecture, Database & Middleware Stack:** Verified exact **`23` SQLAlchemy tables** in `Base.metadata.tables`, **`4` Alembic migration files** (`0001`–`0004`), **`24` FastAPI route modules** under `backend/app/api/routes/`, **`25` Next.js `page.tsx` routes** under `frontend/src/app/`, and exact middleware chain `['CORSMiddleware', 'RateLimitMiddleware', 'RequestLoggingMiddleware', 'SecurityHeadersMiddleware']`.
7. **Security, Remediation Lifecycle & SLA Config:** Verified `VALID_LIFECYCLE_STATUSES` (`13` states), optimistic `version` locking in `remediation_service.py`, `DEFAULT_SLA_CONFIG` (`86400s`/`24h` CRITICAL, `604800s`/`7d` HIGH, `2592000s`/`30d` MEDIUM, `7776000s`/`90d` LOW), recursive `audit_service.sanitize_audit_metadata`, `validate_no_forbidden_ml_inputs`, and `_neutralize_csv_cell` in `reporting_service.py`.
8. **Automated Test & Build Results:** Verified against `FINAL_ACCEPTANCE_TEST_RESULTS.md` (`138` `.venv` + `6` Python `3.10.9` research = `144 / 144` pytest passes; `0` `tsc` errors; `0` ESLint errors; `25/25` app routes built; Edge CDP verified across desktop & mobile; `PRAGMA integrity_check -> ok`).

---

## 4. Corrected Claims (Fixed Inside `docs/FINAL_PROJECT_REPORT.md`)

1. **Bibliographic Corrections (Sections 1, 4 & 18):**
   - *Before:* Cited `Jacobs et al. (2021)` with wrong DOI `10.1145/3436908`, misattributed `"Conflicting Scores, Confusing Signals"` to `"Spring et al. (ACM CCS, 2025)"` with unverified `140,000` CVEs / `r = 0.23`, misattributed `"Multi-Modal Machine Learning for Automated CVSS Severity Prediction"` to `"Kudugunte et al."` (`86.4%` acc), cited unverified `"Han et al. (ACM TOSEM 2024)"` (`88.1%`), blended `"Spanos et al. (Computers & Security 2023)"` onto Vasireddy et al.'s title, blended `"Elbaz et al. (IEEE TNSM 2024)"`, and included unverified `"Mokhtari et al. (2022)"`, `"Alqahtani et al. (2025)"`, and `"Venkatesh et al. (2023)"` carried over from legacy `docs/literature_review.md`.
   - *Corrected To:* Exact verified citations—**Jacobs et al. (2021, DOI `10.1145/3436242`)**, **Jacobs et al. (2023, EuroS&PW/WEIS)**, **Spring et al. (2021, CMU SEI/CERT-CC, SSVC)**, **Koscinski et al. (2025, `arXiv:2508.13644` / ACM CCS, `600` Patch Tuesday CVEs)**, **Han et al. (2017, IEEE ICSME)**, **Spanos & Angelis (2018, *J. Systems & Software*, DOI `10.1016/j.jss.2018.09.039`, `99,091` NVD records)**, **Elbaz, Rilling, & Morin (2020, ARES)**, **Vasireddy, Dale, & Li (2023, IEEE RWS)**, **Lim & Kim (2025, *IEEE Access* Vol. 13, `66.6%` acc)**, and **Lundberg & Lee (2017, NeurIPS SHAP)**—while explicitly noting replacement of legacy `docs/literature_review.md` inaccuracies.
2. **Prioritization Benchmark Input Severity Disclosure (Section 12.2):**
   - *Before:* Stated Strategy D combined ML severity directly inside the `N = 150` ranking benchmark.
   - *Corrected To:* Disclosed directly from [`audit_and_correct_research_validation.py`](../scripts/audit_and_correct_research_validation.py#L195-L203) that Strategy D passes cohort `cvss_severity` into `PrioritizationEngine.evaluate_vulnerability(predicted_severity=...)` to isolate ranking & asset-context ablations cleanly from NLP noise (whereas live `/analyze` passes `exp3` ML severity).
3. **Contextual Risk Scale & Exact Band Labels (Sections 3, 8.2, 12.1 & 12.3):**
   - *Before:* Described engine output directly as `0–100` (`MED` label).
   - *Corrected To:* Matches [`risk_score.py`](../src/risk_engine/risk_score.py#L89-L99) (`[0.0, 1.0]` bounded score with exact bands **`LOW`, `MODERATE`, `HIGH`, `CRITICAL`**, `analytics_service.py` `>= 0.65` / `{HIGH, CRITICAL}` threshold, and `0–100` percentage scaling in UI gauges).
4. **PQC Integrity Implementation Terminology (Sections 8.2, 14 & 16):**
   - *Before:* Described `pqc_service.py` output as `"keyed HMAC-SHA512"`.
   - *Corrected To:* Exact implementation in [`pqc_service.py`](../backend/app/services/pqc_service.py#L45-L48): canonical SHA-256 payload hash + **domain-separated SHA-512 integrity digest** (`hashlib.sha512(f"CYBERSEV-INTEGRITY-TAG:{report_hash}")`, `is_post_quantum_signature: false`) with zero secret `hmac` key and zero `liboqs` bindings.
5. **Measured Inference Latency Precision (Sections 8.2, 11.2 & 12.3):**
   - *Before:* Cited `~10.7 ms` inherited from `README.md`.
   - *Corrected To:* Directly measured warm CPU inference in `.venv` (`3.56 ms` mean; `2.64 ms` min, `5.88 ms` max) alongside verified HTTP `POST /api/v1/predict` `p50 34.51 ms` (`p95 46.52 ms`) from [`phase6_perf_benchmark.json`](../reports/phase6_perf_benchmark.json).
6. **13-State Lifecycle UML Completeness (Section 8.3):**
   - *Before:* Diagram omitted the `BLOCKED` state and several allowed transitions.
   - *Corrected To:* Includes all **13** `VALID_LIFECYCLE_STATUSES` states (`DISCOVERED`, `TRIAGED`, `ASSIGNED`, `BLOCKED`, `DEFERRED`, `IN_PROGRESS`, `FIX_SUBMITTED`, `VERIFICATION_PENDING`, `VERIFIED`, `CLOSED`, `REOPENED`, `ACCEPTED_RISK`, `FALSE_POSITIVE`).
7. **Security Headers HSTS Condition (Section 14):**
   - *Before:* Listed HSTS unconditionally alongside `X-Frame-Options` / `X-Content-Type-Options`.
   - *Corrected To:* Notes exact condition in [`security_headers.py`](../backend/app/middleware/security_headers.py#L28-L30): `Strict-Transport-Security` activates when `ENABLE_HSTS=true` or when `ENVIRONMENT == "production"` over HTTPS.

---

## 5. Unresolved Claims Requiring Student Confirmation

1. **Student & Institutional Cover Metadata:** Student name(s), roll number(s), department, university name, and faculty supervisor name are intentionally omitted and must be added before `.docx`/`.pdf` submission.
2. **Live PostgreSQL 16 & Docker Engine Runtime:** `docker compose config` and 23-table PostgreSQL DDL/pooling compile cleanly, but live container builds (no local Docker Engine) and live PostgreSQL 16 execution (`fe_sendauth: no password supplied`) remain **`NOT TESTED`**; student must either execute [`validate_postgresql.py`](../scripts/validate_postgresql.py) with local PostgreSQL credentials / cloud host or explicitly present local SQLite WAL execution at evaluation.
3. **GitHub Remote & Release Tagging:** Local commits exist (`9c9e036` $\rightarrow$ `49cc607`), but `git remote -v` is unconfigured and recent documentation/audit deliverables sit uncommitted in the working tree; student must confirm target GitHub repo URL and push.
4. **Live UI Screenshots & Demo Video:** Repository contains `14` verified research chart PNGs (`reports/figures/01–12*.png`), but presentation UI screenshots and video recording depend on student screen capture from `http://localhost:3000`.
5. **Legacy Docs (`docs/literature_review.md` & `README.md`):** Legacy pre-audit files `docs/literature_review.md` (containing misattributed citations fixed above) and `README.md` (`~10.7 ms` claim, ML-DSA-65 phrasing) remain unchanged on disk outside `FINAL_PROJECT_REPORT.md` unless the student requests editing them too.

---

## 6. Final Verdict

**Verdict:** **`PASS WITH LIMITATIONS`**

**Justification:** With the seven factual, code-fidelity, and bibliographic corrections applied inside [`docs/FINAL_PROJECT_REPORT.md`](FINAL_PROJECT_REPORT.md), every dataset partition count, model hyperparameter, metric table, experiment script, database model, security control, and reference citation in the final project report now aligns strictly with verifiable repository files and external literature—subject only to the documented offline `LOW`-class recall boundary, simulated 5-asset benchmark fleet disclosure, SHA-512 audit placeholder boundary, and locally `NOT TESTED` live Docker/PostgreSQL runtimes.
