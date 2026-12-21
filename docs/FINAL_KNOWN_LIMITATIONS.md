# CYBERSEV-AI — Final Known Limitations & Operational Notes

**Repository:** `CYBERSEV-AI` (repository root)  
**Date:** `2026-12-09`

---

## 1. Machine Learning Model Scope & Baseline Behavior

- **Frozen `t=0` Text + CPE Model:** Production predictions come from frozen `exp3_lr_combined_balanced.joblib` (`LogisticRegression`, `10,267` TF-IDF `[1,2]` + One-Hot CPE features, `scikit-learn 1.7.2`). Its holdout accuracy (`0.6234`), Macro F1 (`0.4842`), Ordinal MAE (`0.4253`), and lower `LOW`-class recall (`0.101`, e.g. `LOW_INFO` sample predicts `MEDIUM`) remain unchanged because the frozen model was deliberately preserved without retraining.
- **ML-Predicted Severity vs CVSS / Contextual Risk:** ML predictions operate strictly on disclosure-time advisory text/CPE tokens and are kept separate from NVD CVSS scores, FIRST EPSS, CISA KEV membership, Contextual Risk (`0–1` / `0–100`), and SSVC priority tiers.

---

## 2. Threat Intelligence & External Network Behavior

- **Local Feed Caching:** Live FIRST EPSS and NVD API 2.0 enrichment require outbound HTTPS connectivity (and optional `NVD_API_KEY` for higher NVD quotas). When external networks are unreachable or rate-limited, clients gracefully degrade to cached or `UNAVAILABLE` / `STALE` states (`data/raw/cisa_kev.json` is currently marked stale based on file modification timestamp until resynchronized).
- **Scanner & SBOM Execution Scope:** `/scans` and `/sbom` ingest user-exported JSON reports (`Trivy`, `Grype`, `CycloneDX`, `SPDX`); the platform does **not** invoke Trivy/Grype CLI binaries directly on target hosts.

---

## 3. Cryptography & PQC Audit Interface Boundaries

- `backend/app/services/pqc_service.py` generates **SHA-256 canonical hashes + domain-separated SHA-512 integrity digests** (`hashlib.sha512(f"CYBERSEV-INTEGRITY-TAG:{report_hash}")`, `is_post_quantum_signature: false`) as a simulated FIPS 203/204 placeholder interface, **not** keyed `hmac` cryptography or asymmetric FIPS 204 ML-DSA-65 / FIPS 203 ML-KEM-768 signatures. UI views (`/audit`, `/system`, `/analyze` `pqc_audit_certificate`, `CveDetailDrawer`) label this honestly.

---

## 4. Infrastructure, Scheduling & Legacy Modules

- **Report Schedules & Notifications:** Saved report schedules support on-demand `"Run Now"` execution and file download (`/reports`). External SMTP email or SMS delivery is **not** configured.
- **SQLite vs PostgreSQL / Docker:** Local acceptance tests validated SQLite WAL mode; Docker containers and a live PostgreSQL server were **NOT TESTED** in this local acceptance phase (`README`/Phase 6.1 docs record PostgreSQL & Docker status separately).
- **In-Memory Rate Limiting:** `RATE_LIMIT_BACKEND=memory` uses process-local counters suitable for single-worker local Uvicorn deployment, not multi-worker horizontally scaled deployments without an external gateway/Redis store.
- **Legacy Unused Component:** `frontend/src/components/dashboard/RecentAnalysesTable.tsx` contains static sample CVE rows and is **not imported or rendered by any route**; `/dashboard` uses live `/api/v1/analytics/security-posture`.
- **Research Test Dependency Split:** `tests/test_research_validation.py` (`6` tests) imports `scripts/run_prioritization_and_ablation_benchmarks.py` which depends on `matplotlib` (present in `Python 3.10.9`, intentionally omitted from minimal `.venv` runtime `requirements.txt`).
- **Local Development JWT Rotation Note:** `.env` stores a persistent local random `JWT_SECRET_KEY` (gitignored). Previously issued browser tokens from prior ephemeral runs must re-authenticate once via `/login`.
