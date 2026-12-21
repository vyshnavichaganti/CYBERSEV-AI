# CYBERSEV-AI Capstone Architecture Overview

**Official Academic Title:** Cyber Threat Severity Prediction Using Machine Learning<br>
**Application Name:** CYBERSEV-AI<br>
**Core Question:** *"How serious is this cyber threat, why does the system think so, and what should a security team do about it?"*

---

## 1. End-to-End Decision Intelligence Pipeline
```text
CYBERSECURITY INPUT (Description, Vendor, Product, Asset Context)
                         │
                         ▼
        DATA NORMALIZATION & t=0 FEATURE ISOLATION
       (Leakage Shield blocks CVSS/EPSS/KEV on /predict)
                         │
                         ▼
        FROZEN ML MODEL SEVERITY PREDICTION
     (exp3 LR-Balanced: LOW, MEDIUM, HIGH, CRITICAL)
                         │
                         ▼
        LOCAL FEATURE ATTRIBUTION EXPLAINABILITY
       (Exact beta * x: Supporting + and Counter - Tokens)
                         │
                         ▼
        THREAT INTELLIGENCE ENRICHMENT (Downstream Only)
      (NVD API 2.0 + FIRST EPSS % + CISA KEV Status)
                         │
                         ▼
        CONTEXTUAL RISK SCORE ENGINE ([0.0, 1.0], UI 0-100)
     (0.40 ML Severity + 0.35 Threat Signal + 0.25 Asset)
                         │
                         ▼
        SSVC OPERATIONAL PRIORITY TIERING
           (ACT, ATTEND, TRACK*, TRACK)
                         │
                         ▼
        REMEDIATION LIFECYCLE, SLA & GUIDANCE
                         │
                         ▼
        TAMPER-EVIDENT AUDIT INTEGRITY DIGEST
    (Canonical SHA-256 + Domain-Separated SHA-512 Digest;
           is_post_quantum_signature: false)
```

---

## 2. Subsystem Breakdown
1. **Frontend Application:** Next.js `16.5.1` standalone workspace (`25` routes) + same-origin `/api/v1/[...path]` runtime proxy.
2. **FastAPI Backend:** `24` REST routers covering JWT/RBAC (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`), ML analysis, asset CRUD, Trivy/Grype scans, CycloneDX/SPDX SBOMs, 13-state remediation lifecycle, SLAs, analytics, PDF/CSV/JSON reporting, and read-only `audit_logs`.
3. **ML Inference Engine:** Frozen `exp3_lr_combined_balanced` (`scikit-learn==1.7.2`) trained on `TRAIN` (`4,021`) out of `11,451` finalized NVD records (`TEST` holdout $N = 5,634$: `62.34%` accuracy, `0.4842` Macro-F1).
4. **Threat Intelligence Service:** NVD API 2.0, FIRST EPSS, and CISA KEV with explicit `LIVE`, `CACHED`, `STALE`, or `UNAVAILABLE` provenance.
5. **Audit Integrity Subsystem:** Prototype tamper-evident verification generating canonical SHA-256 hashes + domain-separated SHA-512 integrity digests (`is_post_quantum_signature: false`).
