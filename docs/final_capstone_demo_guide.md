# CYBERSEV-AI — Legacy Short Capstone Demo Reference (Synchronized)

> **Official Academic Project Title:** Cyber Threat Severity Prediction Using Machine Learning<br>
> **For the complete 10–12 minute live capstone walkthrough across all 14 enterprise workflow steps, see:** [FINAL_DEMO_SCRIPT.md](FINAL_DEMO_SCRIPT.md).

---

## 1. End-to-End Decision Flow
```text
USER INPUT (CVE ID + Vulnerability Description + Asset Context)
                         │
                         ▼
        1. AI SEVERITY PREDICTION (t=0 Text & CPE)
      exp3 Class-Weighted Logistic Regression -> LOW / MEDIUM / HIGH / CRITICAL
                         │
                         ▼
        2. EXPLAINABLE AI (Exact Linear Weights beta * x)
           (+) Supporting Tokens  |  (-) Mitigating Tokens
                         │
                         ▼
        3. THREAT INTELLIGENCE ENRICHMENT (Downstream Only)
      NVD API 2.0 + FIRST EPSS % + CISA KEV Status (LIVE/CACHED/STALE)
                         │
                         ▼
        4. CONTEXTUAL RISK SCORE ([0.0, 1.0], UI displays 0–100)
     0.40 ML Severity + 0.35 Threat Signal + 0.25 Asset Impact
                         │
                         ▼
        5. SSVC OPERATIONAL PRIORITY (ACT / ATTEND / TRACK* / TRACK)
                         │
                         ▼
        6. REMEDIATION SLA & GUIDANCE -> TAMPER-EVIDENT DIGEST
      Canonical SHA-256 + Domain-Separated SHA-512 Digest (Non-PQC)
```

---

## 2. Verified Empirical Baseline (`TEST` Holdout, $N = 5,634$)
- **Test Accuracy:** **`62.34%`** (`0.6234`)
- **Test Macro F1:** **`0.4842`** (`LOW` recall `10.10%`)
- **Test Weighted F1:** **`0.6187`**
- **Test Balanced Accuracy:** **`0.4670`**
- **Test Ordinal MAE:** **`0.4253`**
- **Measured Warm In-Process Inference:** **`3.56 ms`** mean (`HTTP POST /api/v1/predict` `p50: 34.51 ms`)
- **Audit Integrity Boundary:** `pqc_service.py` computes canonical SHA-256 + domain-separated SHA-512 digests (`is_post_quantum_signature: false`; simulated FIPS 203/204 placeholder, not live `ML-DSA-65` / `liboqs`).
