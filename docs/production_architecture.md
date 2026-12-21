# CYBERSEV-AI — Production System Architecture Specification

> **Specification Version**: 1.0.0  
> **Status**: Production Reference  

---

## 1. End-to-End System Architecture

```text
                    ┌─────────────────────┐
                    │    Next.js UI       │
                    │    (Port 3000)      │
                    └──────────┬──────────┘
                               │ REST API (JSON)
                               ▼
                    ┌─────────────────────┐
                    │     FastAPI API     │
                    │    (Port 8000)      │
                    └──────────┬──────────┘
                               │
              ┌────────────────┼────────────────┐
              ▼                ▼                ▼
       Frozen ML Model   Explainability     Risk Engine
       (Text + CPE LR)   (Feature Weights)  (0.40S+0.35E+0.25A)
              │                │                │
              └────────────────┼────────────────┘
                               │
                    ┌──────────┴──────────┐
                    ▼                     ▼
               FIRST EPSS            CISA KEV
                    │                     │
                    └──────────┬──────────┘
                               ▼
                     SSVC-Inspired Action
                   (ACT, ATTEND, TRACK*, TRACK)
                               │
                               ▼
                     Tamper-Evident Audit
                   (SHA-256 + SHA-512 Digest)
```

---

## 2. Pipeline Execution Flow

1. **Advisory & Metadata Ingestion**: Analyst submits raw vulnerability disclosure description, CPE vendor/product strings, optional EPSS score, and asset criticality.
2. **Input Validation & Security Guard**: `validate_no_forbidden_ml_inputs` inspects parameters to prevent CVSS target metric injection into ML model input space.
3. **TF-IDF & One-Hot Encoding**: Text disclosure is normalized (`normalize_minimal`) and transformed using frozen TF-IDF word vectorizer `word_vec` and CPE vendor/product encoder `cpe_enc`.
4. **Frozen ML Severity Model**: Class-Weighted Logistic Regression (`exp3`) estimates class probabilities across `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL`.
5. **Linear Feature Explainability**: `LinearFeatureExplainer` computes local coefficient contributions (`Contrib = weight * input`) to extract top supporting and counter signals.
6. **CISA KEV Memory Lookup**: `KEVLookup` queries local CISA KEV catalog for temporal exploitation status without feeding into ML training.
7. **Contextual Risk Engine**: `calculate_contextual_risk` computes operational risk score: `Risk = 0.40 * Severity + 0.35 * EPSS + 0.25 * Asset`.
8. **SSVC-Inspired Prioritization**: `determine_ssvc_priority` maps risk score, severity, EPSS, KEV flag, and asset criticality into operational priority actions (`ACT`, `ATTEND`, `TRACK*`, `TRACK`).
9. **Audit Integrity Stamping (`PQCSubsystem`):** `PQCSubsystem` generates canonical SHA-256 payload hashes + domain-separated SHA-512 integrity digests (`is_post_quantum_signature: false`, simulated FIPS 203/204 placeholder—not native `ML-DSA-65` / `liboqs`).
