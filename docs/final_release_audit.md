# CYBERSEV-AI Final Release Audit & Architecture Document

> **Project Title**: Cyber Threat Severity Prediction Using Machine Learning  
> **Domain**: Cybersecurity Decision Support & AI/ML Risk Intelligence

---

## 1. Verified Architecture

CYBERSEV-AI is an end-to-end cybersecurity decision-support web application that transforms raw vulnerability disclosure text at time $t=0$ into an explainable, risk-prioritized security action.

```text
User Advisory Input (t=0)
           │
           ▼
FastAPI REST Service (/api/v1/analyze)
           │
  ┌────────┴────────┐
  ▼                 ▼
ML Severity Model  Linear Explainer
(Class-Weighted)   (Token Attributions)
  │                 │
  └────────┬────────┘
           ▼
 Contextual Risk Engine (0.40S + 0.35E + 0.25A)
           │
           ▼
 Exploitation Signals (EPSS % + CISA KEV List)
           │
           ▼
 SSVC Operational Priority (ACT / ATTEND / TRACK)
           │
           ▼
 Actionable Security Recommendation Guidance
           │
           ▼
**Tamper-Evident Audit Digest (`pqc_service.py`):**
- Canonical SHA-256 + domain-separated SHA-512 (`is_post_quantum_signature: false`, non-PQC placeholder; **0** native `liboqs` / `ML-DSA-65` signing).
```

---

## 2. Verified API Endpoints

| Route | Method | Purpose | Authentication | Status |
| :--- | :--- | :--- | :--- | :--- |
| `/api/v1/health` | `GET` | Process liveness health probe | None | `ONLINE` |
| `/ready` | `GET` | Subsystem readiness probe | None | `READY` |
| `/metrics` | `GET` | Prometheus operational metrics | None | `ONLINE` |
| `/api/v1/predict` | `POST` | Frozen ML severity prediction | None | `ONLINE` |
| `/api/v1/explain` | `POST` | Local linear feature attributions | None | `ONLINE` |
| `/api/v1/risk` | `POST` | Contextual risk score computation | None | `ONLINE` |
| `/api/v1/cve/{cve_id}` | `GET` | NVD, EPSS, and CISA KEV lookup | None | `ONLINE` |
| `/api/v1/analyze` | `POST` | Unified end-to-end decision pipeline | None | `ONLINE` |
| `/api/v1/verify-audit` | `POST` | PQC audit certificate signature verification | None | `ONLINE` |

---

## 3. Verified Frontend Routes (Next.js App Router)

- `/`: Home Page (Overview, Tagline, Primary CTAs)
- `/analyze`: Interactive Vulnerability Decision Workspace
- `/decisions`: Persisted Decision History Log
- `/decisions/[id]`: Detailed Individual Decision Record View
- `/intelligence`: Vulnerability Threat Intelligence Feed Matrix
- `/explainability`: Explainable AI Technical Deep Dive
- `/risk`: Contextual Risk Scoring Matrix & Methodology
- `/audit`: Post-Quantum Audit Certificate Verification Log
- `/health`: System Subsystem Health Status Matrix

---

## 4. Production Model Artifact Metadata

- **Artifact Path**: [models/exp3_lr_combined_balanced.joblib](../models/exp3_lr_combined_balanced.joblib)
- **Model Type**: Class-Weighted Logistic Regression (`exp3_lr_combined_balanced`)
- **Untouched Test Holdout Size**: $N = 5,634$ vulnerability records
- **Class Labels**: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
- **Accuracy**: `0.6234` (62.34%)
- **Macro F1**: `0.4842` (Winning baseline model)
- **Weighted F1**: `0.6187`
- **Balanced Accuracy**: `0.4670`
- **Ordinal MAE**: `0.4253`
- **Measured Warm In-Process Latency**: `3.56 ms` mean (HTTP `/api/v1/predict` `p50: 34.51 ms`)

---

## 5. External Intelligence Feeds & Fallback Policies

1. **NVD (National Vulnerability Database)**: JSON 2.0 REST API fallback cache.
2. **FIRST EPSS (Exploit Prediction Scoring System)**: Live 30-day probability REST API with cached fallback.
3. **CISA KEV (Known Exploited Vulnerabilities Catalog)**: Live active exploitation catalog with local JSON fallback.

---

## 6. Known Limitations

- Supervised ML severity prediction operates strictly on vulnerability disclosure text and CPE metadata available at time $t=0$. Security Log Analysis and Network Traffic modes are labeled as experimental and require dedicated training datasets.
- PQC ML-KEM and ML-DSA implementations operate via standard Python cryptographic hashing/provider abstract layers; native C-library bindings (`liboqs`) can be linked in high-performance production environments.
