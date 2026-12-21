# CYBERSEV-AI — FastAPI Backend API & Security Architecture

> **Architecture Version**: 1.0.0  
> **Framework**: FastAPI + Uvicorn + Pydantic v2  
> **Base Route**: `/api/v1`

---

## 1. System Architecture Diagram

```
                              ┌──────────────────────────────────────────────────────────┐
                              │                 CLIENT REQUEST (HTTPS)                   │
                              └───────────────────────────┬──────────────────────────────┘
                                                          │
                                                          ▼
                              ┌──────────────────────────────────────────────────────────┐
                              │                   SECURITY MIDDLEWARE                    │
                              │  - Security Headers (X-Content-Type-Options, X-Frame)   │
                              │  - Rate Limiter (60 req/min)                            │
                              │  - Request Correlation ID (X-Request-ID)                 │
                              │  - CORS Policy (Explicit Whitelist, Zero Wildcards)      │
                              └───────────────────────────┬──────────────────────────────┘
                                                          │
                                                          ▼
                              ┌──────────────────────────────────────────────────────────┐
                              │                     PYDANTIC SCHEMAS                     │
                              │  - Sanitization & Input Length Constraints               │
                              │  - Forbidden Feature Rejection (CVSS scores, EPSS, KEV)  │
                              └───────────────────────────┬──────────────────────────────┘
                                                          │
                                                          ▼
                              ┌──────────────────────────────────────────────────────────┐
                              │                   SINGLETON INFERENCE                    │
                              │             (exp3_lr_combined_balanced.joblib)           │
                              └───────────────────────────┬──────────────────────────────┘
                                                          │
                                  ┌───────────────────────┼───────────────────────┐
                                  ▼                       ▼                       ▼
                        ┌───────────────────┐   ┌───────────────────┐   ┌───────────────────┐
                        │   ML PREDICTION   │   │  EXPLAINABILITY   │   │  CISA KEV LOOKUP  │
                        │    (t=0 Inputs)   │   │(Linear Coefficients)│  │ (Downstream Only) │
                        └─────────┬─────────┘   └─────────┬─────────┘   └─────────┬─────────┘
                                  │                       │                       │
                                  └───────────────────────┼───────────────────────┘
                                                          │
                                                          ▼
                                                ┌───────────────────┐
                                                │    RISK ENGINE    │
                                                │(0.40S+0.35E+0.25A)│
                                                └─────────┬─────────┘
                                                          │
                                                          ▼
                                                ┌───────────────────┐
                                                │ SSVC PRIORITIZATION│
                                                │ (ACT, ATTEND, etc)│
                                                └─────────┬─────────┘
                                                          │
                                                          ▼
                                                ┌───────────────────┐
                                                │ PQC AUDIT SIGNER  │
                                                │(ML-DSA Certificate)│
                                                └─────────┬─────────┘
                                                          │
                                                          ▼
                              ┌──────────────────────────────────────────────────────────┐
                              │            FINAL STRUCTURED DECISION JSON                │
                              └──────────────────────────────────────────────────────────┘
```

---

## 2. API Endpoint Reference

| HTTP Method | Route Endpoint | Purpose | Allowed Inputs ($t=0$) | Prohibited Inputs |
|---|---|---|---|---|
| `GET` | `/api/v1/health` | Health & service status check | None | None |
| `POST` | `/api/v1/predict` | Predict CVSS Base Severity | `cve_id`, `description`, `cpe_vendor`, `cpe_product` | All CVSS base metrics, EPSS, KEV |
| `POST` | `/api/v1/explain` | Return local feature attributions | `cve_id`, `description`, `cpe_vendor`, `cpe_product` | All CVSS base metrics, EPSS, KEV |
| `POST` | `/api/v1/risk` | Evaluate contextual risk score | `predicted_severity`, `epss_score`, `asset_criticality` | Direct ML vector contamination |
| `GET` | `/api/v1/cve/{cve_id}` | Retrieve KEV operational enrichment | `cve_id` path parameter | Post-publication $t=0$ claims |
| `POST` | `/api/v1/analyze` | Complete End-to-End Decision API | `cve_id`, `description`, `cpe_vendor`, `cpe_product`, `epss_score`, `asset_criticality` | CVSS Base Score, Vector, Metrics |
