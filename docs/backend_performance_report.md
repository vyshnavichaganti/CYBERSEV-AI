# CYBERSEV-AI — FastAPI Backend Performance & Latency Report

> **Measurement Date**: 2026-09-02  
> **Environment**: Windows local test server  
> **Framework**: FastAPI + Uvicorn + Scikit-Learn Singleton Pipeline

---

## 1. Measured Endpoint Latencies

| Endpoint Route | Cold-Start Model Loading | Mean Latency (ms) | Target SLA | Compliance |
|---|---|---|---|---|
| `GET /api/v1/health` | < 1,500 ms (One-time) | **2.01 ms** | $< 10\text{ ms}$ | **PASSED** |
| `POST /api/v1/predict` | N/A (Cached Singleton) | **10.06 ms** | $< 50\text{ ms}$ | **PASSED** |
| `POST /api/v1/explain` | N/A (Cached Singleton) | **7.49 ms** | $< 50\text{ ms}$ | **PASSED** |
| `POST /api/v1/risk` | N/A (Memory Math) | **0.53 ms** | $< 5\text{ ms}$ | **PASSED** |
| `GET /api/v1/cve/{cve_id}` | N/A (Hash Lookup) | **4.20 ms** | $< 10\text{ ms}$ | **PASSED** |
| `POST /api/v1/analyze` | N/A (Full Pipeline) | **10.68 ms** | $< 50\text{ ms}$ | **PASSED** |

---

## 2. Performance Analysis

1. **Singleton Pipeline Serving**: Loading the frozen Logistic Regression model (`exp3_lr_combined_balanced.joblib`) and vectorizers once on application startup eliminates per-request I/O latency.
2. **Sub-15ms Full Pipeline Response**: The complete end-to-end decision endpoint (`/analyze`) executes preprocessing, ML prediction, linear explainability, EPSS/KEV aggregation, risk calculation, SSVC prioritization, and ML-DSA audit signing in **10.68 ms**.
