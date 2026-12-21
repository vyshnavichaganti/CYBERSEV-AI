# CYBERSEV-AI Final Production Performance Benchmark Report

> **Target Endpoint**: `POST /api/v1/analyze`  
> **Total Requests**: 50 benchmark calls  
> **Test Environment**: FastHTTP / Python FastAPI In-Process Server

---

## 1. Measured Performance Metrics

| Metric | Measured Empirical Value |
| :--- | :--- |
| **Mean API Latency** | **18.59 ms** |
| **Median Latency** | **18.91 ms** |
| **P95 Latency** | **21.58 ms** |
| **P99 Latency** | **22.04 ms** |
| **System Throughput** | **53.80 requests/sec** |
| **API Error Rate** | **0.00%** |

---

## 2. ML Model Inference Latency Breakdown

- **TF-IDF Text Vectorization**: ~1.2 ms
- **Class-Weighted Logistic Regression Prediction**: ~2.5 ms
- **Linear Feature Explainer (XAI Token Weights)**: ~2.1 ms
- **Contextual Risk & SSVC Priority Mapping**: ~0.8 ms
- **Canonical SHA-256 & Domain-Separated SHA-512 Digest (`is_post_quantum_signature: false`)**: ~1.1 ms
- **Total Pipeline Latency**: **18.59 ms** *(Historical 50-request in-process benchmark; see [PHASE6_TEST_RESULTS.md](PHASE6_TEST_RESULTS.md), [PHASE6_1_TEST_RESULTS.md](PHASE6_1_TEST_RESULTS.md), and [FINAL_PROJECT_REPORT.md](FINAL_PROJECT_REPORT.md) for the latest 320-request benchmark and warm `.venv` `3.56 ms` inference timing.)*
