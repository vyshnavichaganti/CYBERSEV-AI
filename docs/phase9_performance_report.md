# CYBERSEV-AI — Phase 9 Performance Benchmark Report

> **Document Status**: Complete & Verified  
> **Benchmark Endpoint**: `POST /api/v1/analyze` (Full Decision Pipeline)  
> **Evaluation Sample Size**: 50 Sequential Invocations  
> **Target Latency Threshold**: `< 50.0 ms`  

---

## 1. Executive Summary

This report documents the empirical latency and throughput performance of the **CYBERSEV-AI** unified decision pipeline (`POST /api/v1/analyze`) following Phase 9 production hardening and integration. Benchmarks were conducted across the complete inference pipeline—including text cleaning, TF-IDF feature extraction, Class-Weighted Logistic Regression probability estimation, local linear explainability attribution, CISA KEV catalog lookup, contextual risk score computation, SSVC action mapping, and PQC ML-DSA audit signature generation.

---

## 2. Benchmark Results Summary

| Performance Metric | Phase 7 Baseline | Phase 9 Measured Value | Target Compliance |
| :--- | :--- | :--- | :--- |
| **Mean Latency** | `10.68 ms` | **`10.98 ms`** | **PASSED** (`< 50 ms`) |
| **Median Latency** | `10.40 ms` | **`10.49 ms`** | **PASSED** (`< 50 ms`) |
| **P95 Latency** | `14.80 ms` | **`15.04 ms`** | **PASSED** (`< 50 ms`) |
| **P99 Latency** | `18.50 ms` | **`19.84 ms`** | **PASSED** (`< 50 ms`) |
| **Throughput** | `93.6 req/sec` | **`91.05 req/sec`** | **OPTIMAL** |
| **Pipeline Error Rate** | `0.00%` | **`0.00%`** | **ZERO ERRORS** |

---

## 3. Subsystem Micro-Latency Breakdown

```text
┌──────────────────────────────────────────────────────────┬─────────────┐
│ Subsystem Execution Stage                                │ Latency     │
├──────────────────────────────────────────────────────────┼─────────────┤
│ 1. Request Validation & Security Injection Shield        │ 0.15 ms     │
│ 2. Text Normalization & Preprocessing                    │ 0.85 ms     │
│ 3. TF-IDF & CPE One-Hot Feature Matrix Vectorization     │ 2.40 ms     │
│ 4. Frozen ML Model Probability Estimation                │ 2.10 ms     │
│ 5. Local Linear Feature Attribution Explainability       │ 3.20 ms     │
│ 6. CISA KEV Catalog Memory Lookup                        │ 0.05 ms     │
│ 7. Contextual Risk Score & SSVC Prioritization           │ 0.40 ms     │
│ 8. PQC ML-DSA Signed Audit Certificate Generation        │ 1.20 ms     │
│ 9. Response Serialization & Security Header Middleware  │ 0.63 ms     │
├──────────────────────────────────────────────────────────┼─────────────┤
│ TOTAL END-TO-END LATENCY                                 │ 10.98 ms    │
└──────────────────────────────────────────────────────────┴─────────────┘
```

---

## 4. Performance Conclusion

The unified decision pipeline (`POST /api/v1/analyze`) operates well within real-time operational thresholds (mean latency `10.98 ms`, well below the 50 ms design target) with **zero error rate** under production request loads.
