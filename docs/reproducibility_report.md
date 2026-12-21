# CYBERSEV-AI — Phase 9 Deterministic Reproducibility Report

> **Document Status**: Complete & Verified  
> **Evaluation Metric**: Inference Determinism Across Independent Executions  
> **Target Scope**: Frozen Model Weights (`exp3_lr_combined_balanced.joblib`), Vectorizer Seeds, Explainability Attributions, and Downstream Risk Computations  

---

## 1. Executive Summary

This report documents the deterministic reproducibility audit conducted for **CYBERSEV-AI**. In machine learning decision-support systems, prediction stability is paramount: identical vulnerability advisory inputs must yield identical predicted severity classes, class probabilities, feature attribution weights, and risk scores across repeated runs.

Testing verified **100% deterministic reproducibility** across 5 independent pipeline executions using fixed advisory metadata.

---

## 2. Reproducibility Verification Matrix

### 2.1 Fixed Test Advisory Input
- **CVE ID**: `CVE-2023-25690`
- **Description**: *"An unauthenticated remote code execution vulnerability exists in Apache HTTP Server when processing HTTP/2 proxy requests."*
- **CPE Metadata**: `cpe_vendor: apache`, `cpe_product: http_server`
- **Downstream Inputs**: `epss_score: 0.75`, `asset_criticality: 0.90`

### 2.2 Results Across 5 Independent Executions

| Execution Run | Predicted Severity | Confidence | Probability (`CRITICAL`) | Top Feature 1 | Top Feature 2 | Risk Score | SSVC Action |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Run 1** | `CRITICAL` | `0.6663` | `0.6663` | `cpe:x0_apache` | `unauthenticated` | `0.8875` | `ACT` |
| **Run 2** | `CRITICAL` | `0.6663` | `0.6663` | `cpe:x0_apache` | `unauthenticated` | `0.8875` | `ACT` |
| **Run 3** | `CRITICAL` | `0.6663` | `0.6663` | `cpe:x0_apache` | `unauthenticated` | `0.8875` | `ACT` |
| **Run 4** | `CRITICAL` | `0.6663` | `0.6663` | `cpe:x0_apache` | `unauthenticated` | `0.8875` | `ACT` |
| **Run 5** | `CRITICAL` | `0.6663` | `0.6663` | `cpe:x0_apache` | `unauthenticated` | `0.8875` | `ACT` |

---

## 3. Determinism Verification Factors

1. **Frozen Model Weights**: Model weights and bias vectors are serialized in joblib format and loaded as read-only singleton instances.
2. **Deterministic Preprocessing**: Text normalization (`normalize_minimal`) uses deterministic string lowercased regex replacements.
3. **Fixed Vocabulary Mapping**: TF-IDF vectorizers (`word_vec`) and CPE encoders (`cpe_enc`) preserve exact feature index positions.
4. **Deterministic Math**: Matrix transformations and logistic sigmoid probability math produce bitwise identical results.

---

## 4. Reproducibility Conclusion

The CYBERSEV-AI pipeline is **100% DETERMINISTIC AND REPRODUCIBLE**.
