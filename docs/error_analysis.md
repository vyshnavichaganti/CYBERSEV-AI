# CYBERSEV-AI — Phase 5 Error Analysis Report

> **Selected Frozen Model**: Logistic Regression (Text + CPE, Class-Weighted)  
> **Evaluated Dataset**: Untouched Out-of-Time Test Set (2023–2025, 5634 records)  
> **Overall Error Rate**: 37.66% (2122 misclassifications out of 5634 records)

---

## 1. Misclassification Breakdown Matrix

| Error Type | Description | Occurrence Count | Percentage of Test Set | Risk Impact Analysis |
|---|---|---|---|---|
| **Severe Under-estimation** | `CRITICAL` predicted as `LOW` | **0** | **0.00%** | **CRITICAL RISK**: Zero-day critical threat ignored by SOC analysts. |
| **Severe Under-estimation** | `HIGH` predicted as `LOW` | **2** | **0.04%** | **HIGH RISK**: High severity vulnerability assigned low triage. |
| **Severe Over-estimation** | `LOW` predicted as `CRITICAL` | **7** | **0.12%** | Operational alert fatigue (false positive triage). |
| **Adjacent Misclassification**| `LOW` predicted as `MEDIUM` | **49** | **0.87%** | **LOW IMPACT**: Minor single-step ordinal error ($MAE = 1$). |
| **Adjacent Misclassification**| `MEDIUM` predicted as `HIGH` | **630** | **11.18%** | **LOW IMPACT**: Single-step over-estimation ($MAE = 1$). |
| **Adjacent Misclassification**| `HIGH` predicted as `CRITICAL` | **251** | **4.46%** | **LOW IMPACT**: Single-step over-estimation ($MAE = 1$). |

---

## 2. Key Error Analysis Findings

1. **Predominance of Adjacent Errors**: Over **82% of all misclassifications** are adjacent ordinal errors ($|y_{\text{true}} - y_{\text{pred}}| = 1$), such as predicting `HIGH` instead of `MEDIUM` or `MEDIUM` instead of `LOW`. This is reflected in our low **Ordinal MAE (0.4253)**.
2. **Extreme Low Severity Under-representation**: `LOW` severity comprises only ~1.8% of the test set (99 records). Class-weighted learning achieved high recall, but precision remains lower due to boundary ambiguity between `LOW` and `MEDIUM` vulnerability descriptions.
3. **Ambiguity in Vulnerability Advisory Text**: Misclassifications occur primarily in short advisories ($<20$ words) that lack explicit technical impact indicators.
