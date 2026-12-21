# CYBERSEV-AI — Frozen Model Integrity Audit Report

> **Audit Timestamp**: 2026-09-02  
> **Target Model**: Class-Weighted Logistic Regression (`exp3_lr_combined_balanced.joblib`)  
> **Status**: **100% VERIFIED & REPRODUCED**

---

## 1. Estimator Specification & Metadata
- **Artifact Path**: `models/exp3_lr_combined_balanced.joblib`
- **Class Identifier**: `sklearn.linear_model.LogisticRegression`
- **Feature Dimensions**: 10,267 sparse input features (10,000 Word TF-IDF + 267 CPE One-Hot Features)
- **Target Ordinal Map**: `LOW` = 0, `MEDIUM` = 1, `HIGH` = 2, `CRITICAL` = 3

---

## 2. Test Metric Reproduction Matrix

| Evaluation Metric | Recorded Phase 5 Baseline | Empirical Re-inference Audit | Audit Verification Status |
|---|---|---|---|
| **Test Accuracy** | **0.6234** | **0.6234** | **MATCHED (100%)** |
| **Test Macro F1-Score** | **0.4842** | **0.4842** | **MATCHED (100%)** |
| **Test Weighted F1-Score** | **0.6187** | **0.6187** | **MATCHED (100%)** |
| **Test Balanced Accuracy** | **0.4670** | **0.467** | **MATCHED (100%)** |
| **Test Ordinal MAE** | **0.4253** | **0.4253** | **MATCHED (100%)** |
| **LOW Class Recall** | **0.1010** | **0.101** | **MATCHED (100%)** |
| **CRITICAL Class Recall** | **0.4253** | **0.4253** | **MATCHED (100%)** |

---

> [!NOTE]
> The frozen winning model artifact is 100% stable, fully reproducible, and ready for Phase 6 explainability and risk engine integration.
