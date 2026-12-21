# CYBERSEV-AI Production Model Card (Legacy Reference — Synchronized)

> **Authoritative Detailed Model Card:** [docs/ML_MODEL_CARD.md](ML_MODEL_CARD.md) | [docs/FINAL_PROJECT_REPORT.md](FINAL_PROJECT_REPORT.md)

## 1. Model Details
- **Model Name:** Class-Weighted Logistic Regression (`Word TF-IDF [1,2] + One-Hot CPE`)
- **Model Version:** `1.0.0-LR-Balanced` (`exp3_lr_combined_balanced`)
- **Artifact Location:** `models/exp3_lr_combined_balanced.joblib` (`10,267` sparse features)
- **Pinned Serialization Runtime:** `scikit-learn==1.7.2` + Python `3.11.9` (`.venv`, verified `0` `InconsistentVersionWarning`)

## 2. Intended Use
Predict disclosure-time vulnerability base technical severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) strictly from $t = 0$ advisory description prose and CPE vendor/product context (never CVSS, EPSS, or KEV).

## 3. Verified Performance Metrics (Untouched Test Holdout $N = 5,634$)
From [models/model_registry.json](../models/model_registry.json) & [severity_model_comparison.csv](../severity_model_comparison.csv):

| Metric | Measured Value | Status |
| :--- | :--- | :--- |
| **Accuracy** | **`0.6234` (`62.34%`)** | **Verified Holdout** |
| **Macro F1 Score** | **`0.4842`** | **Verified Holdout** |
| **Weighted F1 Score** | **`0.6187`** | **Verified Holdout** |
| **Balanced Accuracy** | **`0.4670`** | **Verified Holdout** |
| **Ordinal MAE** | **`0.4253`** | **Verified Holdout** |
| **Warm In-Process Latency** | **`3.56 ms` mean** | Measured `.venv` CPU (`HTTP /predict p50: 34.51 ms`) |

> **Scientific Transparency Notice:** Due to severe minority-class scarcity (`LOW` accounts for `99 / 5,634 = 1.76%` of test disclosures), `LOW` recall is `0.1010`. Downstream triage must combine ML predictions with NVD CVSS (when available), FIRST EPSS, CISA KEV, and organizational asset context.

## 4. Exact Per-Class Test Metrics (`TEST` 2023–2025, $N = 5,634$)
| Class | Precision | Recall | F1-Score | Support |
| :--- | :---: | :---: | :---: | :---: |
| **LOW** | `0.3571` | `0.1010` | `0.1575` | `99` |
| **MEDIUM** | `0.7124` | `0.7107` | `0.7115` | `2,506` |
| **HIGH** | `0.5589` | `0.6309` | `0.5927` | `2,105` |
| **CRITICAL** | `0.5384` | `0.4253` | `0.4752` | `924` |
