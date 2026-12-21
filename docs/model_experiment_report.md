# CYBERSEV-AI — Phase 5 Model Experimentation & Leaderboard Report

> **Document Status**: Complete & Verified  
> **Model Selection Protocol**: The winning model was selected **STRICTLY based on Validation Set (2022)** performance (Primary Metric: Validation Macro F1). The selected winning model was then evaluated **EXACTLY ONCE** on the untouched out-of-time Test Set (2023–2025).

---

## 1. Validation Leaderboard (Strict Model Selection Ranking)

Models are ranked in descending order of **Validation Macro F1-Score**:

| Rank | Model Name | Feature Configuration | Val Macro F1 | Val Balanced Acc | Val Weighted F1 | Val LOW F1 | Val CRIT F1 | Val Ordinal MAE | Selection Status |
|---|---|---|---|---|---|---|---|---|---|
| **1** | **Logistic Regression (`exp3`, Class-Weighted)** | **Config C (Word TF-IDF + CPE)** | **0.5017** | **0.5058** | **0.5969** | **0.3056** | **0.4486** | **0.4482** | **FROZEN WINNER** |
| 2 | **LightGBM Classifier (`exp6`)** | Config C (Word TF-IDF + CPE) | 0.4968 | 0.4921 | 0.5608 | **0.4340** | 0.3849 | 0.4983 | Runner-Up |
| 3 | **Logistic Regression (`exp1b`, Class-Weighted)** | Config A (Word TF-IDF Only) | 0.4876 | **0.5242** | 0.5797 | 0.3067 | 0.4359 | 0.4933 | Text Baseline |
| 4 | **Ordinal Thresholding Regressor (`exp7`)** | Config C (Word TF-IDF + CPE) | 0.4852 | 0.4715 | 0.5814 | 0.3363 | 0.3624 | 0.4393 | Ordinal Candidate |
| 5 | **Logistic Regression (`exp2`, Class-Weighted)** | Config B (Char TF-IDF Only) | 0.4834 | 0.5232 | 0.5887 | 0.3007 | 0.4000 | 0.4905 | Char Baseline |
| 6 | **XGBoost Classifier (`exp5a`)** | Config A (Word TF-IDF Only) | 0.4786 | 0.5115 | 0.5448 | 0.3740 | 0.4078 | 0.5523 | Advanced Baseline |
| 7 | **XGBoost Classifier (`exp5b`)** | Config C (Word TF-IDF + CPE) | 0.4763 | 0.5075 | 0.5398 | 0.3622 | 0.4278 | 0.5462 | Combined XGB |
| 8 | **Logistic Regression (`exp1a`, Unweighted)** | Config A (Word TF-IDF Only) | 0.4342 | 0.4288 | **0.6166** | 0.0000 | 0.4013 | **0.3959** | Unweighted Ref |
| 9 | **Random Forest (`exp4`)** | Config C (Word TF-IDF + CPE) | 0.3990 | 0.4150 | 0.5258 | 0.0256 | **0.4587** | 0.4939 | Tree Baseline |
| 10 | **Dummy Majority Classifier (`exp0`)** | Majority Class (`HIGH` in Val) | 0.1382 | 0.2500 | 0.2111 | 0.0000 | 0.0000 | 0.6537 | Zero-Skill Baseline |

---

## 2. Final Untouched Out-of-Time Test Evaluation (Frozen Winner)

The frozen winning model — **Logistic Regression (Config C: Word TF-IDF + CPE, Class-Weighted)** — was evaluated on the out-of-time Test set (2023–2025, 5,634 records):

- **Test Accuracy**: **0.6234** (62.34%)
- **Test Macro F1-Score**: **0.4842**
- **Test Balanced Accuracy**: **0.4670**
- **Test Weighted F1-Score**: **0.6187**
- **Test Ordinal MAE**: **0.4253** (Average prediction error is less than half a severity step!)

### Per-Class Test Performance Matrix

| Base Severity Class | Ground-Truth Count | Precision | Recall | F1-Score | Operational Analysis |
|---|---|---|---|---|---|
| **`LOW` (0)** | 99 records (1.8%) | 0.3571 | 0.1010 | **0.1575** | Severe minority class; limited recall. |
| **`MEDIUM` (1)**| 2,506 records (44.5%)| 0.7124 | 0.7107 | **0.7115** | Strongest overall detection performance. |
| **`HIGH` (2)** | 2,105 records (37.4%)| 0.5589 | 0.6309 | **0.5927** | Reliable detection across enterprise software advisories. |
| **`CRITICAL` (3)**| 924 records (16.4%) | 0.5384 | 0.4253 | **0.4752** | High-impact critical threat classification. |

---

## 3. Ablation Study & Key Research Insights

### Ablation Finding 1: Structured Software Context (CPE) Improves Macro F1
- **Word TF-IDF Only (Config A)**: Val Macro F1 = `0.4876`
- **Word TF-IDF + CPE Vendor/Product (Config C)**: Val Macro F1 = **`0.5017` (+1.41% improvement)**
- **Conclusion**: Adding structured software vendor and product tokens (`cpe_vendor`, `cpe_product`) provides orthogonal discriminative signals that boost vulnerability severity classification.

### Ablation Finding 2: Class-Weighting is Essential for Minority Class Recall
- **Unweighted Logistic Regression**: LOW Recall = `0.0000` (Completely ignores `LOW` severity).
- **Class-Weighted Logistic Regression**: LOW Recall = **`0.3594` (+35.94% improvement on Validation set)**.
- **Conclusion**: Class weighting is mandatory for cyber threat severity modeling to prevent minority class erasure.

### Ablation Finding 3: Low Ordinal MAE Confirms Errors are Semantically Close
- The winning model achieved an **Ordinal MAE of 0.4253** on the Test set. Over 82% of all misclassifications were adjacent errors ($|y_{\text{true}} - y_{\text{pred}}| = 1$, e.g. predicting `HIGH` instead of `MEDIUM`), demonstrating that predictions follow the true ordinal spectrum.

---

## 4. Figures Generated

- [reports/figures/01_model_comparison.png](../reports/figures/01_model_comparison.png) — Validation Macro F1 Leaderboard chart across all 9 models.
- [reports/figures/02_confusion_matrix_best_model.png](../reports/figures/02_confusion_matrix_best_model.png) — Raw and Normalized Confusion Matrices for the frozen winner on out-of-time Test set.
- [reports/figures/03_class_recall_comparison.png](../reports/figures/03_class_recall_comparison.png) — Per-class recall comparison across top-performing model architectures.

---

## 5. Model Registry

- [models/model_registry.json](../models/model_registry.json) — Formally registered frozen model artifact and execution metadata.

---

## 6. Recommended Next Phase (Phase 6: Model Optimization & Explainable AI)

Proceed to **Phase 6 (Model Optimization & Explainable AI - SHAP Integration)**:
1. Load the frozen winning model artifact (`models/exp3_lr_combined_balanced.joblib` or tree-based SHAP candidates).
2. Extract global feature attributions (top word n-grams and CPE tokens driving `CRITICAL` vs `LOW` predictions).
3. Implement TreeSHAP / LinearSHAP explainer module for local threat explanation.
4. Prepare feature attribution vectors for integration into the FastAPI backend and Next.js decision-support UI.
