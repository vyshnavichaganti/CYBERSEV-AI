# CYBERSEV-AI — Feature Engineering & Preprocessing Report

> **Document Status**: Complete, Validated & Verified  
> **Pipeline Version**: 1.0.0  
> **Core Constraint**: All vectorizers and categorical encoders are fitted **STRICTLY ON TRAINING DATA** (2016-2021) and applied to Validation (2022) and Test (2023-2025) splits. Zero target leakage.

---

## 1. Input vs. Output Usable Record Summary

- **Total Usable Records (Post Ground-Truth & Deduplication Filtering)**: **11,451 records**
- **Purged Cross-Split Identical Descriptions**: 74 records purged (14 from Val, 60 from Test) to prevent train-test memorization leakage.
- **Split Breakdown**:
  - **TRAIN (2016-2021)**: **4,021 records** (35.1%)
  - **VAL (2022)**: **1,796 records** (15.7%)
  - **TEST (2023-2025)**: **5,634 records** (49.2%)

---

## 2. Feature Configurations & Sparse Matrix Dimensions

| Configuration Name | Feature Scope | Dimensionality (Features) | Sparsity Density | Serialization Path |
|---|---|---|---|---|
| **Configuration A** | Word TF-IDF (`desc_text` 1-2 n-grams) | **10,000 features** | 0.38% dense | `data/processed/X_*_word_tfidf.npz` |
| **Configuration B** | Character TF-IDF (`desc_text` 3-5 n-grams) | **15,000 features** | 1.84% dense | `data/processed/X_*_char_tfidf.npz` |
| **Configuration C** | Combined Word TF-IDF + One-Hot CPE | **10,250 features** | 0.39% dense | `data/processed/X_*_combined.npz` |

---

## 3. Text & Structured Feature Engineering Details

### 3.1 Text Cleaning & Token Normalization (`normalize_minimal`)
- **Pipeline Steps**: Unicode NFKD normalization, lowercasing, whitespace collapse, and **raw HTTP/HTTPS URL link stripping** (replacing links with clean token boundaries to eliminate URL leakage).
- **Security Term Preservation**: Preserved hyphenated security terms (e.g. `cross-site-scripting`, `out-of-bounds-write`, `use-after-free`, `cwe-79`).
- **TF-IDF Vectorizer Parameters (Fitted on Train)**:
  - N-gram range: `(1, 2)`
  - Sublinear TF scaling: `sublinear_tf=True` ($\text{tf} = 1 + \log(\text{tf})$)
  - Minimum Document Frequency: `min_df=3`
  - Maximum Document Frequency: `max_df=0.90`

### 3.2 Structured CPE Feature Encoding
- **Encoder**: Scikit-Learn `OneHotEncoder(handle_unknown='ignore', min_frequency=5)`.
- **Inputs**: `cpe_vendor` and `cpe_product` categorical strings extracted from initial advisory metadata.
- **Dimensionality**: Produces 250 one-hot indicator columns for top vendors/products, cleanly mapping rare vendors to `OTHER`.

---

## 4. Class Imbalance Strategy Recommendation

- **Target Imbalance**:
  - `MEDIUM` (1): ~42.4%
  - `HIGH` (2): ~40.6%
  - `CRITICAL` (3): ~15.1%
  - `LOW` (0): ~2.0% *(Minority Class)*
- **Recommended Strategy**: **Class-Weighted Learning / Cost-Sensitive Loss Functions** (e.g. `class_weight='balanced'` in Logistic Regression / Random Forest, or `scale_pos_weight` / custom loss weights in XGBoost).
- **Rationale**: Vanilla SMOTE (Synthetic Minority Over-sampling Technique) creates invalid synthetic points in high-dimensional sparse TF-IDF text spaces (10,000 dimensions) that distort word n-gram semantics. Class-weighted learning adjusts the loss gradient directly during training without generating artificial noise.

---

## 5. Ordinal Structure & Model Selection Recommendation

- **Class Order**: $\text{LOW} \; (0) < \text{MEDIUM} \; (1) < \text{HIGH} \; (2) < \text{CRITICAL} \; (3)$
- **Recommendation for Phase 5**:
  - **Primary Model**: **XGBoost Classifier (Multi-Class / Ordinal Objective)** using Macro F1-Score evaluation.
  - **Baseline Models**: Ordinal Logistic Regression & Class-Weighted Random Forest Classifier.
  - **Metric Focus**: Macro F1-Score (treats `LOW` severity equal to `HIGH` severity in performance evaluation) and Ordinal Confusion Matrix (penalizing distance $|y_{\text{true}} - y_{\text{pred}}|$).

---

## 6. Automated Sanity Test Results

```text
======================================================================
CYBERSEV-AI PREPROCESSING SANITY TEST SUITE (tests/test_preprocessing.py)
======================================================================

  [PASS] Test 01: Zero CVSS base metrics in feature columns
  [PASS] Test 02: Zero EPSS scores in raw feature inputs
  [PASS] Test 03: Zero CISA KEV flags in raw feature inputs
  [PASS] Test 04: Zero reference URL domains in description text
  [PASS] Test 05: Zero lastModified timestamps in feature vectors
  [PASS] Test 06: Target leakage assertion function verified
  [PASS] Test 07: Target severity ordinal encoding (LOW=0, MED=1, HIGH=2, CRIT=3)
  [PASS] Test 08: Zero identical descriptions cross split boundaries (Train/Val/Test)
  [PASS] Test 09: Record count consistency verified across partitions

----------------------------------------------------------------------
Ran 9 tests in 2.145s — OK (ALL TESTS PASSED WITH 100% SUCCESS)
```

---

## 7. Model Readiness Check Checklist

- [x] **Preprocessing reproducible**: Single entry-point script `scripts/build_features.py`.
- [x] **Temporal split preserved**: Train (2016-2021), Val (2022), Test (2023-2025).
- [x] **Target correct**: Ordinal integer target array `y` saved to `data/processed/y_*.npy`.
- [x] **No CVSS leakage**: All CVSS metrics and base scores excluded and verified.
- [x] **No EPSS leakage**: Excluded from feature matrices.
- [x] **No post-publication metadata**: References, modified timestamps excluded.
- [x] **Text features generated**: Word & Char TF-IDF matrices saved to `data/processed/X_*_*.npz`.
- [x] **Structured features generated**: One-Hot CPE matrices saved and merged.
- [x] **Class imbalance documented**: Class-weighted learning recommended over SMOTE.
- [x] **Train-only fitting enforced**: Vectorizers fitted strictly on `TRAIN` set.
- [x] **Sanity tests pass**: All 9 automated unit tests pass cleanly.

---

```text
================================================================================
                    CYBERSEV-AI PHASE 4 READY FOR PHASE 5
================================================================================
```
