# CYBERSEV-AI 2.0 — Machine Learning Model Card

## 1. Model Identity & Provenance
- **Model Identifier:** `exp3_lr_combined_balanced` (`1.0.0-LR-Balanced`)
- **Architecture:** Scikit-learn Class-Weighted Logistic Regression (`LogisticRegression(class_weight="balanced")`) over Word TF-IDF (unigrams & bigrams) + One-Hot Encoded CPE `(vendor, product)` features (`10,267` total features).
- **Training Cohort Policy ($t=0$ Disclosure):** Advisories trained strictly on disclosure-time fields (text description + CPE vendor/product) without CVSS base score, EPSS score, KEV status, or reference URL target leakage (`tests/test_preprocessing.py` enforces non-leakage).
- **Frozen Artifacts & SHA-256 Checksums ([artifacts_manifest.json](../models/artifacts_manifest.json)):**
  - Model (`models/exp3_lr_combined_balanced.joblib`, `329,463` bytes): `bc8a4fee3d20a53f85eab8c903d00e88187a218ad3dc8b4fee8f56b62be4df28`
  - Preprocessing Bundle (`models/preprocessing_pipeline.joblib`, `164,968` bytes): `ac4975e9f9151a359d686c29248f4246d28089b353151ae1eab98c5152137d7c`
  - Serialized under `scikit-learn 1.7.2`.

---

## 2. Validated Benchmark Metrics ([model_registry.json](../models/model_registry.json))

### Held-Out Test Set (`n = 5,634` samples)
- **Accuracy:** `0.6234` (`62.34%`)
- **Macro F1:** `0.4842`
- **Balanced Accuracy:** `0.4670`
- **Weighted F1:** `0.6187`
- **Ordinal MAE:** `0.4253`

| Class | Precision | Recall | F1-Score | Support |
| :--- | :--- | :--- | :--- | :--- |
| **LOW** | `0.3571` | `0.1010` | `0.1575` | `99` |
| **MEDIUM** | `0.7124` | `0.7107` | `0.7115` | `2,506` |
| **HIGH** | `0.5589` | `0.6309` | `0.5927` | `2,105` |
| **CRITICAL** | `0.5384` | `0.4253` | `0.4752` | `924` |

*(Validation cohort `n = 1,796` achieved Macro F1 `0.5017`, Balanced Accuracy `0.5058`, Accuracy `0.5958`, Ordinal MAE `0.4482`.)*

---

## 3. Intended Use, Separation & Known Limitations
1. **Advisory Early-Warning Signal Only:** ML severity is kept strictly distinct from upstream **CVSS severity** and organizational **Contextual Risk** (`0.40 Severity + 0.35 EPSS + 0.25 Asset` + KEV escalation). Predictions are probabilistic triage aids, never guaranteed ground truth.
2. **Low-Support Class Limitation (`LOW` F1 = `0.1575`):** Because historical NVD CVE data contains sparse `LOW`-severity advisories (`support = 99`), `LOW` recall (`10.10%`) is weak; security analysts should never auto-suppress findings based solely on an ML `LOW` prediction.
3. **Ingestion Eligibility Guard (`src/ingestion/`):** During scanner/SBOM ingestion, `CyberSevInferencePipeline` runs **only** when a valid English vulnerability description (`>= 5` characters) is available; bare package dependencies without descriptions are marked `INELIGIBLE` rather than misclassified on package names alone.
4. **English / Out-of-Distribution Degradation:** Trained primarily on English NVD advisory prose; non-English descriptions or unfamiliar product tokens fall back smoothly to class priors (`tests/test_phase6_production_audit.py::test_05`) with lower confidence, verified deterministically (`p50 = 34.68 ms`, `p95 = 45.16 ms` in sequential `/api/v1/predict` benchmarks).
5. **Startup Integrity Check:** Server startup verifies both `.joblib` SHA-256 digests against `artifacts_manifest.json` and rejects tampered or corrupted bundles (`test_phase2_foundation.py::test_05`).
