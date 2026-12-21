# Research Audit Report: Baseline Verification & Flaw Analysis

**Project Title:** Cyber Threat Severity Prediction Using Machine Learning  
**Audit Date:** October 2026  
**Auditor Roles:** Senior Machine Learning Engineer, NLP Engineer, Cybersecurity Researcher, QA Engineer  
**Status:** Pre-Modification Baseline Audit  

---

## 1. Executive Summary

This audit rigorously inspects the complete codebase, data pipelines, machine learning models, threat intelligence clients, contextual risk engine, explainability modules, test suites, and benchmark implementations of **CYBERSEV-AI**.

### Key Audit Findings at a Glance:
1. **Verified ML Baseline:** The frozen production model (`models/exp3_lr_combined_balanced.joblib` — Class-Weighted Logistic Regression with Word TF-IDF + One-Hot CPE) was independently evaluated on the untouched test holdout ($N = 5,634$, years 2023–2025). We verified the exact reported metrics:
   - **Test Accuracy:** `0.6234` (62.34%)
   - **Test Macro-F1:** `0.4842` (48.42%)
   - **Balanced Accuracy:** `0.4670` (46.70%)
   - **Ordinal MAE:** `0.4253`
   - **Class F1 Scores:** LOW: 0.1575, MEDIUM: 0.7115, HIGH: 0.5927, CRITICAL: 0.4752
2. **Zero ML Target Leakage Verified:** Preprocessing enforces strict isolation: numeric CVSS base score, CVSS vector strings, subscores, CWE identifiers, EPSS probabilities, and CISA KEV membership are strictly excluded from the ML feature matrix. All vectorizers and encoders are fitted solely on the training partition ($t \le 2021$).
3. **Severe Class Imbalance Identified:** The `LOW` severity class constitutes only 64 records in validation (3.56%) and 99 records in testing (1.76%), leading to severe recall degradation (LOW recall is only 10.10%).
4. **Benchmark Evaluation Circularity Uncovered:** In the existing benchmark (`scripts/evaluate_prioritization_baselines.py`), the ranking strategies incorporate CISA KEV as an input feature/escalation rule, while simultaneously evaluating performance using CISA KEV membership as the sole binary ground-truth relevance target ($Y = \text{is\_kev}$). Ranking based on the test label produces artificial, circular confirmation.
5. **Cohort Saturated & Static Seed Bias:** The existing 120-CVE evaluation cohort manually injects 15 famous historical KEV CVEs (Log4Shell, MOVEit, PAN-OS, etc.), saturating the top-10 slots. Consequently, Baselines 2 (EPSS-Only), 3 (CVSS+EPSS), 4 (Rule-Based), and Proposed all report an identical Precision@10 of $1.0$ (10/10 KEVs captured), failing to discriminate ranking efficacy.
6. **Missing NDCG@10 Metric:** The existing benchmark script calculates Precision@K and Recall@K, but does not compute Normalized Discounted Cumulative Gain (NDCG@10) or graded multi-tier relevance.
7. **Asset Context Measurement Disconnect:** Because the existing evaluation only measures KEV capture (an intrinsic vulnerability attribute completely independent of asset environment), asset context cannot demonstrate any measurable improvement under the circular metric. A sound, independent relevance target combining threat activity and asset criticality is necessary to empirically answer the primary research question.
8. **Test Suite & Frontend Verification:** Existing test suite (97 tests in `tests/`) passed completely (100% pass rate in 28.94s). The Next.js frontend production build compiled cleanly without errors.

---

## 2. Complete Repository & Architecture Audit

### 2.1 Directory Structure
- `backend/app/`: FastAPI application with modular routers (`predict`, `explain`, `risk`, `analyze`, `cve`, `queue`, `assets`, `threat_intel`, `audit`, `models_info`, `health`).
- `frontend/`: Next.js 16 (Turbopack) frontend with TypeScript and TailwindCSS, containing pages for triage queue, analyze hero, audit verification, and KPI cards.
- `src/`: Core Python libraries:
  - `src/preprocessing/`: Data loaders, minimal text cleaning, target encoding, TF-IDF vectorization, and target leakage assertions.
  - `src/models/`: Metric calculation (`evaluate_predictions`, `CLASSES`, ordinal MAE).
  - `src/threat_intelligence/`: EPSS API client (`epss_client.py`), CISA KEV catalog parser (`kev_client.py`), CWE registry (`cwe_registry.py`).
  - `src/asset_context/`: Pydantic asset model (`asset_model.py`) and simulated demo inventory (`demo_catalog.py`).
  - `src/risk_engine/`: Contextual risk formula (`risk_score.py`), prioritization engine and queue ranker (`prioritization_engine.py`), SSVC decision tree (`ssvc.py`), remediation recommendations (`recommendations.py`).
  - `src/explainability/`: Linear token attribution explainer (`linear_explainer.py`), multi-factor prioritization explainer (`ranking_explainer.py`).
- `data/`:
  - `data/raw/`: 10 yearly NVD sample files (2016–2025) and `cisa_kev.json` (1,739 entries).
  - `data/interim/`: Cached EPSS lookup dictionary (`epss_cache.json`).
  - `data/processed/`: Serialized sparse feature matrices and manifest (`manifest.json`).
- `models/`: Serialized model artifacts (`exp0` through `exp7`), `baseline_results.json`, `advanced_results.json`, and `model_registry.json`.
- `tests/`: 6 test suites covering phase 6, 7, 9, 10, preprocessing sanity, and threat intel/prioritization.
- `scripts/`: Training, evaluation, benchmarking, validation, and offline inference scripts.

---

## 3. Machine Learning Pipeline & Severity Prediction Audit

### 3.1 Dataset Partitioning & Discrepancies
- **Source:** NVD API 2.0 Historical CVSS v3.1 records.
- **Records Examined:** 11,451 usable CVE records after filtering rejected/disputed entries.
- **Temporal Split Boundaries:**
  - `TRAIN`: 2016–2021 ($N = 4,021$, 35.1%)
  - `VAL`: 2022 ($N = 1,796$, 15.7%)
  - `TEST`: 2023–2025 ($N = 5,634$, 49.2%)
- **Documentation Discrepancy:** `docs/prioritization_research_and_benchmarks.md` states "TRAIN Set (70%), VALIDATION Set (15%), TEST Set (15%)". In reality, the train set is 35.1% and the test set is 49.2%. This discrepancy must be transparently noted.
- **Cross-Split Deduplication:** The pipeline verifies that descriptions appearing in earlier splits are purged from validation and test splits, preventing memorization leakage.

### 3.2 Preprocessing & Feature Extraction
- **Text Preprocessing:** `normalize_minimal` converts to lowercase, strips select punctuation, collapses multiple whitespaces, and preserves technical security tokens.
- **Feature Config A (Word TF-IDF):** Unigrams and bigrams (`ngram_range=(1, 2)`), `min_df=3`, `max_df=0.90`, sublinear term frequency scaling, capped at 10,000 features. Fitted strictly on `TRAIN`.
- **Feature Config B (Char TF-IDF):** Character 3-to-5 grams (`ngram_range=(3, 5)`), `min_df=5`, `max_df=0.90`, capped at 15,000 features. Fitted strictly on `TRAIN`.
- **Structured Features:** One-Hot Encoded CPE Vendor and Product (`min_frequency=5`). Fitted strictly on `TRAIN` (267 binary dimensions).
- **Feature Config C (Combined):** Horizontal stack of Word TF-IDF + One-Hot CPE (10,267 features).

### 3.3 Target Leakage Verification
- The pipeline executes `assert_zero_leakage` across all generated feature names.
- None of the following appear in the feature vocabulary:
  - Numeric CVSS scores (`baseScore`, `impactScore`, `exploitabilityScore`)
  - CVSS vector strings (`AV:N`, `AC:L`, `PR:N`, `UI:N`, etc.)
  - Threat intelligence metrics (`epss`, `cisa_kev`, `kev_status`)
  - Remediation/reference fields (`patch`, `solution`, `vendor_advisory`)

### 3.4 Verification of Reported Baseline Results
Running `python scripts/evaluate_models.py` directly confirms the baseline metrics for the winning model (`exp3_lr_combined_balanced`):
- **Accuracy:** `0.6234`
- **Macro-F1:** `0.4842`
- **Balanced Accuracy:** `0.4670`
- **Weighted-F1:** `0.6187`
- **Ordinal MAE:** `0.4253`

| Metric | LOW | MEDIUM | HIGH | CRITICAL |
|---|---|---|---|---|
| Precision | 0.3571 | 0.7124 | 0.5589 | 0.5384 |
| Recall | 0.1010 | 0.7107 | 0.6309 | 0.4253 |
| F1-Score | 0.1575 | 0.7115 | 0.5927 | 0.4752 |
| Support | 99 | 2506 | 2105 | 924 |

### 3.5 Identified NLP & Modeling Gaps
1. **Unigram vs Unigram+Bigram Controlled Experiment:** The current baseline uses `ngram_range=(1, 2)`. There is no isolated comparison between pure unigram `(1, 1)` and unigram+bigram `(1, 2)` to demonstrate whether bigrams provide statistically meaningful benefit.
2. **Linear SVM Baseline Missing:** While Random Forest, LightGBM, and XGBoost were tested, a standard TF-IDF + Linear Support Vector Machine (`LinearSVC`) with calibrated/balanced weighting has not been evaluated against Logistic Regression.

---

## 4. Prioritization & Risk Engine Audit

### 4.1 Risk Formulation
In `src/risk_engine/risk_score.py`:
$$\text{Risk Score} = w_{\text{severity}} \times S + w_{\text{threat}} \times T + w_{\text{asset}} \times A$$
Where:
- $S \in \{0.25, 0.50, 0.75, 1.00\}$ represents `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
- $T = \min(1.0, \text{EPSS} + 0.15 \times \mathbb{I}_{\text{is\_kev}})$.
- $A \in [0.05, 1.00]$ is the composite asset impact factor:
  $$A = 0.40 \times \text{Criticality} + 0.25 \times \text{Exposure} + 0.20 \times \text{SensitiveData} + 0.15 \times \text{EnvMultiplier}$$
- Default Policy weights: $w_{\text{severity}} = 0.40, w_{\text{threat}} = 0.35, w_{\text{asset}} = 0.25$.

### 4.2 Remediation Urgency & Backlog Prioritization
In `src/risk_engine/prioritization_engine.py`:
- Urgency tiers map to explicit operational SLAs:
  - `Immediate`: 2 days (48 hours)
  - `Urgent`: 7 days
  - `High`: 14 days
  - `Medium`: 30 days
  - `Planned`: 90 days
- Composite Priority Score:
  $$\text{Composite Score} = (\text{UrgencyRank} \times 100) + (\text{RiskScore} \times 50) + (\text{EPSS} \times 25) + (25 \times \mathbb{I}_{\text{is\_kev}})$$
  *Audit Observation:* Because `UrgencyRank` spans 1 to 5, the urgency tier contributes $100 - 500$ points, while risk contributes at most 50 points. As a result, urgency rules dominate queue sorting.

---

## 5. Prioritization Benchmark Audit & Evaluation Circularity

### 5.1 The Circular Evaluation Flaw
In `scripts/evaluate_prioritization_baselines.py`:
```python
# Strategy 4: Sorts by is_kev first
def rule_based_key(x):
    tier = 1 if x["is_kev"] else (2 if ... else 3)
    return (-tier, ...)

# Metric Calculation:
captured_exploited = sum(1 for item in top_k if item["is_kev"])
```
- **Circularity:** `is_kev` is passed as a major feature/signal to both Rule-Based and Proposed ranking engines. The evaluation then tests how many items in the top $K$ have `is_kev == True`. This is circular: a model fed feature $X$ will naturally rank items with $X=1$ higher.
- **Asset Context Irrelevance under Circular Metric:** `is_kev` is a CVE property, not an asset property. If an organization has an actively exploited vulnerability on an isolated dev box and an unexploited critical flaw on an internet-facing banking server, an asset-aware system might promote the banking server. Under the circular `is_kev` evaluation, this asset-aware decision is penalized as a "false positive".

### 5.2 Cohort Construction & Sizing Flaws
- Cohort size is 120 CVEs.
- 15 CVEs are manually seeded KEV CVEs with high EPSS scores.
- At $K=10$, all top-10 slots across Baselines 2, 3, 4, and Proposed are completely filled with these exact seeded KEV items. Precision@10 is $1.0$ across all four approaches.
- NDCG@10 is absent from the metrics.

### 5.3 Solution for Methodologically Sound Prioritization Validation
To rigorously evaluate whether asset context improves vulnerability prioritization without circularity:
1. **Independent Dual Evaluation Targets:**
   - **Target 1 (Empirical Threat Capture / Non-Leaked):** Evaluate how well ranking strategies without KEV feature access (or holding out KEV) prioritize real-world exploited vulnerabilities.
   - **Target 2 (Contextual Organizational Risk / Triage Utility):** Define an independent ground-truth relevance target based on objective organizational incident impact criteria (combining verified exploitation likelihood and real breach impact on crown-jewel assets).
2. **Comprehensive Information Retrieval Metrics:**
   - Precision@10
   - Recall@10
   - NDCG@10 (using graded relevance 0 to 3)
   - Exploited Vulnerability Capture at $K \in \{10, 20, 30, 50\}$.
3. **Controlled Ablation Suite:**
   - Full Contextual Model vs Without Asset Context vs Without KEV vs Without EPSS vs Without Exposure Features vs Alternative Weight Policies.

---

## 6. Robustness and Explainability Audit

### 6.1 Threat Intelligence Robustness
- `EPSSClient`:
  - Gracefully handles invalid CVE formats (`FALLBACK_DEFAULT`).
  - Cache TTL is 72 hours; offline mode recovers gracefully.
  - Returns explicit provenance (`FIRST_EPSS_LIVE`, `FIRST_EPSS_CACHE`, `FALLBACK_DEFAULT`).
- `KEVClient`:
  - Parses local 1,739-CVE catalog feed.
  - Returns `NOT_IN_KEV` for unlisted CVEs without throwing exceptions.
- **Robustness Testing Gaps:** While components handle default failures, a dedicated suite testing simulated network timeouts, malformed JSON feeds, empty asset records, and boundary conditions is needed.

### 6.2 Explainability Faithfulness
- `LinearFeatureExplainer`: Computes exact linear attribution $\beta_{j, c} \cdot x_j$. Faithfully reflects model parameters.
- `PrioritizationExplainer`: Decomposes risk score into escalating and mitigating factors, directly mapping to the mathematical formula.
- `generate_delayed_remediation_impact`: Strictly adheres to academic safety guidelines, framing impact as exposure windows rather than definitive breach predictions.

---

## 7. Plan of Action for Subsequent Phases

| Phase | Planned Action | Target Deliverable |
|---|---|---|
| **Phase 2** | Evaluate TF-IDF + Linear SVM; conduct controlled unigram vs unigram+bigram experiment; verify baseline LR. | `severity_model_comparison.csv`, confusion matrix figure |
| **Phase 3** | Implement 4 standardized ranking strategies (CVSS, EPSS, CVSS+EPSS+KEV, Proposed Contextual); eliminate circularity; compute Precision@10, Recall@10, NDCG@10. | `ranking_baseline_comparison.csv`, ranking curve figure |
| **Phase 4** | Run controlled ablation experiments (Full vs w/o Asset, w/o KEV, w/o EPSS, w/o Exposure, Alternative Weights). | `ablation_results.csv` |
| **Phase 5** | Test robustness against missing EPSS, API failures, unknown CVEs, and incomplete assets; verify explainability alignment. | `robustness_results.md` |
| **Phase 6 & 7** | Audit data quality, add automated tests, verify backend & frontend builds, ensure zero regressions. | Test suite pass, updated test files |
| **Phase 8** | Compile research synthesis and final report table. | `research_findings.md`, final report |

