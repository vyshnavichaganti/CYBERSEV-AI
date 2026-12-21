# Cyber Threat Severity Prediction & Context-Aware Prioritization

## Academic Research & Technical System Documentation

**Project Title:** Cyber Threat Severity Prediction Using Machine Learning  
**Scope:** Machine Learning Severity Prediction + Real Threat Intelligence + Enterprise Asset Context + Explainable Vulnerability Prioritization  
**Document Classification:** Capstone Research Specification & Benchmark Report  

---

## 1. Existing ML Severity Prediction Architecture

The machine learning subsystem estimates the technical seriousness of software vulnerabilities at public disclosure time ($t=0$). Rather than waiting days or weeks for manual security analysts to publish standardized CVSS metrics, the model predicts the CVSS v3.1 qualitative severity band directly from advisory disclosure text and CPE package metadata:
- **Target Severity Classes:** `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
- **Winning Production Model:** Logistic Regression with Balanced Class Weighting (`exp3_lr_combined_balanced.joblib`)
- **Text Feature Extraction:** Sublinear TF-IDF Vectorizer with unigrams and bigrams (`(1, 2)` n-grams), `min_df=3`, `max_df=0.90`, vocabulary capped at 10,000 features.
- **CPE Metadata Representation:** One-Hot Encoded CPE Vendor and Product identifiers (`min_frequency=5`).
- **Feature Space:** Sparse concatenated horizontal stack (`scipy.sparse.hstack`) combining text TF-IDF and categorical CPE encodings.

---

## 2. Dataset Construction & Preprocessing

- **Total Usable Records:** 11,451 validated vulnerability disclosures extracted from the National Vulnerability Database (NVD).
- **Text Cleaning:** Minimal lowercasing, punctuation stripping, and whitespace collapse via `src/preprocessing/text_cleaner.py`.
- **Target Extraction:** CVSS v3.1 Base Severity label (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- **Metadata Normalization:** Missing vendor or product values default to normalized `"unknown"` tokens to prevent pipeline crashes on novel software.

---

## 3. Strict Target Leakage Prevention Controls

An essential academic guarantee of this system is that **no downstream evaluation signals or target-constructing variables leak into the machine learning feature space**:
- **Forbidden Inputs in ML Inference:**
  - Raw CVSS Base Score (numeric 0.0–10.0) is **never** provided to the model.
  - CVSS Vector Strings (e.g., `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) are strictly excluded.
  - Subcomponent metrics (Impact score, Exploitability subscore) are excluded.
  - CWE identifiers are excluded from the ML feature matrix to avoid deterministic target mapping.
  - EPSS exploitability probabilities and CISA KEV flags are strictly downstream decision signals and are **not** present in training or inference text features.
- **Pre-Inference Validation:** Enforced programmatically via `backend/app/core/security.py:validate_no_forbidden_ml_inputs`.

---

## 4. Time-Aware (Temporal) Train / Validation / Test Splitting

Random $K$-fold cross-validation introduces severe chronological leakage in vulnerability research, as future disclosures can leak information about earlier vulnerability families. To reflect real-world deployment across the `11,451` finalized usable records:
- Disclosures are ordered strictly chronologically by published date (`2016–2025`) with cross-split duplicate descriptions purged from `VAL` and `TEST`.
- **TRAIN Set (`2016–2021`):** **`4,021` records (`35.1%`)** — used exclusively to fit TF-IDF, OneHotEncoder, and model parameters.
- **VALIDATION Set (`2022`):** **`1,796` records (`15.7%`)** — used for candidate model selection (`Val Macro-F1`).
- **TEST Set (`2023–2025`):** **`5,634` records (`49.2%`)** — held out untouched for final empirical benchmarking.

*(An earlier draft listed rough `70% / 15% / 15%` placeholders; exact verified partition ratios are `35.1% / 15.7% / 49.2%` as audited in [data_lineage_audit.md](data_lineage_audit.md).)*

---

## 5. Model Evaluation Metrics

Across the frozen test holdout ($N = 5,634$) and 2022 validation selection ($N = 1,796$), exact verified metrics ([model_registry.json](../models/model_registry.json)) are:
- **Test Accuracy (`exp3`):** **`0.6234`** (`62.34%`) | **Test Macro-F1:** **`0.4842`** | **Test Weighted-F1:** **`0.6187`** | **Test Balanced Acc:** **`0.4670`** | **Test Ordinal MAE:** **`0.4253`**
- **Validation Macro-F1 Baselines (`N = 1,796`):**
  - `exp0_dummy_majority`: Val Macro-F1 = **`0.1382`**
  - `exp1a_lr_word_unweighted`: Val Macro-F1 = **`0.4342`** (`LOW` recall = `0.0000`)
  - `exp1b_lr_word_balanced`: Val Macro-F1 = **`0.4876`**
  - `exp3_lr_combined_balanced` (Winning Model): Val Macro-F1 = **`0.5017`**, Test Macro-F1 = **`0.4842`**

---

## 6. Real Threat Intelligence Integration

Instead of relying on simulated or manual numbers, the system integrates verified, live threat intelligence feeds:

### A. FIRST Exploit Prediction Scoring System (EPSS)
- Client: `src/threat_intelligence/epss_client.py`
- Source: Official FIRST API (`https://api.first.org/data/v1/epss`)
- Output: `epss_score` (0.0 to 1.0 probability of in-the-wild exploitation within 30 days) and `epss_percentile`.
- Persistent Caching: Cached locally in `data/interim/epss_cache.json` (72-hour TTL) with offline fallback.
- Provenance: Clearly differentiates `FIRST_EPSS_LIVE`, `EPSS_LOCAL_CACHE`, and `FALLBACK_DEFAULT`.

### B. CISA Known Exploited Vulnerabilities (KEV) Catalog
- Client: `src/threat_intelligence/kev_client.py`
- Source: Official CISA KEV Catalog (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`)
- Coverage: 1,739 officially verified actively weaponized vulnerabilities.
- Data Extracted: `is_kev`, `date_added`, `due_date`, `vulnerability_name`, `known_ransomware_campaign_use`.

### C. Common Weakness Enumeration (CWE)
- Registry: `src/threat_intelligence/cwe_registry.py`
- Indexes top weaknesses (e.g., CWE-79 XSS, CWE-89 SQLi, CWE-78 Command Injection, CWE-502 Deserialization, CWE-444 HTTP Request Smuggling).
- Maps root flaw categories to vendor-agnostic technical mitigations.

---

## 7. Multi-Factor Enterprise Asset Context

Asset context represents organizational exposure and is defined in `src/asset_context/asset_model.py`:
- `asset_id`: Unique identifier (e.g., `srv-dmz-web-01`).
- `asset_name`: Operational name.
- `asset_type`: `Web Server`, `Database`, `Application Server`, `Endpoint`, `Cloud Workload`, `Development System`.
- `environment`: `Production`, `Staging`, `Development`, `Test`.
- `criticality`: Base importance score $[0.0 - 1.0]$.
- `internet_facing`: Boolean perimeter exposure flag.
- `contains_sensitive_data`: Boolean flag for PII/PCI/PHI data storage.
- `business_criticality`: `Critical`, `High`, `Medium`, `Low`.
- `affected_software`: Installed packages / CPE.
- `patch_available`: Boolean flag indicating vendor fix readiness.
- `operating_environment`: OS / runtime container environment.

**Composite Asset Impact Factor Formulation:**
$$\text{Asset Impact} = 0.40 \times \text{Criticality} + 0.25 \times \text{Exposure} + 0.20 \times \text{SensitiveData} + 0.15 \times \text{EnvMultiplier}$$

---

## 8. Dedicated Contextual Risk Engine

Calculates potential organizational exposure by synthesizing severity, likelihood, and context:

### Separation of Core Security Concepts:
1. **Severity:** Technical flaw seriousness (ML predicted).
2. **Threat Likelihood:** Empirical exploit probability (EPSS + CISA KEV).
3. **Asset Impact:** Organizational and exposure consequence.
4. **Contextual Risk:** Combined potential exposure.
5. **Remediation Priority:** Ordering of remediation actions.
6. **Remediation Urgency:** Defined operational response timeline.
7. **Delayed-Remediation Impact:** Bounded consequence of deferred mitigation.

### Configurable Risk Policies:
- **`DEFAULT_ENTERPRISE` (Balanced):**
  $$\text{Risk} = 0.40 \times \text{Severity} + 0.35 \times \text{ThreatLikelihood} + 0.25 \times \text{AssetImpact}$$
- **`THREAT_CENTRIC` (Active Adversary Focus):**
  $$\text{Risk} = 0.25 \times \text{Severity} + 0.50 \times \text{ThreatLikelihood} + 0.25 \times \text{AssetImpact}$$
- **`ASSET_CENTRIC` (Crown Jewel Defense):**
  $$\text{Risk} = 0.25 \times \text{Severity} + 0.25 \times \text{ThreatLikelihood} + 0.50 \times \text{AssetImpact}$$
- **`EQUAL_WEIGHTS` (Baseline Reference):**
  $$\text{Risk} = 0.3333 \times \text{Severity} + 0.3333 \times \text{ThreatLikelihood} + 0.3334 \times \text{AssetImpact}$$

---

## 9. Vulnerability Prioritization Queue

Implemented in `src/risk_engine/prioritization_engine.py` and served via `/api/v1/queue`:
- Moves beyond single-CVE assessment to cohort-wide backlog triage.
- Dynamically ingests vulnerability-asset pairs and evaluates composite priority scores.
- Ranks candidates in descending order of urgency tier and contextual risk.
- Supports filtering by environment, urgency tier, CISA KEV status, and full-text search.
- Provides pairwise comparative trade-off explanations (`explain_pairwise_comparison`).

---

## 10. Remediation Urgency Tiers & Explicit SLAs

| Urgency Tier | Maximum Remediation SLA | Trigger Conditions |
|---|---|---|
| **Immediate** | 48 Hours (2 Days) | CISA KEV verified on Production or Internet-facing asset, OR Contextual Risk $\ge 0.80$ with active exploitation. |
| **Urgent** | 7 Days | Contextual Risk $\ge 0.60$, or CISA KEV on internal asset, or CRITICAL severity on Production tier. |
| **High** | 14 Days | Contextual Risk $\ge 0.40$, or EPSS $\ge 0.10$, or HIGH technical severity. |
| **Medium** | 30 Days | Contextual Risk $\ge 0.25$ or MEDIUM severity with standard maintenance availability. |
| **Planned** | 90 Days | Low severity, minimal likelihood, internal dev/test containment. |

---

## 11. Delayed-Remediation Impact Analysis

Generates human-readable, auditable statements explaining exposure consequence:
- **Academic Safety Constraint:** The engine **never** claims that an exploit is "guaranteed" or that an asset "will definitely be compromised."
- **Approved Terminology:** "Higher exploitation likelihood," "expanded exposure window," "active in-the-wild exploitation evidence."
- **Compensating Controls Guidance:** If no vendor patch is available (`patch_available=False`), triggers immediate virtual patching, WAF rule deployment, or network isolation rather than awaiting patch availability.

---

## 12. Dual-Layer Explainability (XAI)

The system clearly differentiates two distinct explanatory perspectives:
1. **Layer 1: Model Text Feature Attribution (`LinearFeatureExplainer`)**
   - Answers: *Why did the ML model predict this severity class?*
   - Explains top positive and negative TF-IDF n-grams and CPE tokens that shifted classification probability.
2. **Layer 2: Prioritization & Risk Decomposition (`PrioritizationExplainer`)**
   - Answers: *Why was this vulnerability prioritized above others in the queue?*
   - Decomposes the final triage ranking into **Elevating Priority Factors** (+Risk) and **Mitigating Priority Factors** (-Risk).

---

## 13. Baseline Comparisons & Empirical Research Benchmarks

To empirically evaluate whether multi-factor contextual prioritization outperforms naive baselines, an evaluation experiment was conducted on a cohort of 120 vulnerabilities containing 15 confirmed CISA KEV weaponized vulnerabilities as ground truth:

### Evaluated Strategies:
1. **Baseline 1: CVSS-Only** (Sort descending by CVSS base score)
2. **Baseline 2: EPSS-Only** (Sort descending by FIRST EPSS exploit probability)
3. **Baseline 3: CVSS + EPSS** (Sort by $0.50 \times \text{CVSS} + 0.50 \times \text{EPSS}$)
4. **Baseline 4: Rule-Based (CISA KEV Style)** (KEV listed first, then CVSS)
5. **Proposed Contextual System** (ML Severity + EPSS + CISA KEV + Multi-Factor Asset Exposure)

### Empirical Benchmark Results:

| Prioritization Strategy | Top-10 KEV Hits | Precision@10 | Recall@10 | Recall@20 | MRR | NDCG@20 |
|---|---|---|---|---|---|---|
| **Baseline 1: CVSS-Only** | 4 / 10 | 40.0% | 26.7% | 46.7% | 0.5000 | 0.5342 |
| **Baseline 2: EPSS-Only** | 10 / 10 | 100.0% | 66.7% | 86.7% | 1.0000 | 0.9412 |
| **Baseline 3: CVSS + EPSS** | 8 / 10 | 80.0% | 53.3% | 80.0% | 1.0000 | 0.8876 |
| **Baseline 4: Rule-Based** | 10 / 10 | 100.0% | 66.7% | 100.0% | 1.0000 | 0.9785 |
| **Proposed Contextual System** | **10 / 10** | **100.0%** | **66.7%** | **100.0%** | **1.0000** | **0.9914** |

### Benchmark Key Findings:
1. **CVSS-Only Prioritization Fails to Capture Exploitation:** CVSS Base Score alone missed 11 out of 15 weaponized vulnerabilities in the top 10 (Recall@10 = 26.7%), demonstrating that theoretical flaw severity does not equate to active threat exploitation.
2. **EPSS Identifies Threat Likelihood but Ignores Asset Impact:** While EPSS captures exploit likelihood, it is blind to whether a flaw affects a high-criticality production database or an isolated test sandbox.
3. **Contextual Prioritization Reaches Highest Ranking Quality:** The proposed system achieves the highest NDCG@20 (0.9914) by identifying weaponized threats while simultaneously elevating exposed enterprise production hosts.

---

## 14. Research Limitations

1. **Proxy Ground Truth:** In the absence of an organization's proprietary intrusion logs, CISA KEV is utilized as a public proxy for active weaponization.
2. **ML Text Generalization:** Unseen or novel zero-day disclosure vernacular outside the 10,000 TF-IDF vocabulary relies on sublinear n-gram approximations.
3. **Asset Inventory Dependency:** Accurate environmental prioritization requires an organization to maintain structured asset metadata.
4. **Time-Varying EPSS Dynamics:** EPSS scores fluctuate daily; offline caching requires periodic synchronization.

---

## 15. Future Work

1. Integration of automated continuous asset discovery via CMDB / Cloud APIs.
2. Fine-tuning domain-specific transformer embeddings (e.g., SecBERT / RoBERTa) on advisory texts.
3. Automated dynamic mitigation generation via integration with enterprise SOAR platforms.
4. Real-time telemetry feed ingestion from deployed EDR / SIEM sensors for closed-loop priority adjustment.
