# CYBERSEV-AI — Architecture Freeze Recommendation

> **Historical Proposal Notice (Superseded by [FINAL_PROJECT_REPORT.md](FINAL_PROJECT_REPORT.md)):** This document reflects an early exploratory proposal drafted prior to dataset filtering and model selection. In the final implemented system: (1) `reference_count`/URLs and `cwe_id` were strictly **excluded** from ML features (`10,267` Word TF-IDF + CPE features over **`11,451`** deduplicated CVSS v3.1 records: `4,021` `TRAIN` / `1,796` `VAL` / `5,634` `TEST`), (2) **Class-Weighted Logistic Regression (`exp3_lr_combined_balanced`)** outperformed XGBoost on Val Macro-F1 (`0.5017`), (3) analytical linear weights ($\beta_{j,c}\cdot x_j$) replaced TreeSHAP, (4) `risk_score` computes cleanly on `[0.0, 1.0]` (UI `0–100`), and (5) `pqc_service.py` implements canonical SHA-256 + domain-separated SHA-512 integrity digests (`is_post_quantum_signature: false`) rather than native FIPS 203/204 `liboqs`.

---

## 1. Definitive 17-Point Research Blueprint (#1 Recommended Architecture)

### 1. Exact Prediction Target
- **CVSS v3.1 Base Severity**: 4-class ordinal target (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).

### 2. Exact Allowed Input Features (Available at $t=0$)
- **Unstructured NLP Text**: Vulnerability advisory description (`description` TF-IDF vectors / text embeddings).
- **Weakness Category**: Primary CWE ID (`cwe_id` categorical encoding).
- **Product Metadata**: Affected software vendor and product tokens (`cpe_vendor`, `cpe_product`).
- **Reference Context**: Number and domain types of advisory reference URLs (`reference_count`, `has_github_ref`, `has_exploit_db_ref`).

### 3. Features Explicitly Excluded (To Prevent Target Leakage)
- `CVSS Base Score` (Continuous 0-10)
- `CVSS Base Severity` (Target variable)
- `CVSS Vector String`
- `Attack Vector` (AV), `Attack Complexity` (AC), `Privileges Required` (PR), `User Interaction` (UI), `Scope` (S)
- `Confidentiality Impact` (C), `Integrity Impact` (I), `Availability Impact` (A)
- `Exploitability Sub-Score`, `Impact Sub-Score`
- `EPSS Score` (Excluded from ML severity model; used only in downstream Risk Engine)

### 4. Datasets
- **Primary Dataset**: National Vulnerability Database (NVD) CVE JSON feeds (2016–2026 snapshot, ~150,000 scored records).
- **Supplementary Feeds**: FIRST EPSS Daily CSV Feed and CISA Known Exploited Vulnerabilities (KEV) Catalog (joined via `cve_id`).

### 5. Temporal Methodology
- **Temporal Train/Test Splitting** (Strict Out-of-Time Validation):
  - **Training Set (65%)**: CVEs published Jan 1, 2016 – Dec 31, 2021 (~95,000 records).
  - **Validation Set (15%)**: CVEs published Jan 1, 2022 – Dec 31, 2022 (~22,000 records).
  - **Test Set (20%)**: CVEs published Jan 1, 2023 – Dec 31, 2025 (~33,000 records).

### 6. ML Task Type
- **Supervised Ordinal / Multi-Class Classification**.

### 7. Baseline Models
- Logistic Regression (Ordinal / Multi-class), Decision Tree Classifier.

### 8. Advanced Models
- **XGBoost Classifier (Primary Model)**, LightGBM Classifier, CatBoost Classifier.

### 9. Evaluation Metrics
- **Macro F1-Score (Primary Metric)**, Weighted F1-Score, Precision-Recall AUC (PR-AUC), Multi-Class ROC-AUC, 4x4 Ordinal Confusion Matrices.

### 10. Explainable AI (XAI) Approach
- **TreeSHAP (Shapley Additive exPlanations)** generating local waterfall force plots per prediction and global feature summary bar charts for SOC analysts.

### 11. EPSS Role
- **Independent External Exploit Likelihood Signal**: Ingested dynamically in the downstream Risk Engine. Completely excluded from the ML severity model to prevent temporal leakage and maintain severity/likelihood decoupling.

### 12. Risk Methodology
- **NIST SP 800-30 Rev 1 Aligned Quantitative Risk Engine**:
$$\text{Risk\_Score} = \min\left(100.0, \; \left( 0.40 \cdot S_{\text{ML}} + 0.35 \cdot L_{\text{EPSS}} + 0.25 \cdot A_{\text{Crit}} \right) \times 10.0 \right)$$
Where $S_{\text{ML}} \in [1, 10]$ is the ML-predicted severity weight, $L_{\text{EPSS}} \in [0, 1]$ is the EPSS score, and $A_{\text{Crit}} \in [1, 10]$ is the asset value.

### 13. Priority Methodology
- **CISA SSVC (Stakeholder-Specific Vulnerability Categorization) Action Matrix**:
  - `Act` (Immediate 24h remediation): High Risk ($>75$) AND Active Exploitation (EPSS $>0.50$ or CISA KEV).
  - `Attend` (7-day remediation): Medium-High Risk ($50-75$).
  - `Track*` (30-day monitoring): Low-Medium Risk ($25-50$).
  - `Track` (Routine patch cycle): Low Risk ($<25$).

### 14. Web Application Purpose
- Deployable, full-stack decision-support system enabling SOC analysts to input newly disclosed unscored advisories, receive instant ($<50\text{ms}$) ML severity predictions with SHAP explainability, view real-time EPSS likelihood, and calculate asset-specific risk and triage actions.
- Stack: **FastAPI + PostgreSQL + Next.js (React/Tailwind) + Docker**.

### 15. Post-Quantum Cryptography (PQC) Role
- **Optional Advanced Security Subsystem**:
  - **ML-DSA (FIPS 204 / Dilithium)**: Digital signing of exported PDF/JSON threat audit reports for tamper resistance.
  - **ML-KEM (FIPS 203 / Kyber)**: Post-quantum TLS session key encapsulation.

### 16. Expected Research Contribution
- Instantaneous ($<50\text{ms}$) CVSS v3.1 ordinal severity prediction at $t=0$ solving NVD publication delays, evaluated under strict temporal splitting, integrated with a decoupled EPSS/SSVC risk engine and TreeSHAP explainability.

### 17. Main Limitations
- Dependent on NVD API availability for dataset sync; NLP text features require processing English vulnerability descriptions.

---

## 2. Ranking of Alternative Architecture Options

### #1 Recommended Architecture: Restricted NLP/Tabular CVSS Ordinal Severity Prediction + Temporal Split + Decoupled EPSS/SSVC Risk Engine + TreeSHAP + Web App
- **Score**: **4.90 / 5.0**
- **Status**: **SELECTED FOR ARCHITECTURE FREEZE**.

### #2 Backup Architecture: Continuous CVSS Base Score Regression (0.0 - 10.0) + Threshold Binning
- **Score**: **4.10 / 5.0**
- **Status**: Backup option if ordinal classification exhibits severe class boundary ambiguity on `MEDIUM` vs `HIGH`.

### #3 Not Recommended Architecture: Predicting CVSS Severity from CVSS Sub-metrics (`AV`, `AC`, `PR`, etc.)
- **Score**: **1.20 / 5.0**
- **Status**: **REJECTED**. Represents direct target leakage and trivial approximation of a known mathematical formula.

---

## 3. Final Architecture Freeze Approval Status

```text
================================================================================
                     CYBERSEV-AI RESEARCH VALIDATION GATE
================================================================================

  [X] Target Leakage Analysis Complete (docs/target_leakage_analysis.md)
  [X] Temporal Train/Test Split Protocol Enforced (2016-2021 train / 2023-2025 test)
  [X] Research Contribution Validated (docs/research_contribution_validation.md)
  [X] PQC Standards Corrected (ML-KEM for key exchange, ML-DSA for log signatures)
  [X] Decoupled Risk & Priority Engine Formulated (NIST SP 800-30 + CISA SSVC)
  [X] 17-Point Final Blueprint Established (docs/architecture_freeze_recommendation.md)

================================================================================
                      STATUS: ARCHITECTURE READY FOR FREEZE
================================================================================
```
