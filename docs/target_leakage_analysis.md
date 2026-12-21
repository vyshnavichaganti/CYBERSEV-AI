# CYBERSEV-AI — Target Leakage & Feature Availability Analysis

> **Document Status**: Complete & Validated  
> **Purpose**: Rigorous classification of candidate features to eliminate target leakage and enforce restricted-information prediction conditions.

---

## 1. Executive Summary & Critical Review

### Is Predicting CVSS Severity a Meaningful ML Problem?
- **The Pitfall**: CVSS Base Score is calculated using an official, 100% deterministic mathematical formula defined by FIRST.org. If an ML model is given the 8 CVSS Base metrics (`attackVector`, `attackComplexity`, `privilegesRequired`, `userInteraction`, `scope`, `confidentialityImpact`, `integrityImpact`, `availabilityImpact`) as input features to predict CVSS Base Score or Severity, **the model is merely approximating a known, static mathematical equation.** This represents **DIRECT TARGET LEAKAGE** and offers zero academic research contribution.
- **The Valid Formulation**: When a vulnerability is first disclosed ($t=0$), the 8 CVSS metrics are **UNKNOWN** (they take NIST NVD human analysts 7 to 21 days to evaluate). The only information available at $t=0$ is the initial advisory text description, CWE weakness category, vendor/product metadata, and reference URLs.
- **Scientific Value**: Predicting CVSS v3.1 Base Severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) **strictly from initial advisory text and metadata before analyst scoring** is a legitimate, highly non-trivial NLP + tabular machine learning task that solves a real enterprise problem: **NVD publication delay**.

---

## 2. Feature Availability & Target Leakage Classification Matrix

| Feature Name | Origin / Source | Available at $t=0$ (Publication)? | Classification | Justification & Enforcement Rule |
|---|---|---|---|---|
| **`CVSS Base Score`** | NVD Analyst Evaluation | No | **DIRECT LEAKAGE** | Continuous score ($0.0 - 10.0$) from which severity tiers are derived. **STRICTLY EXCLUDED**. |
| **`CVSS Base Severity`** | NVD Analyst Evaluation | No | **TARGET VARIABLE** | The prediction target (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`). **EXCLUDED FROM INPUTS**. |
| **`CVSS Vector String`** | NVD Analyst Evaluation | No | **DIRECT LEAKAGE** | Encodes all 8 base metric values (e.g. `AV:N/AC:L/...`). **STRICTLY EXCLUDED**. |
| **`attackVector` (AV)** | NVD Analyst Evaluation | No | **DIRECT LEAKAGE / DETERMINISTIC INPUT** | Assigned by NIST analysts at the same time as base score. **STRICTLY EXCLUDED**. |
| **`attackComplexity` (AC)** | NVD Analyst Evaluation | No | **DIRECT LEAKAGE / DETERMINISTIC INPUT** | Assigned by NIST analysts at the same time as base score. **STRICTLY EXCLUDED**. |
| **`privilegesRequired` (PR)**| NVD Analyst Evaluation | No | **DIRECT LEAKAGE / DETERMINISTIC INPUT** | Assigned by NIST analysts at the same time as base score. **STRICTLY EXCLUDED**. |
| **`userInteraction` (UI)** | NVD Analyst Evaluation | No | **DIRECT LEAKAGE / DETERMINISTIC INPUT** | Assigned by NIST analysts at the same time as base score. **STRICTLY EXCLUDED**. |
| **`scope` (S)** | NVD Analyst Evaluation | No | **DIRECT LEAKAGE / DETERMINISTIC INPUT** | Assigned by NIST analysts at the same time as base score. **STRICTLY EXCLUDED**. |
| **`confidentialityImpact` (C)**| NVD Analyst Evaluation | No | **DIRECT LEAKAGE / DETERMINISTIC INPUT** | Assigned by NIST analysts at the same time as base score. **STRICTLY EXCLUDED**. |
| **`integrityImpact` (I)** | NVD Analyst Evaluation | No | **DIRECT LEAKAGE / DETERMINISTIC INPUT** | Assigned by NIST analysts at the same time as base score. **STRICTLY EXCLUDED**. |
| **`availabilityImpact` (A)** | NVD Analyst Evaluation | No | **DIRECT LEAKAGE / DETERMINISTIC INPUT** | Assigned by NIST analysts at the same time as base score. **STRICTLY EXCLUDED**. |
| **`exploitabilitySubScore`** | Derived Mathematical Metric | No | **DIRECT LEAKAGE** | Derivative of CVSS base metrics. **STRICTLY EXCLUDED**. |
| **`impactSubScore`** | Derived Mathematical Metric | No | **DIRECT LEAKAGE** | Derivative of CVSS base metrics. **STRICTLY EXCLUDED**. |
| **`cwe_id`** | CVE Assignment / Vendor | **Yes** | **SAFE** | Weakness classification (e.g. CWE-79) assigned during CVE reservation. **ALLOWED**. |
| **`description`** | Vendor Advisory Text | **Yes** | **SAFE** | Natural language text describing the vulnerability at disclosure. **ALLOWED (NLP Features)**. |
| **`cpe_vendor` / `cpe_product`**| Product Metadata | **Yes** | **SAFE** | Affected software vendor and product name (e.g. `apache`, `http_server`). **ALLOWED**. |
| **`reference_urls`** | Advisory Links | **Yes** | **SAFE** | Advisory URL domain features (e.g. `github.com`, `bugzilla`). **ALLOWED**. |
| **`published_date`** | Disclosure Timestamp | **Yes** | **SAFE** | Used exclusively for **temporal train/test splitting**. **ALLOWED FOR SPLITTING**. |
| **`epss_score`** | FIRST EPSS Daily Feed | Dynamic (Post-$t=0$) | **POTENTIAL LEAKAGE / CONTEXT DEPENDENT** | EPSS measures exploit likelihood over time, NOT intrinsic severity. **EXCLUDED FROM ML SEVERITY MODEL**; used strictly as an independent downstream signal in the Risk Engine. |

---

## 3. Allowed vs. Excluded Feature Sets for ML Severity Training

```
  ┌──────────────────────────────────────────────────────────────────────────────────────────┐
  │                           ALLOWED INPUT FEATURES (AT t=0)                                │
  │                                                                                          │
  │  1. Unstructured NLP Text : CVE description TF-IDF / Embeddings                          │
  │  2. Categorical Metadata  : Primary CWE ID (Weakness Type)                               │
  │  3. Product Context       : CPE Vendor & Product categorical tokens                      │
  │  4. Reference Context     : Count and domain types of advisory reference links           │
  └──────────────────────────────────────────┬───────────────────────────────────────────────┘
                                             │
                                             ▼
  ┌──────────────────────────────────────────────────────────────────────────────────────────┐
  │                            ML SEVERITY PREDICTION MODEL                                  │
  │                         (XGBoost / LightGBM Classifier)                                  │
  └──────────────────────────────────────────┬───────────────────────────────────────────────┘
                                             │
                                             ▼
  ┌──────────────────────────────────────────────────────────────────────────────────────────┐
  │                               PREDICTED TARGET VARIABLE                                  │
  │                     CVSS v3.1 Base Severity: LOW / MEDIUM / HIGH / CRITICAL              │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
  
  ┌──────────────────────────────────────────────────────────────────────────────────────────┐
  │                           STRICTLY EXCLUDED LEAKAGE FEATURES                             │
  │                                                                                          │
  │  [X] CVSS Base Score (Continuous)          [X] Confidentiality Impact (C)                │
  │  [X] CVSS Vector String                     [X] Integrity Impact (I)                      │
  │  [X] Attack Vector (AV)                     [X] Availability Impact (A)                   │
  │  [X] Attack Complexity (AC)                 [X] Exploitability Sub-Score                  │
  │  [X] Privileges Required (PR)               [X] Impact Sub-Score                          │
  │  [X] User Interaction (UI)                  [X] EPSS Score (Used only in Risk Engine)     │
  │  [X] Scope (S)                                                                           │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Evaluation of 7 Alternative ML Formulations

| Formulation | Description | Scientific Validity | Leakage Risk | Research Novelty | Recommendation |
|---|---|---|---|---|---|
| **A** | Predict CVSS severity from CVSS vector components (`AV`, `AC`, `PR`, etc.) | **Low** (Approximates known math formula) | **Direct Leakage** | Very Low | **NOT RECOMMENDED** |
| **B** | Predict CVSS severity from vulnerability metadata excluding CVSS components | **High** (Solves real NVD publication delay) | **Zero Leakage** | High | **RECOMMENDED (PRIMARY)** |
| **C** | Predict continuous CVSS Base Score (Regression) from text + CWE | **High** (Continuous rating prediction) | **Zero Leakage** | High | **BACKUP ALTERNATIVE** |
| **D** | Predict 4-class ordinal severity from CVE description + CWE + metadata | **Very High** (Reflects natural ordinal rank) | **Zero Leakage** | Very High | **RECOMMENDED (TOP FORMULATION)**|
| **E** | Predict future wild exploitation likelihood | **Moderate** (EPSS v3 already does this) | **High** (Requires sensor feeds) | Moderate | **NOT RECOMMENDED** (Use EPSS directly) |
| **F** | Predict severity via ML and separately integrate EPSS in Risk Engine | **Very High** (Decoupled architecture) | **Zero Leakage** | Very High | **RECOMMENDED ARCHITECTURE** |
| **G** | Predict SSVC Action Tiers (`Track`, `Attend`, `Act`) via Decision Tree | **Very High** (Actionable SOC triage) | **Zero Leakage** | High | **RECOMMENDED RISK EXTENSION** |

---

## 5. Temporal Validity & Train/Test Split Protocol

### Why Random Train/Test Splitting is Flawed
Random k-fold cross-validation or random 80/20 train/test splits introduce **temporal data leakage**:
1. Vulnerability text descriptions for newer CVEs frequently reference older CVE mitigation patterns or vendor boilerplate, leaking future context into past predictions.
2. Threat naming conventions and CWE distributions shift over time (concept drift).

### Enforced Realistic Temporal Split Protocol
To simulate real-world deployment (training on historical data to predict severity on newly disclosed zero-day/recent vulnerabilities):

- **Training Set (65%)**: CVEs published between **January 1, 2016 and December 31, 2021** (~95,000 records).
- **Validation Set (15%)**: CVEs published between **January 1, 2022 and December 31, 2022** (~22,000 records).
- **Test Set (20%)**: CVEs published between **January 1, 2023 and December 31, 2025** (~33,000 records).

> **Rule**: No CVE from 2023–2025 will be present in the training or validation sets.
