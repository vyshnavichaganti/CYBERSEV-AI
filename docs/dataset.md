# CYBERSEV-AI Dataset Specification

## 1. Overview
The CYBERSEV-AI platform is trained on 11,451 NVD CVE vulnerability advisories spanning 2016–2025. The dataset is partitioned into temporal train, validation, and test splits to prevent data leakage and simulate real-world inference on future disclosures.

## 2. Dataset Split Statistics
| Dataset Split | Count | Percentage | Primary Purpose |
| :--- | :--- | :--- | :--- |
| **Train Set** | 4,021 | 35.1% | Feature vectorization & model fitting |
| **Validation Set** | 1,796 | 15.7% | Hyperparameter tuning & model selection |
| **Test Set** | 5,634 | 49.2% | Untouched final evaluation holdout |
| **Total** | **11,451** | **100.0%** | Full NVD advisory corpus |

## 3. Label Class Distribution
Vulnerability severity classes correspond to standard CVSS v3.1 base severity categories:
- **LOW**
- **MEDIUM**
- **HIGH**
- **CRITICAL**

## 4. Time $t=0$ Feature Boundary Directive
To ensure scientific integrity, model features are extracted strictly from information available at vulnerability disclosure time $t=0$:
- Raw advisory description text
- CPE Vendor string
- CPE Product string

Temporal signals such as FIRST EPSS exploit probabilities, CISA KEV listing status, and CVSS vector strings are evaluated strictly **downstream** as contextual risk inputs and do **NOT** enter the frozen ML feature vector.

## 5. Third-Party Data Attribution
All external vulnerability records, severity ground-truth labels, and enrichment feeds remain under the attribution and usage terms of their respective publishers and are **not owned by the CYBERSEV-AI project author**:
- **NIST National Vulnerability Database (NVD):** CVE descriptions, CVSS v3.1 scores/severities, CWE mappings, and CPE metadata originate from the NIST NVD API 2.0 (`https://nvd.nist.gov/`). *This product uses data from the NVD API but is not endorsed or certified by the NVD.*
- **FIRST.org EPSS:** Exploit prediction probabilities are sourced from the FIRST.org EPSS feed (`https://www.first.org/epss/`).
- **CISA KEV Catalog:** Known Exploited Vulnerabilities records originate from the U.S. Cybersecurity and Infrastructure Security Agency (`https://www.cisa.gov/known-exploited-vulnerabilities-catalog`).
