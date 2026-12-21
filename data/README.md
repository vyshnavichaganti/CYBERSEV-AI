# CYBERSEV-AI Data Repository Guidelines

## 1. Directory Structure

```text
data/
├── raw/         # Raw compressed NVD JSON API samples & EPSS CSV feeds (DO NOT COMMIT TO GIT)
├── interim/     # Filtered JSON/CSV records containing valid CVSS v3.1 ground truth
└── processed/   # Cleaned feature matrices and temporal train/val/test splits
```

---

## 2. Dataset Retrieval & Reproducibility Specifications

- **Primary Source**: National Vulnerability Database (NVD) REST API 2.0 (`https://services.nvd.nist.gov/rest/json/cves/2.0`).
- **Target Temporal Period**: January 1, 2016 through December 31, 2025.
- **Secondary Feeds**: FIRST EPSS Daily Feed (`https://epss.cyentia.com/epssdata-current.csv.gz`) and CISA KEV (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`).

---

## 3. Filtering & Target Ground-Truth Rules

1. **Ground-Truth Hierarchy**: `NVD_Primary_v31` > `NVD_Primary_v30` > `CNA_Secondary_v31`.
2. **Exclusion Criteria**:
   - Records with missing CVSS v3.x metrics (or CVSS v2.0 only).
   - Rejected or disputed advisories (`REJECT`, `DISPUTED`).
3. **Feature Restrictions**: All CVSS base metrics (`AV`, `AC`, `PR`, `UI`, `S`, `C`, `I`, `A`) and base scores are strictly excluded from ML inputs to prevent target leakage.

---

## 4. Enforced Temporal Split Boundaries

- **TRAIN**: CVEs published **2016-01-01 to 2021-12-31**
- **VAL**: CVEs published **2022-01-01 to 2022-12-31**
- **TEST**: Out-of-Time CVEs published **2023-01-01 to 2025-12-31**
