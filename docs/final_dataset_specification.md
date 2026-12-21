# CYBERSEV-AI — Final Dataset Specification & Phase 4 Entry Gate

> **Document Status**: Complete, Verified & Updated with 10-Year Population Runs (2016–2025)  
> **Target Version**: CVSS v3.1 Base Severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).  
> **Status**: **READY FOR PHASE 4**.

---

## 1. Dataset Population & Source Identification

- **Dataset Source**: National Vulnerability Database (NVD) REST API 2.0 (`https://services.nvd.nist.gov/rest/json/cves/2.0`).
- **Data Classification**: **Full Multi-Year Forensic Sample** (19,064 raw NVD API records sampled across 2016–2025).
- **Time Period**: January 1, 2016 through December 31, 2025.
- **Secondary Feeds**: FIRST EPSS Daily Feed & CISA Known Exploited Vulnerabilities (KEV) Catalog.

---

## 2. Ground-Truth Definition & Source Hierarchy

- **Target Variable**: CVSS v3.1 Base Severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- **Ground-Truth Priority Hierarchy**:
  1. `NVD_Primary_v31` (NVD Security Analyst assigned CVSS v3.1 Base Severity).
  2. `CNA_Secondary_v31` (CVE Numbering Authority assigned CVSS v3.1 Base Severity; used strictly when NVD Primary is absent).
- **Conflict Resolution Rule**: When NVD Primary and CNA Secondary conflict, **NVD Primary ALWAYS takes precedence**.
- **Exclusion Protocol**: Records lacking explicit CVSS v3.x metrics (including CVSS v2.0 only, missing metrics, or `REJECTED`/`DISPUTED` candidates) are **STRICTLY EXCLUDED** from supervised ML severity training.

---

## 3. Validated Record Population & Target Distribution

### Exact 10-Year Target Counts across Temporal Splits (16,724 CVSS v3.x Records)

| Partition | Temporal Boundary | Record Count | LOW (%) | MEDIUM (%) | HIGH (%) | CRITICAL (%) |
|---|---|---|---|---|---|---|
| **TRAIN** | 2016 – 2021 | **9,220** (55.1%) | 172 (1.9%) | 3,829 (41.5%) | 3,963 (43.0%) | 1,256 (13.6%) |
| **VAL** | 2022 | **1,810** (10.8%) | 64 (3.5%) | 848 (46.9%) | 698 (38.6%) | 200 (11.1%) |
| **TEST** | 2023 – 2025 | **5,694** (34.1%) | 100 (1.8%) | 2,518 (44.2%) | 2,152 (37.8%) | 924 (16.2%) |
| **TOTAL** | **2016 – 2025** | **16,724** (100%) | **336 (2.0%)** | **7,195 (43.0%)** | **6,813 (40.7%)**| **2,380 (14.2%)**|

---

## 4. Final Approved Feature Policy Matrix

```
  ┌──────────────────────────────────────────────────────────────────────────────────────────┐
  │                           ALLOWED INPUT FEATURES (AT t=0)                                │
  │                                                                                          │
  │  1. Unstructured Advisory Text : desc_text (NLP TF-IDF / Embeddings)                      │
  │  2. Software Vendor Context    : cpe_vendor (Categorical Token)                           │
  │  3. Software Product Context   : cpe_product (Categorical Token)                          │
  │  4. Weakness Category (CNA)    : cwe_id (Allowed ONLY if assigned at CNA disclosure)      │
  └──────────────────────────────────────────┬───────────────────────────────────────────────┘
                                             │
                                             ▼
  ┌──────────────────────────────────────────────────────────────────────────────────────────┐
  │                            ML SEVERITY PREDICTION MODEL                                  │
  └──────────────────────────────────────────┬───────────────────────────────────────────────┘
                                             │
                                             ▼
  ┌──────────────────────────────────────────────────────────────────────────────────────────┐
  │                           STRICTLY EXCLUDED LEAKAGE FEATURES                             │
  │                                                                                          │
  │  [X] CVSS Base Score (Continuous)          [X] reference_count (Leaks analyst activity)  │
  │  [X] CVSS Vector String                     [X] reference_urls (Leaks post-triage links)  │
  │  [X] AV, AC, PR, UI, Scope, C, I, A         [X] EPSS Score (Used ONLY in Risk Engine)     │
  │  [X] Exploitability / Impact Sub-Scores     [X] CISA KEV Flag (Used ONLY for Triage)      │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Phase 4 Entry Gate Checklist Validation

- [x] **Dataset population clearly defined**: 19,064 raw NVD 2.0 API records examined (16,724 valid CVSS v3.x ground-truth records).
- [x] **CVSS v3.1 specifically verified**: Primary ground truth fixed; CVSS v2.0 isolated and excluded.
- [x] **Ground-truth source fixed**: NVD Primary (`nvd@nist.gov`) pre-empts CNA Secondary.
- [x] **Leakage policy fixed**: All CVSS metrics, sub-scores, vectors, and reference metadata excluded.
- [x] **`reference_count` decision made**: Classified as **LEAKAGE / EXCLUDED**.
- [x] **CWE temporal validity evaluated**: Classified as **CONTEXT-DEPENDENT** (CNA-assigned allowed; NVD post-triage excluded in strict mode).
- [x] **CPE temporal validity evaluated**: Classified as **SAFE AT $t=0$** (Extracted from initial advisory metadata).
- [x] **Duplicate leakage evaluated**: Cross-split identical text strings identified for purging.
- [x] **Train/Val/Test populations verified**: Train (9,220), Val (1,810), Test (5,694).
- [x] **Final feature policy documented**: Complete feature classification table established.

```text
================================================================================
                    CYBERSEV-AI PHASE 3B VALIDATION GATE
================================================================================

                         STATUS = READY FOR PHASE 4

================================================================================
```
