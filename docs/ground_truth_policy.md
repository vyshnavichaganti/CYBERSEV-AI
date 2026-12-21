# CYBERSEV-AI — Ground-Truth Policy & Target Definition

> **Document Status**: Active & Enforced  
> **Target Variable**: CVSS v3.1 Base Severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).  
> **Core Rule**: Zero label manufacturing. Records lacking official expert-assigned CVSS v3.x metrics are strictly excluded from supervised ML model training.

---

## 1. Ground-Truth Source Hierarchy

When inspecting National Vulnerability Database (NVD) records, multiple CVSS metric records may exist (e.g., NVD analyst scores, vendor/CNA scores, CVSS v2.0, CVSS v3.0, CVSS v3.1, CVSS v4.0). 

CYBERSEV-AI enforces the following strict priority hierarchy:

```
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │ 1. PRIMARY GROUND TRUTH: NVD CVSS v3.1 Base Metric (type == "Primary")          │
  │    Assigned by official NIST NVD Security Analysts using CVSS v3.1 standard     │
  └──────────────────────────────────────┬──────────────────────────────────────────┘
                                         │ (If unavailable)
                                         ▼
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │ 2. SECONDARY GROUND TRUTH: NVD CVSS v3.0 Base Metric (type == "Primary")        │
  │    Assigned by official NIST NVD Security Analysts using CVSS v3.0 standard     │
  └──────────────────────────────────────┬──────────────────────────────────────────┘
                                         │ (If unavailable)
                                         ▼
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │ 3. TERTIARY GROUND TRUTH: CNA CVSS v3.1/v3.0 Metric (type == "Secondary")       │
  │    Assigned by CVE Numbering Authorities (e.g. RedHat, Microsoft, GitHub)      │
  └──────────────────────────────────────┬──────────────────────────────────────────┘
                                         │ (If unavailable)
                                         ▼
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │ 4. EXCLUDED FROM TRAINING (Do NOT manufacture or convert labels)                │
  │    - Records with ONLY CVSS v2.0 metrics                                        │
  │    - Unscored records / Missing CVSS metrics                                    │
  │    - Disputed, Rejected, or "DO NOT USE THIS CANDIDATE" advisories              │
  └─────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Multi-Version Conflict Resolution

1. **NVD Primary vs. CNA Secondary**: NVD Primary scores are preferred over CNA scores. NVD Primary scores undergo standardized NIST audit procedures, ensuring inter-annotator consistency across the dataset.
2. **CVSS v3.1 vs. CVSS v4.0**: CVSS v3.1 Base Severity is our official target. If CVSS v4.0 metrics exist, the v3.1 Base Severity is retained to ensure uniform target class boundaries across the 2016–2025 dataset.
3. **CVSS v2.0 Only Records**: CVEs prior to 2016 that possess only CVSS v2.0 metrics are **excluded** from supervised training to prevent target label ambiguity (CVSS v2.0 uses different metric metrics and 3-class severity boundaries).

---

## 3. Exclusion Protocol Summary

- **Total Excluded Records**: Any record failing to provide a valid CVSS v3.x Base Severity rating (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) or flagged as `REJECTED`/`DISPUTED` in the text description is automatically assigned to `data/interim/excluded_records.json` and excluded from model training.
- **Scientifically Defensible Rationale**: Excluding unscored records prevents model poisoning and ensures our supervised ML models are evaluated strictly against gold-standard human expert ground truth.
