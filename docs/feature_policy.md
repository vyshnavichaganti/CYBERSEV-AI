# CYBERSEV-AI — Feature Selection & Target Leakage Prevention Policy

> **Document Status**: Active & Enforced  
> **Core Objective**: Guarantee zero target leakage by restricting ML severity model inputs to attributes available at publication time ($t=0$).

---

## 1. Feature Classification & Policy Matrix

| Feature / Metric | Source | Status | Rationale / Enforcement Rule |
|---|---|---|---|
| `description` | Vendor Advisory Text | **ALLOWED** | Unstructured natural language describing vulnerability at disclosure ($t=0$). Processed via TF-IDF / NLP embeddings. |
| `cwe_id` | Vulnerability Advisory | **ALLOWED** | Software weakness classification (e.g. CWE-79, CWE-89) assigned at CVE reservation. |
| `cpe_vendor` | Affected Software Context | **ALLOWED** | Software vendor name (e.g. `apache`, `oracle`) disclosed at publication. |
| `cpe_product` | Affected Software Context | **ALLOWED** | Software product name (e.g. `http_server`, `windows_10`) disclosed at publication. |
| `reference_urls` | Advisory Links | **ALLOWED** | Count and domain types of reference links (e.g. `github.com`, `bugzilla`) available at $t=0$. |
| `published_date` | Disclosure Timestamp | **ALLOWED (SPLITTING ONLY)**| Used strictly to partition data into temporal splits (TRAIN: 2016-2021, VAL: 2022, TEST: 2023-2025). |
| `CVSS Base Score` | NVD Analyst Evaluation | **STRICTLY EXCLUDED** | **Direct Target Leakage**. Continuous score ($0.0-10.0$) from which target severity tiers are derived. |
| `CVSS Base Severity` | NVD Analyst Evaluation | **STRICTLY EXCLUDED** | **Primary Target Variable**. |
| `CVSS Vector String` | NVD Analyst Evaluation | **STRICTLY EXCLUDED** | **Direct Target Leakage**. Contains exact string encoding of all 8 base metrics. |
| `AV`, `AC`, `PR`, `UI`, `S`, `C`, `I`, `A` | NVD Analyst Evaluation | **STRICTLY EXCLUDED** | **Deterministic Inputs / Target Leakage**. Assigned by NVD analysts at the same time as base score. |
| `exploitabilitySubScore` | Derived Metric | **STRICTLY EXCLUDED** | **Mathematical Derivative** of base metrics. |
| `impactSubScore` | Derived Metric | **STRICTLY EXCLUDED** | **Mathematical Derivative** of base metrics. |
| `epss_score` | FIRST EPSS Feed | **DOWNSTREAM ONLY** | **Exploit Likelihood Signal**. Excluded from ML severity model; used only in downstream Risk Engine. |
| `cisa_kev_flag` | CISA KEV Catalog | **DOWNSTREAM ONLY** | **Wild Exploit Flag**. Excluded from ML severity model; used only for triage validation. |

---

## 2. Temporal Availability Verification

To be classified as **ALLOWED**, a feature must satisfy the $t=0$ Availability Criteria:
$$\text{Feature Available at } t=0 \iff \text{Field is published in initial advisory prior to NVD analyst scoring}$$

Any metadata field populated during or after NVD analyst review (e.g., CVSS metrics, impact sub-scores, NVD analyst tags) is automatically categorized as **STRICTLY EXCLUDED**.
