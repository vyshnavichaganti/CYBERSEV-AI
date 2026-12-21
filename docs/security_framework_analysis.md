# CYBERSEV-AI — Phase 1B: Security Framework Analysis

> **Document Status**: Complete  
> **Scope**: Detailed evaluation of 8 major cybersecurity frameworks, scoring systems, and taxonomy standards.  
> **Core Constraint**: CYBERSEV-AI does NOT replace these standards; it acts as an intelligent, automated machine learning decision-support layer that complements them.

---

## 1. Comparative Overview Matrix

| Framework / Standard | Primary Purpose | Predicts Severity? | Measures Likelihood? | Measures Impact? | Performs Risk Assessment? | Prioritizes Threats? | Primary Output | Role in CYBERSEV-AI |
|---|---|---|---|---|---|---|---|---|
| **NIST CSF 2.0** | High-level organizational cybersecurity governance & risk management | No | No | Indirectly | High-Level Guidelines | No (Strategic only) | Core Functions: Identify, Protect, Detect, Respond, Recover, Govern | Architectural guidance for system risk functions and control mapping |
| **NIST SP 800-30 Rev 1** | Formal risk assessment guidance for federal/enterprise IT systems | No (Qualitative guidance) | Yes (Qualitative scales) | Yes (Qualitative scales) | Yes (Qualitative Matrix) | Yes (Qualitative tiers) | Threat Event Risk Ratings (Low/Med/High) | Mathematical blueprint for CYBERSEV-AI's deterministic Risk Engine |
| **CVSS v3.1** | Standardized numerical scoring of intrinsic software vulnerability severity | Yes (Base Metrics: Base Score 0-10 & 4 Severity Tiers) | Partial (Exploitability sub-score) | Yes (Impact sub-score: C, I, A) | No (Base score only; no asset context) | Indirectly (by score rank) | Base Score (0.0-10.0), Base Vector, Base Severity (`LOW` to `CRITICAL`) | Ground-truth schema & target label definition for vulnerability severity modeling |
| **CVSS v4.0** | Expanded vulnerability scoring incorporating fine-grained technical & environmental context | Yes (Base & Supplemental Metrics) | Partial (Attack Vector, Complexity, Attack Requirements) | Yes (Subsequent System Impact metrics) | Partial (CVSS-BTE score incorporating Threat & Environment) | Yes (Nomenclature tiers) | Expanded Vector, Score Tiers, Supplemental Metrics | Guidance for multi-dimensional impact modeling (Subsequent System Impact) |
| **EPSS** | Data-driven estimate of vulnerability exploitation probability in wild | No (Does NOT measure severity) | **Yes** (Data-driven probability $P \in [0, 1]$) | No | No (Likelihood component only) | Yes (Exploit probability ranking) | Daily Exploitation Probability (0-1) & Percentile Rank | Likelihood input vector for CYBERSEV-AI Risk Engine |
| **MITRE ATT&CK** | Knowledge base of adversary tactics, techniques, and procedures (TTPs) | Indirectly (Impact Tactic TA0040) | No | Indirectly (Technique impact mapping) | No | No | Tactic ID (TAxxxx), Technique ID (Txxxx), Sub-techniques | Feature taxonomy & impact vector mapping for network intrusion telemetry |
| **CVE** | Universal dictionary of publicly known cybersecurity vulnerabilities | No | No | No | No | No | CVE Identifier (`CVE-YYYY-NNNNN`), Description, References | Primary key / entity identifier linking vulnerabilities across system modules |
| **CWE** | Category dictionary of software weakness types and flaw patterns | No | No | Indirectly (Weakness abstraction) | No | No | CWE Identifier (`CWE-NNN`), Abstraction, Weakness Description | Feature mapping for software flaw classification and impact domain profiling |

---

## 2. Detailed Framework Deep Dives

### 2.1 NIST Cybersecurity Framework (CSF 2.0)
- **Purpose**: Provides a high-level taxonomy and strategic guidance for managing cybersecurity-related risk across six core functions: **Govern, Identify, Protect, Detect, Respond, Recover**.
- **Inputs**: Organizational objectives, threat context, regulatory requirements, asset inventories.
- **Outputs**: Target profiles, maturity tiers, security action plans.
- **What it Measures**: Organizational cybersecurity posture and process maturity (NOT individual threat severity or real-time event risk).
- **Strengths**: Universally accepted, provides holistic strategic structure.
- **Limitations**: High-level and qualitative; lacks quantitative scoring mechanisms or automated ML execution capabilities.
- **How CYBERSEV-AI Complements It**: CYBERSEV-AI operationalizes the **Detect** (automated threat classification & severity prediction) and **Respond** (prioritized triage & explainable decision support) functions of NIST CSF 2.0.

---

### 2.2 NIST SP 800-30 Rev 1 (Guide for Conducting Risk Assessments)
- **Purpose**: Provides formal federal guidelines for conducting quantitative and qualitative risk assessments on information systems.
- **Inputs**: Threat sources, threat events, system vulnerabilities, asset values, existing security controls.
- **Outputs**: Calculated Risk Ratings ($Risk = Likelihood \times Impact$).
- **What it Measures**: System-level and incident-level risk ratings.
- **Strengths**: Established mathematical foundation for combining threat likelihood and asset impact.
- **Limitations**: Traditionally executed manually via static questionnaires and qualitative matrices; highly labor-intensive and prone to subjective analyst bias.
- **How CYBERSEV-AI Complements It**: CYBERSEV-AI automates the NIST SP 800-30 risk equation by supplying **ML-predicted intrinsic severity** for Impact, **EPSS probability** for Likelihood, and **dynamic asset metadata** to calculate real-time quantitative risk scores.

---

### 2.3 CVSS v3.1 (Common Vulnerability Scoring System)
- **Purpose**: Offers a open, standardized framework for communicating the intrinsic technical characteristics and severity of software vulnerabilities.
- **Inputs**: 8 Base Metrics: Attack Vector (`AV`), Attack Complexity (`AC`), Privileges Required (`PR`), User Interaction (`UI`), Scope (`S`), Confidentiality Impact (`C`), Integrity Impact (`I`), Availability Impact (`A`).
- **Outputs**: Base Score ($0.0 - 10.0$), Vector String (e.g., `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`), Base Severity (`NONE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- **What it Measures**: Intrinsic technical severity of a vulnerability assuming default configuration and worst-case impact.
- **Strengths**: Industry standard; objective, vendor-agnostic, explicit 4-class severity ground truth.
- **Limitations**: 
  - **Static & Environment-Agnostic**: A `CRITICAL` CVSS score applies equally to an isolated sandbox device as to a critical production database.
  - **Publication Delays**: Manual assessment by NVD analysts takes days to weeks after CVE publication.
  - **Not a Risk Score**: CVSS explicitly measures *severity*, not *risk*.
- **How CYBERSEV-AI Complements It**: 
  1. Solves publication delays by using ML to **predict CVSS Base Severity immediately** upon vulnerability advisory or telemetry detection.
  2. Ingests predicted CVSS severity into a contextual Risk Engine to transform static severity into environment-specific risk.

---

### 2.4 CVSS v4.0
- **Purpose**: Next-generation update to CVSS, introducing finer metric granularity and explicitly separating Base, Threat, Supplemental, and Environmental score combinations.
- **Inputs**: Expanded metrics including Attack Requirements (`AT`), User Interaction (`Pass`/`Active`), and explicit **Subsequent System Impact** metrics (`VC`, `VI`, `VA`, `SC`, `SI`, `SA`).
- **Outputs**: CVSS-B (Base), CVSS-BT (Base + Threat), CVSS-BTE (Base + Threat + Environmental) scores and nomenclature categories.
- **What it Measures**: Multi-system impact and threat-adjusted severity.
- **Strengths**: Better separation of intrinsic severity from threat context; addresses CVSS v3.1 over-scoring of internal system impact.
- **Limitations**: High metric complexity (requires evaluating up to 14 parameters manually); low adoption rates currently compared to CVSS v3.1.
- **How CYBERSEV-AI Complements It**: CYBERSEV-AI adopts CVSS v4.0's multi-system impact concepts to inform our feature engineering while using CVSS v3.1's widespread label availability for supervised ML training.

---

### 2.5 EPSS (Exploit Prediction Scoring System)
- **Purpose**: Provides a daily, data-driven probability score estimating the likelihood that a specific CVE will be exploited in the wild within the next 30 days.
- **Inputs**: NVD metadata, exploit code availability (Exploit-DB, Metasploit), OSINT, security vendor telemetry, CISA KEV listings, scanner data.
- **Outputs**: EPSS Score ($0.0 \le P \le 1.0$) and Percentile Rank ($0.0 \le \text{Percentile} \le 1.0$).
- **What it Measures**: **Exploit Likelihood** in the wild.
- **Strengths**: Dynamic, updated daily, empirical, highly effective at reducing remediation workload (focuses effort on the ~5% of vulnerabilities actively targeted).
- **Limitations**: Does **NOT** measure vulnerability severity or impact. A vulnerability with a high EPSS score might only cause a minor system glitch, while a low EPSS vulnerability could cause total system destruction if exploited.
- **How CYBERSEV-AI Complements It**: CYBERSEV-AI directly ingests EPSS probability scores as the primary **Likelihood vector** in our Risk Engine, combining it with ML-predicted **Severity** to compute true contextual risk.

---

### 2.6 MITRE ATT&CK Framework
- **Purpose**: A globally accessible knowledge base of adversary tactics, techniques, and procedures (TTPs) based on real-world observations.
- **Inputs**: Observed adversary behaviors, command-line logs, network flow patterns, API call traces.
- **Outputs**: Tactic categories (e.g., Initial Access, Execution, Persistence, Impact) and Technique IDs (e.g., T1059, T1499).
- **What it Measures**: Adversary behavior profiles and attack lifecycle stage.
- **Strengths**: Comprehensive behavioral taxonomy; enables structured mapping of raw telemetry to threat behavior.
- **Limitations**: Does not natively output numerical severity or risk scores; requires manual interpretation or secondary mapping rules.
- **How CYBERSEV-AI Complements It**: CYBERSEV-AI maps network intrusion categories (UNSW-NB15 / CIC-IDS2017) to MITRE ATT&CK Tactics and Techniques, deriving defensible technical severity weights based on MITRE Impact tactics (TA0040).

---

### 2.7 CVE & CWE
- **CVE (Common Vulnerabilities and Exposures)**: Dictionary of standardized identifiers (`CVE-YYYY-NNNNN`) for publicly known cybersecurity vulnerabilities. Acts as the primary key linking NVD, EPSS, CISA KEV, and CYBERSEV-AI.
- **CWE (Common Weakness Enumeration)**: Community-developed list of software and hardware weakness types (e.g., CWE-79: Cross-Site Scripting, CWE-89: SQL Injection). Provides domain category features for feature engineering.

---

## 3. Synthesis: The Complementary Architecture of CYBERSEV-AI

```
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │                                EXISTING STANDARDS                               │
  ├───────────────────────┬────────────────────────┬────────────────────────────────┤
  │   CVSS v3.1 / v4.0    │          EPSS          │         MITRE ATT&CK           │
  │  (Intrinsic Severity) │  (Exploit Likelihood)  │    (Behavioral Tactics)        │
  └───────────┬───────────┴───────────┬────────────┴────────────────┬───────────────┘
              │                       │                             │
              ▼                       ▼                             ▼
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │                           CYBERSEV-AI ML & RISK ENGINE                          │
  │                                                                                 │
  │  1. ML SEVERITY MODEL : Predicts CVSS Base Severity tier from telemetry/text     │
  │  2. LIKELIHOOD VECTOR : Ingests EPSS probability & network exposure           │
  │  3. RISK ENGINE       : Calculates Contextual Risk Score = f(Sev, Lkl, Asset)   │
  │  4. EXPLAINABILITY    : Generates SHAP feature attributions                     │
  │  5. TRIAGE LAYER      : Generates Operational Priority ranking                  │
  └──────────────────────────────────────┬──────────────────────────────────────────┘
                                         ▼
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │                       NIST CSF 2.0 / SP 800-30 EXECUTION                        │
  │             Automated Decision Support for SOC Incident Response                │
  └─────────────────────────────────────────────────────────────────────────────────┘
```

CYBERSEV-AI bridges the critical gap between static standards and dynamic operational decision-making:
1. It **automates** what CVSS does manually (predicting severity instantaneously).
2. It **integrates** what EPSS does independently (combining likelihood with severity).
3. It **operationalizes** NIST SP 800-30 (computing real-time contextual risk scores).
4. It **explains** why a decision was reached using SHAP XAI for analyst verification.
