# CYBERSEV-AI — Contextual Risk Engine Specification

> **Architecture Status**: Verified & Audited  
> **Key Isolation Rule**: EPSS and Asset Criticality enter **DOWNSTREAM IN THE RISK ENGINE ONLY**. They are strictly isolated and never fed into the ML severity prediction model.

---

## 1. Mathematical Formulation

The CYBERSEV-AI Risk Engine calculates a transparent, auditable contextual risk score:

$$\text{Risk Score} = 0.40 \times S_{\text{severity}} + 0.35 \times \text{EPSS}_{\text{exploitation}} + 0.25 \times A_{\text{asset}}$$

Where:
- $S_{\text{severity}} \in \{0.25, 0.50, 0.75, 1.00\}$ represents the normalized ML predicted severity (`LOW`=0.25, `MEDIUM`=0.50, `HIGH`=0.75, `CRITICAL`=1.00).
- $\text{EPSS}_{\text{exploitation}} \in [0.00, 1.00]$ represents the empirical FIRST EPSS exploitability probability.
- $A_{\text{asset}} \in [0.00, 1.00]$ represents the operational asset criticality rating (default = 0.50).

---

## 2. Risk Score Band Mapping

| Risk Score Range | Contextual Risk Band | Recommended Operational SLA |
|---|---|---|
| **$0.00 - 0.2499$** | **`LOW`** | Routine patching cycle (90 days). |
| **$0.25 - 0.4999$** | **`MODERATE`** | Standard maintenance patch (30 days). |
| **$0.50 - 0.7499$** | **`HIGH`** | Priority patch window (14 days). |
| **$\ge 0.7500$** | **`CRITICAL`** | Emergency out-of-band patch (24–48 hours). |
