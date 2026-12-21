# CYBERSEV-AI — Operational SSVC Prioritization Specification

> **Official Disclaimer**: Explicitly designated as **"CYBERSEV-AI operational SSVC-inspired prioritization layer"**. Inspired by the CISA Stakeholder-Specific Vulnerability Categorization (SSVC) framework, adapted for automated decision support.

---

## 1. Operational Priority Categories

| Action Decision | Operational Definition | Criteria Trigger |
|---|---|---|
| **`ACT`** | Immediate out-of-band remediation required. | Active exploitation (KEV=True or EPSS $\ge 0.50$) on Mission-Critical asset ($A \ge 0.70$), OR Risk Score $\ge 0.75$. |
| **`ATTEND`** | Scheduled remediation within standard SLA. | High severity or risk score $\ge 0.50$ without active exploitation. |
| **`TRACK*`** | Enhanced monitoring and close tracking. | High-value asset or elevated EPSS ($\ge 0.10$) requiring monitoring. |
| **`TRACK`** | Routine security maintenance tracking. | Standard vulnerability on standard asset without active exploitation. |
