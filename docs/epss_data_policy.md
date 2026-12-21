# CYBERSEV-AI — EPSS Data Policy & Integration Architecture

> **Document Status**: Active & Enforced  
> **Source**: Forum of Incident Response and Security Teams (FIRST) EPSS SIG.  
> **Core Constraint**: EPSS is an empirical **Exploit Likelihood Signal**, NOT a severity label. It must NEVER be fed into the ML severity prediction model.

---

## 1. Data Schema & Retrieval Specifications

- **Format**: CSV Gzip compressed daily data feed (`epssdata-current.csv.gz`).
- **Primary Fields**:
  - `cve`: CVE Identifier (e.g. `CVE-2023-38606`) — Primary Join Key.
  - `epss`: Continuous probability ($0.0 \le P \le 1.0$) of wild exploitation in next 30 days.
  - `percentile`: Percentile rank ($0.0 \le \text{Percentile} \le 1.0$) relative to all scored CVEs.
- **Update Frequency**: Daily at 00:00 UTC.
- **Licensing**: Open Data License (Free commercial & academic research use).

---

## 2. Temporal Alignment & Leakage Prevention Rules

1. **Decoupled System Boundary**: The ML severity prediction model outputs intrinsic severity ($S_{\text{ML}}$) using only $t=0$ advisory text and CWE metadata. EPSS scores are **never** passed to the ML severity classifier.
2. **Dynamic Risk Engine Ingestion**: EPSS scores are merged downstream in the Risk Engine at inference time using `cve_id` as the join key.
3. **Historical Backtesting Rule**: When evaluating the Risk Engine on historical CVEs (e.g., 2023 test set), using today's EPSS score introduces temporal lookahead leakage. Historical backtesting must either:
   - Use historical EPSS snapshot scores recorded within 30 days of disclosure date, OR
   - Treat EPSS as a real-time operational feed at system evaluation time.
