# CYBERSEV-AI — Validated Research Gaps (Synchronized with Fact-Check)

**Official Academic Project Title:** Cyber Threat Severity Prediction Using Machine Learning<br>
**Application:** CYBERSEV-AI<br>
**Reference Standard:** [FINAL_PROJECT_REPORT.md](FINAL_PROJECT_REPORT.md) & [literature_review.md](literature_review.md)

---

## 1. Literature-Supported Research Gaps

### Gap 1: Conflation of Severity, Exploit Likelihood, and Actionable Risk
- **Supporting Literature:** Jacobs et al. (*ACM DTRAP*, 2021, DOI `10.1145/3436242`), Spring et al. (*CMU SEI / CERT-CC WEIS*, 2021), and Koscinski et al. (*ACM CCS / arXiv:2508.13644*, 2025).
- **Evidence:** Intrinsic vulnerability severity (CVSS) frequently diverges from 30-day exploitation probability (EPSS) and stakeholder triage decisions (SSVC), causing SOC teams either to over-react to high-CVSS bugs on isolated sandboxes or miss actively targeted flaws.
- **CYBERSEV-AI Solution:** Decouples frozen $t = 0$ ML severity prediction cleanly from downstream EPSS, CISA KEV, and organizational asset context (`[0.0, 1.0]` risk scoring, SSVC priority tiers).

### Gap 2: Leakage & Missing Severity Ground Truth in Generic IDS Benchmarks
- **Evidence:** Standard network intrusion datasets often lack standardized CVSS v3.1 expert severity labels or suffer protocol/port leakage under random splits.
- **CYBERSEV-AI Solution:** Trains strictly on historical **NIST NVD API 2.0 CVSS v3.1** records (`19,064` raw examined $\rightarrow$ `11,525` valid CVSS v3.1 $\rightarrow$ `11,451` deduplicated: `4,021` `TRAIN` 2016–2021, `1,796` `VAL` 2022, `5,634` `TEST` 2023–2025) with strict cross-split duplicate purging and `HTTP 400` leakage guards.

### Gap 3: Disclosure-Time ($t = 0$) CVSS Publication Latency
- **Supporting Literature:** Han et al. (*IEEE ICSME*, 2017), Spanos & Angelis (*J. Systems & Software*, 2018, DOI `10.1016/j.jss.2018.09.039`), Elbaz, Rilling, & Morin (*ARES*, 2020), Vasireddy, Dale, & Li (*IEEE RWS*, 2023), Lim & Kim (*IEEE Access* Vol. 13, 2025).
- **Evidence:** Newly published advisories frequently precede finalized NVD CVSS vectors, leaving early triage unguided without automated prose-based estimation.
- **CYBERSEV-AI Solution:** Delivers CPU-fast (`3.56 ms` warm ML; `p50 34.51 ms` HTTP) 4-class severity inference strictly from $t = 0$ description and CPE metadata.

### Gap 4: Lack of Transparent Local Explainability for Both Severity and Triage
- **Supporting Literature:** Lundberg & Lee (*NeurIPS*, 2017 — SHAP).
- **CYBERSEV-AI Solution:** Uses Class-Weighted Logistic Regression over sparse TF-IDF + CPE features (`10,267` dimensions), exposing **exact analytical linear contributions** ($\beta_{j,c} \cdot x_j$) alongside Layer-2 risk-driver cards without sampling approximations.

### Gap 5: Disconnected Academic Scripts vs. Operational Governance
- **CYBERSEV-AI Solution:** Bridges academic severity/prioritization benchmarks with a multi-tenant FastAPI + Next.js 16.5.1 platform supporting asset CRUD, Trivy/Grype & CycloneDX/SPDX ingestion, a 13-state remediation lifecycle with SLA/verification enforcement, analytics, PDF/CSV/JSON reporting, and canonical SHA-256 / domain-separated SHA-512 integrity verification (`is_post_quantum_signature: false`). *(Note: Live Docker & PostgreSQL 16 deployment remains `NOT TESTED` locally.)*
