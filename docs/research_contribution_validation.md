# CYBERSEV-AI — Research Contribution & PQC Role Validation

> **Document Status**: Validated & Synchronized (`FINAL_REPORT_FACT_CHECK.md`)<br>
> **Purpose**: Self-critical challenge of research novelty claims, separation of scientific contribution from software engineering integration, and honest disclosure of prototype SHA-256 / SHA-512 audit integrity vs. native PQC.

---

## 1. Critical Novelty Audit: What is Truly Novel vs. Engineering Integration?

To maintain academic integrity during viva defense and peer review, we must strictly separate **scientific research contributions** from **standard software engineering integration**.

```
  ┌──────────────────────────────────────────────────────────────────────────────────────────┐
  │                           ACADEMIC NOVELTY & RESEARCH CONTRIBUTIONS                      │
  │                                                                                          │
  │  1. Restricted-Information Instantaneous Severity Predictor                             │
  │     (Predicting CVSS v3.1 ordinal severity strictly at t=0 before NVD analyst scoring)   │
  │  2. Temporal Leakage-Free Benchmark Evaluation                                           │
  │     (Rigorous temporal splitting: 2016-2021 train vs. 2023-2025 out-of-time test)        │
  │  3. Decoupled Severity-Likelihood Risk Architecture                                       │
  │     (Mathematical decoupling of ML Severity from EPSS Likelihood & CISA SSVC Triage)    │
  │  4. Feature-Level Explainability for Severity Classification                             │
  │     (TreeSHAP local feature attribution explaining technical severity class drivers)     │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
                                             │
                                             ▼
  ┌──────────────────────────────────────────────────────────────────────────────────────────┐
  │                         SOFTWARE ENGINEERING & SYSTEM INTEGRATION                        │
  │                                                                                          │
  │  [!] Combining FastAPI + Next.js + PostgreSQL (Standard Full-Stack Web Development)       │
  │  [!] Dockerizing microservices (Standard DevOps Practice)                                │
  │  [!] Fetching EPSS daily CSV feeds via HTTP REST API (Standard Data Ingestion)          │
  │  [!] Implementing TLS 1.3 & AES-256-GCM (Standard Security Engineering)                 │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
```

### Self-Critical Novelty Assessment

| Proposed Claim | Scientific Novelty Status | Honest Assessment |
|---|---|---|
| *"Combining ML severity prediction + EPSS + Risk Engine + SHAP + PQC into a web app makes the system novel."* | **INVALID CLAIM** | Combining existing tools is **software engineering integration**, NOT scientific novelty. We cannot claim academic novelty simply because components are assembled. |
| *"Predicting CVSS severity from advisory text and CWE metadata at publication time ($t=0$)."* | **HIGHLY VALID** | Directly addresses NVD publication delay (7–21 days) under strict restricted-information conditions without target leakage. |
| *"Decoupling ML Intrinsic Severity from Dynamic EPSS Exploitability in a formal Risk Engine."* | **HIGHLY VALID** | Directly addresses score divergence analyzed in *Koscinski et al. (ACM CCS / arXiv:2508.13644, 2025)* and *Jacobs et al. (ACM DTRAP, 2021)* where severity and exploit likelihood differ sharply. |
| *"Evaluating vulnerability severity prediction using temporal out-of-time train/test splits."* | **HIGHLY VALID** | Addresses the widespread methodological flaw (*Arp et al., IEEE S&P 2022*) where random K-fold splits introduce future temporal leakage. |

---

## 2. Post-Quantum Cryptography (PQC) Specification Correction

The initial project proposal mentioned Open Quantum Safe, CRYSTALS-Kyber, OpenSSL, and Cryptography libraries. We must correct the technical usage to ensure cryptographic precision:

### Cryptographic Standard Distinctions (NIST FIPS 203 & 204)

1. **ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism / FIPS 203 - derived from CRYSTALS-Kyber)**:
   - **Purpose**: Asymmetric key encapsulation for establishing shared secret session keys over untrusted networks.
   - **Correct Role in CYBERSEV-AI**: Establishing quantum-resistant TLS key exchange / secure session channels between Frontend clients and Backend API endpoints.
   - **INCORRECT ROLE**: ML-KEM cannot be used to generate digital signatures or sign audit logs.

2. **ML-DSA (Module-Lattice-Based Digital Signature Algorithm / FIPS 204 - derived from CRYSTALS-Dilithium)**:
   - **Purpose**: Asymmetric digital signatures for non-repudiation and document integrity.
   - **Correct Role in CYBERSEV-AI**: Generating tamper-proof digital signatures for exported threat audit logs, risk assessment reports, and model prediction certificates.

3. **Standard Security Libraries (OpenSSL & Python `cryptography`)**:
   - **Role**: Standard TLS 1.3 transport security and AES-256-GCM encryption for stored database credentials and asset metadata at rest.

> **Architectural Clarification on Cryptography (`pqc_service.py`):** While NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) provide the conceptual interface schema, **the actual implementation in `backend/app/services/pqc_service.py` does NOT implement native `liboqs` post-quantum cryptography**. It computes canonical **SHA-256 JSON payload hashes + domain-separated SHA-512 integrity digests** (`is_post_quantum_signature: false`) as a tamper-evident placeholder interface.

### Architectural Positioning of Cryptography
- **Audit Integrity Interface**: **Simulated Placeholder Subsystem** (Cleanly decoupled from the core ML inference engine; `is_post_quantum_signature: false`).
- **Justification**: The core academic thesis of CYBERSEV-AI is machine learning threat severity prediction and context-aware vulnerability prioritization.

---

## 3. Formulated Strongest Defensible Research Contribution

> **Primary Capstone Contribution**:<br>
> *"CYBERSEV-AI introduces a temporal leakage-free, restricted-information machine learning framework that predicts CVSS v3.1 4-class ordinal severity (`3.56 ms` warm ML; `34.51 ms` `p50` HTTP `/predict`) directly from initial vulnerability advisories ($t=0$), eliminating scoring wait delays. The system integrates a decoupled contextual risk engine separating intrinsic severity from dynamic EPSS exploitability, CISA KEV status, and environmental asset posture (`0.8887` Policy NDCG@10 on audited cohort benchmarks), paired with exact analytical linear feature attributions ($\beta_{j,c} \cdot x_j$) and SSVC triage."*
