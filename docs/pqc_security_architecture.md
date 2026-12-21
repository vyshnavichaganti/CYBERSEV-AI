# CYBERSEV-AI — Audit Integrity Interface Architecture (`pqc_service.py`)

> **Architecture Status:** Modular Prototype Integrity Interface (`is_post_quantum_signature: false`)<br>
> **Cryptographic Implementation:** Canonical SHA-256 Hash + Domain-Separated SHA-512 Integrity Digest (Simulated FIPS 203/204 Placeholder)

---

## 1. Subsystem Scope & Boundaries

The audit integrity subsystem operates strictly **outside** the ML inference engine to stamp analysis outputs for tamper detection without altering TF-IDF vectorization or Logistic Regression weights:

- **ML Inference Boundary:** Integrity hashing never modifies model predictions or probabilities.
- **Canonical Payload Hashing:** Uses SHA-256 over key-sorted JSON.
- **Integrity Digest:** Uses `hashlib.sha512(f"CYBERSEV-INTEGRITY-TAG:{report_hash}")` (`is_post_quantum_signature: false`) rather than native FIPS 204 ML-DSA-65 (`liboqs`) or secret-key `hmac`.
- **Key Exchange Placeholder:** `demonstrate_ml_kem_key_exchange()` emits SHA-256/SHA-384 demo fingerprints tagged `SIMULATED_KEM_PLACEHOLDER` (`is_post_quantum: false`).

---

## 2. Integrity Digest Workflow

```text
               ┌──────────────────────────────────────────────┐
               │    End-to-End Decision JSON Output           │
               └──────────────────────┬───────────────────────┘
                                      │
                                      ▼
               ┌──────────────────────────────────────────────┐
               │   Canonical JSON Serialization (SHA-256)     │
               └──────────────────────┬───────────────────────┘
                                      │
                                      ▼
               ┌──────────────────────────────────────────────┐
               │  Domain-Separated SHA-512 Integrity Digest   │
               │   (is_post_quantum_signature: false)         │
               └──────────────────────┬───────────────────────┘
                                      │
                                      ▼
               ┌──────────────────────────────────────────────┐
               │  Tamper-Evident Audit Certificate Payload    │
               └──────────────────────────────────────────────┘
```
