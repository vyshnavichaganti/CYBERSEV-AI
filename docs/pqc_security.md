# CYBERSEV-AI Audit Integrity Subsystem Specification (`pqc_service.py`)

> **Official Academic Project Title:** Cyber Threat Severity Prediction Using Machine Learning<br>
> **Application:** CYBERSEV-AI<br>
> **Implementation Boundary:** Simulated FIPS 203 / FIPS 204 Interface (`is_post_quantum_signature: false`)

---

## 1. Overview & Honest Cryptographic Boundary
`backend/app/services/pqc_service.py` (`PQCSubsystem`) provides a modular tamper-evident audit digest interface modeled conceptually after NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) schemas, **without** native post-quantum cryptography (`liboqs` is not linked) and **without** secret-key `hmac` signing:
- **Audit Digest Generation:** Canonical JSON (`json.dumps(..., sort_keys=True)`) hashed with **SHA-256**, paired with a **domain-separated SHA-512 integrity digest** (`hashlib.sha512(f"CYBERSEV-INTEGRITY-TAG:{report_hash}")`).
- **Response Flag:** Every certificate and verification response explicitly sets `is_post_quantum_signature: false` and identifies the algorithm as `"SHA-256 + Keyed SHA-512 Integrity Digest (Non-PQC Placeholder)"`.
- **Simulated KEM Payload:** `demonstrate_ml_kem_key_exchange()` returns SHA-256/SHA-384 fingerprint placeholders marked `status: "SIMULATED_KEM_PLACEHOLDER"` and `is_post_quantum: false`.

---

## 2. Decision Certificate Flow
```text
Decision Analysis Output JSON Payload
                 │
                 ▼
    Canonical JSON Serialization (Sorted Keys)
                 │
                 ▼
     SHA-256 Canonical Report Hash Generation
                 │
                 ▼
   Domain-Separated SHA-512 Integrity Digest
   ("CYBERSEV-INTEGRITY-TAG:" + sha256_hash)
                 │
                 ▼
   Simulated KEM Placeholder + Certificate JSON
      (is_post_quantum_signature: false)
```

---

## 3. Audit Verification API
- **Endpoint:** `POST /api/v1/verify-audit`
- **Behavior:** Recomputes the domain-separated SHA-512 digest over `canonical_report_hash` and compares against `digital_signature` (supporting current `SHA512-INTEGRITY-TAG:` and legacy digest format).
- **Tamper Response:** Any payload/digest mismatch returns `verified: false` and `status: "TAMPER_DETECTED"`.
- **Future Production Extension:** Native FIPS 204 ML-DSA-65 / FIPS 203 ML-KEM-768 cryptographic signing would require integrating verified C-native `liboqs` bindings and persistent hardware/KMS key management.
