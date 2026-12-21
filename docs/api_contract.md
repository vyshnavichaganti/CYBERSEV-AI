# CYBERSEV-AI — Production REST API Contract Specification

> **Specification Version**: 1.0.0  
> **Base URL**: `/api/v1`  
> **Content-Type**: `application/json`  
> **Status**: Production Standard  

---

## 1. Global API Conventions

### 1.1 HTTP Status Codes
- `200 OK`: Request succeeded and response payload returned.
- `400 Bad Request`: Validation failure or malformed payload.
- `404 Not Found`: Requested resource or route does not exist.
- `422 Unprocessable Entity`: Request body fails schema validation.
- `429 Too Many Requests`: Rate limit threshold exceeded.
- `500 Internal Server Error`: Generic internal backend failure (sanitized error message).

### 1.2 Global Response Headers
All API responses include standard security headers:
- `X-Request-ID`: UUIDv4 unique request correlation identifier.
- `X-Frame-Options`: `DENY`
- `X-Content-Type-Options`: `nosniff`
- `Strict-Transport-Security`: `max-age=31536000; includeSubDomains`

---

## 2. Production Endpoints Specification

### 2.1 System Health & Telemetry
**GET `/health`** (or `/api/v1/health`)

#### Description
Returns status of backend service, model loading state, and active versions.

#### Request Headers
None required.

#### Response Schema (200 OK)
```json
{
  "status": "string (healthy | degraded)",
  "api_version": "string",
  "model_loaded": "boolean",
  "model_version": "string",
  "timestamp": "number (epoch timestamp)"
}
```

#### Example Request
```http
GET /api/v1/health HTTP/1.1
Host: localhost:8000
```

#### Example Response
```json
{
  "status": "healthy",
  "api_version": "1.0.0",
  "model_loaded": true,
  "model_version": "1.0.0-LR-Balanced",
  "timestamp": 1788348690.7522514
}
```

---

### 2.2 ML Base Severity Prediction
**POST `/api/v1/predict`**

#### Description
Predicts base vulnerability severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) using frozen Class-Weighted Logistic Regression model trained exclusively on t=0 disclosure text and CPE vendor/product metadata.

#### Request Schema
```json
{
  "cve_id": "string (optional, default: 'CVE-2025-12345')",
  "description": "string (required, length: 5 to 5000 chars)",
  "cpe_vendor": "string (optional, default: 'unknown', max_length: 100)",
  "cpe_product": "string (optional, default: 'unknown', max_length: 100)"
}
```

#### Response Schema (200 OK)
```json
{
  "cve_id": "string",
  "predicted_severity": "string (LOW | MEDIUM | HIGH | CRITICAL)",
  "confidence": "number (float, 0.0 to 1.0)",
  "probabilities": {
    "LOW": "number",
    "MEDIUM": "number",
    "HIGH": "number",
    "CRITICAL": "number"
  },
  "model_version": "string",
  "timestamp": "string (ISO-8601)"
}
```

#### Validation Rules & Security Constraints
- Description must not contain forbidden target metric injection keywords (e.g. CVSS base score parameters).
- Input length bounded between 5 and 5000 characters.

#### Example Request
```json
{
  "cve_id": "CVE-2023-25690",
  "description": "An unauthenticated remote code execution vulnerability exists in Apache HTTP Server when processing crafted requests.",
  "cpe_vendor": "apache",
  "cpe_product": "http_server"
}
```

#### Example Response
```json
{
  "cve_id": "CVE-2023-25690",
  "predicted_severity": "CRITICAL",
  "confidence": 0.7913,
  "probabilities": {
    "LOW": 0.0120,
    "MEDIUM": 0.0450,
    "HIGH": 0.1517,
    "CRITICAL": 0.7913
  },
  "model_version": "1.0.0-LR-Balanced",
  "timestamp": "2026-09-02T17:00:00Z"
}
```

---

### 2.3 Explainability & Feature Attribution
**POST `/api/v1/explain`**

#### Description
Generates local feature attributions (supporting vs counter signals) derived from exact model coefficient weights.

#### Request Schema
Identical to `POST /api/v1/predict`.

#### Response Schema (200 OK)
```json
{
  "cve_id": "string",
  "predicted_severity": "string",
  "confidence": "number",
  "probabilities": "object",
  "supporting_signals": [
    {
      "feature": "string",
      "weight": "number"
    }
  ],
  "counter_signals": [
    {
      "feature": "string",
      "weight": "number"
    }
  ]
}
```

#### Example Response
```json
{
  "cve_id": "CVE-2023-25690",
  "predicted_severity": "CRITICAL",
  "confidence": 0.7913,
  "probabilities": {
    "LOW": 0.0120,
    "MEDIUM": 0.0450,
    "HIGH": 0.1517,
    "CRITICAL": 0.7913
  },
  "supporting_signals": [
    { "feature": "unauthenticated", "weight": 2.48 },
    { "feature": "remote code execution", "weight": 2.15 },
    { "feature": "cpe:apache", "weight": 1.10 }
  ],
  "counter_signals": [
    { "feature": "local user", "weight": -0.85 }
  ]
}
```

---

### 2.4 Contextual Risk Engine
**POST `/api/v1/risk`**

#### Description
Computes operational contextual risk score combining ML model severity, FIRST EPSS score, and contextual asset criticality using deterministic formula: `Risk = 0.40 * Severity + 0.35 * EPSS + 0.25 * Asset`.

#### Request Schema
```json
{
  "predicted_severity": "string (required: LOW | MEDIUM | HIGH | CRITICAL)",
  "epss_score": "number (required: 0.0 to 1.0)",
  "asset_criticality": "number (required: 0.0 to 1.0)"
}
```

#### Response Schema (200 OK)
```json
{
  "ml_derived_severity": "string",
  "external_epss_score": "number",
  "contextual_asset_criticality": "number",
  "risk_score": "number (0.0 to 100.0)",
  "risk_band": "string (LOW | MODERATE | HIGH | CRITICAL)",
  "risk_components": {
    "severity_component": "number (0.0 to 1.0)",
    "exploitation_component": "number (0.0 to 1.0)",
    "asset_component": "number (0.0 to 1.0)",
    "risk_score": "number (0.0 to 100.0)",
    "risk_band": "string"
  }
}
```

#### Example Request
```json
{
  "predicted_severity": "CRITICAL",
  "epss_score": 0.75,
  "asset_criticality": 0.90
}
```

#### Example Response
```json
{
  "ml_derived_severity": "CRITICAL",
  "external_epss_score": 0.75,
  "contextual_asset_criticality": 0.9,
  "risk_score": 88.75,
  "risk_band": "CRITICAL",
  "risk_components": {
    "severity_component": 1.0,
    "exploitation_component": 0.75,
    "asset_component": 0.9,
    "risk_score": 88.75,
    "risk_band": "CRITICAL"
  }
}
```

---

### 2.5 CVE Temporal Lookup
**GET `/api/v1/cve/{cve_id}`**

#### Description
Looks up temporal exploitation signals for a specified CVE ID from the local CISA Known Exploited Vulnerabilities (KEV) catalog.

#### Response Schema (200 OK)
```json
{
  "cve_id": "string",
  "operational_enrichment": {
    "cisa_kev": {
      "is_kev": "boolean",
      "status": "string (KEV_FOUND | NOT_IN_KEV | INVALID_CVE_ID)",
      "date_added": "string or null",
      "vulnerability_name": "string or null",
      "required_action": "string or null",
      "due_date": "string or null"
    }
  },
  "disclaimer": "string"
}
```

---

### 2.6 Complete Decision Analysis Endpoint
**POST `/api/v1/analyze`**

#### Description
Primary end-to-end decision pipeline endpoint. Combines text normalization, feature vectorization, ML severity prediction, local explainability, CISA KEV lookup, contextual risk calculation, SSVC-inspired prioritization, and PQC audit certificate generation.

#### Request Schema
```json
{
  "cve_id": "string (default: 'CVE-2025-12345')",
  "description": "string (required, min_length: 5, max_length: 5000)",
  "cpe_vendor": "string (optional, default: 'unknown')",
  "cpe_product": "string (optional, default: 'unknown')",
  "epss_score": "number (optional, default: 0.01, range: 0.0 to 1.0)",
  "asset_criticality": "number (optional, default: 0.50, range: 0.0 to 1.0)"
}
```

#### Response Schema (200 OK)
```json
{
  "cve_id": "string",
  "input_metadata": {
    "cpe_vendor": "string",
    "cpe_product": "string",
    "asset_criticality": "number"
  },
  "ml_severity_prediction": {
    "predicted_severity": "string",
    "confidence": "number",
    "probabilities": "object"
  },
  "explainability": {
    "predicted_severity": "string",
    "probabilities": "object",
    "confidence": "number",
    "supporting_signals": "array",
    "counter_signals": "array"
  },
  "exploitation_signals": {
    "epss_score": "number",
    "cisa_kev": {
      "is_kev": "boolean",
      "status": "string",
      "date_added": "string or null",
      "vulnerability_name": "string or null",
      "required_action": "string or null",
      "due_date": "string or null"
    }
  },
  "contextual_risk": {
    "severity_component": "number",
    "exploitation_component": "number",
    "asset_component": "number",
    "risk_score": "number",
    "risk_band": "string"
  },
  "ssvc_prioritization": {
    "priority": "string (ACT | ATTEND | TRACK* | TRACK)",
    "framework": "string",
    "rationale": "string",
    "active_exploitation_flag": "boolean",
    "critical_asset_flag": "boolean"
  },
  "pqc_audit_certificate": {
    "cve_id": "string",
    "canonical_report_hash": "string (SHA-256 hex)",
    "pqc_signature_algorithm": "string (SHA-256 + Keyed SHA-512 Integrity Digest (Non-PQC Placeholder))",
    "digital_signature": "string (SHA512-INTEGRITY-TAG:...)",
    "is_post_quantum_signature": "boolean (false)",
    "signed_at_timestamp": "number",
    "integrity_verification_status": "string"
  }
}
```

---

## 3. Error Handling Contract

When an error occurs, the API returns a structured, sanitized error object without disclosing stack traces, internal file paths, or system environment secrets.

### Error Response Format (4xx / 5xx)
```json
{
  "error": {
    "code": "string (e.g. VALIDATION_ERROR | INVALID_INPUT | NOT_FOUND | INTERNAL_ERROR)",
    "message": "string (human-readable sanitized message)",
    "request_id": "string (UUIDv4 correlation ID)"
  }
}
```
