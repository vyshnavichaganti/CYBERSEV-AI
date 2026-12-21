# CYBERSEV-AI — Phase 9 Integration & Data Flow Audit

> **Document Status**: Complete & Verified  
> **Target Scope**: End-to-End System Integration Audit across FastAPI Backend, Next.js Decision Client, Frozen ML Model, Post-Quantum Cryptographic Audit Subsystem, and Observability Endpoints.  

---

## 1. Executive Summary

This integration audit documents the exact data contracts, API surfaces, schema definitions, downstream signal boundaries, and verification criteria for **CYBERSEV-AI Phase 9**.

CYBERSEV-AI integrates strict $t=0$ advisory disclosure machine learning severity prediction with downstream FIRST EPSS, CISA KEV, contextual risk scoring ($0.40S + 0.35E + 0.25A$), and SSVC operational decision trees into one coherent enterprise platform.

---

## 2. API Endpoints & Request/Response Contracts

### A. E2E Analyze Endpoint (`POST /api/v1/analyze`)
- **Request Schema (`AnalyzeRequest`)**:
  - `cve_id`: string (default: `"CVE-2025-12345"`)
  - `description`: string (`min_length=5, max_length=5000`) — Advisory description text
  - `cpe_vendor`: string (default: `"unknown"`)
  - `cpe_product`: string (default: `"unknown"`)
  - `epss_score`: float (`ge=0.0, le=1.0`, default: `0.01`)
  - `asset_criticality`: float (`ge=0.0, le=1.0`, default: `0.50`)
- **Forbidden Inputs**: CVSS base score, CVSS vector string, CVSS parameters (blocked with HTTP 400 `FORBIDDEN_INPUT` via target metric injection shield).
- **Response Schema (`AnalyzeResponse`)**:
  - `cve_id`: string
  - `input_metadata`: `{ cpe_vendor: string, cpe_product: string, asset_criticality: float }`
  - `ml_severity_prediction`: `{ predicted_severity: string, confidence: float, probabilities: Dict[str, float], model_version: string }`
  - `explainability`: `{ predicted_severity: string, confidence: float, supporting_signals: List[Dict], counter_signals: List[Dict] }`
  - `exploitation_signals`: `{ epss_score: float, cisa_kev: { is_kev: bool, status: string, required_action: string } }`
  - `contextual_risk`: `{ risk_score: float, risk_band: string, severity_component: float, exploitation_component: float, asset_component: float }`
  - `ssvc_prioritization`: `{ priority: string, framework: string, rationale: string, active_exploitation_flag: bool, critical_asset_flag: bool }`
  - `pqc_audit_certificate`: `{ cve_id: string, canonical_report_hash: string, pqc_signature_algorithm: string, digital_signature: string, signed_at_timestamp: int, integrity_verification_status: string }`

---

## 3. Downstream Feature Boundary Isolation

```
Raw t=0 Advisory Text + CPE
            ↓
┌───────────────────────────────────────┐
│   FROZEN ML SEVERITY MODEL (exp3)     │  <-- ZERO CVSS / EPSS / KEV LEAKAGE
└───────────────────────────────────────┘
            ↓
  Predicted Severity (LOW/MED/HIGH/CRIT)
            ↓
┌───────────────────────────────────────┐
│  DOWNSTREAM CONTEXTUAL RISK ENGINE    │  <-- EPSS (35%) + Asset (25%) Added Here
└───────────────────────────────────────┘
            ↓
┌───────────────────────────────────────┐
│     SSVC PRIORITIZATION ENGINE        │  <-- CISA KEV + Asset Flags Applied Here
└───────────────────────────────────────┘
            ↓
  Operational Recommendation (ACT/ATTEND/TRACK)
```

---

## 4. Frontend Integration & Central API Client

- **Central API Client**: `frontend/src/lib/api.ts`
- **Environment Variable**: `NEXT_PUBLIC_API_URL` (configurable in production, defaults to local API endpoint).
- **Fallback Resilience**: Structured exception handling with graceful offline mock fallback for standalone client preview testing.
