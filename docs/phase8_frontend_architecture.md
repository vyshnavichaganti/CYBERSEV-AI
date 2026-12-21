# CYBERSEV-AI — Phase 8 Frontend Architecture Specification

> **Document Status**: Approved & Specified  
> **Framework**: Next.js 14+ (App Router), TypeScript, Tailwind CSS, Lucide Icons, Recharts  
> **Backend Base URL**: `http://127.0.0.1:8000/api/v1`

---

## 1. Information Architecture & Navigation

The dashboard is structured as a high-density, professional Security Operations Center (SOC) vulnerability intelligence platform:

```
CYBERSEV-AI Intelligence Platform
│
├── 1. Overview (SOC KPI Cards, Severity & Risk Distributions, Recent Analyzed CVEs)
├── 2. Analyze Vulnerability (Primary $t=0$ Text & CPE Analysis Form + Live Results)
├── 3. Vulnerability Intelligence (Searchable/Filterable CVE Grid with Detail Drawers)
├── 4. Explainability Workspace (Global Token Feature Attributions & Local Feature Drivers)
├── 5. Risk & SSVC Prioritization (Transparent Risk Breakdown & SSVC Action Matrix)
├── 6. Audit & Certificate Verification (PQC ML-DSA Report Signature Verification)
└── 7. System Health (Backend API Status, Model Benchmark Latency, Pipeline Telemetry)
```

---

## 2. Severity & Risk Visual Design Tokens

### Severity Color Palette & Badges:
- `LOW` (0): `#10b981` (Emerald / Green) — Badge: `LOW ●`
- `MEDIUM` (1): `#f59e0b` (Amber / Yellow) — Badge: `MEDIUM ◆`
- `HIGH` (2): `#f97316` (Orange) — Badge: `HIGH ▲`
- `CRITICAL` (3): `#ef4444` (Red) — Badge: `CRITICAL 🛑`

### Prioritization Badges (SSVC-Inspired):
- `ACT`: `#ef4444` (Red Alert - Immediate remediation)
- `ATTEND`: `#f97316` (Orange - Scheduled remediation window)
- `TRACK*`: `#3b82f6` (Blue - Enhanced monitoring)
- `TRACK`: `#6b7280` (Gray - Routine maintenance)

---

## 3. Backend Integration Mapping

| UI Component / Page | Backend Endpoint | Request Payload | Response Render Target |
|---|---|---|---|
| **System Status Header** | `GET /api/v1/health` | None | Header API Online Indicator & Pipeline Telemetry |
| **Analyze Form** | `POST /api/v1/analyze` | `{cve_id, description, cpe_vendor, cpe_product, epss_score, asset_criticality}` | Complete Visual Decision Intelligence Card |
| **Severity Predictor** | `POST /api/v1/predict` | `{cve_id, description, cpe_vendor, cpe_product}` | Severity & Confidence Gauge |
| **Feature Explainer** | `POST /api/v1/explain` | `{cve_id, description, cpe_vendor, cpe_product}` | Supporting & Counter-Signal Feature Contribution Bars |
| **Contextual Risk** | `POST /api/v1/risk` | `{predicted_severity, epss_score, asset_criticality}` | Contextual Risk Score Breakdown (0–100 Gauge) |
| **CVE KEV Lookup** | `GET /api/v1/cve/{cve_id}` | `cve_id` path param | CISA KEV Operational Exploitation Status Card |
