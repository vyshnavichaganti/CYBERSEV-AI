# CYBERSEV-AI — Frontend API Integration & Mapping Specification

> **Document Status**: Complete & Verified  
> **Target Backend**: FastAPI Server (`http://127.0.0.1:8000/api/v1`)

---

## 1. Component to Backend Route Mapping Matrix

| UI Component | Action Trigger | Target Endpoint | Request Payload | Response Render Target |
|---|---|---|---|---|
| **Header Status Badge** | Polled every 10s | `GET /api/v1/health` | None | API Online Indicator & Pipeline Version |
| **Analysis Form** | Click "ANALYZE VULNERABILITY" | `POST /api/v1/analyze` | `{cve_id, description, cpe_vendor, cpe_product, epss_score, asset_criticality}` | Complete Visual Decision Card |
| **Prediction Hero Card** | Part of `/analyze` response | `POST /api/v1/predict` | `{cve_id, description, cpe_vendor, cpe_product}` | Severity Badge & Class Probability Distribution |
| **Explainability Panel** | Part of `/analyze` response | `POST /api/v1/explain` | `{cve_id, description, cpe_vendor, cpe_product}` | Supporting & Counter-Signal Feature Attributions |
| **Contextual Risk Gauge** | Part of `/analyze` response | `POST /api/v1/risk` | `{predicted_severity, epss_score, asset_criticality}` | Risk Score Dial (0–100) & Component Math |
| **CVE Detail Drawer** | Click any CVE row | `GET /api/v1/cve/{cve_id}` | Path param `cve_id` | CISA KEV Exploitation Status & Full Decision JSON |
