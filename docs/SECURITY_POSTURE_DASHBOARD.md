# CYBERSEV-AI Phase 5 — Security Posture Dashboard & Analytics Endpoints

## Overview
Phase 5 upgrades the CYBERSEV-AI visualization layer into a multi-view executive & operational analytics suite backed exclusively by SQLAlchemy queries over `findings`, `assets`, `sbom_documents`, `sbom_components`, `ingestion_jobs`, `remediation_assignments`, `verification_records`, `risk_acceptance_requests`, `vulnerabilities`, and `threat_intel`.

## Analytics Endpoints (`/api/v1`)
All endpoints enforce JWT authentication (`get_current_user`) and strict `org_id == current_user.org_id` scoping, and validate date range parameters (`start_ts <= end_ts`):
- `GET /analytics/overview` — Asset totals/environments, open/critical/high-risk findings, KEV & high-EPSS counts, SLA breaches/overdue items, verified/accepted counts, unresolved findings & SBOM components, recent ingestions, recent real activity, and sync timestamps.
- `GET /analytics/security-posture` — Consolidated bundle (`overview`, `severity`, `risk_trends`, `assets`, `threat_intelligence`).
- `GET /analytics/severity` — Separate distributions for Effective Severity, ML Predicted Severity, CVSS Severity, Scanner Severity, and Contextual Risk bands.
- `GET /analytics/risk-trends` — UTC daily discovery, verified/closed resolution, reopened events, KEV growth, and average risk score trends.
- `GET /analytics/assets` — Asset breakdown by type/criticality/environment, environment risk averages, critical production assets, and asset exposure ranking.
- `GET /analytics/threat-intelligence` — KEV exposure, 7-day newly observed KEV count, EPSS & CVSS histograms, known-fix availability, and honest `LIVE`/`CACHED`/`STALE`/`UNAVAILABLE` cache freshness.
- `GET /analytics/remediation` — Extended Phase 4 remediation analytics supporting `start_ts`, `end_ts`, `severity`, `environment`, `asset_id`, `status`, and `assigned_to_user_id`.
- `GET /analytics/prioritization` — Ranked open findings with contextual risk, CVSS, ML severity (distinct), EPSS, KEV, asset context, SLA remaining time, and Layer-1/Layer-2 explainability.
- `GET /analytics/sbom` — CycloneDX/SPDX totals, ecosystems, unresolved components, and repeated vulnerable dependencies across assets.

## Frontend Routes
- `/dashboard` (`frontend/src/app/dashboard/page.tsx`)
- `/analytics` (`frontend/src/app/analytics/page.tsx`)
- `/analytics/remediation` (`frontend/src/app/analytics/remediation/page.tsx`)
