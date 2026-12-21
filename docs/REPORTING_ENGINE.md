# CYBERSEV-AI Phase 5 — Enterprise Reporting Engine

## Overview
`backend/app/services/reporting_service.py` and `backend/app/api/routes/reports.py` provide authenticated, organization-scoped report generation and secure artifact downloads in **PDF (`fpdf2`)**, **CSV**, and **JSON** formats.

## Supported Report Catalogue (8 Types)
1. `EXECUTIVE_SECURITY_POSTURE` — Organization KPIs, severity & risk distribution, SLA health, and top exposed assets.
2. `VULNERABILITY_ASSESSMENT` — Normalized findings export separating scanner severity, CVSS score, ML predicted severity, EPSS score, KEV flag, and contextual risk.
3. `CRITICAL_RISK_KEV` — CISA KEV matches, high-EPSS ($\ge 0.50$), and critical-risk open findings.
4. `ASSET_EXPOSURE` — Active asset exposure ranking, environment risk rollups, and critical production assets.
5. `REMEDIATION_SLA_PERFORMANCE` — MTTR, median resolution time, SLA compliance/breach rate, backlog aging, and risk-reduction timeseries.
6. `SBOM_COMPONENT_RISK` — CycloneDX/SPDX inventory summary, unresolved component totals, and repeated vulnerable dependencies.
7. `THREAT_INTELLIGENCE` — KEV list, EPSS/CVSS distributions, fix coverage, and upstream feed cache freshness.
8. `AUDIT_COMPLIANCE_ACTIVITY` (**`ADMIN` only**) — Read-only export of organization `audit_logs`.

## Security Controls
- **Tenant Isolation & RBAC:** Generation (`POST /reports/generate`) requires `ADMIN` or `SECURITY_ANALYST`. Downloads (`GET /reports/{id}/download`) verify `org_id == current_user.org_id` (`404` otherwise), and `AUDIT_COMPLIANCE_ACTIVITY` enforces `ROLE_ADMIN` (`403` for non-admin users).
- **CSV Formula Injection Neutralization:** All CSV fields beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` are prefixed with `'` via `_neutralize_csv_cell`.
- **Safe Storage:** Reports are written outside public web roots (`data/uploads/<org_id>/reports/<report_id>_<sanitized_filename>`) with SHA-256 checksums, `X-Content-Type-Options: nosniff`, and audit logging (`REPORT_GENERATED`, `REPORT_DOWNLOADED`).
- **Scope Integrity:** Reports include generation timestamp, UTC timezone, filters, methodology/limitations, data freshness timestamps, and an explicit note when evidence attachments/secrets are omitted.
