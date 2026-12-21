# CYBERSEV-AI Phase 4 — Remediation Analytics

## Overview
`GET /api/v1/analytics/remediation` computes organization-scoped remediation metrics solely from live SQLite/PostgreSQL timestamps and table rows—never hardcoded or synthetic numbers. Before aggregating, the endpoint runs `evaluate_org_slas_and_expiries(db, org_id)` so overdue counts, SLA breaches, and expired exceptions reflect current time.

## Exact Metric Definitions
- **`total_findings`:** Total normalized findings belonging to the organization.
- **`total_open_findings`:** Count of findings whose status is not in `{"CLOSED", "VERIFIED", "ACCEPTED_RISK", "FALSE_POSITIVE"}`.
- **`overdue_findings` / `sla_breached_count`:** Count of non-terminal findings past `sla_due_at` while unpaused, plus findings flagged `sla_breached = True`.
- **`sla_compliance_percentage`:** `(compliant_tracked / total_sla_tracked) * 100`, excluding `ACCEPTED_RISK` and `FALSE_POSITIVE`. Returns `null` when zero SLA-tracked findings exist.
- **`average_time_to_remediation_hours`:** Arithmetic mean of `(closed_at - first_seen_at) / 3600` across `CLOSED` findings (`null` when zero exist).
- **`mttr_hours`:** Arithmetic mean of `(COALESCE(verified_at, closed_at) - first_seen_at) / 3600` across `VERIFIED` and `CLOSED` findings (`null` when zero exist).
- **`verified_fixes_count`:** Count of findings in `VERIFIED` or `CLOSED` status.
- **`reopened_count`:** Count of immutable `remediation_activities` entries transitioning `to_status == "REOPENED"`.
- **`accepted_risks_count` / `false_positives_count`:** Current counts in `ACCEPTED_RISK` and `FALSE_POSITIVE`.
- **`risk_reduction_timeseries`:** UTC daily aggregation of `discovered_count`, `remediated_count`, `discovered_risk_sum`, `remediated_risk_sum`, and running `cumulative_open_risk_sum` built strictly from `first_seen_at`, `verified_at`, and `closed_at`.
