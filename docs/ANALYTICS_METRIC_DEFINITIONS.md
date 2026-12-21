# CYBERSEV-AI Phase 5 — Analytics Metric Definitions

All metrics are scoped strictly to the authenticated caller's `org_id` and computed using UTC timestamps (`timezone="UTC"`). Deduplicated findings (`findings.correlation_key` unique per organization) are never double-counted across multiple scanner uploads.

| Metric | Exact Formula | Included / Excluded Records & Zero-Denominator Rules |
|---|---|---|
| `total_findings` | `COUNT(DISTINCT correlation_key)` in `org_id` matching filters | Deduplicated across Trivy, Grype, CycloneDX, SPDX. |
| `open_findings` | `COUNT(findings WHERE status NOT IN {VERIFIED, CLOSED, ACCEPTED_RISK, FALSE_POSITIVE})` | Excludes verified fixes, closed items, accepted risks, false positives. |
| `critical_findings` | `COUNT(open_findings WHERE effective_severity == 'CRITICAL')` | `effective_severity` checks `ml_predicted_severity → cvss_severity → scanner_severity`. |
| `high_risk_findings` | `COUNT(open_findings WHERE contextual_risk_band IN {HIGH, CRITICAL} OR contextual_risk_score >= 0.65)` | Uses downstream contextual risk thresholds, separate from raw CVSS. |
| `high_epss_findings` | `COUNT(findings WHERE epss_score >= 0.50)` | Unavailable/null EPSS values are excluded, never imputed. |
| `sla_compliance_percentage` | `(compliant_tracked / sla_tracked_count) * 100` | Excludes `ACCEPTED_RISK` & `FALSE_POSITIVE`. Returns `null` if `sla_tracked_count == 0`. |
| `sla_breach_rate_percentage` | `(sla_breached_count / sla_tracked_count) * 100` | Returns `null` if `sla_tracked_count == 0`. |
| `mttr_hours` | `MEAN((COALESCE(verified_at, closed_at) - first_seen_at) / 3600)` | Strictly `status IN {VERIFIED, CLOSED}` where end timestamp `>= first_seen_at`; returns `null` if none. |
| `median_time_to_remediate_hours` | `MEDIAN((COALESCE(verified_at, closed_at) - first_seen_at) / 3600)` | Same resolved set; returns `null` if empty. |
| `avg_discovery_to_assignment_hours` | `MEAN((MIN(assignment.created_at) - first_seen_at) / 3600)` | Assigned findings only; returns `null` if none assigned. |
| `avg_assignment_to_verification_hours` | `MEAN((verified_at - MIN(assignment.created_at)) / 3600)` | Findings with both assignment & verification timestamps; returns `null` if none. |
| `reopened_finding_rate_percentage` | `(COUNT(DISTINCT finding_id with to_status='REOPENED') / total_findings) * 100` | Returns `null` if `total_findings == 0`. |
| `verification_success_rate_percentage` | `(verifications IN {VERIFIED_FIXED, FALSE_POSITIVE_CONFIRMED} / total_verifications) * 100` | Includes both `SCANNER` and `MANUAL` verifications; returns `null` if `0`. |
| `open_findings_by_age` | Buckets on `now_ts - first_seen_at`: `<24h`, `1-7d`, `8-30d`, `>30d` | Computed solely on `open_findings`. |
| `risk_trends` | Daily UTC counts (`new_findings` by `first_seen_at`, `resolved_findings` by `COALESCE(verified_at, closed_at)`) | Never mixes discovery dates with remediation dates or treats accepted risks as resolved fixes. |
