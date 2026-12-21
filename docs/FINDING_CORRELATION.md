# CYBERSEV-AI Phase 3 — Normalized Findings & Correlation Engine

## Overview
Phase 3 unifies vulnerabilities discovered across Trivy scans, Grype scans, CycloneDX SBOMs, and SPDX SBOMs into a single organization-scoped table (`findings`) while preserving multi-source provenance and keeping distinct severity/risk signals strictly separated.

## Correlation & Deduplication Rules (`src/ingestion/correlation.py`)
1. **Asset Resolution (`resolve_asset_for_ingestion`):**
   - If the upload specifies an `asset_id` in the caller's organization, maps with method `EXPLICIT_ASSET_ID` (`confidence = 1.0`).
   - Otherwise, inspects scan artifact names / SBOM document names (stripping container tags such as `:latest`) against active organization assets' `asset_name` and `hostname`. Unique hits map via `AUTO_NAME_OR_HOSTNAME` (`0.85`); zero or multiple hits remain unmapped (`UNMAPPED` / `AMBIGUOUS_ASSET_MATCH`).
2. **Finding Correlation Key (`compute_correlation_key`):**
   - Deterministic SHA-256 digest (32-hex prefix) over: `(asset_id or "UNMAPPED", primary_vuln_id, normalized_package_name, installed_version or "")`.
   - Enforced at the database level via `UniqueConstraint("org_id", "correlation_key", name="uq_findings_org_corr_key")`.
3. **Provenance Preservation (`merge_finding_provenance`):**
   - Re-discovering the same vulnerability via another scanner (e.g., Trivy + Grype) increments `duplicate_records` rather than creating duplicate findings, updates `last_seen_at`, appends scanner metadata entries into `sources_json`, and merges unique references and CWE identifiers.

## Score Separation & Precedence
Every `FindingRecord` stores independent columns and never overwrites one signal with another:
- `scanner_severity`: Raw severity string from Trivy/Grype/SBOM.
- `cvss_score` / `cvss_severity` / `cvss_vector`: NVD API 2.0 value when available, falling back to scanner-supplied CVSS without mutating `scanner_severity`.
- `ml_predicted_severity` / `ml_confidence` / `ml_eligibility`: Frozen Phase 2 TF-IDF + Logistic Regression model (`models/exp3_lr_combined_balanced.joblib`) applied **only** when advisory description text has at least 20 characters (`ELIGIBLE_NVD_T0` / `ELIGIBLE_SCANNER_ADVISORY_T0`); otherwise explicitly recorded as `INELIGIBLE_NO_ADVISORY_TEXT` with `None` prediction.
- `epss_score` / `epss_percentile`: Batch-queried via FIRST EPSS client with stale-cache transparency in `provenance_json`.
- `is_kev`: CISA KEV catalog lookup.
- `contextual_risk_score` / `contextual_risk_band`: Computed by `calculate_contextual_risk(...)` using `AssetContext`.
- `remediation_priority` / `remediation_urgency` / `sla_days`: Computed by `determine_ssvc_priority(...)` and `determine_remediation_urgency(...)`.

## Manual Asset Reassignment
`PATCH /api/v1/findings/{finding_id}/assign-asset` (`ADMIN` or `SECURITY_ANALYST`) maps an unmapped finding to an organization asset (or safely merges provenance if a finding for `(asset_id, CVE, pkg, version)` already exists), recalculates contextual risk, SSVC priority, SLA window, Layer-2 explanation, and recommendations via `recalculate_finding_context(...)`, and writes a `FINDING_ASSET_ASSIGNED` audit log entry.
