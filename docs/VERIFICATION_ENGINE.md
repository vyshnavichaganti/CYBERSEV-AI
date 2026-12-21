# CYBERSEV-AI Phase 4 — Verification Engine & Evidence Security

## Immutable Evidence Submissions (`POST /api/v1/findings/{id}/evidence`)
- Submitters (`ADMIN`, `SECURITY_ANALYST`, or assigned owner) provide an explanation (`>= 10` chars), optional `fixed_version`, deployment notes, reference URLs, and optional file attachment.
- Attachments pass `validate_and_store_evidence_attachment`: non-executable extension allowlist (`.png`, `.jpg`, `.jpeg`, `.pdf`, `.txt`, `.log`, `.json`, `.md`, `.csv`), MIME check, size cap (`MAX_UPLOAD_BYTES`), filename sanitization, SHA-256 checksum, and isolated storage under `data/uploads/<org_id>/evidence/`.
- Evidence records have `is_immutable = True` and no update/delete endpoints. Revisions increment `version_number` and link `previous_evidence_id`.

## Verification Methods (`POST /api/v1/findings/{id}/verify`)
CYBERSEV-AI enforces two distinct, auditable verification paths:

### A. Automated / Scanner-Based Verification (`method = "SCANNER"`)
1. Validates the referenced `scan_id` belongs to the organization, completed cleanly, and matches the finding's `asset_id` (if mapped).
2. Re-parses the stored Trivy or Grype report (`parse_trivy_report` / `parse_grype_report`).
3. Checks whether `(cve_id/advisory_id, package_name, installed_version)` remains present in parsed records.
4. Automatically computes `STILL_VULNERABLE` if present or `VERIFIED_FIXED` if absent (blocking contradictory caller spoofing with `400`).
5. Additionally, uploading a newer clean scan for a mapped asset automatically inspects pending `FIX_SUBMITTED` / `VERIFICATION_PENDING` findings and logs automated `VerificationRecord` entries (`awaiting verifier/admin sign-off`).

### B. Manual Verification (`method = "MANUAL"`)
- Requires `ADMIN` or `SECURITY_ANALYST` and a verification note (`>= 5` chars).
- Supports outcomes: `VERIFIED_FIXED`, `STILL_VULNERABLE`, `INSUFFICIENT_EVIDENCE`, and `FALSE_POSITIVE_CONFIRMED`.
- `VERIFIED_FIXED` rejects empty clicks unless `evidence_ids` referencing real submitted evidence (or a prior passing `SCANNER` check) are provided (`400`).
- Failing verifications (`STILL_VULNERABLE` / `INSUFFICIENT_EVIDENCE`) return the finding to `IN_PROGRESS` (or `REOPENED` if previously verified/closed) and trigger `VERIFICATION_FAILED` notifications.
