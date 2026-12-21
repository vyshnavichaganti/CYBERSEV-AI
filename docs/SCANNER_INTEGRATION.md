# CYBERSEV-AI Phase 3 — Vulnerability Scanner Integration

## Overview
CYBERSEV-AI Phase 3 adds authenticated ingestion for **Trivy** and **Grype** JSON vulnerability reports (`backend/app/api/routes/scans.py`, `src/ingestion/trivy_parser.py`, `src/ingestion/grype_parser.py`). Reports are validated, hashed, persisted under a controlled per-organization storage root (`data/uploads/<org_id>/`), processed asynchronously via FastAPI `BackgroundTasks`, and normalized into `FindingRecord` entries without overwriting scanner severity with CVSS, ML severity, or contextual risk scores.

## Important Honest Scope Boundaries
- This phase implements **uploaded report ingestion and parsing**; it does **not** execute Trivy/Grype binaries server-side or perform active remote network scanning.

## Supported Formats

### Trivy JSON (`POST /api/v1/scans/trivy`)
Supports filesystem, container image, and repository JSON reports (`SchemaVersion: 2`, `Results` array):
- Metadata: `ArtifactName`, `ArtifactType`, `CreatedAt`.
- Finding fields: `VulnerabilityID`, `PkgName`, `InstalledVersion`, `FixedVersion`, `Severity`, `Title`, `Description`, `PrimaryURL`, `References`, `CweIDs`, `CVSS` (`V3Score`/`V3Vector` or `V2Score`/`V2Vector`, preferring NVD then vendor scores), and `PkgIdentifier.PURL`.

### Grype JSON (`POST /api/v1/scans/grype`)
Supports Grype JSON reports (`matches` array, `source`, `descriptor`):
- Metadata: `source.target.userInput` / `imageID`, `source.type`, `descriptor.timestamp`.
- Finding fields: `vulnerability.id`, `vulnerability.severity`, `vulnerability.description`, `vulnerability.fix.versions`, `vulnerability.cvss` (`metrics.baseScore`, `vector`), `vulnerability.urls`, `vulnerability.cwes`, `artifact.name`, `artifact.version`, `artifact.type` (ecosystem), `artifact.purl`, and `artifact.cpes`.

## Ingestion & Upload Security Controls
Implemented in `backend/app/services/upload_security.py`:
- **Extension allowlist:** `.json` only (`400` otherwise).
- **MIME validation:** rejects non-JSON content types (`415`).
- **Size limit:** bounded reads up to `MAX_UPLOAD_BYTES` (default 10 MB, returns `413`).
- **JSON bomb protection:** iterative nesting depth check capped at 32 levels (`400`).
- **Path traversal prevention:** `sanitize_filename()` strips directory components and stores uploads as `<job_id>_<safe_name>` under `data/uploads/<safe_org_id>/` (outside `frontend/public/`).
- **Integrity & auditability:** computes SHA-256 `file_hash`, preserves raw record vs accepted/rejected/duplicate counts, and logs `SCAN_UPLOADED`, `SCAN_UPLOAD_REJECTED`, `SCAN_INGESTION_COMPLETE`, and `INGESTION_RETRY_REQUESTED`.

## API Contracts (`/api/v1`)
- `POST /scans/trivy` (`ADMIN`, `SECURITY_ANALYST`) — Multipart upload (`file`, optional `asset_id`) -> HTTP `202` `IngestionJobResponse`.
- `POST /scans/grype` (`ADMIN`, `SECURITY_ANALYST`) — Multipart upload (`file`, optional `asset_id`) -> HTTP `202` `IngestionJobResponse`.
- `GET /scans` — Paginated org-scoped ingestion job history.
- `GET /scans/{scan_id}` — Single ingestion job status and counters.
- `GET /scans/{scan_id}/errors` — Structured rejected-record errors and failure diagnostics.
- `POST /scans/{scan_id}/retry` (`ADMIN`, `SECURITY_ANALYST`) — Safely retries `Failed` or `Partially Completed` jobs when the verified file remains on disk.
