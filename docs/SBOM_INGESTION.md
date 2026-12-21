# CYBERSEV-AI Phase 3 — SBOM Ingestion & Component Resolution

## Overview
Phase 3 provides real JSON SBOM ingestion (`POST /api/v1/sbom/upload`, `src/ingestion/sbom_parser.py`) for **CycloneDX** and **SPDX** documents. Components are normalized into `sbom_components`, linked to `sbom_documents` and optionally an `assets` record, and conservatively matched against cached CVE/CPE/Kev intelligence.

## Supported SBOM Standards
1. **CycloneDX JSON** (`bomFormat == "CycloneDX"`):
   - Extracts `specVersion`, `metadata.component.name`, `serialNumber`, `metadata.timestamp`, `dependencies`, and `components[]` (`name`, `version`, `purl`, `cpe`, `supplier`, `licenses`).
2. **SPDX JSON** (`spdxVersion` or `SPDXID == "SPDXRef-DOCUMENT"`):
   - Extracts `name`, `spdxVersion`, `creationInfo.created`, `relationships`, and `packages[]` (`name`, `versionInfo`, `supplier`, `licenseConcluded`/`licenseDeclared`, `externalRefs` for `purl` and `cpe23Type`/`cpe22Type`).

## Honest Component Resolution & Unresolved Tracking
Implemented in `src/ingestion/correlation.py` (`match_sbom_component_to_vulnerabilities`):
- **Step 1 (Identifier check):** If a component lacks both `cpe` and `purl`, it is persisted with `match_status = "UNRESOLVED"`, `match_confidence = 0.0`, and an explicit rationale: `"Missing CPE and PURL identifiers; component cannot be reliably mapped to CVE intelligence."`
- **Step 2 (Exact CPE / Vendor-Product / KEV lookup):** Components carrying CPE or PURL metadata are compared against `vulnerabilities` rows (via exact CPE URI match or `(vendor, product)` match) and cached CISA KEV entries.
- **Step 3 (No fabricated vulnerability-free claims):** Components with valid identifiers that match no cached entry are marked `MATCHED_CLEAN` alongside a clear disclosure that cached/offline intelligence cannot certify complete global CVE absence.

## API Contracts (`/api/v1`)
- `POST /sbom/upload` (`ADMIN`, `SECURITY_ANALYST`) — Validates and queues CycloneDX or SPDX JSON (`202` `IngestionJobResponse`). Rejects non-SBOM schemas (`400`).
- `GET /sbom` — Lists org-scoped `SBOMDocumentResponse` summaries (`component_count`, `vulnerable_component_count`, `unresolved_component_count`).
- `GET /sbom/{sbom_id}` — Retrieves metadata for a single SBOM document.
- `GET /sbom/{sbom_id}/components` — Paginated component inventory filterable by `match_status` and `search`.

## Frontend (`/sbom`)
`frontend/src/app/sbom/page.tsx` lets analysts upload CycloneDX/SPDX files with optional asset mapping, inspect document totals, and filter component inventories by `MATCHED_VULNERABLE`, `MATCHED_CLEAN`, and `UNRESOLVED` with full resolution rationale.
