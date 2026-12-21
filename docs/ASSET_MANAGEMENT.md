# CYBERSEV-AI Phase 3 — Asset Management Module

## Overview
Phase 3 expands the Phase 2 `assets` table and REST API into a multi-tenant SMB-first IT asset inventory supporting hardware, cloud, container, network, database, and application assets with full RBAC enforcement, soft archival, duplicate protection, vulnerability/finding rollups, and audit history.

## Database Schema (`assets` table)
Migration `0002_phase3_assets_ingestion` adds the following columns via SQLite batch-safe alterations while preserving all existing Phase 1 and Phase 2 rows:
- `hostname` (`VARCHAR(255)`, nullable)
- `ip_address` (`VARCHAR(64)`, nullable)
- `operating_system` (`VARCHAR(150)`, nullable)
- `owner` (`VARCHAR(150)`, nullable)
- `business_unit` (`VARCHAR(150)`, nullable)
- `location` (`VARCHAR(150)`, nullable)
- `description` (`TEXT`, nullable)
- `tags_json` (`TEXT`, JSON array of strings)
- `status` (`VARCHAR(32)`, indexed, default `'ACTIVE'`)
- `updated_at` (`FLOAT`, nullable)
- `last_discovered_at` (`FLOAT`, nullable)

## Supported Enumerations
- **Asset Types:** `Server`, `Workstation`, `Laptop`, `Cloud instance`, `Container`, `Network device`, `Database`, `Application`, `Other` (plus backward-compatible Phase 1/2 types).
- **Environments:** `Development`, `Testing`, `Staging`, `Production` (plus legacy `Test`).
- **Business Criticalities:** `Low` (`0.25`), `Medium` (`0.55`), `High` (`0.80`), `Critical` (`0.95`).

## API Contracts (`/api/v1`)
All routes require a valid JWT (`get_current_user`) and enforce strict `org_id == current_user.org_id` tenant scoping:
- `GET /assets` — Backward-compatible `List[AssetResponse]` with `X-Total-Count` header and optional query filters (`search`, `environment`, `business_criticality`, `asset_type`, `include_archived`, `sort_by`, `page`, `page_size`).
- `GET /assets/paged` — Envelope response `{ items, total, page, page_size }` consumed by `/assets` UI.
- `GET /assets/{asset_id}` — Detailed asset view (`AssetDetailResponse`) including ingestion job count, SBOM count, vulnerability/finding/KEV counts, max contextual risk, and recent audit events.
- `POST /assets` (`ADMIN` only) — Registers a new asset (auto-generates `asset_id` if omitted), rejects duplicate active `asset_name` or `hostname` within the same organization with HTTP `409`, and records `ASSET_CREATE` audit event.
- `PATCH /assets/{asset_id}` (`ADMIN` only) — Updates asset fields cleanly, recalculating `criticality` from `business_criticality` when modified, and records `ASSET_UPDATE`.
- `DELETE /assets/{asset_id}` (`ADMIN` only) — Safely sets `status = 'ARCHIVED'` rather than hard-deleting linked findings/audit records, and records `ASSET_ARCHIVE`.

## Frontend (`/assets`)
Implemented in `frontend/src/app/assets/page.tsx`:
- Live search, environment, criticality, sort, and archive visibility filters.
- Registration and edit panel backed by `POST /assets` and `PATCH /assets/{asset_id}`.
- Soft-archive confirmation control.
- Asset detail inspection drawer displaying posture metrics, audit events, and direct deep link to `/findings?asset_id=...`.
