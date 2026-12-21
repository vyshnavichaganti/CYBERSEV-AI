# CYBERSEV-AI 2.0 — Database Migration & Architecture Guide

**Migration Tool:** Alembic (`1.20.1`)  
**Configuration:** `alembic.ini` -> `backend/alembic/env.py`  
**Initial Revision:** `0001_phase2_foundation` (`backend/alembic/versions/0001_phase2_foundation.py`)

---

## 1. Schema Overview

```mermaid
erDiagram
    organizations ||--o{ users : contains
    organizations ||--o{ assets : owns
    organizations ||--o{ vulnerability_asset_mapping : tracks
    organizations ||--o{ risk_evaluations : records
    organizations ||--o{ audit_logs : logs
    vulnerabilities ||--o| threat_intel : enriches
    vulnerabilities ||--o{ vulnerability_asset_mapping : affects
    assets ||--o{ vulnerability_asset_mapping : mapped_to
    users ||--o{ vulnerability_asset_mapping : assigned_to
```

### Key Entities & Changes in `0001_phase2_foundation`
- **`organizations`**: `id` (PK), `name`, `slug` (unique), `is_active`, `created_at`. Default seeded org: `org-default` (`"CYBERSEV Default Organization"`).
- **`users`**: `id` (PK), `org_id` (FK -> `organizations.id`), `email` (unique), `full_name`, `password_hash`, `role` (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`), `is_active`, `created_at`.
- **`vulnerabilities`**: Added `cwe_ids_json`, `affected_cpes_json`, `nvd_modified_date`, `source`, `status`, `last_updated_at`, `cache_expires_at`.
- **`threat_intel`**: Deduplicated any duplicate `cve_id` rows, enforced unique index `uq_threat_intel_cve_id`, and added `status`, `last_checked_at`, `stale_after_ts`.
- **`assets`**: Added `org_id` (indexed, FK -> `organizations.id`), backfilled existing rows to `'org-default'`.
- **`vulnerability_asset_mapping`**: Added `org_id`, `assigned_to_user_id`, `due_date`, `risk_accepted_reason`, `updated_at`, unique constraint `uq_org_cve_asset`, and index `idx_org_status`.
- **`risk_evaluations`**: Added `org_id` and composite index `idx_risk_org_cve`, backfilled existing rows to `'org-default'`.
- **`audit_logs`**: Added `org_id`, `user_id`, `action`, `resource_type`, `resource_id`, `metadata_json`, `ip_address` (retaining legacy `event_type`, `cve_id`, `asset_id`, `details_json` for backward compatibility).

---

## 2. Safe Migration Procedure

### Step 1: Backup Existing Database (Mandatory)
```powershell
Copy-Item -Path "data\cybersev.db" -Destination "data\cybersev.db.bak.$(Get-Date -Format 'yyyyMMdd_HHmmss')" -Force
```
*(Phase 2 backup created at `data/cybersev.db.bak.phase2`.)*

### Step 2: Apply Forward Migration
```powershell
alembic upgrade head
```

### Step 3: Verify Current Revision & Row Preservation
```powershell
alembic current
```

### Step 4: Rollback (If Required)
All Phase 2 additions in `0001_phase2_foundation.py` implement a reversible `downgrade()` using SQLite `batch_alter_table`:
```powershell
alembic downgrade base
```

---

## 3. PostgreSQL Compatibility Notes

- `backend/app/db/session.py` reads `DATABASE_URL` dynamically (`sqlite:///...` or `postgresql+psycopg2://...`).
- `backend/alembic/env.py` uses `render_as_batch=True` so migrations work seamlessly on both SQLite and PostgreSQL.
- `0001_phase2_foundation.py` checks `bind.dialect.name == "sqlite"` for `INSERT OR IGNORE` vs PostgreSQL `ON CONFLICT DO NOTHING`.
- For multi-worker production scaling (`--workers > 1`), use PostgreSQL via `DATABASE_URL` instead of SQLite (SQLite uses single-writer locking; `backend/Dockerfile` enforces `--workers 1` for SQLite safety).
