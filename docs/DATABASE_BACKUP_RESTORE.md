# CYBERSEV-AI 2.0 — Database Backup, Restore & Migration Rollback

## 1. Database Topology
- **Development (`ENVIRONMENT=development`):** SQLite (`data/cybersev.db`) configured with `PRAGMA foreign_keys=ON`, `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, and `PRAGMA busy_timeout=5000`.
- **Production (`ENVIRONMENT=production`):** PostgreSQL 16 (`postgresql+psycopg://...`) with `pool_size=10`, `max_overflow=20`, `pool_recycle=1800`, `pool_timeout=30`, and `pool_pre_ping=True`.
- **Migration Chain (Alembic):**
  - `0001_phase2_foundation` — Organizations, Users, `org_id` ownership, Audit Logs.
  - `0002_phase3_assets_ingestion` — Ingestion Jobs, SBOM Documents/Components, Findings, Asset extensions.
  - `0003_phase4_remediation` — Assignments, Activities, Comments, Evidence, Verifications, Risk Acceptances, SLA Policies/History, Notifications.
  - `0004_phase5_reporting` — `idx_findings_org_first_seen`, `report_schedules`, `generated_reports`.
  *(Phase 6 updated Boolean `server_default` expressions in `0001..0004` from `sa.text("1"/"0")` to `sa.true()` / `sa.false()` for strict PostgreSQL compatibility without altering table structures.)*

---

## 2. Backup Procedures

### A. PostgreSQL (Production Docker Compose)
Take a compressed consistent snapshot before any upgrade or schema migration:
```bash
TIMESTAMP=$(date -u +%Y%m%dT%H%M%SZ)
docker compose -f docker-compose.prod.yml exec -T postgres \
  pg_dump -U "${POSTGRES_USER:-cybersev}" -Fc "${POSTGRES_DB:-cybersev_prod}" \
  > "backups/cybersev_pg_${TIMESTAMP}.dump"
```
Also back up the persistent upload/report volume:
```bash
docker run --rm -v cybersev-ai_cybersev_uploads:/src:ro -v "$(pwd)/backups":/out alpine \
  tar czf "/out/cybersev_uploads_${TIMESTAMP}.tar.gz" -C /src .
```

### B. SQLite (Local Development)
Use SQLite's online `.backup` API (safe even under WAL mode, unlike raw file copies while busy):
```bash
python -c "import sqlite3, shutil; src=sqlite3.connect('data/cybersev.db'); dst=sqlite3.connect('data/cybersev.db.bak.manual'); src.backup(dst); dst.close(); src.close()"
```

---

## 3. Restore Procedures

### A. PostgreSQL Restore
1. Stop backend workers to prevent concurrent writes:
   `docker compose -f docker-compose.prod.yml stop backend`
2. Restore the dump cleanly:
   ```bash
   cat backups/cybersev_pg_<TIMESTAMP>.dump | docker compose -f docker-compose.prod.yml exec -T postgres \
     pg_restore -U "${POSTGRES_USER:-cybersev}" -d "${POSTGRES_DB:-cybersev_prod}" --clean --if-exists --no-owner
   ```
3. Verify schema revision & restart:
   `docker compose -f docker-compose.prod.yml start backend`

### B. SQLite Restore
```bash
# Stop uvicorn first, then restore verified backup
copy data\cybersev.db.bak.phase5_resume data\cybersev.db
python -m alembic current
```

---

## 4. Migration Upgrade & Rollback Procedure

1. **Pre-Upgrade Check:** Always take a DB backup first, then inspect pending revisions:
   ```bash
   python -m alembic current
   python -m alembic history
   ```
2. **Apply Upgrade:**
   `python -m alembic upgrade head`
3. **Rollback Single Revision:**
   All migrations (`0001..0004`) implement clean `downgrade()` hooks (verified via automated SQLite upgrade/downgrade tests):
   ```bash
   python -m alembic downgrade -1
   # Or revert to specific revision (e.g., Phase 4):
   python -m alembic downgrade 0003_phase4_remediation
   ```
4. **Post-Rollback Verification:** Run `curl -fsS http://127.0.0.1:8000/api/v1/ready` and confirm `database_connected: true`.
