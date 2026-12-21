# CYBERSEV-AI — PostgreSQL Validation Report

## 1. Local Environment Discovery & Execution Blocker
- **Service Probe:** `Get-Service *postgres*` confirmed Windows service `postgresql-x64-16` (`C:\Program Files\PostgreSQL\16\bin\pg_ctl.exe`) is installed and `Running`.
- **Connectivity Probe:** `pg_isready.exe` reported `:5432 - accepting connections`.
- **Installed Driver:** `psycopg[binary] 3.3.10` installed cleanly and imported (`postgresql+psycopg://` dialect).
- **Exact Blocker for Live Server Execution:**
  ```text
  psql: error: connection to server at "127.0.0.1", port 5432 failed: fe_sendauth: no password supplied
  ```
  PostgreSQL 16 enforces password authentication (`scram-sha-256` / `md5`) and no database credentials are stored in environment variables or project files. Per strict security policy, credentials were never guessed or bypassed. Therefore, **live execution against PostgreSQL 16 remains `NOT TESTED`**.

---

## 2. Verified Static PostgreSQL Dialect Compatibility
1. **ORM DDL Compilation (`postgresql.dialect()`):**
   Verified via SQLAlchemy `CreateTable(...).compile(dialect=postgresql.dialect())` across all **`23` ORM tables** (`545` DDL lines):
   - Zero SQLite `AUTOINCREMENT` syntax leaks (`HAS_AUTOINCREMENT: False`).
   - Zero invalid PostgreSQL integer defaults on Booleans (`HAS_BOOL_INT_DEFAULT: False`).
2. **Alembic Migrations Fixed (`0001`–`0004`):**
   Updated all Boolean `server_default` clauses to dialect-neutral `sa.true()` / `sa.false()`, and verified SQLite + dialect branching (`INSERT OR IGNORE` vs `INSERT ... ON CONFLICT DO NOTHING`). *(Note: `alembic --sql` offline mode uses `MockConnection` and is unsupported because migrations call `sa.inspect(bind)` dynamically.)*
3. **Engine Connection Pooling ([session.py](../backend/app/db/session.py)):**
   Configured `pool_size=10`, `max_overflow=20`, `pool_recycle=1800`, `pool_timeout=30`, `pool_pre_ping=True` for PostgreSQL DSNs while retaining SQLite `WAL` + `busy_timeout=5000` for development.

---

## 3. Reproducible Live PostgreSQL Validation Commands
Created automated validation harness [scripts/validate_postgresql.py](../scripts/validate_postgresql.py) covering all 12 checks (temp DB creation, `alembic upgrade head`, schema/constraints verification, org registration, auth, asset creation, Trivy scan ingestion, correlation, remediation assignment, analytics, PDF report generation, savepoint rollback/transaction behavior, `alembic downgrade base`, and cleanup).

Execute against your local PostgreSQL 16 instance once credentials are provided:
```powershell
$env:TEST_POSTGRES_ADMIN_URL = "postgresql+psycopg://postgres:<YOUR_POSTGRES_PASSWORD>@127.0.0.1:5432/postgres"
python scripts\validate_postgresql.py
```
