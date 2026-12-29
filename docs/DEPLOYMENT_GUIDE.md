# CYBERSEV-AI 2.0 — Production Deployment Guide

> [!IMPORTANT]
> Local workstation checks confirmed valid Compose syntax (`docker-compose.yml` and `docker-compose.prod.yml`) via `docker compose config -q`. Live Docker Engine container builds (`docker build` / PostgreSQL container startup) were **not executed** because the Docker Engine daemon (`desktop-linux`) is stopped in this environment. Follow the steps below on your target Linux VPS or cloud VM with Docker Engine running.

---

## 1. Deployment Architecture

Recommended single-node SMB/VPS production stack ([docker-compose.prod.yml](../docker-compose.prod.yml)):
- **Reverse Proxy (`nginx:1.27-alpine`):** Terminates HTTPS/TLS (`deploy/nginx.conf`), enforces `client_max_body_size 12m`, applies edge rate limits on `/api/v1/auth/`, forwards `/api/v1/` to `backend:8000` and `/` to `frontend:3000`.
- **Frontend (`nextjs` standalone, non-root `uid 1001`):** Serves Next.js 16 production UI (`NODE_ENV=production`, `BACKEND_INTERNAL_URL=http://backend:8000`, `productionBrowserSourceMaps=false`).
- **Backend (`uvicorn`, non-root `cybersev`):** Runs `alembic upgrade head` on boot and `exec uvicorn` (`STOPSIGNAL SIGTERM`, `UVICORN_WORKERS=2`), backed by PostgreSQL + persistent volumes (`cybersev_uploads`, `cybersev_runtime_data`).
- **Database (`postgres:16-alpine`):** Internal bridge network only (port `5432` never published publicly), backed by persistent volume `cybersev_postgres_data`.

---

## 2. Pre-Deployment Preparation (Manual Steps)

1. **Generate strong secrets and configure `.env` (never commit `.env`):**
   ```bash
   cp .env.example .env
   python3 -c "import secrets; print('JWT_SECRET_KEY=' + secrets.token_urlsafe(48))"
   ```
   Set at minimum in `.env`:
   - `ENVIRONMENT=production`
   - `JWT_SECRET_KEY=<>=48-char random value>`
   - `POSTGRES_DB=cybersev_prod`
   - `POSTGRES_USER=cybersev`
   - `POSTGRES_PASSWORD=<strong-db-password>`
   - `CORS_ALLOWED_ORIGINS=https://your-domain.example`
   - `ENABLE_API_DOCS=false`
   - `ENABLE_HSTS=true`
   - `TRUST_PROXY_HEADERS=true`
   - `NVD_API_KEY=<optional NVD API key for higher 50 req/30s rate limits>`

2. **Provision TLS Certificates:**
   Place Let's Encrypt / CA certificates under `deploy/certs/` (`fullchain.pem`, `privkey.pem`), uncomment the `443 ssl` server block and HTTP→HTTPS redirect in [deploy/nginx.conf](../deploy/nginx.conf), and keep `deploy/certs/` git-ignored.

3. **Verify ML Artifacts Exist:**
   Ensure `models/exp3_lr_combined_balanced.joblib`, `models/preprocessing_pipeline.joblib`, `models/artifacts_manifest.json`, and `data/raw/` / `data/processed/` are present.

---

## 3. Build, Migrate & Start Production Stack

```bash
# 1. Validate compose configuration
docker compose -f docker-compose.prod.yml --env-file .env config -q

# 2. Build production images (backend & frontend)
docker compose -f docker-compose.prod.yml --env-file .env build --no-cache

# 3. Start PostgreSQL first and wait until healthy
docker compose -f docker-compose.prod.yml --env-file .env up -d postgres

# 4. Run backend + frontend + proxy (backend CMD automatically runs `alembic upgrade head`)
docker compose -f docker-compose.prod.yml --env-file .env up -d
```

---

## 4. Post-Deployment Verification Checks

```bash
# Check container health statuses
docker compose -f docker-compose.prod.yml ps

# Verify backend readiness probe (verifies DB SELECT 1, ML SHA-256 manifest, writable storage)
curl -fsS http://127.0.0.1/api/v1/ready | python3 -m json.tool

# Check frontend SSR health page
curl -fsSI http://127.0.0.1/health

# Check Alembic migration revision inside backend container
docker compose -f docker-compose.prod.yml exec backend alembic current
```

---

## 5. Git & Release Tagging Strategy

- **Branching:** `main` is the protected release branch; develop changes on short-lived feature/hardening branches (`feat/*`, `fix/*`, `sec/*`).
- **Semantic Versioning Tags:** Tag verified releases as `v<MAJOR>.<MINOR>.<PATCH>` (e.g., `v2.0.0` once Phase 6 passes container build & staging smoke tests):
  ```bash
  git tag -a v2.0.0 -m "CYBERSEV-AI 2.0 Production Hardening Release"
  ```
- **Secret Prevention:** Keep `.gitignore` covering `.env*` (preserving `!.env.example`), `*.db*`, `data/uploads/*`, `.venv/`, `.venv-*/`, `logs/`, and `deploy/certs/`. Never force-add ignored credential or database files.

---

## 6. Cloud Deployment Requirements (Render Backend + Vercel Frontend + Supabase)

When deploying the decoupled cloud topology (Vercel Next.js frontend + Render Docker/FastAPI backend via [render.yaml](../render.yaml)):

1. **External Persistent Database & Artifact Storage Prerequisites (Required Before Seeding Demo Data):**
   - **PostgreSQL (`DATABASE_URL`):** Connect Render Managed PostgreSQL (`cybersev-postgres`, PostgreSQL 16) **or** a Supabase PostgreSQL Session Pooler URI (`postgresql://postgres.<ref>:<password>@aws-0-<region>.pooler.supabase.com:5432/postgres`). Without `DATABASE_URL` and `ENVIRONMENT=production`, FastAPI falls back to ephemeral local SQLite, which is **wiped on every Render sleep, restart, or redeploy**.
   - **Artifact Storage (choose one):**
     - **Option A — Private Supabase Storage (`cybersev-artifacts`, recommended on Render Free):** Create a private bucket `cybersev-artifacts` (`public = false`) and set backend-only env vars `STORAGE_BACKEND=supabase`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, and `SUPABASE_STORAGE_BUCKET=cybersev-artifacts`. Never expose `SUPABASE_SERVICE_ROLE_KEY` to Vercel/frontend.
     - **Option B — Render Persistent Disk (`cybersev-data`, Starter plan or higher):** Mount at `/var/data/cybersev` and set `UPLOAD_STORAGE_DIR=/var/data/cybersev/uploads`, `KEV_CACHE_PATH=/var/data/cybersev/threat_intel/cisa_kev.json`, `EPSS_CACHE_PATH=/var/data/cybersev/threat_intel/epss_cache.json`.
   - **Hardened Production Env Vars:**
     - `ENVIRONMENT=production`
     - `ENABLE_API_DOCS=false`
     - `ENABLE_HSTS=true`
     - `TRUST_PROXY_HEADERS=false`
     - `JWT_SECRET_KEY=<>=32-char random secret>`
     - `AUDIT_HMAC_KEY=<independent >=32-char random secret>`
     - `AUDIT_HMAC_KEY_ID=k1` (recommended explicit key ID; defaults to `k1`)
     - `CORS_ALLOWED_ORIGINS=https://cybersev-ai.vercel.app` (explicit origin; wildcards rejected in production)
     - `ALLOWED_HOSTS=<your-backend-service>.onrender.com`

2. **Vercel Frontend Configuration:**
   - Set `NEXT_PUBLIC_API_URL=https://<your-backend-service>.onrender.com/api/v1` (note: `getApiBaseUrl()` in [frontend/src/lib/api.ts](../frontend/src/lib/api.ts) also automatically appends `/api/v1` to absolute `http(s)://` origins if omitted).

3. **Persistence Verification & Demo Walkthrough Population:**
   ```bash
   # Verify production PostgreSQL & writable persistent disk before seeding
   curl -fsS https://<your-backend-service>.onrender.com/api/v1/ready | python3 -m json.tool
   # Confirm: details.environment == "production", details.database.dialect == "postgresql", readiness_checks.storage_accessible == true

   # Populate isolated demo organization idempotently via HTTPS APIs (zero hardcoded credentials)
   python scripts/seed_production_demo_api.py --base-url https://<your-backend-service>.onrender.com --admin-email demo.admin@example.local
   ```
