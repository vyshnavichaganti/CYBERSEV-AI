# CYBERSEV-AI 2.0 — Final Deployment & Release Checklist

## 1. Completed Automated Gates (Verified)
- [x] Frontend production & dev npm advisories resolved (`next@16.5.1`, `eslint-config-next@16.5.1`, `npm audit` = `0 vulnerabilities`, `npm audit --omit=dev` = `0 vulnerabilities`).
- [x] Frontend build toolchain passes (`tsc --noEmit` = `0` errors, `eslint` = `0` errors / `0` warnings, `next build` = `25` routes).
- [x] Python runtime packages upgraded (`cryptography 51.0.1`, `fastapi 0.162.5`, `starlette 1.7.0`, `python-multipart 0.0.32`, `anyio 4.16.0`, `psycopg 3.3.10`, `fpdf2 2.8.9`).
- [x] Analytics overview query & SLA sweep optimized (`analytics_service.py`, `sla_service.py`) and benchmarked (`13.30 rps` / `585.30 ms` p50 / `864.21 ms` p95 concurrent 8-worker load, `0.0%` error rate).
- [x] Production secrets, CORS, anti-spoofing rate limit, magic-byte evidence checks, log redaction, and readiness DB probes enforced & tested.
- [x] Clean Git baseline commits created (`9c9e036`, `beb43fb`) with zero secrets, DBs, or upload artifacts committed.

---

## 2. Environment-Dependent Pre-Go-Live Manual Gates (Required on Target Host)
- [ ] **Start Docker Engine & Build Containers:**
  *(Local workstation lacks Docker Desktop / running `docker_engine` daemon)*
  ```bash
  docker compose -f docker-compose.prod.yml --env-file .env build --no-cache
  docker compose -f docker-compose.prod.yml --env-file .env up -d
  ```
- [ ] **Run Live PostgreSQL Validation Harness:**
  *(Local `postgresql-x64-16` requires password authentication not stored in repo)*
  ```powershell
  $env:TEST_POSTGRES_ADMIN_URL = "postgresql+psycopg://postgres:<PASSWORD>@127.0.0.1:5432/postgres"
  python scripts\validate_postgresql.py
  ```
- [ ] **Verify Container Python `>=3.11` Closes `pillow` Advisories:**
  ```bash
  docker compose -f docker-compose.prod.yml exec backend python -c "import PIL; print(PIL.__version__)"
  ```
  *(Confirms `pillow >= 13.0.0` installed under `python:3.11-slim` per `requirements.txt` marker.)*
- [ ] **Configure Production `.env` Secrets & HTTPS:**
  - `ENVIRONMENT=production`
  - `JWT_SECRET_KEY=<>=48-char random cryptographic string>`
  - `POSTGRES_PASSWORD=<strong database password>`
  - `CORS_ALLOWED_ORIGINS=https://your-domain.example`
  - Mount TLS certificates under `deploy/certs/` and enable HTTPS redirect in [deploy/nginx.conf](../deploy/nginx.conf).
- [ ] **Post-Start Health & Readiness Smoke Test:**
  ```bash
  curl -fsS https://your-domain.example/api/v1/ready
  curl -fsSI https://your-domain.example/health
  ```
- [ ] **Tag Verified Release:**
  ```bash
  git tag -a v2.0.0 -m "CYBERSEV-AI 2.0 Verified Production Release"
  ```
