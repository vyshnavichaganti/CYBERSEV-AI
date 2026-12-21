# CYBERSEV-AI 2.0 — Operations Runbook

## 1. Health, Readiness & Telemetry Endpoints
- **Liveness:** `GET /health` or `GET /api/v1/health` — Fast process check (`model_loaded`, `api_version`, `model_version`). Does not hit DB.
- **Readiness:** `GET /ready` or `GET /api/v1/ready` — Verifies `configuration_valid`, live `database_connected` (`SELECT 1` + latency ms), `model_artifact_present`, `pipeline_initialized` (SHA-256 verified), `storage_accessible`, and CISA KEV cache freshness (`kev_loaded`, `kev_is_stale`, `kev_last_synced_at`). Returns HTTP `503` if any core probe fails.
- **Metrics:**
  - Prometheus format: `GET /metrics` (`cybersev_http_requests_total`, `cybersev_predictions_total`, `cybersev_rate_limit_violations_total`, `cybersev_validation_failures_total`).
  - JSON format: `GET /api/v1/metrics/json` (used by `/health` UI page).
- **Structured Logs:** JSON request logs include `timestamp`, `request_id` (`X-Request-ID`), `endpoint`, `status_code`, and `duration_ms`. Sensitive fields (`password`, `token`, `api_key`, `database_url`, `jwt_secret_key`) are redacted by `sanitize_log_dict`.

---

## 2. Failure Diagnosis Playbook

| Symptom | First Diagnostic Command / Probe | Root Cause & Remediation |
| :--- | :--- | :--- |
| **Backend refuses startup in `production`** | Check container/service stderr (`docker compose logs backend`). | Missing, `<32`-char, or placeholder `JWT_SECRET_KEY`, or `CORS_ALLOWED_ORIGINS=*`. Set a strong secret in `.env` and explicit HTTPS origin. |
| **`/api/v1/ready` returns `503 UNREADY`** | Inspect `readiness_checks` & `details` JSON body. | If `database_connected=false`: verify `postgres` container health & `DATABASE_URL`. If `pipeline_initialized=false`: verify `models/artifacts_manifest.json` SHA-256 matches `.joblib` files. If `storage_accessible=false`: check volume permissions for non-root `cybersev` UID. |
| **Scanner / SBOM job stuck or `Failed`** | `GET /api/v1/scans/{job_id}` & `GET /api/v1/scans/{job_id}/errors` (or `/scans` UI). | Inspect `error_summary` & `errors_json` (corrupted JSON, unsupported schema, or transient upstream feed timeout). Retry safe ingestion jobs via UI/API once corrected. |
| **Threat Intel shows `STALE` or `UNAVAILABLE`** | `GET /api/v1/analytics/threat-intelligence` (`upstream_feed_status`). | Check outbound HTTPS connectivity to `services.nvd.nist.gov`, `api.first.org`, `cisa.gov` or NVD API rate limits (`5 req/30s` without `NVD_API_KEY`). Cached fallback continues operating honestly without labeling stale data live. |
| **HTTP `429 RATE_LIMIT_EXCEEDED` / `AUTH_RATE_LIMIT_EXCEEDED`** | Check `X-Request-ID` & `RateLimitMiddleware` thresholds. | Verify `TRUST_PROXY_HEADERS=true` behind reverse proxy so real client IP (`X-Forwarded-For`) is used instead of proxy IP; adjust `RATE_LIMIT_REQUESTS` / `AUTH_RATE_LIMIT_REQUESTS` if needed. |
| **Report PDF generation fails** | Check `data/uploads/<org_id>/reports/` write access and backend logs. | Ensure `fpdf2>=2.8.0` is installed cleanly (without legacy `fpdf 1.7.2`) and disk volume is not full. |

---

## 3. Graceful Shutdown & Restarts
- Backend Dockerfile uses `STOPSIGNAL SIGTERM` and `exec python -m uvicorn ...` so active HTTP requests finish cleanly within Docker's `stop_grace_period: 30s`.
- Avoid running `--workers > 1` with SQLite (`DATABASE_URL=sqlite:///...`); multi-worker deployments must use PostgreSQL (`docker-compose.prod.yml`).
