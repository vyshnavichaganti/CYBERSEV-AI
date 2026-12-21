# CYBERSEV-AI — Production Environment & Configuration Manual

> **Specification Version**: 1.0.0  
> **Status**: Production Reference Standard  

---

## 1. Environment Configuration Overview

CYBERSEV-AI supports environment-driven configuration across Development, Testing, and Production environments. Configuration settings are loaded at startup via environment variables or `.env` files and validated by `backend/app/core/config.py`.

---

## 2. Environment Variables Specification Matrix

| Variable Name | Type | Default Value | Required | Description |
| :--- | :--- | :--- | :--- | :--- |
| `ENVIRONMENT` | `string` | `production` | Yes | Active runtime profile (`development`, `testing`, `production`) |
| `LOG_LEVEL` | `string` | `INFO` | Yes | Application logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `RATE_LIMIT_REQUESTS` | `integer` | `60` | Yes | Max requests allowed per IP address per sliding window |
| `RATE_LIMIT_WINDOW_SECONDS` | `integer` | `60` | Yes | Duration of rate limiting window in seconds |
| `CORS_ALLOWED_ORIGINS` | `string` | `http://localhost:3000,http://127.0.0.1:3000` | Yes | Comma-separated list of allowed CORS origins |
| `NEXT_PUBLIC_API_BASE_URL` | `string` | `http://127.0.0.1:8000/api/v1` | Yes | Public REST API URL consumed by the Next.js frontend |
| `EPSS_API_URL` | `string` | `https://api.first.org/data/v1/epss` | Optional | External FIRST EPSS API endpoint URL |
| `KEV_API_URL` | `string` | `https://www.cisa.gov/.../cisa_kev.json` | Optional | External CISA Known Exploited Vulnerabilities catalog URL |

---

## 3. Secret Isolation & Zero-Leakage Policy

CYBERSEV-AI strictly enforces zero-exposure policies for sensitive assets:
- **Zero Embedded Secrets**: Secrets and credentials are never hardcoded in source code, committed files, Docker layers, or Next.js static bundles.
- **Environment Isolation**: Production environments consume secrets exclusively from secure environment injection (e.g. Docker environment / Kubernetes secrets).
- **Log Sanitization**: Request loggers (`RequestLoggingMiddleware`) log metadata (HTTP method, endpoint, duration, request ID, IP address) while strictly omitting raw request bodies, API keys, or disclosure text.
- **Error Response Sanitization**: Unhandled server errors return sanitized generic payloads (`INTERNAL_SERVER_ERROR`) without leaking filesystem paths, environment variables, or stack traces.

---

## 4. Environment Profiles Comparison

```text
┌───────────────────────────┬───────────────────────────┬───────────────────────────┐
│ Development               │ Testing                   │ Production                │
├───────────────────────────┼───────────────────────────┼───────────────────────────┤
│ LOG_LEVEL=DEBUG           │ LOG_LEVEL=INFO            │ LOG_LEVEL=INFO            │
│ ENVIRONMENT=development   │ ENVIRONMENT=testing       │ ENVIRONMENT=production    │
│ RATE_LIMIT_REQUESTS=1000  │ RATE_LIMIT_REQUESTS=10000 │ RATE_LIMIT_REQUESTS=60    │
│ CORS=http://localhost:3000│ CORS=http://testserver    │ CORS=https://soc.company  │
└───────────────────────────┴───────────────────────────┴───────────────────────────┘
```

---

## 5. Startup Validation Logic

During application startup, `settings.validate_configuration()` executes:
1. Validates `RATE_LIMIT_REQUESTS > 0` and `RATE_LIMIT_WINDOW_SECONDS > 0`.
2. Validates `CORS_ALLOWED_ORIGINS` contains at least one non-empty origin string.
3. Verifies that the frozen machine learning model file (`exp3_lr_combined_balanced.joblib`) exists at `MODEL_PATH`. If missing, the process terminates immediately with `FileNotFoundError`.
