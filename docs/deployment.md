# CYBERSEV-AI Enterprise Production Deployment Guide

> **Document Purpose**: Technical reference guide for deploying, configuring, and verifying the CYBERSEV-AI Cyber Threat Severity Prediction & Decision Platform in production environments.

---

## 1. System Architecture & Components

CYBERSEV-AI consists of two primary operational services running in containerized or native environments:

- **Backend API**: FastAPI ASGI server running on Python 3.11 with Scikit-Learn ML inference engine, local linear explainer, risk engine, SSVC prioritization engine, and PQC audit verification.
- **Frontend App**: Next.js 16 (App Router) web application styled with Warm Ivory enterprise theme, rendering real-time decision flows, feature attributions, threat intelligence, decision persistence, and audit verification.

```text
[ Client Browser / UI ] ──── (HTTP/HTTPS) ────► [ FastAPI Backend :8000 ]
                                                       │
                                  ┌────────────────────┼────────────────────┐
                                  ▼                    ▼                    ▼
                           [ Frozen ML Engine ]  [ Risk & SSVC ]   [ PQC Audit Subsystem ]
```

---

## 2. Production Environment Variables

### Required Variables
- `NEXT_PUBLIC_API_URL`: Public or internal base URL pointing to FastAPI API (`http://127.0.0.1:8000/api/v1` or `https://api.cybersev.example.com/api/v1`).
- `HOST`: ASGI server bind address (`0.0.0.0`).
- `PORT`: ASGI server listen port (`8000`).

### Optional Variables
- `CORS_ALLOWED_ORIGINS`: Comma-separated list of whitelisted frontend origin domains (e.g. `https://cybersev.example.com,http://localhost:3000`).
- `LOG_LEVEL`: Logging verbosity level (`INFO`, `WARNING`, `ERROR`).
- `ENVIRONMENT`: Deployment mode (`production`, `staging`).
- `RATE_LIMIT_REQUESTS`: Allowed requests per IP within the rate limit window (Default: `60`).
- `RATE_LIMIT_WINDOW_SECONDS`: Duration of rate limit window in seconds (Default: `60`).
- `NVD_API_KEY`: Optional NVD API 2.0 key for elevated request rates.

### Not Required
- `EPSS` and `CISA KEV` operate over public HTTPS endpoints without mandatory secret keys.

---

## 3. Local Process Production Launch

### Step 1: Install Backend Dependencies
```bash
pip install -r requirements.txt
```

### Step 2: Start FastAPI Backend Server
```bash
python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --workers 4
```

### Step 3: Build & Launch Next.js Frontend
```bash
cd frontend
npm ci
npm run build
npm start
```

---

## 4. Docker Containerized Production Launch

### Step 1: Verify Configuration
```bash
docker-compose config
```

### Step 2: Build & Start Services
```bash
docker-compose up --build -d
```

### Step 3: Check Container Liveness
```bash
docker-compose ps
```

---

## 5. Production Health & Monitoring Probes

| Probe Endpoint | Purpose | HTTP Success Response |
| :--- | :--- | :--- |
| `GET /api/v1/health` | Process Liveness | `200 OK` (`"status": "healthy"`) |
| `GET /ready` | Service Readiness (Model & Risk Engine) | `200 OK` (`"status": "READY"`) |
| `GET /metrics` | Prometheus Operational Metrics | `200 OK` (`cybersev_predictions_total...`) |

---

## 6. Security & Hardening Controls

- **Zero Hardcoded Secrets**: All configuration values are loaded dynamically from environment variables.
- **Forbidden Input Shield**: Metric injection attempts (e.g. CVSS fields in `/predict`) return HTTP 400.
- **Input Length Limits**: Text length under 5 or over 5000 characters returns HTTP 422.
- **CORS Isolation**: Explicit allowed origin matching without wildcard fallback (`*`).
- **Error Sanitization**: Suppresses raw tracebacks and internal server file paths.
- **Security Headers**: Enforces HSTS, X-Content-Type-Options, X-Frame-Options, Content-Security-Policy.

---

## 7. Machine Learning Model & Performance Baseline

- **Model Artifact**: `models/exp3_lr_combined_balanced.joblib`
- **Accuracy**: **62.34%**
- **Macro F1 Score**: **48.42%**
- **Ordinal MAE**: **0.4253**
- **Test Holdout**: $N = 5,634$
- **Feature Vector**: TF-IDF (10,000 n-grams) + CPE Vendor/Product One-Hot encoding. Time $t=0$ isolated.
