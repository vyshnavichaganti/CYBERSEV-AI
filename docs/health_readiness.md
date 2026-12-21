# CYBERSEV-AI — Health & Readiness Probes Specification

> **Specification Version**: 1.0.0  
> **Status**: Production Reference Standard  

---

## 1. Executive Overview

CYBERSEV-AI implements distinct **Health (Liveness)** and **Readiness** probes to support enterprise container orchestrators (e.g. Kubernetes, Docker Compose, AWS ECS) and load balancers.

- **Health Probe (`GET /health` / `GET /api/v1/health`)**: Verifies that the FastAPI process is alive and responding to HTTP requests.
- **Readiness Probe (`GET /ready` / `GET /api/v1/ready`)**: Verifies that critical internal dependencies (frozen ML model file, TF-IDF vectorizers, One-Hot CPE encoders, configuration parameters, risk engine) are loaded and operational.

---

## 2. Probes Specification & Status Codes

### 2.1 Health / Liveness Probe
**GET `/api/v1/health`** (and `/health`)

#### Response Status Code
- `200 OK`: Server process is alive.

#### Response Payload Schema
```json
{
  "status": "healthy",
  "api_version": "1.0.0",
  "model_loaded": true,
  "model_version": "1.0.0-LR-Balanced",
  "timestamp": 1788348690.7522514
}
```

---

### 2.2 Readiness Probe
**GET `/api/v1/ready`** (and `/ready`)

#### Response Status Codes
- `200 OK`: All readiness checks passed (`status: "READY"`). Server is ready to receive inference traffic.
- `503 Service Unavailable`: One or more readiness checks failed (`status: "UNREADY"`). Traffic should not be routed to this instance.

#### Readiness Checks Performed
1. `configuration_valid`: Verifies rate limits, CORS settings, and path parameters.
2. `model_artifact_present`: Confirms `models/exp3_lr_combined_balanced.joblib` exists on disk.
3. `pipeline_initialized`: Verifies singleton `CyberSevInferencePipeline` instance is loaded in memory.
4. `risk_engine_operational`: Verifies downstream contextual risk scoring and SSVC prioritization functions.

#### Example Response (200 OK - Ready)
```json
{
  "status": "READY",
  "readiness_checks": {
    "configuration_valid": true,
    "model_artifact_present": true,
    "pipeline_initialized": true,
    "risk_engine_operational": true
  },
  "model_version": "1.0.0-LR-Balanced"
}
```

---

## 3. Orchestration & Load Balancer Integration Guidelines

- **Kubernetes Liveness Probe**: Point to `GET /health` with `initialDelaySeconds: 5`, `periodSeconds: 10`.
- **Kubernetes Readiness Probe**: Point to `GET /ready` with `initialDelaySeconds: 10`, `periodSeconds: 15`.
- **AWS ALB / NGINX Health Check**: Point to `GET /ready` so unready instances undergoing model loading are removed from active rotation.
