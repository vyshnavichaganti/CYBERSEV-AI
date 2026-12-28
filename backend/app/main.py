import os
import sys
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.app.core.config import settings
from backend.app.core.exceptions import (
    CyberSevAPIException,
    cybersev_exception_handler,
    generic_exception_handler,
)
from backend.app.db.init_db import init_database
from backend.app.middleware.security_headers import SecurityHeadersMiddleware
from backend.app.middleware.request_logging import RequestLoggingMiddleware
from backend.app.middleware.rate_limit import RateLimitMiddleware, TrustedHostValidationMiddleware
from backend.app.api.routes import (
    health,
    readiness,
    metrics,
    auth,
    audit_logs,
    prediction,
    explanation,
    risk,
    cve,
    analyze,
    audit,
    threat_intel,
    decisions,
    assets,
    queue,
    recommendations,
    models_info,
    scans,
    sbom,
    findings,
    remediation,
    sla_notifications_analytics,
    analytics,
    reports,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Reliable idempotent database initialization on startup (skip if tests manage DB)
    if os.getenv("CYBERSEV_SKIP_STARTUP_INIT", "").lower() not in ("1", "true", "yes"):
        init_database()
    yield


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    openapi_url=f"{settings.API_V1_STR}/openapi.json" if settings.ENABLE_API_DOCS else None,
    docs_url="/docs" if settings.ENABLE_API_DOCS else None,
    redoc_url="/redoc" if settings.ENABLE_API_DOCS else None,
    lifespan=lifespan,
)

# 1. Custom Security, Logging & Rate-Limit Middlewares (inside CORS)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(RequestLoggingMiddleware)
app.add_middleware(TrustedHostValidationMiddleware)

# 2. CORS Configuration (Outermost middleware so 429/413/error responses retain CORS headers)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
)

# 3. Exception Handlers
app.add_exception_handler(CyberSevAPIException, cybersev_exception_handler)
app.add_exception_handler(Exception, generic_exception_handler)

# 4. API Routers
app.include_router(health.router, tags=["Health & Readiness"])
app.include_router(health.router, prefix=settings.API_V1_STR, tags=["Health & Readiness"])

app.include_router(readiness.router, tags=["Health & Readiness"])
app.include_router(readiness.router, prefix=settings.API_V1_STR, tags=["Health & Readiness"])

app.include_router(metrics.router, tags=["Observability & Telemetry"])
app.include_router(metrics.router, prefix=settings.API_V1_STR, tags=["Observability & Telemetry"])

app.include_router(auth.router, prefix=settings.API_V1_STR, tags=["Authentication & RBAC"])
app.include_router(audit_logs.router, prefix=settings.API_V1_STR, tags=["Audit Logs"])

app.include_router(prediction.router, prefix=settings.API_V1_STR, tags=["Prediction"])
app.include_router(explanation.router, prefix=settings.API_V1_STR, tags=["Explainability"])
app.include_router(risk.router, prefix=settings.API_V1_STR, tags=["Contextual Risk"])
app.include_router(cve.router, prefix=settings.API_V1_STR, tags=["CVE Enrichment"])
app.include_router(analyze.router, prefix=settings.API_V1_STR, tags=["End-to-End Analysis"])
app.include_router(audit.router, prefix=settings.API_V1_STR, tags=["PQC Audit Verification"])

# Contextual Prioritization, Threat Intel, and Asset Management Routers
app.include_router(threat_intel.router, prefix=settings.API_V1_STR, tags=["Threat Intelligence"])
app.include_router(decisions.router, prefix=settings.API_V1_STR, tags=["Security Decisions"])
app.include_router(assets.router, prefix=settings.API_V1_STR, tags=["Asset Context"])
app.include_router(queue.router, prefix=settings.API_V1_STR, tags=["Remediation Queue & Prioritization"])
app.include_router(recommendations.router, prefix=settings.API_V1_STR, tags=["Security Recommendations"])
app.include_router(models_info.router, prefix=settings.API_V1_STR, tags=["Model Evaluation & Benchmarking"])
app.include_router(scans.router, prefix=settings.API_V1_STR, tags=["Scanner Ingestion"])
app.include_router(sbom.router, prefix=settings.API_V1_STR, tags=["SBOM Ingestion"])
app.include_router(findings.router, prefix=settings.API_V1_STR, tags=["Normalized Findings"])
app.include_router(remediation.router, prefix=settings.API_V1_STR, tags=["Remediation Lifecycle"])
app.include_router(sla_notifications_analytics.router, prefix=settings.API_V1_STR, tags=["SLA, Notifications & Analytics"])
app.include_router(analytics.router, prefix=settings.API_V1_STR, tags=["Enterprise Analytics"])
app.include_router(reports.router, prefix=settings.API_V1_STR, tags=["Reporting & Scheduling"])


@app.get("/")
async def root():
    return {
        "message": "CYBERSEV-AI Secure Decision-Support Backend API is operational.",
        "version": settings.VERSION,
        "docs": "/docs",
        "health": f"{settings.API_V1_STR}/health",
        "ready": f"{settings.API_V1_STR}/ready",
        "metrics": "/metrics",
    }
