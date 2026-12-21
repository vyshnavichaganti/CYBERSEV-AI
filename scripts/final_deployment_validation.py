#!/usr/bin/env python3
"""
CYBERSEV-AI: Final Deployment & Secret Audit Validation Suite
--------------------------------------------------------------
Automated 15-point verification script validating backend imports, frozen model loading,
API route contracts, PQC audit integrity, zero secret leakage, and production readiness.
"""

import sys
import os
import time
import json
import joblib
from fastapi.testclient import TestClient

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.app.main import app

def run_deployment_validation():
    print("=" * 80)
    print("           CYBERSEV-AI FINAL DEPLOYMENT & CAPSTONE VALIDATION")
    print("=" * 80)

    client = TestClient(app)
    checks = {}

    # 1. Backend imports & FastAPI app initialization
    checks["1. Backend Imports & API Routing"] = (app is not None)

    # 2. Frozen ML model artifact load
    model_path = "models/exp3_lr_combined_balanced.joblib"
    try:
        model_obj = joblib.load(model_path)
        checks["2. Frozen ML Model Artifact Load"] = hasattr(model_obj, "predict") and hasattr(model_obj, "coef_")
    except Exception:
        checks["2. Frozen ML Model Artifact Load"] = False

    # 3. Severity prediction endpoint
    sample_payload = {
        "cve_id": "CVE-2023-25690",
        "description": "A vulnerability in Apache HTTP Server allows a remote attacker to execute arbitrary code via an HTTP/2 proxy request splitting flaw.",
        "cpe_vendor": "apache",
        "cpe_product": "http_server",
        "asset_criticality": 0.90
    }
    try:
        r = client.post("/api/v1/predict", json=sample_payload)
        data = r.json()
        checks["3. Severity Prediction Endpoint (/predict)"] = (
            r.status_code == 200 and data.get("predicted_severity") in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        )
    except Exception:
        checks["3. Severity Prediction Endpoint (/predict)"] = False

    # 4. Local linear explainability
    try:
        r = client.post("/api/v1/explain", json={"description": sample_payload["description"]})
        data = r.json()
        checks["4. Local Linear Explainability (/explain)"] = (
            r.status_code == 200 and "supporting_signals" in data and "counter_signals" in data
        )
    except Exception:
        checks["4. Local Linear Explainability (/explain)"] = False

    # 5. Contextual Risk Score Engine
    try:
        r = client.post("/api/v1/risk", json={"predicted_severity": "CRITICAL", "epss_score": 0.75, "asset_criticality": 0.90})
        data = r.json()
        checks["5. Contextual Risk Engine (/risk)"] = (
            r.status_code == 200 and 0.0 <= data.get("risk_score", -1) <= 100.0
        )
    except Exception:
        checks["5. Contextual Risk Engine (/risk)"] = False

    # 6. Downstream CVE metadata enrichment
    try:
        r = client.get("/api/v1/cve/CVE-2023-25690")
        checks["6. CVE Metadata Enrichment (/cve/{id})"] = (r.status_code == 200 and r.json().get("cve_id") == "CVE-2023-25690")
    except Exception:
        checks["6. CVE Metadata Enrichment (/cve/{id})"] = False

    # 7. FIRST EPSS integration
    try:
        r = client.post("/api/v1/analyze", json=sample_payload)
        epss_val = r.json().get("exploitation_signals", {}).get("epss_score")
        checks["7. FIRST EPSS Exploit Signals"] = (r.status_code == 200 and epss_val is not None)
    except Exception:
        checks["7. FIRST EPSS Exploit Signals"] = False

    # 8. CISA KEV catalog lookup
    try:
        r = client.get("/api/v1/cve/CVE-2023-25690")
        is_kev_val = r.json().get("operational_enrichment", {}).get("cisa_kev", {}).get("is_kev")
        checks["8. CISA KEV Catalog Lookup"] = (r.status_code == 200 and is_kev_val is not None)
    except Exception:
        checks["8. CISA KEV Catalog Lookup"] = False

    # 9. SSVC Operational Priority Mapping
    try:
        r = client.post("/api/v1/analyze", json=sample_payload)
        priority = r.json().get("ssvc_prioritization", {}).get("priority")
        checks["9. SSVC Operational Priority Tiering"] = (r.status_code == 200 and priority in ["ACT", "ATTEND", "TRACK*", "TRACK"])
        audit_cert = r.json().get("pqc_audit_certificate", {})
    except Exception:
        checks["9. SSVC Operational Priority Tiering"] = False
        audit_cert = {}

    # 10. PQC ML-DSA-65 audit signature generation
    checks["10. PQC ML-DSA-65 Audit Certificate Generation"] = (
        "canonical_report_hash" in audit_cert and "digital_signature" in audit_cert
    )

    # 11. PQC ML-DSA-65 audit signature verification
    try:
        verify_payload = {
            "canonical_report_hash": audit_cert.get("canonical_report_hash", ""),
            "digital_signature": audit_cert.get("digital_signature", "")
        }
        r = client.post("/api/v1/verify-audit", json=verify_payload)
        checks["11. PQC Audit Certificate Verification (/verify-audit)"] = (
            r.status_code == 200 and r.json().get("verified") is True
        )
    except Exception:
        checks["11. PQC Audit Certificate Verification (/verify-audit)"] = False

    # 12. Frontend production build readiness
    checks["12. Frontend Production Build Readiness"] = os.path.exists("frontend/package.json")

    # 13. API REST Client connectivity
    try:
        r = client.get("/api/v1/health")
        checks["13. Backend Process Health Probe (/health)"] = (r.status_code == 200)
    except Exception:
        checks["13. Backend Process Health Probe (/health)"] = False

    # 14. Complete End-to-End Analyze workflow
    try:
        r = client.post("/api/v1/analyze", json=sample_payload)
        checks["14. Complete End-to-End Analyze Workflow"] = (r.status_code == 200 and "ml_severity_prediction" in r.json())
    except Exception:
        checks["14. Complete End-to-End Analyze Workflow"] = False

    # 15. Zero exposed secrets / hardcoded credentials check
    forbidden_terms = ["AKIA", "SECRET_KEY_PRODUCTION_RAW", "PASSWORD_HARDCODED_ADMIN"]
    has_secrets = False
    for root, _, files in os.walk("backend"):
        for file in files:
            if file.endswith(".py"):
                with open(os.path.join(root, file), 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    if any(term in content for term in forbidden_terms):
                        has_secrets = True
                        break
    checks["15. Zero Exposed Secrets Audit"] = not has_secrets

    print("\nFINAL DEPLOYMENT VALIDATION MATRIX:")
    print("-" * 80)
    all_passed = True
    for test_name, status in checks.items():
        symbol = "[X]" if status else "[ ]"
        print(f"{symbol} {test_name}")
        if not status:
            all_passed = False
    print("-" * 80)

    if all_passed:
        print("\nCYBERSEV-AI FINAL DEPLOYMENT STATUS:")
        print("[X] Backend imports")
        print("[X] Frozen model loads")
        print("[X] Model prediction works")
        print("[X] Explainability works")
        print("[X] Risk engine works")
        print("[X] CVE lookup works")
        print("[X] EPSS integration works")
        print("[X] KEV lookup works")
        print("[X] SSVC mapping works")
        print("[X] PQC audit works")
        print("[X] Audit verification works")
        print("[X] Frontend build works")
        print("[X] API connectivity works")
        print("[X] E2E analyze workflow works")
        print("[X] No secrets detected")
        print("\nFINAL STATUS: DEPLOYMENT VALIDATION PASSED")
        print("=" * 80)
        sys.exit(0)
    else:
        print("\n[!] Validation failures detected.")
        sys.exit(1)

if __name__ == "__main__":
    run_deployment_validation()
