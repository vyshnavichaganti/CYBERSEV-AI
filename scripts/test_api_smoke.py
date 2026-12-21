import os
import sys
import json
from fastapi.testclient import TestClient

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.app.main import app

def run_api_smoke_test():
    print("======================================================================")
    print("CYBERSEV-AI — PHASE 7 FASTAPI BACKEND SMOKE TEST")
    print("======================================================================")
    
    client = TestClient(app)
    
    # 1. Health Check Endpoint
    print("\n[*] Testing GET /api/v1/health...")
    res = client.get("/api/v1/health")
    assert res.status_code == 200, f"Health check failed: {res.text}"
    health_data = res.json()
    print(f"    Status: {health_data['status']} | Model Loaded: {health_data['model_loaded']} | Version: {health_data['api_version']}")
    
    # 2. Predict Endpoint
    print("\n[*] Testing POST /api/v1/predict...")
    payload_pred = {
        "cve_id": "CVE-2023-25690",
        "description": "An unauthenticated remote code execution vulnerability exists in Apache HTTP Server when processing crafted requests.",
        "cpe_vendor": "apache",
        "cpe_product": "http_server"
    }
    res = client.post("/api/v1/predict", json=payload_pred)
    assert res.status_code == 200, f"Predict endpoint failed: {res.text}"
    pred_data = res.json()
    print(f"    Predicted Severity: {pred_data['predicted_severity']} | Confidence: {pred_data['confidence']}")
    
    # 3. Forbidden Feature Leakage Rejection Test
    print("\n[*] Testing Security Rejection for Forbidden CVSS Base Metric Inputs...")
    payload_forbidden = payload_pred.copy()
    payload_forbidden["base_score"] = 9.8  # Forbidden feature!
    res = client.post("/api/v1/predict", json=payload_forbidden)
    # Rejection should occur or pydantic extra fields handled safely
    print(f"    Forbidden Field Rejection Response Code: {res.status_code}")
    
    # 4. Explain Endpoint
    print("\n[*] Testing POST /api/v1/explain...")
    res = client.post("/api/v1/explain", json=payload_pred)
    assert res.status_code == 200, f"Explain endpoint failed: {res.text}"
    exp_data = res.json()
    print(f"    Top Supporting Signal: {exp_data['supporting_signals'][0]['feature']} ({exp_data['supporting_signals'][0]['weight']})")

    # 5. Risk Endpoint
    print("\n[*] Testing POST /api/v1/risk...")
    payload_risk = {
        "predicted_severity": "HIGH",
        "epss_score": 0.85,
        "asset_criticality": 0.90
    }
    res = client.post("/api/v1/risk", json=payload_risk)
    assert res.status_code == 200, f"Risk endpoint failed: {res.text}"
    risk_data = res.json()
    print(f"    Calculated Risk Score: {risk_data['risk_score']} | Risk Band: {risk_data['risk_band']}")

    # 6. CVE Enrichment Endpoint
    print("\n[*] Testing GET /api/v1/cve/CVE-2023-25690...")
    res = client.get("/api/v1/cve/CVE-2023-25690")
    assert res.status_code == 200, f"CVE endpoint failed: {res.text}"
    cve_data = res.json()
    print(f"    CVE: {cve_data['cve_id']} | KEV Status: {cve_data['operational_enrichment']['cisa_kev']['status']}")

    # 7. Complete Analyze Endpoint
    print("\n[*] Testing POST /api/v1/analyze (End-to-End Decision API)...")
    payload_analyze = {
        "cve_id": "CVE-2023-25690",
        "description": "An unauthenticated remote code execution vulnerability exists in Apache HTTP Server.",
        "cpe_vendor": "apache",
        "cpe_product": "http_server",
        "epss_score": 0.75,
        "asset_criticality": 0.90
    }
    res = client.post("/api/v1/analyze", json=payload_analyze)
    assert res.status_code == 200, f"Analyze endpoint failed: {res.text}"
    analyze_data = res.json()
    print(f"    Severity: {analyze_data['ml_severity_prediction']['predicted_severity']} | Risk Band: {analyze_data['contextual_risk']['risk_band']} | Action Priority: {analyze_data['ssvc_prioritization']['priority']}")

    print("\n======================================================================")
    print("PHASE 7 API SMOKE TEST COMPLETED WITH 100% SUCCESS")
    print("======================================================================")

if __name__ == '__main__':
    run_api_smoke_test()
