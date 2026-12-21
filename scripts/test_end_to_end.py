import os
import sys
import json
from fastapi.testclient import TestClient

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.app.main import app

def run_end_to_end_test():
    print("=" * 80)
    print("           CYBERSEV-AI LIVE END-TO-END VALIDATION SCRIPT")
    print("=" * 80)
    
    client = TestClient(app)
    
    # 1. Health Verification
    print("\n[1] Testing GET /api/v1/health ...")
    r_health = client.get("/api/v1/health")
    assert r_health.status_code == 200, f"Health check failed: {r_health.status_code}"
    health_data = r_health.json()
    print(f"    [+] Status: {health_data['status']}")
    print(f"    [+] Model Loaded: {health_data['model_loaded']}")
    print(f"    [+] Model Version: {health_data['model_version']}")
    
    # 2. Prediction Verification
    print("\n[2] Testing POST /api/v1/predict ...")
    advisory_payload = {
        "cve_id": "CVE-2023-25690",
        "description": "An unauthenticated remote code execution vulnerability exists in Apache HTTP Server when processing HTTP/2 proxy requests.",
        "cpe_vendor": "apache",
        "cpe_product": "http_server"
    }
    r_pred = client.post("/api/v1/predict", json=advisory_payload)
    assert r_pred.status_code == 200, f"Predict API failed: {r_pred.status_code}"
    pred_data = r_pred.json()
    print(f"    [+] CVE ID: {pred_data['cve_id']}")
    print(f"    [+] Predicted Severity: {pred_data['predicted_severity']}")
    print(f"    [+] Confidence: {pred_data['confidence'] * 100:.2f}%")
    
    # 3. Explainability Verification
    print("\n[3] Testing POST /api/v1/explain ...")
    r_exp = client.post("/api/v1/explain", json=advisory_payload)
    assert r_exp.status_code == 200, f"Explain API failed: {r_exp.status_code}"
    exp_data = r_exp.json()
    print(f"    [+] Top Supporting Signals: {[s['feature'] for s in exp_data['supporting_signals'][:3]]}")
    
    # 4. Contextual Risk Verification
    print("\n[4] Testing POST /api/v1/risk ...")
    risk_payload = {
        "predicted_severity": pred_data['predicted_severity'],
        "epss_score": 0.75,
        "asset_criticality": 0.90
    }
    r_risk = client.post("/api/v1/risk", json=risk_payload)
    assert r_risk.status_code == 200, f"Risk API failed: {r_risk.status_code}"
    risk_data = r_risk.json()
    print(f"    [+] Risk Score: {risk_data['risk_score']}")
    print(f"    [+] Risk Band: {risk_data['risk_band']}")
    
    # 5. Complete Decision Pipeline Verification
    print("\n[5] Testing POST /api/v1/analyze (Unified Endpoint) ...")
    full_payload = {
        **advisory_payload,
        "epss_score": 0.75,
        "asset_criticality": 0.90
    }
    r_analyze = client.post("/api/v1/analyze", json=full_payload)
    assert r_analyze.status_code == 200, f"Analyze API failed: {r_analyze.status_code}"
    analyze_data = r_analyze.json()
    print(f"    [+] SSVC Action Priority: {analyze_data['ssvc_prioritization']['priority']}")
    print(f"    [+] Rationale: {analyze_data['ssvc_prioritization']['rationale']}")
    print(f"    [+] PQC Signature Algorithm: {analyze_data['pqc_audit_certificate']['pqc_signature_algorithm']}")
    
    # 6. Target Metric Injection Shield Verification
    print("\n[6] Testing Target Metric Injection Shield ...")
    inject_payload = {
        **advisory_payload,
        "base_score": 9.8
    }
    r_inject = client.post("/api/v1/predict", json=inject_payload)
    assert r_inject.status_code == 400, f"Injection shield failed to block forbidden key, status: {r_inject.status_code}"
    print(f"    [+] Shield successfully blocked CVSS metric injection with code: {r_inject.json()['error']['code']}")

    
    print("\n" + "=" * 80)
    print("         SUCCESS: END-TO-END SYSTEM INTEGRATION VERIFIED")
    print("=" * 80)

if __name__ == "__main__":
    run_end_to_end_test()
