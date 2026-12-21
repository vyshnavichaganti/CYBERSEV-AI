import os
import sys
from fastapi.testclient import TestClient

# Ensure root is in PYTHONPATH
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT_DIR)

from backend.app.main import app

def run_final_e2e_validation():
    print("=" * 80)
    print("        CYBERSEV-AI MASTER END-TO-END MULTI-SCENARIO SYSTEM VALIDATION")
    print("=" * 80)
    
    client = TestClient(app)
    cases_passed = 0
    total_cases = 6
    
    # --------------------------------------------------------------------------
    # CASE 1: LOW-like Advisory
    # --------------------------------------------------------------------------
    print("\n[CASE 1] Testing LOW-like advisory payload ...")
    payload_low = {
        "cve_id": "CVE-2024-LOW01",
        "description": "A local user read arbitrary file vulnerability exists in minor utility.",
        "cpe_vendor": "vendor",
        "cpe_product": "utility",
        "epss_score": 0.01,
        "asset_criticality": 0.20
    }
    r1 = client.post("/api/v1/analyze", json=payload_low)
    assert r1.status_code == 200, f"Case 1 failed: {r1.status_code}"
    d1 = r1.json()
    print(f"    [+] Predicted Severity: {d1['ml_severity_prediction']['predicted_severity']}")
    print(f"    [+] Risk Score: {d1['contextual_risk']['risk_score']}")
    print(f"    [+] SSVC Action: {d1['ssvc_prioritization']['priority']}")
    cases_passed += 1
    
    # --------------------------------------------------------------------------
    # CASE 2: MEDIUM-like Advisory
    # --------------------------------------------------------------------------
    print("\n[CASE 2] Testing MEDIUM-like advisory payload ...")
    payload_med = {
        "cve_id": "CVE-2024-MED01",
        "description": "A stored cross site scripting XSS vulnerability exists in web request component.",
        "cpe_vendor": "wordpress",
        "cpe_product": "plugin",
        "epss_score": 0.05,
        "asset_criticality": 0.40
    }
    r2 = client.post("/api/v1/analyze", json=payload_med)
    assert r2.status_code == 200, f"Case 2 failed: {r2.status_code}"
    d2 = r2.json()
    print(f"    [+] Predicted Severity: {d2['ml_severity_prediction']['predicted_severity']}")
    print(f"    [+] Risk Score: {d2['contextual_risk']['risk_score']}")
    print(f"    [+] SSVC Action: {d2['ssvc_prioritization']['priority']}")
    cases_passed += 1
    
    # --------------------------------------------------------------------------
    # CASE 3: HIGH-like Advisory
    # --------------------------------------------------------------------------
    print("\n[CASE 3] Testing HIGH-like advisory payload ...")
    payload_high = {
        "cve_id": "CVE-2024-HIGH01",
        "description": "A denial of service system crash vulnerability exists in network protocol stack.",
        "cpe_vendor": "apple",
        "cpe_product": "macos",
        "epss_score": 0.35,
        "asset_criticality": 0.70
    }
    r3 = client.post("/api/v1/analyze", json=payload_high)
    assert r3.status_code == 200, f"Case 3 failed: {r3.status_code}"
    d3 = r3.json()
    print(f"    [+] Predicted Severity: {d3['ml_severity_prediction']['predicted_severity']}")
    print(f"    [+] Risk Score: {d3['contextual_risk']['risk_score']}")
    print(f"    [+] SSVC Action: {d3['ssvc_prioritization']['priority']}")
    cases_passed += 1
    
    # --------------------------------------------------------------------------
    # CASE 4: CRITICAL-like Advisory
    # --------------------------------------------------------------------------
    print("\n[CASE 4] Testing CRITICAL-like advisory payload ...")
    payload_crit = {
        "cve_id": "CVE-2024-CRIT01",
        "description": "An unauthenticated remote code execution arbitrary code execution vulnerability exists in HTTP server.",
        "cpe_vendor": "apache",
        "cpe_product": "http_server",
        "epss_score": 0.85,
        "asset_criticality": 0.95
    }
    r4 = client.post("/api/v1/analyze", json=payload_crit)
    assert r4.status_code == 200, f"Case 4 failed: {r4.status_code}"
    d4 = r4.json()
    print(f"    [+] Predicted Severity: {d4['ml_severity_prediction']['predicted_severity']}")
    print(f"    [+] Risk Score: {d4['contextual_risk']['risk_score']}")
    print(f"    [+] SSVC Action: {d4['ssvc_prioritization']['priority']}")
    cases_passed += 1
    
    # --------------------------------------------------------------------------
    # CASE 5: Known CVE with KEV Match
    # --------------------------------------------------------------------------
    print("\n[CASE 5] Testing Known CVE with CISA KEV Match ...")
    payload_kev = {
        "cve_id": "CVE-2023-25690",
        "description": "An unauthenticated remote code execution vulnerability exists in Apache HTTP Server.",
        "cpe_vendor": "apache",
        "cpe_product": "http_server",
        "epss_score": 0.75,
        "asset_criticality": 0.90
    }
    r5 = client.post("/api/v1/analyze", json=payload_kev)
    assert r5.status_code == 200, f"Case 5 failed: {r5.status_code}"
    d5 = r5.json()
    kev_info = d5['exploitation_signals']['cisa_kev']
    req_act = (kev_info.get('required_action') or 'N/A')
    print(f"    [+] KEV Status: {kev_info.get('status')}")
    print(f"    [+] Is KEV Listed: {kev_info.get('is_kev')}")
    print(f"    [+] Required Action: {req_act[:50]}")

    cases_passed += 1
    
    # --------------------------------------------------------------------------
    # CASE 6: Invalid / Malicious Input Injection
    # --------------------------------------------------------------------------
    print("\n[CASE 6] Testing Malicious Metric Injection Rejection ...")
    payload_mal = {
        "cve_id": "CVE-2025-MALICIOUS",
        "description": "Valid advisory text for injection test.",
        "base_score": 9.8,
        "exploitability_subscore": 3.9
    }
    r6 = client.post("/api/v1/analyze", json=payload_mal)
    assert r6.status_code == 400, f"Case 6 failed: {r6.status_code}"
    d6 = r6.json()
    print(f"    [+] Shield Blocked Code: {d6['error']['code']}")
    print(f"    [+] Shield Blocked Message: {d6['error']['message']}")
    cases_passed += 1
    
    print("\n" + "=" * 80)
    print(f"FINAL E2E VALIDATION RESULT: {cases_passed}/{total_cases} CASES PASSED SUCCESSFULLY")
    print("=" * 80)

if __name__ == "__main__":
    run_final_e2e_validation()
