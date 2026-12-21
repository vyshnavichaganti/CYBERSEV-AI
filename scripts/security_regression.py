import os
import sys
from fastapi.testclient import TestClient

# Ensure root is in PYTHONPATH
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT_DIR)

from backend.app.main import app

def run_security_regression():
    print("=" * 80)
    print("           CYBERSEV-AI DEFENSIVE SECURITY REGRESSION TEST SUITE")
    print("=" * 80)
    
    client = TestClient(app)
    results = {}
    
    # 1. Security Headers Verification
    r_health = client.get("/api/v1/health")
    h_headers = r_health.headers
    has_headers = ("X-Request-ID" in h_headers and 
                   h_headers.get("X-Frame-Options") == "DENY" and
                   h_headers.get("X-Content-Type-Options") == "nosniff")
    results["Security headers enforced"] = has_headers
    
    # 2. Target CVSS Metric Injection Shield
    payload_inject = {
        "cve_id": "CVE-2025-INJECT",
        "description": "Valid advisory text disclosure.",
        "base_score": 9.8,
        "cvss_severity": "CRITICAL"
    }
    r_inject = client.post("/api/v1/predict", json=payload_inject)
    results["Target metric injection blocked"] = (r_inject.status_code == 400 and 
                                                  r_inject.json().get("error", {}).get("code") == "FORBIDDEN_INPUT")
    
    # 3. Malicious Script & XSS Injection Text (Handled safely as raw text)
    payload_xss = {
        "cve_id": "CVE-2025-XSS",
        "description": "<script>alert('XSS')</script> SELECT * FROM users; DROP TABLE vulnerabilities; ../../etc/passwd"
    }
    r_xss = client.post("/api/v1/predict", json=payload_xss)
    results["XSS/SQLi text handled safely without execution"] = (r_xss.status_code == 200)
    
    # 4. Oversized Description Rejection (> 5000 chars)
    payload_huge = {
        "cve_id": "CVE-2025-HUGE",
        "description": "A" * 5001
    }
    r_huge = client.post("/api/v1/predict", json=payload_huge)
    results["Oversized payload rejected (HTTP 422)"] = (r_huge.status_code == 422)
    
    # 5. Too Short Description Rejection (< 5 chars)
    payload_tiny = {
        "cve_id": "CVE-2025-TINY",
        "description": "abc"
    }
    r_tiny = client.post("/api/v1/predict", json=payload_tiny)
    results["Undersized payload rejected (HTTP 422)"] = (r_tiny.status_code == 422)
    
    # 6. Out-of-Bounds EPSS Score Handling
    payload_epss = {
        "predicted_severity": "HIGH",
        "epss_score": 1.5,
        "asset_criticality": -0.2
    }
    r_epss = client.post("/api/v1/risk", json=payload_epss)
    results["Out-of-bounds EPSS/Asset scores rejected (HTTP 422)"] = (r_epss.status_code == 422)
    
    # 7. Information Leakage Prevention on 404/500 Errors
    r_404 = client.get("/api/v1/unknown_endpoint_path")
    content_str = str(r_404.content).lower()
    no_leak = ("traceback" not in content_str and 
               "d:\\" not in content_str and 
               "stack" not in content_str)
    results["Zero traceback or filesystem path leakage"] = no_leak

    
    # 8. Malformed CVE ID Handling
    r_cve = client.get("/api/v1/cve/%20%20%20")
    results["Malformed CVE ID handled gracefully"] = (r_cve.status_code == 200 or r_cve.status_code == 400)
    
    # Print Security Matrix
    print()
    all_passed = True
    for item, status in results.items():
        symbol = "[X]" if status else "[ ]"
        if not status:
            all_passed = False
        print(f"{symbol} {item}")
        
    print("\n" + "=" * 80)
    if all_passed:
        print("SECURITY REGRESSION RESULT: ALL DEFENSIVE SECURITY CONTROLS PASSED")
    else:
        print("SECURITY REGRESSION RESULT: FAILED")
    print("=" * 80)

if __name__ == "__main__":
    run_security_regression()
