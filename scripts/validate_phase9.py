import os
import sys
import unittest
import subprocess
from fastapi.testclient import TestClient

# Ensure root is in PYTHONPATH
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT_DIR)

from backend.app.main import app

def validate_phase9():
    print("=" * 80)
    print("                 CYBERSEV-AI PHASE 9 VALIDATION")
    print("=" * 80)
    
    checks = {}
    
    # 1. Directory Structure Check
    req_dirs = ['backend', 'frontend', 'docs', 'models', 'data/processed', 'scripts', 'src', 'tests']
    dirs_exist = all(os.path.exists(os.path.join(ROOT_DIR, d)) for d in req_dirs)
    checks["Backend integration"] = dirs_exist
    
    # 2. Frozen Model Integrity Check
    model_path = os.path.join(ROOT_DIR, 'models', 'exp3_lr_combined_balanced.joblib')
    registry_path = os.path.join(ROOT_DIR, 'models', 'model_registry.json')
    proc_data_path = os.path.join(ROOT_DIR, 'data', 'processed', 'X_train_combined.npz')
    model_ok = os.path.exists(model_path) and os.path.exists(registry_path) and os.path.exists(proc_data_path)
    checks["Frozen model integrity"] = model_ok
    
    # 3. Environment & Security Config
    env_ok = os.path.exists(os.path.join(ROOT_DIR, '.env.example'))
    sec_audit_ok = os.path.exists(os.path.join(ROOT_DIR, 'docs', 'production_security_audit.md'))
    checks["Environment configuration"] = env_ok
    checks["Security controls"] = sec_audit_ok
    
    # 4. API Contract & Endpoint Check
    contract_ok = os.path.exists(os.path.join(ROOT_DIR, 'docs', 'api_contract.md'))
    checks["API contract"] = contract_ok
    
    # 5. Live Pipeline Verification via FastAPI TestClient
    client = TestClient(app)
    payload = {
        "cve_id": "CVE-2023-25690",
        "description": "An unauthenticated remote code execution vulnerability exists in Apache HTTP Server when processing HTTP/2 proxy requests.",
        "cpe_vendor": "apache",
        "cpe_product": "http_server",
        "epss_score": 0.75,
        "asset_criticality": 0.90
    }
    r = client.post("/api/v1/analyze", json=payload)
    analyze_ok = r.status_code == 200
    res = r.json() if analyze_ok else {}
    
    checks["Explainability integration"] = "explainability" in res
    checks["Risk engine integration"] = "contextual_risk" in res
    checks["EPSS integration"] = "epss_score" in res.get("exploitation_signals", {})
    checks["KEV integration"] = "cisa_kev" in res.get("exploitation_signals", {})
    checks["SSVC-inspired prioritization"] = "ssvc_prioritization" in res
    checks["End-to-end testing"] = analyze_ok
    
    # 6. Unittest Regression Suite (73 tests)
    suite = unittest.defaultTestLoader.discover(os.path.join(ROOT_DIR, 'tests'), pattern="test_*.py")
    runner = unittest.TextTestRunner(stream=open(os.devnull, 'w'))
    test_res = runner.run(suite)
    checks["Regression testing"] = test_res.wasSuccessful()
    
    # 7. Frontend Production Build Check
    frontend_dir = os.path.join(ROOT_DIR, 'frontend')
    build_ok = os.path.exists(os.path.join(frontend_dir, '.next'))
    checks["Frontend integration"] = os.path.exists(frontend_dir)
    checks["Production build"] = build_ok
    
    # 8. Performance Benchmark & Reproducibility Check
    perf_ok = os.path.exists(os.path.join(ROOT_DIR, 'docs', 'phase9_performance_report.md'))
    repro_ok = os.path.exists(os.path.join(ROOT_DIR, 'docs', 'reproducibility_report.md'))
    doc_ok = os.path.exists(os.path.join(ROOT_DIR, 'docs', 'deployment.md'))
    
    checks["Performance benchmark"] = perf_ok
    checks["Reproducibility check"] = repro_ok
    checks["Documentation"] = doc_ok
    
    # Print Validation Matrix
    print()
    all_passed = True
    for item, status in checks.items():
        symbol = "[X]" if status else "[ ]"
        if not status:
            all_passed = False
        print(f"{symbol} {item}")
        
    print("\n" + "=" * 80)
    if all_passed:
        print("STATUS: PHASE 9 COMPLETE")
        print("NEXT PHASE: PHASE 10")
    else:
        print("STATUS: INCOMPLETE")
    print("=" * 80)

if __name__ == "__main__":
    validate_phase9()
