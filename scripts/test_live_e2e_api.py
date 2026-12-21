import requests
import json
import sys
import uuid

BASE_URL = "http://127.0.0.1:8000/api/v1"


def test_api_suite():
    results = {}

    # 0. Authenticate (register temporary E2E org/admin)
    uid = uuid.uuid4().hex[:8]
    r_auth = requests.post(
        f"{BASE_URL}/auth/register",
        json={
            "organization_name": f"E2E Test Org {uid}",
            "email": f"e2e-{uid}@example.com",
            "full_name": "E2E Admin",
            "password": "E2ETestPassword!123",
        },
    )
    if r_auth.status_code != 201:
        print(f"[0] Auth registration failed: {r_auth.status_code} {r_auth.text}")
        sys.exit(1)
    headers = {"Authorization": f"Bearer {r_auth.json()['access_token']}"}

    # 1. Health
    r = requests.get(f"{BASE_URL}/health")
    print(f"[1] GET /health -> {r.status_code}")
    results["health"] = (r.status_code == 200 and r.json().get("status") == "healthy")
    print("    Payload:", r.json())

    # 2. Predict (ML Model)
    payload_predict = {
        "description": "Apache HTTP Server mod_proxy HTTP response splitting vulnerability allows remote attackers to execute arbitrary code or bypass proxy rules.",
        "cpe_vendor": "apache",
        "cpe_product": "http_server"
    }
    r = requests.post(f"{BASE_URL}/predict", json=payload_predict, headers=headers)
    print(f"\n[2] POST /predict -> {r.status_code}")
    pred_data = r.json()
    print("    Prediction:", pred_data.get("predicted_severity"), "| Conf:", pred_data.get("confidence"))
    print("    Class Probs:", pred_data.get("probabilities"))
    results["predict"] = (r.status_code == 200 and pred_data.get("predicted_severity") == "CRITICAL")

    # 3. Explain (XAI)
    payload_explain = {
        "description": "Apache HTTP Server mod_proxy HTTP response splitting vulnerability allows remote attackers to execute arbitrary code or bypass proxy rules."
    }
    r = requests.post(f"{BASE_URL}/explain", json=payload_explain, headers=headers)
    print(f"\n[3] POST /explain -> {r.status_code}")
    exp_data = r.json()
    supporting = exp_data.get("supporting_signals", [])
    print("    Supporting signals count:", len(supporting))
    if supporting:
        print("    Sample signals:", [s.get("feature") for s in supporting[:4]])
    results["explain"] = (r.status_code == 200 and len(supporting) > 0)

    # 4. CVE Lookup Known (CVE-2023-25690)
    r = requests.get(f"{BASE_URL}/cve/CVE-2023-25690", headers=headers)
    print(f"\n[4] GET /cve/CVE-2023-25690 -> {r.status_code}")
    cve_data = r.json()
    cvss = cve_data.get("cvss_score")
    epss = cve_data.get("operational_enrichment", {}).get("epss", {}).get("epss_score")
    print(f"    CVSS: {cvss} | EPSS: {epss}")
    results["cve_known"] = (r.status_code == 200 and cve_data.get("cve_id") == "CVE-2023-25690" and cvss == 9.8)

    # 5. CVE Lookup KEV Positive (CVE-2021-44228 Log4Shell)
    r = requests.get(f"{BASE_URL}/cve/CVE-2021-44228", headers=headers)
    print(f"\n[5] GET /cve/CVE-2021-44228 (Log4Shell) -> {r.status_code}")
    log4j_data = r.json()
    is_kev = log4j_data.get("operational_enrichment", {}).get("cisa_kev", {}).get("is_kev")
    print("    is_kev:", is_kev)
    results["cve_kev_lookup"] = (r.status_code == 200 and is_kev is True)

    # 6. Assets & Create Asset
    r_create = requests.post(
        f"{BASE_URL}/assets",
        headers=headers,
        json={"asset_id": f"E2E-ASSET-{uid}", "asset_name": "E2E Gateway", "environment": "Production", "criticality": 0.9},
    )
    r = requests.get(f"{BASE_URL}/assets", headers=headers)
    print(f"\n[6] GET /assets -> {r.status_code}")
    assets = r.json()
    results["assets"] = (r_create.status_code == 201 and r.status_code == 200 and len(assets) >= 1)

    # 7. Contextual Risk Calculation
    payload_risk = {
        "predicted_severity": "CRITICAL",
        "epss_score": 0.85,
        "asset_criticality": 0.90
    }
    r = requests.post(f"{BASE_URL}/risk", json=payload_risk, headers=headers)
    print(f"\n[7] POST /risk -> {r.status_code}")
    risk_data = r.json()
    risk_score = risk_data.get("risk_score")
    risk_band = risk_data.get("risk_band")
    print(f"    Risk Score: {risk_score} | Band: {risk_band}")
    results["risk"] = (r.status_code == 200 and risk_score is not None and 0.0 <= risk_score <= 1.0)

    # 8. Full End-to-End Analyze Endpoint
    payload_analyze = {
        "cve_id": "CVE-2023-25690",
        "description": "An HTTP request splitting vulnerability in Apache HTTP Server allows a remote attacker to execute arbitrary code via crafted HTTP/2 requests.",
        "cpe_vendor": "apache",
        "cpe_product": "http_server",
        "asset_id": f"E2E-ASSET-{uid}",
        "asset_criticality": 0.95
    }
    r = requests.post(f"{BASE_URL}/analyze", json=payload_analyze, headers=headers)
    print(f"\n[8] POST /analyze -> {r.status_code}")
    ana_data = r.json()
    ml_sev = ana_data.get("ml_severity_prediction", {}).get("predicted_severity")
    ssvc_prio = ana_data.get("ssvc_prioritization", {}).get("priority")
    action_guidance = ana_data.get("ssvc_prioritization", {}).get("rationale")
    pqc_cert = ana_data.get("pqc_audit_certificate", {})
    print("    ML Severity:", ml_sev)
    print("    Operational Decision (SSVC):", ssvc_prio)
    print("    Action Guidance:", action_guidance)
    print("    PQC Audit Scheme:", pqc_cert.get("pqc_signature_algorithm"))
    print("    PQC Signature Length:", len(pqc_cert.get("digital_signature", "")))
    results["analyze"] = (r.status_code == 200 and ml_sev is not None and ssvc_prio in ["ACT", "ATTEND"])

    # 9. Audit Logs Endpoint
    r = requests.get(f"{BASE_URL}/audit-logs", headers=headers)
    print(f"\n[9] GET /audit-logs -> {r.status_code}")
    results["audit_logs"] = (r.status_code == 200 and len(r.json()) >= 2)

    # 10. Threat Intelligence Direct Lookup
    r = requests.get(f"{BASE_URL}/threat-intelligence/CVE-2023-25690", headers=headers)
    print(f"\n[10] GET /threat-intelligence/CVE-2023-25690 -> {r.status_code}")
    ti_data = r.json()
    print("    EPSS Score:", ti_data.get("epss", {}).get("epss_score"), "| KEV Status:", ti_data.get("cisa_kev", {}).get("status"))
    results["threat_intel_lookup"] = (r.status_code == 200 and ti_data.get("epss", {}).get("epss_score") is not None)

    # 11. Model Overview & Comparison Endpoints
    r1 = requests.get(f"{BASE_URL}/models", headers=headers)
    r2 = requests.get(f"{BASE_URL}/models/comparison", headers=headers)
    print(f"\n[11] GET /models -> {r1.status_code} | GET /models/comparison -> {r2.status_code}")
    m_data = r1.json()
    prod_model = m_data.get("active_production_model", {})
    print("    Active Production Model:", prod_model.get("model_id"), "| Acc:", prod_model.get("test_accuracy"))
    results["models_info"] = (r1.status_code == 200 and r2.status_code == 200 and prod_model.get("test_accuracy") == 0.6234)

    # 12. Edge Case: Invalid CVE Format
    r = requests.get(f"{BASE_URL}/cve/INVALID_FORMAT", headers=headers)
    print(f"\n[12] GET /cve/INVALID_FORMAT -> {r.status_code} (Expected 400 for bad format)")
    results["edge_invalid_cve"] = (r.status_code == 400)

    # 13. Edge Case: Unknown CVE (valid format, but unknown in NVD)
    r = requests.get(f"{BASE_URL}/cve/CVE-1999-99999", headers=headers)
    print(f"\n[13] GET /cve/CVE-1999-99999 -> {r.status_code}")
    uk_data = r.json()
    print("    Graceful fallback: cve_id =", uk_data.get("cve_id"), "| cvss_score =", uk_data.get("cvss_score"))
    results["edge_unknown_cve"] = (r.status_code == 200 and uk_data.get("cvss_score") is None)

    # 14. Edge Case: Short Description (< 5 chars)
    r = requests.post(f"{BASE_URL}/predict", json={"description": "bad"}, headers=headers)
    print(f"\n[14] POST /predict with short desc -> {r.status_code} (Expected 422)")
    results["edge_short_desc"] = (r.status_code == 422)

    # 15. Edge Case: Extreme / Out of range EPSS in Risk
    r = requests.post(f"{BASE_URL}/risk", json={"predicted_severity": "HIGH", "epss_score": 1.5, "asset_criticality": 0.5}, headers=headers)
    print(f"\n[15] POST /risk with epss=1.5 -> {r.status_code} (Expected 422)")
    results["edge_out_of_bounds_epss"] = (r.status_code == 422)

    # 17. Database Persistence & Retrieval Verification
    import sqlite3, os
    db_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "cybersev.db"))
    db_ok = False
    if os.path.exists(db_path):
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [r[0] for r in cur.fetchall()]
        print(f"\n[17] Database Inspection: {len(tables)} tables found: {tables}")
        row_counts = {}
        for t in tables:
            cur.execute(f"SELECT COUNT(*) FROM {t}")
            row_counts[t] = cur.fetchone()[0]
        print("    Row counts:", row_counts)
        conn.close()
        db_ok = (len(tables) >= 6 and row_counts.get("assets", 0) > 0)
    results["database_persistence"] = db_ok

    print("\n" + "="*50)
    print("TEST SUITE SUMMARY:")
    all_passed = True
    for k, v in results.items():
        status = "PASS" if v else "FAIL"
        if not v:
            all_passed = False
        print(f"  {k:<26}: {status}")
    print("="*50)
    print(f"Overall Result: {'ALL PASS (17/17)' if all_passed else 'SOME FAILED'}")

if __name__ == "__main__":
    test_api_suite()
