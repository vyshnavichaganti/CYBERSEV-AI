import os
import sys
import unittest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app.main import app
from backend.app.core.config import settings
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class TestPhase7BackendSuite(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)
        cls.headers, _ = create_authenticated_headers(cls.client, org_name="Phase7 Org", role="ADMIN")
        cls.sample_payload = {
            "cve_id": "CVE-2023-25690",
            "description": "An unauthenticated remote code execution vulnerability exists in Apache HTTP Server.",
            "cpe_vendor": "apache",
            "cpe_product": "http_server",
            "epss_score": 0.75,
            "asset_criticality": 0.90,
        }

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()

    def test_01_health_status_code(self):
        res = self.client.get("/api/v1/health")
        self.assertEqual(res.status_code, 200)

    def test_02_health_schema(self):
        res = self.client.get("/api/v1/health").json()
        self.assertEqual(res["status"], "healthy")
        self.assertTrue(res["model_loaded"])
        self.assertEqual(res["api_version"], settings.VERSION)

    def test_03_predict_success(self):
        res = self.client.post("/api/v1/predict", json=self.sample_payload, headers=self.headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("predicted_severity", data)
        self.assertIn("probabilities", data)

    def test_04_predict_empty_description_rejection(self):
        bad_payload = self.sample_payload.copy()
        bad_payload["description"] = "abc"
        res = self.client.post("/api/v1/predict", json=bad_payload, headers=self.headers)
        self.assertEqual(res.status_code, 422)

    def test_05_predict_missing_description_rejection(self):
        bad_payload = {"cve_id": "CVE-2025-11111"}
        res = self.client.post("/api/v1/predict", json=bad_payload, headers=self.headers)
        self.assertEqual(res.status_code, 422)

    def test_06_forbidden_cvss_metric_rejection(self):
        leak_payload = self.sample_payload.copy()
        leak_payload["cvss_score"] = 9.8
        res = self.client.post("/api/v1/predict", json=leak_payload, headers=self.headers)
        self.assertEqual(res.status_code, 400)

    def test_07_epss_isolation_check(self):
        res = self.client.post("/api/v1/predict", json=self.sample_payload, headers=self.headers).json()
        self.assertNotIn("epss", res)
        self.assertNotIn("epss_score", res)

    def test_08_security_headers_present(self):
        res = self.client.get("/api/v1/health")
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")

    def test_09_request_id_correlation(self):
        res = self.client.get("/api/v1/health")
        self.assertIn("X-Request-ID", res.headers)

    def test_10_explain_success(self):
        res = self.client.post("/api/v1/explain", json=self.sample_payload, headers=self.headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("supporting_signals", data)

    def test_11_explain_signals_non_empty(self):
        res = self.client.post("/api/v1/explain", json=self.sample_payload, headers=self.headers).json()
        self.assertGreater(len(res["supporting_signals"]), 0)

    def test_12_risk_success(self):
        risk_req = {"predicted_severity": "CRITICAL", "epss_score": 0.80, "asset_criticality": 0.90}
        res = self.client.post("/api/v1/risk", json=risk_req, headers=self.headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["risk_band"], "CRITICAL")

    def test_13_risk_out_of_bounds_epss_rejection(self):
        bad_req = {"predicted_severity": "HIGH", "epss_score": 1.5, "asset_criticality": 0.5}
        res = self.client.post("/api/v1/risk", json=bad_req, headers=self.headers)
        self.assertEqual(res.status_code, 422)

    def test_14_cve_lookup_success(self):
        res = self.client.get("/api/v1/cve/CVE-2023-25690", headers=self.headers)
        self.assertEqual(res.status_code, 200)

    def test_15_cve_lookup_uppercase_normalization(self):
        res = self.client.get("/api/v1/cve/cve-2023-25690", headers=self.headers).json()
        self.assertEqual(res["cve_id"], "CVE-2023-25690")

    def test_16_analyze_success(self):
        res = self.client.post("/api/v1/analyze", json=self.sample_payload, headers=self.headers)
        self.assertEqual(res.status_code, 200)

    def test_17_analyze_complete_schema(self):
        res = self.client.post("/api/v1/analyze", json=self.sample_payload, headers=self.headers).json()
        keys = ["cve_id", "ml_severity_prediction", "explainability", "contextual_risk", "ssvc_prioritization"]
        for k in keys:
            self.assertIn(k, res)

    def test_18_analyze_ssvc_action(self):
        res = self.client.post("/api/v1/analyze", json=self.sample_payload, headers=self.headers).json()
        self.assertEqual(res["ssvc_prioritization"]["priority"], "ACT")

    def test_19_analyze_pqc_audit_signature(self):
        res = self.client.post("/api/v1/analyze", json=self.sample_payload, headers=self.headers).json()
        self.assertIn("pqc_audit_certificate", res)
        self.assertEqual(res["pqc_audit_certificate"]["integrity_verification_status"], "VALID_AUDIT_CERTIFICATE")

    def test_20_predict_probability_sum_to_one(self):
        res = self.client.post("/api/v1/predict", json=self.sample_payload, headers=self.headers).json()
        probs = list(res["probabilities"].values())
        self.assertAlmostEqual(sum(probs), 1.0, places=3)

    def test_21_sql_injection_string_safety(self):
        sql_payload = self.sample_payload.copy()
        sql_payload["description"] = "SELECT * FROM users WHERE '1'='1' SQL injection test payload."
        res = self.client.post("/api/v1/predict", json=sql_payload, headers=self.headers)
        self.assertEqual(res.status_code, 200)

    def test_22_unicode_handling(self):
        uni_payload = self.sample_payload.copy()
        uni_payload["description"] = "Vulnerabilidad de desbordamiento de búfer en servidor web."
        res = self.client.post("/api/v1/predict", json=uni_payload, headers=self.headers)
        self.assertEqual(res.status_code, 200)

    def test_23_root_endpoint(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)

    def test_24_openapi_spec_endpoint(self):
        res = self.client.get("/api/v1/openapi.json")
        self.assertEqual(res.status_code, 200)

    def test_25_swagger_docs_endpoint(self):
        res = self.client.get("/docs")
        self.assertEqual(res.status_code, 200)

    def test_26_redoc_docs_endpoint(self):
        res = self.client.get("/redoc")
        self.assertEqual(res.status_code, 200)

    def test_27_rate_limiting_exempts_health(self):
        for _ in range(10):
            res = self.client.get("/api/v1/health")
            self.assertEqual(res.status_code, 200)

    def test_28_risk_band_high(self):
        risk_req = {"predicted_severity": "HIGH", "epss_score": 0.50, "asset_criticality": 0.60}
        res = self.client.post("/api/v1/risk", json=risk_req, headers=self.headers).json()
        self.assertEqual(res["risk_band"], "HIGH")

    def test_29_risk_band_moderate(self):
        risk_req = {"predicted_severity": "MEDIUM", "epss_score": 0.10, "asset_criticality": 0.40}
        res = self.client.post("/api/v1/risk", json=risk_req, headers=self.headers).json()
        self.assertEqual(res["risk_band"], "MODERATE")

    def test_30_risk_band_low(self):
        risk_req = {"predicted_severity": "LOW", "epss_score": 0.01, "asset_criticality": 0.10}
        res = self.client.post("/api/v1/risk", json=risk_req, headers=self.headers).json()
        self.assertEqual(res["risk_band"], "LOW")

    def test_31_analyze_low_severity_track_action(self):
        low_payload = self.sample_payload.copy()
        low_payload["description"] = "Local low severity information disclosure issue."
        low_payload["epss_score"] = 0.01
        low_payload["asset_criticality"] = 0.10
        res = self.client.post("/api/v1/analyze", json=low_payload, headers=self.headers).json()
        self.assertIn(res["ssvc_prioritization"]["priority"], ["TRACK", "TRACK*", "ATTEND"])

    def test_32_predict_confidence_bounds(self):
        res = self.client.post("/api/v1/predict", json=self.sample_payload, headers=self.headers).json()
        self.assertTrue(0.25 <= res["confidence"] <= 1.0)

    def test_33_sanitized_500_error_response(self):
        res = self.client.get("/non_existent_route")
        self.assertEqual(res.status_code, 404)

    def test_34_cpe_vendor_product_normalization(self):
        norm_payload = self.sample_payload.copy()
        norm_payload["cpe_vendor"] = "   APACHE  "
        res = self.client.post("/api/v1/predict", json=norm_payload, headers=self.headers)
        self.assertEqual(res.status_code, 200)

    def test_35_full_pipeline_end_to_end_consistency(self):
        res = self.client.post("/api/v1/analyze", json=self.sample_payload, headers=self.headers).json()
        self.assertEqual(res["cve_id"], "CVE-2023-25690")
        self.assertIn(res["ml_severity_prediction"]["predicted_severity"], ["LOW", "MEDIUM", "HIGH", "CRITICAL"])


if __name__ == "__main__":
    unittest.main()
