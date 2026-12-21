import os
import sys
import unittest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app.main import app
from backend.app.core.config import settings
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class TestPhase9Integration(unittest.TestCase):
    """Phase 9 Integration & API Contract Verification Test Suite."""

    @classmethod
    def setUpClass(cls):
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)
        cls.headers, _ = create_authenticated_headers(cls.client, org_name="Phase9 Org", role="ADMIN")

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()

    def test_01_health_endpoint(self):
        response = self.client.get("/api/v1/health")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "healthy")
        self.assertTrue(data["model_loaded"])
        self.assertEqual(data["api_version"], settings.VERSION)
        self.assertEqual(data["model_version"], settings.MODEL_VERSION)
        self.assertIn("timestamp", data)

    def test_02_predict_endpoint_valid_payload(self):
        payload = {
            "cve_id": "CVE-2023-25690",
            "description": "An unauthenticated remote code execution vulnerability exists in Apache HTTP Server when processing HTTP/2 proxy requests.",
            "cpe_vendor": "apache",
            "cpe_product": "http_server",
        }
        response = self.client.post("/api/v1/predict", json=payload, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["cve_id"], "CVE-2023-25690")
        self.assertIn(data["predicted_severity"], ["LOW", "MEDIUM", "HIGH", "CRITICAL"])
        self.assertGreaterEqual(data["confidence"], 0.0)
        self.assertLessEqual(data["confidence"], 1.0)
        self.assertIn("CRITICAL", data["probabilities"])

    def test_03_explain_endpoint(self):
        payload = {
            "cve_id": "CVE-2024-3094",
            "description": "Malicious code in XZ Utils compression library leading to unauthorized SSH authentication bypass.",
            "cpe_vendor": "tukaani",
            "cpe_product": "xz",
        }
        response = self.client.post("/api/v1/explain", json=payload, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("supporting_signals", data)
        self.assertIn("counter_signals", data)
        self.assertIsInstance(data["supporting_signals"], list)

    def test_04_risk_endpoint(self):
        payload = {"predicted_severity": "CRITICAL", "epss_score": 0.75, "asset_criticality": 0.90}
        response = self.client.post("/api/v1/risk", json=payload, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["risk_score"], 0.8875)
        self.assertEqual(data["risk_band"], "CRITICAL")
        self.assertIn("risk_components", data)

    def test_05_cve_lookup_endpoint(self):
        response = self.client.get("/api/v1/cve/CVE-2023-25690", headers=self.headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["cve_id"], "CVE-2023-25690")
        self.assertIn("operational_enrichment", data)

    def test_06_analyze_endpoint_end_to_end(self):
        payload = {
            "cve_id": "CVE-2023-25690",
            "description": "An unauthenticated remote code execution vulnerability exists in Apache HTTP Server.",
            "cpe_vendor": "apache",
            "cpe_product": "http_server",
            "epss_score": 0.75,
            "asset_criticality": 0.90,
        }
        response = self.client.post("/api/v1/analyze", json=payload, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("ml_severity_prediction", data)
        self.assertIn("explainability", data)
        self.assertIn("exploitation_signals", data)
        self.assertIn("contextual_risk", data)
        self.assertIn("ssvc_prioritization", data)
        self.assertIn("pqc_audit_certificate", data)
        self.assertIn(data["ssvc_prioritization"]["priority"], ["ACT", "ATTEND", "TRACK*", "TRACK"])

    def test_07_invalid_input_rejection(self):
        payload = {"cve_id": "CVE-2025-0001", "description": "tiny"}
        response = self.client.post("/api/v1/predict", json=payload, headers=self.headers)
        self.assertEqual(response.status_code, 422)

    def test_08_target_metric_injection_shield(self):
        payload = {
            "cve_id": "CVE-2025-INJECT",
            "description": "Valid disclosure description text for testing injection shield.",
            "base_score": 9.8,
        }
        response = self.client.post("/api/v1/predict", json=payload, headers=self.headers)
        self.assertEqual(response.status_code, 400)
        data = response.json()
        self.assertEqual(data["error"]["code"], "FORBIDDEN_INPUT")

    def test_09_security_headers_present(self):
        response = self.client.get("/api/v1/health")
        self.assertIn("X-Request-ID", response.headers)
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")


if __name__ == "__main__":
    unittest.main()
