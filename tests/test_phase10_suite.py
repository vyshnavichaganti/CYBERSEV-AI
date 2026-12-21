import os
import sys
import unittest
from fastapi.testclient import TestClient

# Ensure root is in PYTHONPATH
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT_DIR)

from backend.app.main import app
from backend.app.observability.metrics import metrics_collector

class TestPhase10Suite(unittest.TestCase):
    """
    Phase 10 Observability, Readiness & Reliability Test Suite.
    """
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_01_readiness_probe_ready_status(self):
        """Verify GET /ready returns 200 OK and READY status."""
        response = self.client.get("/ready")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "READY")
        self.assertTrue(data["readiness_checks"]["model_artifact_present"])
        self.assertTrue(data["readiness_checks"]["pipeline_initialized"])

    def test_02_readiness_probe_api_prefix(self):
        """Verify GET /api/v1/ready returns 200 OK."""
        response = self.client.get("/api/v1/ready")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "READY")

    def test_03_prometheus_metrics_endpoint(self):
        """Verify GET /metrics returns text/plain Prometheus format."""
        response = self.client.get("/metrics")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/plain", response.headers.get("content-type", ""))
        content = response.text
        self.assertIn("cybersev_http_requests_total", content)
        self.assertIn("cybersev_predictions_total", content)

    def test_04_json_metrics_endpoint(self):
        """Verify GET /api/v1/metrics/json returns structured metrics dictionary."""
        response = self.client.get("/api/v1/metrics/json")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("total_requests", data)
        self.assertIn("total_predictions", data)
        self.assertIn("severity_distribution", data)
        self.assertIn("risk_band_distribution", data)

    def test_05_metrics_collector_recording(self):
        """Verify metrics_collector records request and prediction events."""
        initial_requests = metrics_collector.total_requests
        self.client.get("/api/v1/health")
        self.assertEqual(metrics_collector.total_requests, initial_requests + 1)

    def test_06_root_endpoint_metadata(self):
        """Verify GET / returns links to docs, health, ready, and metrics."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("docs", data)
        self.assertIn("health", data)
        self.assertIn("ready", data)
        self.assertIn("metrics", data)

if __name__ == "__main__":
    unittest.main()
