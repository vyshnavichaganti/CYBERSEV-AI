import unittest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db.models import (
    AssetRecord,
    VulnerabilityRecord,
    ThreatIntelRecord,
    RiskEvaluationRecord,
)
from src.explainability.ranking_explainer import PrioritizationExplainer
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class TestPhase1CriticalFixes(unittest.TestCase):
    """Regression tests for verified critical bugs fixed during Phase 1 audit."""

    @classmethod
    def setUpClass(cls):
        cls.test_db = IsolatedTestDatabase(seed_demo_data=False)
        cls.client = TestClient(app)
        cls.headers, cls.user = create_authenticated_headers(cls.client, org_name="Phase1 Fixes Org", role="ADMIN")

        db = cls.test_db.SessionLocal()
        try:
            db.add(
                AssetRecord(
                    asset_id="TEST-ASSET-01",
                    org_id=cls.user["org_id"],
                    asset_name="Edge API Gateway",
                    asset_type="Web Server",
                    environment="Production",
                    criticality=0.90,
                    internet_facing=True,
                    contains_sensitive_data=True,
                    business_criticality="Critical",
                    affected_software="apache:http_server",
                    owner_team="Platform SecOps",
                    patch_available=True,
                    operating_environment="Ubuntu 22.04",
                    is_demo=True,
                )
            )
            db.add(
                VulnerabilityRecord(
                    cve_id="CVE-2023-25690",
                    description="HTTP/2 request splitting in Apache HTTP Server.",
                    vendor="apache",
                    product="http_server",
                    cvss_score=9.8,
                    cvss_severity="CRITICAL",
                    cwe_id="CWE-444",
                )
            )
            db.add(
                ThreatIntelRecord(
                    cve_id="CVE-2023-25690",
                    epss_score=0.75,
                    is_kev=True,
                    source="TEST_SEED",
                )
            )
            db.add(
                RiskEvaluationRecord(
                    org_id=cls.user["org_id"],
                    cve_id="CVE-2023-25690",
                    asset_id="TEST-ASSET-01",
                    predicted_severity="CRITICAL",
                    confidence=0.91,
                    risk_score=0.90,
                    risk_band="CRITICAL",
                    priority="ACT",
                    urgency="Immediate",
                    sla_days=2,
                )
            )
            db.commit()
        finally:
            db.close()

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()

    def test_01_recommendations_endpoint_with_asset_and_cwe(self):
        """Verify GET /api/v1/recommendations/{cve_id}?asset_id=... succeeds and resolves CWE."""
        res = self.client.get(
            "/api/v1/recommendations/CVE-2023-25690?asset_id=TEST-ASSET-01",
            headers=self.headers,
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["cve_id"], "CVE-2023-25690")
        self.assertIsNotNone(data.get("cwe_specific_mitigation"))
        self.assertEqual(data["cwe_specific_mitigation"]["cwe_id"], "CWE-444")

    def test_02_risk_get_endpoint_with_existing_evaluation(self):
        """Verify GET /api/v1/risk/{cve_id} succeeds when RiskEvaluationRecord exists."""
        res = self.client.get("/api/v1/risk/CVE-2023-25690", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["ml_derived_severity"], "CRITICAL")
        self.assertEqual(data["external_epss_score"], 0.75)
        self.assertEqual(data["contextual_asset_criticality"], 0.90)

    def test_03_post_assets_persists_affected_software_list(self):
        """Verify POST /api/v1/assets serializes affected_software list to string cleanly."""
        payload = {
            "asset_id": "TEST-ASSET-NEW",
            "asset_name": "Internal Billing Service",
            "asset_type": "Application Server",
            "environment": "Production",
            "criticality": 0.85,
            "internet_facing": False,
            "contains_sensitive_data": True,
            "business_criticality": "High",
            "affected_software": ["nginx", "openssl"],
            "owner_team": "Billing Team",
            "patch_available": True,
            "operating_environment": "Ubuntu 24.04",
            "is_simulated_demo_data": False,
        }
        res = self.client.post("/api/v1/assets", json=payload, headers=self.headers)
        self.assertEqual(res.status_code, 201)
        data = res.json()
        self.assertEqual(data["asset_id"], "TEST-ASSET-NEW")
        self.assertEqual(data["affected_software"], ["nginx", "openssl"])

    def test_04_ranking_explainer_handles_zero_positive_factors(self):
        """Verify PrioritizationExplainer does not raise IndexError when all factors are mitigating."""
        explainer = PrioritizationExplainer()
        result = explainer.explain_prioritization(
            {
                "cve_id": "CVE-2025-LOW",
                "urgency": {"urgency": "Planned"},
                "contextual_risk": {"risk_score": 0.12, "risk_band": "LOW"},
                "predicted_severity": "LOW",
                "epss_score": 0.01,
                "is_kev": False,
                "asset_context": {
                    "asset_name": "Dev Sandbox",
                    "internet_facing": False,
                    "contains_sensitive_data": False,
                    "environment": "Development",
                },
            }
        )
        self.assertEqual(result["escalating_factors"], [])
        self.assertGreater(len(result["mitigating_factors"]), 0)
        self.assertIn("Triage decision mitigated primarily by", result["plain_language_summary"])


if __name__ == "__main__":
    unittest.main()
