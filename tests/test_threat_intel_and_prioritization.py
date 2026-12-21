import os
import unittest
import json
import time
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db.models import AssetRecord, VulnerabilityAssetMapping
from src.threat_intelligence.epss_client import EPSSClient
from src.threat_intelligence.kev_client import KEVClient
from src.threat_intelligence.cwe_registry import CWERegistry
from src.asset_context.asset_model import AssetContext, AssetType, EnvironmentType, BusinessCriticality
from src.risk_engine.risk_score import calculate_contextual_risk
from src.risk_engine.prioritization_engine import (
    PrioritizationEngine,
    determine_remediation_urgency,
    generate_delayed_remediation_impact,
    RemediationUrgency
)
from src.explainability.ranking_explainer import PrioritizationExplainer
from src.risk_engine.recommendations import RecommendationEngine
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class TestThreatIntelAndPrioritization(unittest.TestCase):
    """
    Comprehensive test suite covering Threat Intelligence, Asset Context,
    Contextual Risk Engine, Prioritization Queue, Dual Explainability, and Database Persistence.
    """

    @classmethod
    def setUpClass(cls):
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)
        cls.headers, cls.user = create_authenticated_headers(cls.client, org_name="ThreatIntel Org", role="ADMIN")

        db = cls.test_db.SessionLocal()
        try:
            db.add(
                AssetRecord(
                    asset_id="TI-ORG-ASSET-01",
                    org_id=cls.user["org_id"],
                    asset_name="Org Edge Gateway",
                    asset_type="Web Server",
                    environment="Production",
                    criticality=0.95,
                    internet_facing=True,
                    contains_sensitive_data=True,
                    business_criticality="Critical",
                    affected_software="apache:http_server",
                    owner_team="SecOps",
                    patch_available=True,
                    operating_environment="Ubuntu 22.04",
                    is_demo=True,
                )
            )
            db.flush()
            db.add(
                VulnerabilityAssetMapping(
                    org_id=cls.user["org_id"],
                    cve_id="CVE-2023-25690",
                    asset_id="TI-ORG-ASSET-01",
                    status="OPEN",
                )
            )
            db.commit()
        finally:
            db.close()

        cls.epss = EPSSClient()
        cls.kev = KEVClient()
        cls.engine = PrioritizationEngine()
        cls.explainer = PrioritizationExplainer()
        cls.recs = RecommendationEngine()

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()

    # ---------------------------------------------------------
    # 1. EPSS & Threat Intelligence Tests
    # ---------------------------------------------------------
    def test_epss_valid_cve_lookup(self):
        """EPSS client returns valid probability and metadata for known CVE."""
        res = self.epss.get_epss("CVE-2023-25690")
        self.assertIn("epss_score", res)
        self.assertGreaterEqual(res["epss_score"], 0.0)
        self.assertLessEqual(res["epss_score"], 1.0)
        self.assertIn("source", res)

    def test_epss_invalid_cve_format(self):
        """EPSS client rejects invalid CVE format without fabricating numeric scores."""
        res = self.epss.get_epss("NOT-A-CVE")
        self.assertEqual(res["status"], "INVALID_CVE_ID")
        self.assertEqual(res["availability_status"], "INVALID_INPUT")
        self.assertFalse(res["epss_available"])
        self.assertIsNone(res["epss_score"])

    def test_cisa_kev_lookup_positive(self):
        """CISA KEV client detects confirmed weaponized vulnerabilities."""
        res = self.kev.lookup("CVE-2023-25690")
        # In current catalog CVE-2023-25690 is either in catalog or verified
        self.assertIn("is_kev", res)
        # Check classic known KEV: CVE-2021-44228 (Log4Shell)
        log4j = self.kev.lookup("CVE-2021-44228")
        self.assertTrue(log4j["is_kev"])
        self.assertIsNotNone(log4j["date_added"])

    def test_cisa_kev_lookup_negative(self):
        """CISA KEV client correctly returns is_kev=False for unlisted CVEs."""
        res = self.kev.lookup("CVE-1999-99999")
        self.assertFalse(res["is_kev"])
        self.assertEqual(res["status"], "NOT_IN_KEV")

    def test_cwe_registry_known_and_unknown(self):
        """CWE Registry maps weaknesses and provides safe defaults without leakage."""
        known = CWERegistry.get("CWE-79")
        self.assertTrue(known["is_known_cwe"])
        self.assertEqual(known["category"], "Injection")
        self.assertIn("mitigation", known)

        unknown = CWERegistry.get("CWE-9999")
        self.assertFalse(unknown["is_known_cwe"])
        self.assertEqual(unknown["category"], "General Flaw")

    # ---------------------------------------------------------
    # 2. Multi-Factor Asset Context Tests
    # ---------------------------------------------------------
    def test_asset_composite_exposure_calculation(self):
        """Public DMZ production assets calculate higher impact factor than internal dev assets."""
        dmz_asset = AssetContext(
            asset_id="web-prod-01",
            asset_name="Production Web Ingress",
            asset_type=AssetType.WEB_SERVER,
            environment=EnvironmentType.PRODUCTION,
            criticality=0.90,
            internet_facing=True,
            contains_sensitive_data=True,
            business_criticality=BusinessCriticality.CRITICAL
        )
        dev_asset = AssetContext(
            asset_id="dev-box-01",
            asset_name="Internal Dev Testbox",
            asset_type=AssetType.DEVELOPMENT_SYSTEM,
            environment=EnvironmentType.DEVELOPMENT,
            criticality=0.20,
            internet_facing=False,
            contains_sensitive_data=False,
            business_criticality=BusinessCriticality.LOW
        )

        dmz_factor = dmz_asset.composite_exposure_factor
        dev_factor = dev_asset.composite_exposure_factor

        self.assertGreater(dmz_factor, dev_factor)
        self.assertGreaterEqual(dmz_factor, 0.80)
        self.assertLessEqual(dev_factor, 0.45)

    # ---------------------------------------------------------
    # 3. Contextual Risk Engine & Policies
    # ---------------------------------------------------------
    def test_risk_scoring_under_alternative_policies(self):
        """Configurable risk policies correctly adjust threat vs asset weightings."""
        base_res = calculate_contextual_risk("HIGH", 0.70, 0.80, policy_name="DEFAULT_ENTERPRISE")
        threat_res = calculate_contextual_risk("HIGH", 0.70, 0.80, policy_name="THREAT_CENTRIC")
        asset_res = calculate_contextual_risk("HIGH", 0.70, 0.80, policy_name="ASSET_CENTRIC")

        self.assertIn("risk_score", base_res)
        self.assertIn("risk_score", threat_res)
        self.assertIn("risk_score", asset_res)
        self.assertGreater(threat_res["policy_weights"]["exploitation"], base_res["policy_weights"]["exploitation"])

    # ---------------------------------------------------------
    # 4. Remediation Urgency & Delayed Impact Tests
    # ---------------------------------------------------------
    def test_remediation_urgency_assignment(self):
        """Active KEV on exposed production asset receives Immediate urgency tier."""
        exposed_prod = AssetContext(
            asset_id="host-1",
            asset_name="API Gateway",
            environment=EnvironmentType.PRODUCTION,
            criticality=0.85,
            internet_facing=True,
            contains_sensitive_data=True
        )

        urgency_imm = determine_remediation_urgency(
            risk_score=0.92,
            predicted_severity="HIGH",
            epss_score=0.80,
            is_kev=True,
            asset_context=exposed_prod
        )
        self.assertEqual(urgency_imm["urgency"], RemediationUrgency.IMMEDIATE.value)
        self.assertEqual(urgency_imm["sla_days"], 2)

        # Low risk on dev box
        internal_dev = AssetContext(
            asset_id="host-2",
            asset_name="Test Sandbox",
            environment=EnvironmentType.DEVELOPMENT,
            criticality=0.10,
            internet_facing=False,
            contains_sensitive_data=False
        )
        urgency_plan = determine_remediation_urgency(
            risk_score=0.15,
            predicted_severity="LOW",
            epss_score=0.01,
            is_kev=False,
            asset_context=internal_dev
        )
        self.assertEqual(urgency_plan["urgency"], RemediationUrgency.PLANNED.value)
        self.assertEqual(urgency_plan["sla_days"], 90)

    def test_delayed_remediation_impact_statement(self):
        """Delayed impact statement uses scientifically bounded terminology."""
        dmz_asset = AssetContext(
            asset_id="dmz-app",
            asset_name="Payment Server",
            environment=EnvironmentType.PRODUCTION,
            criticality=0.95,
            internet_facing=True,
            contains_sensitive_data=True,
            patch_available=False
        )
        impact = generate_delayed_remediation_impact(
            cve_id="CVE-2024-TEST",
            predicted_severity="CRITICAL",
            epss_score=0.85,
            is_kev=True,
            urgency="Immediate",
            asset_context=dmz_asset,
            patch_available=False
        )

        stmt = impact["summary_statement"]
        # Academic Safety Check: Never claim guaranteed exploitation
        self.assertNotIn("will definitely be exploited", stmt.lower())
        self.assertTrue(impact["compensating_control_required"])
        self.assertIn("compensating_guidance", impact)

    # ---------------------------------------------------------
    # 5. Prioritization Queue & Pairwise Comparison Tests
    # ---------------------------------------------------------
    def test_prioritization_engine_ranks_context_over_raw_cvss(self):
        """
        Critical User Scenario:
        CVE-A: CVSS 9.1 (Critical), EPSS 0.01, KEV=No, Internal dev box
        CVE-B: CVSS 7.5 (High), EPSS 0.85, KEV=Yes, Public production DMZ server
        System must prioritize CVE-B above CVE-A!
        """
        asset_dev = AssetContext(
            asset_id="dev-srv",
            asset_name="Internal Test Server",
            environment=EnvironmentType.DEVELOPMENT,
            criticality=0.20,
            internet_facing=False
        )
        asset_prod = AssetContext(
            asset_id="prod-srv",
            asset_name="Internet-Facing Production Server",
            environment=EnvironmentType.PRODUCTION,
            criticality=0.90,
            internet_facing=True,
            contains_sensitive_data=True
        )

        candidates = [
            {
                "id": "cve_a",
                "cve_id": "CVE-2024-9999",
                "description": "Buffer flaw in isolated test tool",
                "predicted_severity": "CRITICAL",
                "cvss_score": 9.1,
                "epss_score": 0.01,
                "is_kev": False,
                "asset": asset_dev
            },
            {
                "id": "cve_b",
                "cve_id": "CVE-2024-8888",
                "description": "Command injection weaponized in attacks",
                "predicted_severity": "HIGH",
                "cvss_score": 7.5,
                "epss_score": 0.85,
                "is_kev": True,
                "asset": asset_prod
            }
        ]

        ranked = self.engine.rank_queue(candidates)
        top_item = ranked[0]
        second_item = ranked[1]

        self.assertEqual(top_item["cve_id"], "CVE-2024-8888")
        self.assertEqual(second_item["cve_id"], "CVE-2024-9999")
        self.assertLess(top_item["priority_rank"], second_item["priority_rank"])

    def test_pairwise_comparison_explanation(self):
        """Pairwise comparator generates clear factor contrasts."""
        item_a = {
            "cve_id": "CVE-2024-8888",
            "predicted_severity": "HIGH",
            "epss_score": 0.85,
            "is_kev": True,
            "urgency": {"urgency": "Immediate", "sla_days": 2},
            "contextual_risk": {"risk_score": 0.90, "risk_band": "CRITICAL"},
            "asset": AssetContext(asset_id="a1", asset_name="Prod Web", environment="Production", criticality=0.9, internet_facing=True)
        }
        item_b = {
            "cve_id": "CVE-2024-9999",
            "predicted_severity": "CRITICAL",
            "epss_score": 0.01,
            "is_kev": False,
            "urgency": {"urgency": "High", "sla_days": 14},
            "contextual_risk": {"risk_score": 0.45, "risk_band": "MODERATE"},
            "asset": AssetContext(asset_id="a2", asset_name="Dev Node", environment="Development", criticality=0.2, internet_facing=False)
        }

        diff = PrioritizationEngine.explain_pairwise_comparison(item_a, item_b)
        self.assertEqual(diff["higher_priority_cve"], "CVE-2024-8888")
        self.assertIn("elevating_factors", diff)
        self.assertTrue(len(diff["elevating_factors"]) > 0)

    # ---------------------------------------------------------
    # 6. Recommendation Engine Tests
    # ---------------------------------------------------------
    def test_recommendation_compensating_controls_when_unpatched(self):
        """When patch is unavailable, recommendation emphasizes compensating controls & isolation."""
        asset = AssetContext(
            asset_id="a-db",
            asset_name="Core DB",
            environment=EnvironmentType.PRODUCTION,
            criticality=0.90,
            internet_facing=True,
            patch_available=False
        )
        recs = self.recs.generate_recommendations(
            cve_id="CVE-2024-ZERO",
            predicted_severity="HIGH",
            epss_score=0.60,
            is_kev=True,
            urgency="Immediate",
            asset_context=asset,
            patch_available=False
        )

        self.assertIn("NO VENDOR PATCH CURRENTLY AVAILABLE", recs["primary_action"]["title"])
        self.assertTrue(any("Perimeter Restriction" in c for c in recs["compensating_controls"]))
        self.assertEqual(recs["threat_alert_level"], "EMERGENCY")

    # ---------------------------------------------------------
    # 7. Dual-Layer Explainability Tests
    # ---------------------------------------------------------
    def test_layer2_prioritization_explainer(self):
        """PrioritizationExplainer clearly isolates risk elevating from mitigating factors."""
        asset = AssetContext(
            asset_id="host",
            asset_name="Edge Server",
            environment=EnvironmentType.PRODUCTION,
            criticality=0.85,
            internet_facing=True,
            contains_sensitive_data=False
        )
        res = self.explainer.explain_priority(
            risk_score=0.82,
            predicted_severity="HIGH",
            epss_score=0.65,
            is_kev=True,
            asset_context=asset
        )

        self.assertIn("escalating_factors", res)
        self.assertIn("mitigating_factors", res)
        self.assertTrue(any("CISA KEV" in f["factor"] for f in res["escalating_factors"]))
        self.assertTrue(any("Sensitive Data" in f["factor"] for f in res["mitigating_factors"]))

    # ---------------------------------------------------------
    # 8. FastAPI Endpoints Integration Tests
    # ---------------------------------------------------------
    def test_api_threat_intelligence_endpoint(self):
        """GET /api/v1/threat-intelligence/{cve_id} returns live/cached EPSS and KEV."""
        res = self.client.get("/api/v1/threat-intelligence/CVE-2023-25690", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["cve_id"], "CVE-2023-25690")
        self.assertIn("epss", data)
        self.assertIn("cisa_kev", data)

    def test_api_assets_endpoints(self):
        """GET & POST /api/v1/assets manages enterprise asset inventory."""
        res = self.client.get("/api/v1/assets", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        self.assertGreaterEqual(len(res.json()), 1)

    def test_api_queue_endpoint(self):
        """GET /api/v1/queue retrieves prioritized triage queue."""
        res = self.client.get("/api/v1/queue", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("items", data)
        self.assertIn("summary_by_urgency", data)
        self.assertGreater(data["total_count"], 0)

    def test_api_benchmarks_endpoint(self):
        """GET /api/v1/prioritization/benchmarks returns empirical 5-strategy results."""
        res = self.client.get("/api/v1/prioritization/benchmarks", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(len(data["strategies_evaluated"]), 5)
        self.assertTrue(any("CVSS-Only" in s for s in data["strategies_evaluated"]))

    def test_api_models_endpoints(self):
        """GET /api/v1/models and comparison return production model metadata."""
        res = self.client.get("/api/v1/models", headers=self.headers)
        self.assertEqual(res.status_code, 200)
        self.assertIn("active_production_model", res.json())

        comp = self.client.get("/api/v1/models/comparison", headers=self.headers)
        self.assertEqual(comp.status_code, 200)
        self.assertIn("models", comp.json())


if __name__ == "__main__":
    unittest.main()
