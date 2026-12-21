import shutil
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.db.models import RiskEvaluationRecord
from backend.app.main import app
from backend.app.dependencies.model import get_inference_pipeline
from src.asset_context.asset_model import AssetContext, AssetType, BusinessCriticality, EnvironmentType
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class TestFM05AssetContextIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_fm05_uploads_")
        cls._upload_patch = patch(
            "backend.app.services.upload_security.UPLOAD_BASE_DIR",
            cls.upload_tmp,
        )
        cls._upload_patch.start()
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.test_db.close()
        finally:
            cls._upload_patch.stop()
            shutil.rmtree(cls.upload_tmp, ignore_errors=True)

    def _create_asset(
        self,
        headers: dict,
        *,
        name: str,
        criticality: float,
        environment: str,
        business_criticality: str,
        internet_facing: bool,
        contains_sensitive_data: bool,
    ) -> str:
        res = self.client.post(
            "/api/v1/assets",
            headers=headers,
            json={
                "asset_name": name,
                "asset_type": "Application",
                "environment": environment,
                "business_criticality": business_criticality,
                "criticality": criticality,
                "internet_facing": internet_facing,
                "contains_sensitive_data": contains_sensitive_data,
            },
        )
        self.assertEqual(res.status_code, 201, res.text)
        return res.json()["asset_id"]

    def test_01_high_and_low_db_asset_criticality_drive_risk_engine_and_match_metadata(self):
        hdrs, user = create_authenticated_headers(
            self.client, org_name="FM05 Primary Org", role="ADMIN"
        )
        high_asset_id = self._create_asset(
            hdrs,
            name="prod-payments-core",
            criticality=0.95,
            environment="Production",
            business_criticality="Critical",
            internet_facing=True,
            contains_sensitive_data=True,
        )
        low_asset_id = self._create_asset(
            hdrs,
            name="dev-sandbox-node",
            criticality=0.20,
            environment="Development",
            business_criticality="Low",
            internet_facing=False,
            contains_sensitive_data=False,
        )

        base_req = {
            "cve_id": "CVE-2023-25690",
            "description": "HTTP request splitting vulnerability in Apache HTTP Server allows smuggling.",
            "cpe_vendor": "apache",
            "cpe_product": "http_server",
            "epss_score": 0.45,
        }

        # Notice NO asset_criticality supplied in request: must NOT silently stay at 0.50!
        r_high = self.client.post(
            "/api/v1/analyze",
            headers=hdrs,
            json=dict(base_req, asset_id=high_asset_id),
        )
        self.assertEqual(r_high.status_code, 200, r_high.text)
        d_high = r_high.json()

        r_low = self.client.post(
            "/api/v1/analyze",
            headers=hdrs,
            json=dict(base_req, asset_id=low_asset_id),
        )
        self.assertEqual(r_low.status_code, 200, r_low.text)
        d_low = r_low.json()

        # 1. Exact DB criticality and composite asset impact reached the risk engine
        self.assertEqual(d_high["input_metadata"]["asset_criticality"], 0.95)
        self.assertEqual(d_high["asset_context"]["criticality"], 0.95)
        self.assertEqual(d_high["input_metadata"]["asset_context_source"], "DATABASE_ASSET")
        self.assertTrue(d_high["input_metadata"]["is_authoritative_asset_context"])
        self.assertTrue(d_high["asset_context"]["is_authoritative"])
        self.assertEqual(
            d_high["contextual_risk"]["asset_component"],
            round(d_high["asset_context"]["composite_impact_factor"], 2),
        )

        self.assertEqual(d_low["input_metadata"]["asset_criticality"], 0.20)
        self.assertEqual(d_low["asset_context"]["criticality"], 0.20)
        self.assertEqual(d_low["input_metadata"]["asset_context_source"], "DATABASE_ASSET")
        self.assertEqual(
            d_low["contextual_risk"]["asset_component"],
            round(d_low["asset_context"]["composite_impact_factor"], 2),
        )

        # 2. Expected contextual risk difference while keeping frozen ML severity identical
        self.assertEqual(
            d_high["ml_severity_prediction"],
            d_low["ml_severity_prediction"],
        )
        self.assertGreater(
            d_high["contextual_risk"]["risk_score"],
            d_low["contextual_risk"]["risk_score"],
        )
        expected_delta = 0.25 * (
            d_high["asset_context"]["composite_impact_factor"]
            - d_low["asset_context"]["composite_impact_factor"]
        )
        actual_delta = (
            d_high["contextual_risk"]["risk_score"]
            - d_low["contextual_risk"]["risk_score"]
        )
        self.assertAlmostEqual(actual_delta, expected_delta, places=3)

        # 3. Persisted evaluation stores resolved asset_id
        db = self.test_db.SessionLocal()
        try:
            evals = (
                db.query(RiskEvaluationRecord)
                .filter(RiskEvaluationRecord.org_id == user["org_id"])
                .all()
            )
            self.assertEqual({e.asset_id for e in evals}, {high_asset_id, low_asset_id})
        finally:
            db.close()

    def test_02_regression_repro_hardcoded_050_default_is_not_used_when_asset_supplied(self):
        """Reproduces original bug: /analyze must not calculate default 0.50 risk when DB asset is 0.95."""
        hdrs, _ = create_authenticated_headers(
            self.client, org_name="FM05 Regression Repro", role="ADMIN"
        )
        crit_asset_id = self._create_asset(
            hdrs,
            name="repro-crown-jewel",
            criticality=0.95,
            environment="Production",
            business_criticality="Critical",
            internet_facing=True,
            contains_sensitive_data=True,
        )
        payload = {
            "cve_id": "CVE-2023-25690",
            "description": "HTTP request splitting flaw allowing arbitrary request injection.",
            "cpe_vendor": "apache",
            "cpe_product": "http_server",
            "epss_score": 0.40,
        }

        res_default = self.client.post("/api/v1/analyze", headers=hdrs, json=payload).json()
        res_asset = self.client.post(
            "/api/v1/analyze",
            headers=hdrs,
            json=dict(payload, asset_id=crit_asset_id),
        ).json()

        self.assertEqual(res_default["input_metadata"]["asset_criticality"], 0.50)
        self.assertEqual(res_default["input_metadata"]["asset_context_source"], "DEFAULT_FALLBACK")
        self.assertFalse(res_default["input_metadata"]["is_authoritative_asset_context"])

        self.assertEqual(res_asset["input_metadata"]["asset_criticality"], 0.95)
        self.assertEqual(res_asset["input_metadata"]["asset_context_source"], "DATABASE_ASSET")
        self.assertTrue(res_asset["input_metadata"]["is_authoritative_asset_context"])
        self.assertGreater(
            res_asset["contextual_risk"]["risk_score"],
            res_default["contextual_risk"]["risk_score"],
        )

        # Direct pipeline check: predict_advisory(..., asset_context=ctx) overrides default 0.50 scalar
        pipeline = get_inference_pipeline()
        ctx_95 = AssetContext(
            asset_id=crit_asset_id,
            asset_name="repro-crown-jewel",
            asset_type=AssetType.APPLICATION,
            environment=EnvironmentType.PRODUCTION,
            criticality=0.95,
            internet_facing=True,
            contains_sensitive_data=True,
            business_criticality=BusinessCriticality.CRITICAL,
        )
        out_direct = pipeline.predict_advisory(
            desc_text=payload["description"],
            cpe_vendor="apache",
            cpe_product="http_server",
            cve_id="CVE-2023-25690",
            epss_score=0.40,
            asset_context=ctx_95,
        )
        self.assertEqual(out_direct["input_metadata"]["asset_criticality"], 0.95)
        self.assertEqual(
            out_direct["contextual_risk"]["asset_component"],
            round(ctx_95.calculate_asset_impact_factor(), 2),
        )

    def test_03_missing_asset_rejected_and_cross_tenant_blocked(self):
        hdrs_a, user_a = create_authenticated_headers(
            self.client, org_name="FM05 Tenant A", role="ADMIN"
        )
        hdrs_b, _ = create_authenticated_headers(
            self.client, org_name="FM05 Tenant B", role="ADMIN"
        )
        asset_a = self._create_asset(
            hdrs_a,
            name="tenant-a-db",
            criticality=0.95,
            environment="Production",
            business_criticality="Critical",
            internet_facing=False,
            contains_sensitive_data=True,
        )

        req_base = {
            "cve_id": "CVE-2024-3400",
            "description": "Command injection vulnerability in edge appliance management plane.",
            "cpe_vendor": "palo_alto",
            "cpe_product": "pan_os",
            "epss_score": 0.60,
        }

        # Missing asset ID -> 404
        missing_res = self.client.post(
            "/api/v1/analyze",
            headers=hdrs_a,
            json=dict(req_base, asset_id="AST-NONEXISTENT-999"),
        )
        self.assertEqual(missing_res.status_code, 404)

        # Cross-tenant asset ID -> 404
        cross_res = self.client.post(
            "/api/v1/analyze",
            headers=hdrs_b,
            json=dict(req_base, asset_id=asset_a),
        )
        self.assertEqual(cross_res.status_code, 404)

        # Verify no evaluation records were persisted for failed lookups
        db = self.test_db.SessionLocal()
        try:
            self.assertEqual(
                db.query(RiskEvaluationRecord)
                .filter(RiskEvaluationRecord.org_id == user_a["org_id"])
                .count(),
                0,
            )
        finally:
            db.close()

    def test_04_request_metadata_cannot_override_authoritative_database_context(self):
        hdrs, _ = create_authenticated_headers(
            self.client, org_name="FM05 Override Guard Org", role="ADMIN"
        )
        asset_id = self._create_asset(
            hdrs,
            name="authoritative-prod-api",
            criticality=0.95,
            environment="Production",
            business_criticality="Critical",
            internet_facing=True,
            contains_sensitive_data=True,
        )

        # Caller attempts to downgrade criticality/environment/exposure via request payload
        res_spoof = self.client.post(
            "/api/v1/analyze",
            headers=hdrs,
            json={
                "cve_id": "CVE-2023-25690",
                "description": "HTTP request splitting vulnerability in Apache HTTP proxy.",
                "cpe_vendor": "apache",
                "cpe_product": "http_server",
                "epss_score": 0.50,
                "asset_id": asset_id,
                "asset_criticality": 0.05,
                "environment": "Development",
                "internet_facing": False,
                "contains_sensitive_data": False,
            },
        )
        self.assertEqual(res_spoof.status_code, 200, res_spoof.text)
        data = res_spoof.json()

        # Authoritative DB values win completely; request value recorded separately without overriding risk
        self.assertEqual(data["asset_context"]["criticality"], 0.95)
        self.assertEqual(data["asset_context"]["environment"], "Production")
        self.assertTrue(data["asset_context"]["internet_facing"])
        self.assertTrue(data["asset_context"]["contains_sensitive_data"])
        self.assertEqual(data["input_metadata"]["asset_criticality"], 0.95)
        self.assertEqual(data["input_metadata"]["request_supplied_asset_criticality"], 0.05)
        self.assertEqual(data["input_metadata"]["asset_context_source"], "DATABASE_ASSET")
        self.assertEqual(
            data["contextual_risk"]["asset_component"],
            round(data["asset_context"]["composite_impact_factor"], 2),
        )

    def test_05_request_fallback_when_no_asset_id_clearly_labeled_non_authoritative(self):
        hdrs, _ = create_authenticated_headers(
            self.client, org_name="FM05 Request Fallback Org", role="ADMIN"
        )
        res = self.client.post(
            "/api/v1/analyze",
            headers=hdrs,
            json={
                "cve_id": "CVE-2024-21626",
                "description": "Container escape vulnerability via leaked file descriptor.",
                "cpe_vendor": "opencontainers",
                "cpe_product": "runc",
                "epss_score": 0.30,
                "asset_criticality": 0.80,
                "environment": "Staging",
                "internet_facing": False,
                "contains_sensitive_data": True,
            },
        )
        self.assertEqual(res.status_code, 200, res.text)
        data = res.json()
        self.assertIsNone(data["input_metadata"]["asset_id"])
        self.assertEqual(data["input_metadata"]["asset_criticality"], 0.80)
        self.assertEqual(data["input_metadata"]["asset_context_source"], "REQUEST_FALLBACK")
        self.assertFalse(data["input_metadata"]["is_authoritative_asset_context"])
        self.assertEqual(data["asset_context"]["context_source"], "REQUEST_FALLBACK")
        self.assertFalse(data["asset_context"]["is_authoritative"])


if __name__ == "__main__":
    unittest.main()
