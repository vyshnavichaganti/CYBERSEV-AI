"""Regression tests covering all 7 live frontend audit defect remediations."""

import os
import re
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.main import app
from src.asset_context.asset_model import AssetContext, EnvironmentType
from src.risk_engine.prioritization_engine import (
    RemediationUrgency,
    determine_remediation_urgency,
)
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers

FRONTEND_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend", "src"))


def _read_fe(rel_path: str) -> str:
    full = os.path.join(FRONTEND_ROOT, rel_path)
    with open(full, "r", encoding="utf-8") as fh:
        return fh.read()


class TestFrontendAuditDefects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.test_db = IsolatedTestDatabase(seed_demo_data=False)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()

    def test_01_audit_chain_endpoint_and_persistent_filter_options(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FE Defect1 Org", role="ADMIN")
        # Trigger a second distinct audit event
        create_res = self.client.post(
            "/api/v1/assets",
            headers=hdrs,
            json={"asset_name": "fe-defect1-srv", "asset_type": "Server", "environment": "Production"},
        )
        self.assertEqual(create_res.status_code, 201, create_res.text)

        verify_res = self.client.get("/api/v1/audit-logs/verify", headers=hdrs)
        self.assertEqual(verify_res.status_code, 200, verify_res.text)
        body = verify_res.json()
        for key in (
            "verified",
            "status",
            "org_id",
            "algorithm",
            "total_records",
            "signed_records_checked",
            "legacy_unsigned_records",
            "tampered_record_ids",
            "broken_chain_record_ids",
            "missing_key_ids",
        ):
            self.assertIn(key, body)
        self.assertTrue(body["verified"])
        self.assertEqual(body["status"], "CHAIN_VERIFIED")
        self.assertEqual(body["org_id"], user["org_id"])

        audit_tsx = _read_fe(os.path.join("app", "audit", "page.tsx"))
        api_ts = _read_fe(os.path.join("lib", "api.ts"))
        self.assertIn("verifyAuditLogChain", api_ts)
        self.assertIn("/audit-logs/verify", api_ts)
        self.assertIn("Verify Audit Chain", audit_tsx)
        self.assertIn("availableActions", audit_tsx)
        self.assertIn("tampered_record_ids", audit_tsx)
        self.assertIn("broken_chain_record_ids", audit_tsx)

    def test_02_analyze_rationale_distinguishes_unlisted_kev_from_kev_listed(self):
        prod_exposed = AssetContext(
            asset_id="ast-fe-02",
            asset_name="Exposed Prod App",
            environment=EnvironmentType.PRODUCTION,
            criticality=0.90,
            internet_facing=True,
            contains_sensitive_data=True,
        )

        # Unlisted KEV + high risk + high EPSS -> Immediate SLA preserved, NO false KEV claim
        imm_no_kev = determine_remediation_urgency(
            risk_score=0.895,
            predicted_severity="HIGH",
            epss_score=0.95,
            is_kev=False,
            asset_context=prod_exposed,
        )
        self.assertEqual(imm_no_kev["urgency"], RemediationUrgency.IMMEDIATE.value)
        self.assertEqual(imm_no_kev["sla_days"], 2)
        self.assertNotIn("Active exploitation documented in CISA KEV", imm_no_kev["rationale"])
        self.assertIn("not listed in CISA KEV", imm_no_kev["rationale"])
        self.assertIn("FIRST EPSS", imm_no_kev["rationale"])

        # KEV listed -> explicitly cites CISA KEV active exploitation
        imm_kev = determine_remediation_urgency(
            risk_score=0.92,
            predicted_severity="HIGH",
            epss_score=0.80,
            is_kev=True,
            asset_context=prod_exposed,
        )
        self.assertEqual(imm_kev["urgency"], RemediationUrgency.IMMEDIATE.value)
        self.assertIn("Active exploitation documented in CISA KEV", imm_kev["rationale"])

        # Urgent tier without KEV -> explicitly notes not listed in CISA KEV
        urg_no_kev = determine_remediation_urgency(
            risk_score=0.68,
            predicted_severity="HIGH",
            epss_score=0.15,
            is_kev=False,
            asset_context=prod_exposed,
        )
        self.assertEqual(urg_no_kev["urgency"], RemediationUrgency.URGENT.value)
        self.assertNotIn("Active exploitation documented in CISA KEV", urg_no_kev["rationale"])
        self.assertIn("not listed in CISA KEV", urg_no_kev["rationale"])

        # Full /api/v1/analyze contract check with UNLISTED KEV and high EPSS
        hdrs, _ = create_authenticated_headers(self.client, org_name="FE Defect2 Org", role="ADMIN")
        with patch(
            "src.threat_intelligence.kev_client.KEVClient.lookup",
            return_value={
                "cve_id": "CVE-2021-44228",
                "is_kev": False,
                "status": "NOT_LISTED",
                "is_live_data": False,
            },
        ), patch(
            "src.threat_intelligence.epss_client.EPSSClient.get_score",
            return_value={
                "cve_id": "CVE-2021-44228",
                "epss_score": 0.99,
                "epss_percentile": 0.99,
                "source": "TEST",
                "status": "AVAILABLE_CACHED",
                "is_live_data": False,
            },
        ):
            res = self.client.post(
                "/api/v1/analyze",
                headers=hdrs,
                json={
                    "cve_id": "CVE-2021-44228",
                    "description": "Apache Log4j2 JNDI remote code execution vulnerability.",
                    "cpe_vendor": "apache",
                    "cpe_product": "log4j",
                    "asset_criticality": 0.90,
                    "environment": "Production",
                    "internet_facing": True,
                },
            )
            self.assertEqual(res.status_code, 200, res.text)
            rationale = res.json()["remediation_urgency"]["rationale"]
            self.assertNotIn("Active exploitation documented in CISA KEV", rationale)
            self.assertIn("not listed in CISA KEV", rationale)

    def test_03_health_page_remains_intentionally_auth_protected(self):
        shell_tsx = _read_fe(os.path.join("components", "layout", "Shell.tsx"))
        health_tsx = _read_fe(os.path.join("app", "health", "page.tsx"))
        # Only '/' and '/login' are public; /health remains protected so /ready and /metrics/json telemetry stay behind auth
        self.assertIn("const isPublicRoute = pathname === '/' || pathname === '/login';", shell_tsx)
        self.assertIn("if (authStatus !== 'authenticated') return;", health_tsx)
        # Backend public liveness endpoint used by Header badge stays reachable
        self.assertEqual(self.client.get("/api/v1/health").status_code, 200)

    def test_04_mobile_header_prevents_brand_clipping_at_390px(self):
        header_tsx = _read_fe(os.path.join("components", "layout", "Header.tsx"))
        self.assertIn("CYBERSEV-AI", header_tsx)
        self.assertIn('className="shrink-0"', header_tsx)
        self.assertIn("max-w-[54px]", header_tsx)

    def test_05_dashboard_kev_freshness_matches_kev_loaded_state(self):
        hdrs, _ = create_authenticated_headers(self.client, org_name="FE Defect5 Org", role="ADMIN")
        with patch(
            "src.threat_intelligence.kev_client.KEVClient.get_summary",
            return_value={
                "is_loaded": False,
                "last_synced_at": None,
                "catalog_released_at": None,
                "sync_status": "UNINITIALIZED",
            },
        ):
            ov = self.client.get("/api/v1/analytics/overview", headers=hdrs)
            self.assertEqual(ov.status_code, 200, ov.text)
            df = ov.json()["data_freshness"]
            self.assertIsNone(df["last_kev_sync_at"])
            self.assertFalse(df["kev_loaded"])
            self.assertEqual(df["kev_sync_status"], "UNINITIALIZED")

        dashboard_tsx = _read_fe(os.path.join("app", "dashboard", "page.tsx"))
        self.assertIn("ov.data_freshness.kev_loaded", dashboard_tsx)
        self.assertIn("Not synced locally yet (Unavailable)", dashboard_tsx)

    def test_06_assets_edit_and_detail_filter_unknown_placeholder(self):
        hdrs, _ = create_authenticated_headers(self.client, org_name="FE Defect6 Org", role="ADMIN")
        create_res = self.client.post(
            "/api/v1/assets",
            headers=hdrs,
            json={"asset_name": "fe-defect6-blank-sw", "asset_type": "Server", "affected_software": []},
        )
        self.assertEqual(create_res.status_code, 201, create_res.text)
        asset_id = create_res.json()["asset_id"]
        patch_res = self.client.patch(
            f"/api/v1/assets/{asset_id}",
            headers=hdrs,
            json={"business_unit": "Core Platform", "affected_software": []},
        )
        self.assertEqual(patch_res.status_code, 200, patch_res.text)

        assets_tsx = _read_fe(os.path.join("app", "assets", "page.tsx"))
        self.assertEqual(assets_tsx.count("!== 'unknown'"), 3)

    def test_07_login_form_fields_have_accessible_labels_ids_names_and_autocomplete(self):
        login_tsx = _read_fe(os.path.join("app", "login", "page.tsx"))
        for field_id, field_name, ac in [
            ("login-org-name", "organization_name", 'autoComplete="organization"'),
            ("login-full-name", "full_name", 'autoComplete="name"'),
            ("login-email", "email", 'autoComplete="email"'),
            ("login-password", "password", "current-password"),
        ]:
            self.assertIn(f'htmlFor="{field_id}"', login_tsx)
            self.assertIn(f'id="{field_id}"', login_tsx)
            self.assertIn(f'name="{field_name}"', login_tsx)
            self.assertIn(ac, login_tsx)
        self.assertIsNotNone(re.search(r"new-password", login_tsx))
