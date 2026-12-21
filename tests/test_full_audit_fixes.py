import os
import sys
import unittest

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app.core.config import settings
from backend.app.main import app
from backend.app.services.pqc_service import PQCSubsystem
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class TestFullAuditFixes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iso_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.iso_db.close()

    def test_01_cors_headers_preserved_on_rate_limit_429(self):
        orig_auth_limit = settings.AUTH_RATE_LIMIT_REQUESTS
        try:
            settings.AUTH_RATE_LIMIT_REQUESTS = 1
            mw = app.middleware_stack
            while mw is not None:
                if hasattr(mw, "auth_requests"):
                    mw.auth_requests.clear()
                    break
                mw = getattr(mw, "app", None)

            headers = {"Origin": "http://localhost:3000"}
            r1 = self.client.post(
                "/api/v1/auth/login",
                json={"email": "nobody@example.com", "password": "BadPassword!123"},
                headers=headers,
            )
            r2 = self.client.post(
                "/api/v1/auth/login",
                json={"email": "nobody@example.com", "password": "BadPassword!123"},
                headers=headers,
            )
            self.assertEqual(r1.status_code, 401)
            self.assertEqual(r2.status_code, 429)
            self.assertEqual(r2.headers.get("access-control-allow-origin"), "http://localhost:3000")
        finally:
            settings.AUTH_RATE_LIMIT_REQUESTS = orig_auth_limit
            mw = app.middleware_stack
            while mw is not None:
                if hasattr(mw, "auth_requests"):
                    mw.auth_requests.clear()
                    break
                mw = getattr(mw, "app", None)

    def test_02_decisions_persistence_and_org_isolation(self):
        org1_headers, _ = create_authenticated_headers(
            self.client, org_name="Decisions Org One", role="ADMIN"
        )
        org2_headers, _ = create_authenticated_headers(
            self.client, org_name="Decisions Org Two", role="ADMIN"
        )

        analyze_res = self.client.post(
            "/api/v1/analyze",
            headers=org1_headers,
            json={
                "cve_id": "CVE-2023-25690",
                "description": "Unauthenticated remote code execution vulnerability in HTTP proxy module.",
                "cpe_vendor": "apache",
                "cpe_product": "http_server",
                "epss_score": 0.72,
                "asset_criticality": 0.90,
            },
        )
        self.assertEqual(analyze_res.status_code, 200)

        org1_list = self.client.get("/api/v1/decisions", headers=org1_headers)
        self.assertEqual(org1_list.status_code, 200)
        rows1 = org1_list.json()
        self.assertTrue(any(r["cve_id"] == "CVE-2023-25690" for r in rows1))
        decision_id = rows1[0]["id"]

        org1_detail = self.client.get(f"/api/v1/decisions/{decision_id}", headers=org1_headers)
        self.assertEqual(org1_detail.status_code, 200)
        self.assertEqual(org1_detail.json()["cve_id"], "CVE-2023-25690")

        # Cross-org isolation: Org 2 must not see Org 1's decision
        org2_list = self.client.get("/api/v1/decisions", headers=org2_headers)
        self.assertEqual(org2_list.status_code, 200)
        self.assertFalse(any(r["id"] == decision_id for r in org2_list.json()))

        org2_detail = self.client.get(f"/api/v1/decisions/{decision_id}", headers=org2_headers)
        self.assertEqual(org2_detail.status_code, 404)

    def test_03_threat_intel_overview_honest_statuses(self):
        headers, _ = create_authenticated_headers(
            self.client, org_name="Threat Intel Org", role="SECURITY_ANALYST"
        )
        res = self.client.get("/api/v1/threat-intelligence/overview", headers=headers)
        self.assertEqual(res.status_code, 200)
        payload = res.json()
        self.assertIn("feeds", payload)
        self.assertIn("records", payload)
        feed_statuses = {f["feed"]: f["status"] for f in payload["feeds"]}
        self.assertIn("CISA KEV Catalog", feed_statuses)
        for st in feed_statuses.values():
            self.assertIn(st, {"LIVE", "CACHED", "STALE", "UNAVAILABLE"})

    def test_04_readiness_includes_threat_intel_cache_details(self):
        res = self.client.get("/api/v1/ready")
        self.assertIn(res.status_code, (200, 503))
        ti = res.json()["details"]["threat_intelligence"]
        self.assertIn("kev_loaded", ti)
        self.assertIn("epss_cached_records", ti)
        self.assertIn("nvd_cached_records", ti)

    def test_05_pqc_service_reports_honest_non_pqc_metadata(self):
        svc = PQCSubsystem()
        cert = svc.generate_signed_audit_certificate({"cve_id": "CVE-2024-0001", "score": 0.8})
        self.assertEqual(cert["integrity_verification_status"], "VALID_AUDIT_CERTIFICATE")
        self.assertFalse(cert["is_post_quantum_signature"])
        self.assertNotIn("FIPS 204 Standardized", cert["pqc_signature_algorithm"])

        verified = svc.verify_audit_certificate(
            canonical_report_hash=cert["canonical_report_hash"],
            digital_signature=cert["digital_signature"],
        )
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["status"], "INTEGRITY_VERIFIED")
        self.assertIn("not asymmetric FIPS 204 ML-DSA-65", verified["message"])


if __name__ == "__main__":
    unittest.main()
