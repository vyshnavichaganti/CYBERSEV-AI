import json
import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timezone
from unittest.mock import patch
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db.models import AuditLogRecord, RiskEvaluationRecord, VulnerabilityRecord
from backend.app.services.audit_service import sanitize_audit_metadata
from scripts.run_offline_inference import CyberSevInferencePipeline
from src.threat_intelligence.epss_client import EPSSClient
from src.threat_intelligence.kev_client import KEVClient
from src.threat_intelligence.nvd_client import NVDClient
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


class _MockResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self):
        return self._payload


class TestPhase2Foundation(unittest.TestCase):
    """Comprehensive Phase 2 tests: migrations, auth, RBAC, org isolation, NVD/EPSS/KEV, ML artifacts, audit logs."""

    @classmethod
    def setUpClass(cls):
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()

    # ------------------------------------------------------------------
    # 1. Database Migrations (Alembic)
    # ------------------------------------------------------------------
    def test_01_alembic_upgrade_preserves_data_and_downgrade_is_reversible(self):
        fd, mig_db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            # Create a Phase-1 style SQLite database with pre-existing records
            conn = sqlite3.connect(mig_db_path)
            conn.execute(
                "CREATE TABLE vulnerabilities (cve_id VARCHAR(50) PRIMARY KEY, description TEXT NOT NULL, vendor VARCHAR(100), product VARCHAR(100), cvss_score FLOAT, cvss_severity VARCHAR(20), cwe_id VARCHAR(50), published_date VARCHAR(50), created_at FLOAT)"
            )
            conn.execute(
                "INSERT INTO vulnerabilities (cve_id, description, vendor, product, cvss_score, cvss_severity) VALUES ('CVE-2023-99901', 'Legacy flaw', 'acme', 'app', 8.1, 'HIGH')"
            )
            conn.execute(
                "CREATE TABLE assets (asset_id VARCHAR(100) PRIMARY KEY, asset_name VARCHAR(200) NOT NULL, asset_type VARCHAR(50), environment VARCHAR(50), criticality FLOAT, internet_facing BOOLEAN, contains_sensitive_data BOOLEAN, business_criticality VARCHAR(20), affected_software VARCHAR(255), owner_team VARCHAR(100), patch_available BOOLEAN, operating_environment VARCHAR(150), is_demo BOOLEAN, created_at FLOAT)"
            )
            conn.execute(
                "INSERT INTO assets (asset_id, asset_name, environment, criticality) VALUES ('LEGACY-ASSET-1', 'Legacy Host', 'Production', 0.8)"
            )
            conn.commit()
            conn.close()

            cfg = Config(os.path.abspath("alembic.ini"))
            cfg.set_main_option("sqlalchemy.url", f"sqlite:///{mig_db_path}")

            command.upgrade(cfg, "head")

            conn = sqlite3.connect(mig_db_path)
            vulns = conn.execute("SELECT cve_id FROM vulnerabilities").fetchall()
            assets = conn.execute("SELECT asset_id, org_id FROM assets").fetchall()
            orgs = conn.execute("SELECT id FROM organizations").fetchall()
            conn.close()

            self.assertEqual(vulns, [("CVE-2023-99901",)])
            self.assertEqual(assets, [("LEGACY-ASSET-1", "org-default")])
            self.assertEqual(orgs, [("org-default",)])

            # Verify downgrade is cleanly reversible and re-upgradeable
            command.downgrade(cfg, "base")
            command.upgrade(cfg, "head")
        finally:
            if os.path.exists(mig_db_path):
                os.remove(mig_db_path)

    # ------------------------------------------------------------------
    # 2. Authentication, RBAC & Cross-Organization Isolation
    # ------------------------------------------------------------------
    def test_02_unauthenticated_requests_rejected_401(self):
        for method, path, body in [
            ("GET", "/api/v1/assets", None),
            ("GET", "/api/v1/queue", None),
            ("GET", "/api/v1/audit-logs", None),
            ("POST", "/api/v1/predict", {"description": "Remote code execution vulnerability in server."}),
            ("POST", "/api/v1/analyze", {"cve_id": "CVE-2023-25690", "description": "Remote code execution vulnerability."}),
        ]:
            res = self.client.get(path) if method == "GET" else self.client.post(path, json=body)
            self.assertEqual(res.status_code, 401, f"Expected 401 for {method} {path}, got {res.status_code}")

    def test_03_auth_registration_login_and_rbac(self):
        admin_h, admin_user = create_authenticated_headers(self.client, org_name="Alpha Corp", role="ADMIN")
        analyst_h, _ = create_authenticated_headers(self.client, org_name="Beta Corp", role="SECURITY_ANALYST")
        viewer_h, _ = create_authenticated_headers(self.client, org_name="Gamma Corp", role="VIEWER")

        # Me endpoint returns user + org context
        me_res = self.client.get("/api/v1/auth/me", headers=admin_h)
        self.assertEqual(me_res.status_code, 200)
        self.assertEqual(me_res.json()["org_id"], admin_user["org_id"])

        # Invalid login fails with 401
        bad_login = self.client.post(
            "/api/v1/auth/login",
            json={"email": admin_user["email"], "password": "WrongPassword123"},
        )
        self.assertEqual(bad_login.status_code, 401)

        # VIEWER cannot create assets, run analyze/predict, or read audit logs
        self.assertEqual(
            self.client.post(
                "/api/v1/assets",
                headers=viewer_h,
                json={"asset_id": "V-ASSET-1", "asset_name": "Viewer Host"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/analyze",
                headers=viewer_h,
                json={"cve_id": "CVE-2023-25690", "description": "Remote code execution flaw in server."},
            ).status_code,
            403,
        )
        self.assertEqual(self.client.get("/api/v1/audit-logs", headers=viewer_h).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/assets", headers=viewer_h).status_code, 200)

        # SECURITY_ANALYST can analyze & read queue, but cannot create assets or read admin audit logs
        self.assertEqual(
            self.client.post(
                "/api/v1/analyze",
                headers=analyst_h,
                json={"cve_id": "CVE-2023-25690", "description": "Remote code execution flaw in HTTP server.", "epss_score": 0.75},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/assets",
                headers=analyst_h,
                json={"asset_id": "A-ASSET-1", "asset_name": "Analyst Host"},
            ).status_code,
            403,
        )
        self.assertEqual(self.client.get("/api/v1/audit-logs", headers=analyst_h).status_code, 403)

    def test_04_cross_organization_isolation(self):
        org_a_headers, org_a_user = create_authenticated_headers(self.client, org_name="Org Alpha", role="ADMIN")
        org_b_headers, org_b_user = create_authenticated_headers(self.client, org_name="Org Beta", role="ADMIN")
        self.assertNotEqual(org_a_user["org_id"], org_b_user["org_id"])

        # Org A creates an asset
        res_a = self.client.post(
            "/api/v1/assets",
            headers=org_a_headers,
            json={
                "asset_id": "ALPHA-EDGE-01",
                "asset_name": "Alpha Public Gateway",
                "environment": "Production",
                "criticality": 0.95,
                "internet_facing": True,
                "affected_software": ["nginx"],
            },
        )
        self.assertEqual(res_a.status_code, 201)

        # Org B cannot list, read, or overwrite Org A's asset (FM-16: same asset_id in Org B stays isolated)
        list_b = self.client.get("/api/v1/assets", headers=org_b_headers).json()
        self.assertFalse(any(a["asset_id"] == "ALPHA-EDGE-01" for a in list_b))
        self.assertEqual(self.client.get("/api/v1/assets/ALPHA-EDGE-01", headers=org_b_headers).status_code, 404)
        self.assertEqual(
            self.client.patch(
                "/api/v1/assets/ALPHA-EDGE-01",
                headers=org_b_headers,
                json={"asset_name": "Hijack Attempt"},
            ).status_code,
            404,
        )
        # Org B registering the same asset_id creates an isolated Org-B record (201), never touching Org A's
        res_b = self.client.post(
            "/api/v1/assets",
            headers=org_b_headers,
            json={"asset_id": "ALPHA-EDGE-01", "asset_name": "Beta Isolated Edge"},
        )
        self.assertEqual(res_b.status_code, 201)
        self.assertEqual(
            self.client.get("/api/v1/assets/ALPHA-EDGE-01", headers=org_a_headers).json()["asset_name"],
            "Alpha Public Gateway",
        )

        # Org B cannot see Org A's audit logs (only its own org's records)
        logs_a = self.client.get("/api/v1/audit-logs", headers=org_a_headers).json()
        logs_b = self.client.get("/api/v1/audit-logs", headers=org_b_headers).json()
        self.assertTrue(any(l["resource_id"] == "ALPHA-EDGE-01" for l in logs_a))
        self.assertTrue(all(l.get("org_id") == org_a_user["org_id"] for l in logs_a))
        self.assertTrue(all(l.get("org_id") == org_b_user["org_id"] for l in logs_b))
        self.assertIn("Alpha Public Gateway", str(logs_a))
        self.assertNotIn("Alpha Public Gateway", str(logs_b))
        self.assertIn("Beta Isolated Edge", str(logs_b))
        self.assertNotIn("Beta Isolated Edge", str(logs_a))

    # ------------------------------------------------------------------
    # 3. ML Startup Artifact Loading & Integrity Verification
    # ------------------------------------------------------------------
    def test_05_ml_pipeline_loads_serialized_artifacts_and_rejects_tampering(self):
        t0 = time.time()
        pipeline = CyberSevInferencePipeline()
        elapsed_ms = (time.time() - t0) * 1000.0
        self.assertEqual(len(pipeline.feature_names), 10267)
        self.assertLess(elapsed_ms, 5000.0)

        # Deterministic output
        r1 = pipeline.predict_advisory("Remote code execution in Apache HTTP server.", cpe_vendor="apache", cpe_product="http_server")
        r2 = pipeline.predict_advisory("Remote code execution in Apache HTTP server.", cpe_vendor="apache", cpe_product="http_server")
        self.assertEqual(r1["ml_severity_prediction"], r2["ml_severity_prediction"])

        # Missing or checksum-mismatched artifacts fail safely
        tmp_dir = tempfile.mkdtemp()
        try:
            with self.assertRaises(FileNotFoundError):
                CyberSevInferencePipeline(models_dir=tmp_dir)

            for fname in ("exp3_lr_combined_balanced.joblib", "preprocessing_pipeline.joblib", "artifacts_manifest.json"):
                shutil.copy2(os.path.join("models", fname), os.path.join(tmp_dir, fname))
            manifest_path = os.path.join(tmp_dir, "artifacts_manifest.json")
            with open(manifest_path, "r", encoding="utf-8") as f:
                bad_manifest = json.load(f)
            bad_manifest["artifacts"]["preprocessing"]["sha256"] = "0" * 64
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(bad_manifest, f)

            with self.assertRaises(RuntimeError):
                CyberSevInferencePipeline(models_dir=tmp_dir)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # 4. NVD API 2.0 Client (Mocked Live, Pagination, Cache, Unavailable)
    # ------------------------------------------------------------------
    def test_06_nvd_client_live_cache_pagination_and_unavailable_distinction(self):
        db = self.test_db.SessionLocal()
        try:
            nvd_payload = {
                "totalResults": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2025-55555",
                            "published": "2025-05-01T00:00:00.000",
                            "lastModified": "2025-05-02T00:00:00.000",
                            "descriptions": [{"lang": "en", "value": "Arbitrary file read in Example Server."}],
                            "metrics": {
                                "cvssMetricV31": [
                                    {"type": "Primary", "cvssData": {"baseScore": 8.2, "baseSeverity": "HIGH"}}
                                ]
                            },
                            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-22"}]}],
                            "configurations": [
                                {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:example:server:1.0:*:*:*:*:*:*:*"}]}]}
                            ],
                        }
                    }
                ],
            }

            client = NVDClient(api_key="dummy-key", min_interval_seconds=0.0, max_retries=1, backoff_base_seconds=0.01)

            # Live fetch -> caches in DB
            with patch("httpx.Client.get", return_value=_MockResponse(200, nvd_payload)):
                live_res = client.get_cve("CVE-2025-55555", db=db)
            self.assertEqual(live_res["availability_status"], "FETCHED")
            self.assertTrue(live_res["is_live_data"])
            self.assertEqual(live_res["cvss_score"], 8.2)
            self.assertEqual(live_res["cwe_id"], "CWE-22")
            self.assertEqual(live_res["cpe_vendor"], "example")

            # Subsequent fetch hits fresh DB cache without HTTP call
            cached_res = client.get_cve("CVE-2025-55555", db=db)
            self.assertEqual(cached_res["availability_status"], "CACHED")
            self.assertFalse(cached_res["is_live_data"])

            # Force refresh while NVD is unreachable -> stale cache fallback
            with patch("httpx.Client.get", side_effect=RuntimeError("network down")):
                stale_res = client.get_cve("CVE-2025-55555", db=db, force_refresh=True)
            self.assertEqual(stale_res["availability_status"], "STALE_CACHE_FALLBACK")
            self.assertTrue(stale_res["is_stale"])
            self.assertFalse(stale_res["is_live_data"])

            # Uncached CVE when NVD returns 0 results -> NOT_FOUND
            with patch("httpx.Client.get", return_value=_MockResponse(200, {"totalResults": 0, "vulnerabilities": []})):
                not_found = client.get_cve("CVE-2025-66666", db=db)
            self.assertEqual(not_found["availability_status"], "NOT_FOUND")
            self.assertIsNone(not_found["description"])

            # Uncached CVE when NVD fails -> UNAVAILABLE
            with patch("httpx.Client.get", side_effect=TimeoutError("timeout")):
                unavail = client.get_cve("CVE-2025-77777", db=db)
            self.assertEqual(unavail["availability_status"], "UNAVAILABLE")
            self.assertIsNone(unavail["description"])

            # Pagination fetches across multiple pages
            page1 = _MockResponse(200, {"totalResults": 2, "vulnerabilities": [nvd_payload["vulnerabilities"][0]]})
            page2_item = json.loads(json.dumps(nvd_payload["vulnerabilities"][0]))
            page2_item["cve"]["id"] = "CVE-2025-55556"
            page2 = _MockResponse(200, {"totalResults": 2, "vulnerabilities": [page2_item]})
            with patch("httpx.Client.get", side_effect=[page1, page2]):
                paged = client.fetch_cves_paginated(keyword_search="example", results_per_page=1, max_pages=3)
            self.assertEqual(paged["availability_status"], "FETCHED")
            self.assertEqual(len(paged["items"]), 2)
        finally:
            db.close()

    # ------------------------------------------------------------------
    # 5. EPSS & KEV Reliability (Cache Provenance, Retries, Stale Fallback)
    # ------------------------------------------------------------------
    def test_07_epss_cache_never_labeled_live_and_stale_fallback_has_status(self):
        fd, cache_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "CVE-2024-11111": {
                            "cached_timestamp": time.time() - 60,
                            "data": {"cve_id": "CVE-2024-11111", "epss_score": 0.44, "fetched_at": "2026-12-09T00:00:00Z"},
                        },
                        "CVE-2024-22222": {
                            "cached_timestamp": time.time() - (100 * 3600),
                            "data": {"cve_id": "CVE-2024-22222", "epss_score": 0.77},
                        },
                    },
                    f,
                )
            epss = EPSSClient(cache_path=cache_path, timeout_seconds=0.1, max_retries=1, backoff_base_seconds=0.01)

            # Fresh cache hit is NEVER labeled live
            fresh = epss.get_epss("CVE-2024-11111")
            self.assertEqual(fresh["source"], "FIRST_EPSS_CACHE")
            self.assertEqual(fresh["status"], "CACHED")
            self.assertTrue(fresh["cached"])
            self.assertFalse(fresh["is_live_data"])
            self.assertFalse(fresh["is_stale"])

            # Expired cache offline fallback ALWAYS includes status & is_stale=True
            with patch("httpx.Client.get", side_effect=TimeoutError("offline")):
                stale = epss.get_epss("CVE-2024-22222")
            self.assertEqual(stale["source"], "FIRST_EPSS_EXPIRED_CACHE")
            self.assertEqual(stale["status"], "STALE_CACHE_FALLBACK")
            self.assertTrue(stale["is_stale"])
            self.assertFalse(stale["is_live_data"])

            # Retry recovers from transient 503
            retry_ok = _MockResponse(200, {"data": [{"cve": "CVE-2024-33333", "epss": "0.81", "percentile": "0.95", "date": "2026-12-09"}]})
            with patch("httpx.Client.get", side_effect=[_MockResponse(503, {}), retry_ok]):
                live = epss.get_epss("CVE-2024-33333")
            self.assertEqual(live["status"], "SUCCESS")
            self.assertTrue(live["is_live_data"])
            self.assertFalse(live["cached"])
        finally:
            if os.path.exists(cache_path):
                os.remove(cache_path)

    def test_08_kev_sync_retries_and_metadata(self):
        tmp_dir = tempfile.mkdtemp()
        try:
            kev_path = os.path.join(tmp_dir, "kev.json")
            fresh_released_iso = datetime.now(timezone.utc).isoformat()
            kev_payload = {
                "title": "CISA KEV",
                "catalogVersion": fresh_released_iso[:10].replace("-", "."),
                "dateReleased": fresh_released_iso,
                "count": 1,
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-44444",
                        "vendorProject": "Acme",
                        "product": "Edge",
                        "vulnerabilityName": "Acme RCE",
                        "dateAdded": "2024-01-01",
                        "dueDate": "2024-01-15",
                        "knownRansomwareCampaignUse": "Known",
                    }
                ],
            }
            kev = KEVClient(catalog_path=kev_path, max_retries=1, backoff_base_seconds=0.01)
            with patch("httpx.Client.get", side_effect=[RuntimeError("net"), _MockResponse(200, kev_payload)]):
                ok = kev.sync_catalog(force=True)
            self.assertTrue(ok)
            self.assertTrue(kev.is_loaded)
            self.assertFalse(kev.is_stale)
            self.assertIsNotNone(kev.last_synced_at)
            lookup = kev.lookup("CVE-2024-44444")
            self.assertTrue(lookup["is_kev"])
            self.assertFalse(lookup["is_live_data"])
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # 6. Audit Logging Persistence & Secret Redaction
    # ------------------------------------------------------------------
    def test_09_audit_logs_persist_and_redact_secrets(self):
        sanitized = sanitize_audit_metadata(
            {
                "email": "user@example.com",
                "password": "my-secret-password",
                "nested": {"api_key": "12345", "access_token": "jwt-abc"},
            }
        )
        self.assertEqual(sanitized["password"], "[REDACTED]")
        self.assertEqual(sanitized["nested"]["api_key"], "[REDACTED]")
        self.assertEqual(sanitized["nested"]["access_token"], "[REDACTED]")

        admin_h, _ = create_authenticated_headers(self.client, org_name="Audit Org", role="ADMIN")
        self.client.post(
            "/api/v1/analyze",
            headers=admin_h,
            json={"cve_id": "CVE-2023-25690", "description": "Remote code execution in web server.", "epss_score": 0.75},
        )
        logs_res = self.client.get("/api/v1/audit-logs", headers=admin_h)
        self.assertEqual(logs_res.status_code, 200)
        actions = [entry["action"] for entry in logs_res.json()]
        self.assertIn("ORG_REGISTER", actions)
        self.assertIn("VULNERABILITY_ANALYZE", actions)

        # Ordinary users cannot delete/modify audit logs (no mutation endpoint)
        self.assertIn(self.client.delete("/api/v1/audit-logs", headers=admin_h).status_code, (404, 405))


if __name__ == "__main__":
    unittest.main()
