import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy.exc import IntegrityError

from backend.app.db.models import (
    AssetRecord,
    FindingRecord,
    IngestionJobRecord,
    SBOMDocumentRecord,
    VulnerabilityAssetMapping,
)
from backend.app.main import app
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _mock_nvd_get_cve(self, cve_id: str, db=None):
    return {
        "cve_id": cve_id,
        "description": "Mocked NVD advisory for FM-16 tenant asset tests.",
        "cvss_score": 8.4,
        "cvss_severity": "HIGH",
        "cpe_vendor": "nginx",
        "cpe_product": "nginx",
        "cwe_id": "CWE-79",
        "source": "FM16_TEST_FIXTURE",
        "availability_status": "AVAILABLE",
        "last_updated_at": "2026-12-10T00:00:00Z",
    }


def _mock_epss_batch(self, cve_ids):
    return {
        cid: {
            "cve_id": cid,
            "epss_score": 0.40,
            "epss_percentile": 0.80,
            "source": "FM16_TEST_FIXTURE",
            "status": "AVAILABLE_CACHED",
            "is_live_data": False,
            "fetched_at": "2026-12-10T00:00:00Z",
        }
        for cid in cve_ids
    }


def _mock_epss_score(self, cve_id: str, db=None):
    return _mock_epss_batch(self, [cve_id])[cve_id]


class TestFM16TenantAssetUniqueness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_fm16_uploads_")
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

    def test_01_alembic_0007_upgrade_downgrade_preserves_assets_and_enforces_composite_pk_and_fks(self):
        fd, mig_db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            cfg = Config(os.path.abspath("alembic.ini"))
            cfg.set_main_option("sqlalchemy.url", f"sqlite:///{mig_db}")
            command.upgrade(cfg, "0006_fm08_audit_certificates")

            conn = sqlite3.connect(mig_db)
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute(
                "INSERT INTO organizations (id, name, slug, is_active, created_at) "
                "VALUES ('org-a', 'Org A', 'org-a', 1, 1700000000.0), ('org-b', 'Org B', 'org-b', 1, 1700000000.0)"
            )
            conn.execute(
                "INSERT INTO assets (asset_id, org_id, asset_name, asset_type, environment, criticality, "
                "internet_facing, contains_sensitive_data, business_criticality, affected_software, "
                "owner_team, patch_available, operating_environment, status, is_demo) "
                "VALUES ('LEGACY-GW-1', 'org-a', 'edge-gw', 'Server', 'Production', 0.9, 1, 1, 'Critical', 'nginx', 'SecOps', 1, 'Linux', 'ACTIVE', 0)"
            )
            conn.execute(
                "INSERT INTO findings (id, org_id, asset_id, cve_id, package_name, scanner_source, "
                "correlation_key, correlation_confidence, status, version, first_seen_at, last_seen_at, created_at, updated_at) "
                "VALUES ('fnd-mig-1', 'org-a', 'LEGACY-GW-1', 'CVE-2023-25690', 'nginx', 'Trivy', 'k1', 1.0, 'DISCOVERED', 1, 1.0, 1.0, 1.0, 1.0)"
            )
            conn.commit()
            conn.close()

            command.upgrade(cfg, "head")

            conn = sqlite3.connect(mig_db)
            conn.execute("PRAGMA foreign_keys=ON")
            # Preserved existing asset & finding
            self.assertEqual(
                conn.execute("SELECT org_id, asset_id FROM assets").fetchall(),
                [("org-a", "LEGACY-GW-1")],
            )
            self.assertEqual(
                conn.execute("SELECT org_id, asset_id FROM findings WHERE id='fnd-mig-1'").fetchall(),
                [("org-a", "LEGACY-GW-1")],
            )

            # Same asset_id, name, and hostname now allowed in Org B
            conn.execute(
                "INSERT INTO assets (asset_id, org_id, asset_name, hostname, asset_type, environment, criticality, "
                "internet_facing, contains_sensitive_data, business_criticality, affected_software, "
                "owner_team, patch_available, operating_environment, status, is_demo) "
                "VALUES ('LEGACY-GW-1', 'org-b', 'edge-gw', 'edge.internal', 'Server', 'Production', 0.3, 0, 0, 'Low', 'nginx', 'SecOps', 1, 'Linux', 'ACTIVE', 0)"
            )
            conn.commit()

            # Cross-tenant FK prevented at DB level: org-b cannot reference an asset owned only by org-a
            conn.execute(
                "INSERT INTO assets (asset_id, org_id, asset_name, asset_type, environment, criticality, "
                "internet_facing, contains_sensitive_data, business_criticality, affected_software, "
                "owner_team, patch_available, operating_environment, status, is_demo) "
                "VALUES ('ONLY-A-99', 'org-a', 'only-a', 'Server', 'Production', 0.9, 1, 1, 'High', 'nginx', 'SecOps', 1, 'Linux', 'ACTIVE', 0)"
            )
            conn.commit()
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO findings (id, org_id, asset_id, cve_id, package_name, scanner_source, "
                    "correlation_key, correlation_confidence, status, version, first_seen_at, last_seen_at, created_at, updated_at) "
                    "VALUES ('fnd-bad', 'org-b', 'ONLY-A-99', 'CVE-2023-25690', 'nginx', 'Trivy', 'kbad', 1.0, 'DISCOVERED', 1, 1.0, 1.0, 1.0, 1.0)"
                )
                conn.commit()
            conn.rollback()

            # Remove Org B's duplicate 'LEGACY-GW-1' before testing reversible downgrade
            conn.execute("DELETE FROM assets WHERE org_id='org-b' AND asset_id='LEGACY-GW-1'")
            conn.commit()
            conn.close()

            command.downgrade(cfg, "0006_fm08_audit_certificates")
            conn = sqlite3.connect(mig_db)
            self.assertEqual(
                conn.execute("SELECT org_id, asset_id FROM assets WHERE asset_id='LEGACY-GW-1'").fetchall(),
                [("org-a", "LEGACY-GW-1")],
            )
            conn.close()
        finally:
            try:
                conn.close()
            except Exception:
                pass
            if os.path.exists(mig_db):
                os.unlink(mig_db)

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_score", new=_mock_epss_score)
    def test_02_same_asset_id_name_hostname_across_orgs_and_fm05_fm06_isolation(self):
        """ADV-SEC-02 + FM-05/FM-06 regression when two organizations share identical asset_id."""
        hdrs_a, user_a = create_authenticated_headers(self.client, org_name="FM16 Org Alpha", role="ADMIN")
        hdrs_b, user_b = create_authenticated_headers(self.client, org_name="FM16 Org Beta", role="ADMIN")

        shared_id = "PROD-GW-01"
        r_a = self.client.post(
            "/api/v1/assets",
            headers=hdrs_a,
            json={
                "asset_id": shared_id,
                "asset_name": "Edge Gateway",
                "hostname": "gw.internal",
                "asset_type": "Application",
                "environment": "Production",
                "business_criticality": "Critical",
                "criticality": 0.95,
                "internet_facing": True,
                "contains_sensitive_data": True,
            },
        )
        self.assertEqual(r_a.status_code, 201, r_a.text)

        # Same asset_id, asset_name, and hostname in Org B MUST succeed (201) without touching Org A
        r_b = self.client.post(
            "/api/v1/assets",
            headers=hdrs_b,
            json={
                "asset_id": shared_id,
                "asset_name": "Edge Gateway",
                "hostname": "gw.internal",
                "asset_type": "Application",
                "environment": "Development",
                "business_criticality": "Low",
                "criticality": 0.20,
                "internet_facing": False,
                "contains_sensitive_data": False,
            },
        )
        self.assertEqual(r_b.status_code, 201, r_b.text)
        self.assertEqual(r_b.json()["org_id"], user_b["org_id"])
        self.assertEqual(r_a.json()["asset_id"], r_b.json()["asset_id"])

        # FM-05 regression: /analyze uses EACH tenant's own PROD-GW-01 AssetContext (0.95 vs 0.20)
        analyze_req = {
            "cve_id": "CVE-2023-25690",
            "asset_id": shared_id,
            "description": "HTTP request splitting vulnerability in nginx edge proxy.",
            "cpe_vendor": "nginx",
            "cpe_product": "nginx",
            "epss_score": 0.40,
        }
        az_a = self.client.post("/api/v1/analyze", headers=hdrs_a, json=analyze_req)
        az_b = self.client.post("/api/v1/analyze", headers=hdrs_b, json=analyze_req)
        self.assertEqual(az_a.status_code, 200, az_a.text)
        self.assertEqual(az_b.status_code, 200, az_b.text)
        self.assertEqual(az_a.json()["asset_context"]["criticality"], 0.95)
        self.assertEqual(az_b.json()["asset_context"]["criticality"], 0.20)
        self.assertGreater(
            az_a.json()["contextual_risk"]["risk_score"],
            az_b.json()["contextual_risk"]["risk_score"],
        )

        # Ingest Trivy scan ONLY in Org A for PROD-GW-01 + triage -> FM-06 active count stays tenant-isolated
        trivy_a = {
            "SchemaVersion": 2,
            "ArtifactName": "Edge Gateway",
            "Results": [
                {
                    "Target": "nginx",
                    "Type": "deb",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2023-25690",
                            "PkgName": "nginx",
                            "InstalledVersion": "1.22.0",
                            "FixedVersion": "1.24.0",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
        up_a = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_a,
            data={"asset_id": shared_id},
            files={"file": ("a.json", json.dumps(trivy_a), "application/json")},
        )
        self.assertEqual(up_a.status_code, 202, up_a.text)

        det_a = self.client.get(f"/api/v1/assets/{shared_id}", headers=hdrs_a).json()
        det_b = self.client.get(f"/api/v1/assets/{shared_id}", headers=hdrs_b).json()
        ov_a = self.client.get("/api/v1/analytics/overview", headers=hdrs_a).json()
        ov_b = self.client.get("/api/v1/analytics/overview", headers=hdrs_b).json()

        self.assertEqual(det_a["open_findings_count"], 1)
        self.assertEqual(ov_a["open_findings"], 1)
        self.assertEqual(det_b["open_findings_count"], 0)
        self.assertEqual(ov_b["open_findings"], 0)
        self.assertEqual(det_a["scan_count"], 1)
        self.assertEqual(det_b["scan_count"], 0)

        # Org B updating & archiving its own PROD-GW-01 leaves Org A's untouched
        p_b = self.client.patch(
            f"/api/v1/assets/{shared_id}",
            headers=hdrs_b,
            json={"location": "eu-central-1"},
        )
        self.assertEqual(p_b.status_code, 200)
        d_b = self.client.delete(f"/api/v1/assets/{shared_id}", headers=hdrs_b)
        self.assertEqual(d_b.status_code, 200)

        a_after = self.client.get(f"/api/v1/assets/{shared_id}", headers=hdrs_a).json()
        self.assertEqual(a_after["status"], "ACTIVE")
        self.assertEqual(a_after["criticality"], 0.95)
        self.assertEqual(a_after["open_findings_count"], 1)

    def test_03_same_org_duplicates_and_db_constraints_and_archive_reuse(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM16 SameOrg Dup", role="ADMIN")
        r1 = self.client.post(
            "/api/v1/assets",
            headers=hdrs,
            json={
                "asset_id": "SAME-ORG-1",
                "asset_name": "billing-api",
                "hostname": "billing.internal",
                "asset_type": "Application",
                "environment": "Production",
            },
        )
        self.assertEqual(r1.status_code, 201, r1.text)

        # Duplicate explicit asset_id in same org -> 409 Conflict (never silently overwrites)
        dup_id = self.client.post(
            "/api/v1/assets",
            headers=hdrs,
            json={
                "asset_id": "SAME-ORG-1",
                "asset_name": "billing-api-renamed",
                "hostname": "billing-renamed.internal",
                "asset_type": "Application",
                "environment": "Production",
            },
        )
        self.assertEqual(dup_id.status_code, 409)
        orig = self.client.get("/api/v1/assets/SAME-ORG-1", headers=hdrs).json()
        self.assertEqual(orig["asset_name"], "billing-api")

        # Duplicate asset_name with different asset_id -> 409
        dup_name = self.client.post(
            "/api/v1/assets",
            headers=hdrs,
            json={
                "asset_id": "SAME-ORG-2",
                "asset_name": "billing-api",
                "hostname": "billing-2.internal",
                "asset_type": "Application",
                "environment": "Production",
            },
        )
        self.assertEqual(dup_name.status_code, 409)

        # Duplicate hostname with different asset_name -> 409
        dup_host = self.client.post(
            "/api/v1/assets",
            headers=hdrs,
            json={
                "asset_id": "SAME-ORG-3",
                "asset_name": "billing-api-v2",
                "hostname": "billing.internal",
                "asset_type": "Application",
                "environment": "Production",
            },
        )
        self.assertEqual(dup_host.status_code, 409)

        # DB-level uniqueness check: direct insert of same (org_id, asset_id) fails IntegrityError
        db = self.test_db.SessionLocal()
        try:
            db.add(
                AssetRecord(
                    asset_id="SAME-ORG-1",
                    org_id=user["org_id"],
                    asset_name="other-name",
                    environment="Production",
                    status="ACTIVE",
                )
            )
            with self.assertRaises(IntegrityError):
                db.commit()
            db.rollback()
        finally:
            db.close()

        # Archiving releases partial unique index so name & hostname can be reused cleanly
        arch = self.client.delete("/api/v1/assets/SAME-ORG-1", headers=hdrs)
        self.assertEqual(arch.status_code, 200)
        reused = self.client.post(
            "/api/v1/assets",
            headers=hdrs,
            json={
                "asset_id": "SAME-ORG-REPLACEMENT",
                "asset_name": "billing-api",
                "hostname": "billing.internal",
                "asset_type": "Application",
                "environment": "Production",
            },
        )
        self.assertEqual(reused.status_code, 201, reused.text)

    def test_04_concurrent_duplicate_creation_same_org_never_500s(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM16 Race Org", role="ADMIN")
        barrier = threading.Barrier(4)
        results: list[int] = []
        lock = threading.Lock()

        def _worker(idx: int):
            barrier.wait()
            res = self.client.post(
                "/api/v1/assets",
                headers=hdrs,
                json={
                    "asset_name": "concurrent-core-service",
                    "hostname": "concurrent-core.internal",
                    "asset_type": "Application",
                    "environment": "Production",
                },
            )
            with lock:
                results.append(res.status_code)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)

        self.assertEqual(len(results), 4)
        self.assertTrue(all(code in (201, 409) for code in results), f"Unexpected codes: {results}")
        self.assertEqual(results.count(201), 1, f"Expected exactly 1 winner, got {results}")

        db = self.test_db.SessionLocal()
        try:
            cnt = (
                db.query(AssetRecord)
                .filter(
                    AssetRecord.org_id == user["org_id"],
                    AssetRecord.asset_name == "concurrent-core-service",
                    AssetRecord.status != "ARCHIVED",
                )
                .count()
            )
            self.assertEqual(cnt, 1)
        finally:
            db.close()

    def test_05_cross_tenant_lookup_update_delete_and_relationship_preservation(self):
        hdrs_a, user_a = create_authenticated_headers(self.client, org_name="FM16 Own A", role="ADMIN")
        hdrs_b, _ = create_authenticated_headers(self.client, org_name="FM16 Own B", role="ADMIN")

        res_a = self.client.post(
            "/api/v1/assets",
            headers=hdrs_a,
            json={
                "asset_id": "EXCLUSIVE-A-01",
                "asset_name": "exclusive-ledger",
                "asset_type": "Database",
                "environment": "Production",
            },
        )
        self.assertEqual(res_a.status_code, 201)

        # Cross-tenant GET, PATCH, DELETE, findings lookup, analyze must fail 404
        self.assertEqual(self.client.get("/api/v1/assets/EXCLUSIVE-A-01", headers=hdrs_b).status_code, 404)
        self.assertEqual(
            self.client.patch(
                "/api/v1/assets/EXCLUSIVE-A-01", headers=hdrs_b, json={"location": "hijacked"}
            ).status_code,
            404,
        )
        self.assertEqual(self.client.delete("/api/v1/assets/EXCLUSIVE-A-01", headers=hdrs_b).status_code, 404)
        self.assertEqual(
            self.client.get("/api/v1/assets/EXCLUSIVE-A-01/findings", headers=hdrs_b).status_code, 404
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/analyze",
                headers=hdrs_b,
                json={
                    "cve_id": "CVE-2023-25690",
                    "asset_id": "EXCLUSIVE-A-01",
                    "description": "Test cross tenant asset access rejection in analyze route.",
                },
            ).status_code,
            404,
        )

        # Existing asset relationships (SBOM, findings, mappings) remain linked when updating asset
        sbom_payload = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "exclusive-ledger"}},
            "components": [{"type": "library", "name": "openssl", "version": "3.0.0", "purl": "pkg:deb/openssl@3.0.0"}],
        }
        up_sbom = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs_a,
            data={"asset_id": "EXCLUSIVE-A-01"},
            files={"file": ("sbom.json", json.dumps(sbom_payload), "application/json")},
        )
        self.assertEqual(up_sbom.status_code, 202, up_sbom.text)

        upd = self.client.patch(
            "/api/v1/assets/EXCLUSIVE-A-01",
            headers=hdrs_a,
            json={"location": "us-west-2"},
        )
        self.assertEqual(upd.status_code, 200)
        det = self.client.get("/api/v1/assets/EXCLUSIVE-A-01", headers=hdrs_a).json()
        self.assertEqual(det["sbom_count"], 1)
        self.assertEqual(det["location"], "us-west-2")

    def test_06_concurrent_explicit_asset_id_and_cross_org_concurrency(self):
        hdrs_a, user_a = create_authenticated_headers(self.client, org_name="FM16 Race Explicit A", role="ADMIN")
        hdrs_b, user_b = create_authenticated_headers(self.client, org_name="FM16 Race Explicit B", role="ADMIN")

        barrier = threading.Barrier(4)
        results_a: list[int] = []
        lock = threading.Lock()

        def _worker_same_org(idx: int):
            barrier.wait()
            res = self.client.post(
                "/api/v1/assets",
                headers=hdrs_a,
                json={
                    "asset_id": "RACE-EXPLICIT-01",
                    "asset_name": f"race-node-{idx}",
                    "hostname": f"race-{idx}.internal",
                    "asset_type": "Server",
                    "environment": "Production",
                },
            )
            with lock:
                results_a.append(res.status_code)

        threads = [threading.Thread(target=_worker_same_org, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)

        self.assertEqual(len(results_a), 4)
        self.assertTrue(all(code in (201, 409) for code in results_a), f"Unexpected codes: {results_a}")
        self.assertEqual(results_a.count(201), 1, f"Expected exactly 1 winner, got {results_a}")

        # Different org concurrently registering the exact same asset_id/name/hostname succeeds cleanly
        b_res = self.client.post(
            "/api/v1/assets",
            headers=hdrs_b,
            json={
                "asset_id": "RACE-EXPLICIT-01",
                "asset_name": "race-node-shared",
                "hostname": "race-shared.internal",
                "asset_type": "Server",
                "environment": "Production",
            },
        )
        self.assertEqual(b_res.status_code, 201, b_res.text)
        self.assertEqual(b_res.json()["org_id"], user_b["org_id"])
        self.assertNotEqual(user_a["org_id"], user_b["org_id"])

    def test_07_migration_upgrade_on_isolated_copy_of_existing_schema(self):
        src_db = os.path.abspath("data/cybersev.db")
        self.assertTrue(os.path.exists(src_db), "Expected data/cybersev.db for schema copy migration check")
        fd, copy_db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        shutil.copy2(src_db, copy_db)

        conn_before = sqlite3.connect(copy_db)
        orig_assets = conn_before.execute("SELECT org_id, asset_id, asset_name FROM assets ORDER BY asset_id").fetchall()
        orig_vam_count = conn_before.execute("SELECT COUNT(*) FROM vulnerability_asset_mapping").fetchone()[0]
        orig_eval_count = conn_before.execute("SELECT COUNT(*) FROM risk_evaluations").fetchone()[0]
        conn_before.close()

        conn = None
        try:
            cfg = Config(os.path.abspath("alembic.ini"))
            cfg.set_main_option("sqlalchemy.url", f"sqlite:///{copy_db}")
            expected_head = ScriptDirectory.from_config(cfg).get_current_head()
            command.upgrade(cfg, "head")

            conn = sqlite3.connect(copy_db)
            conn.execute("PRAGMA foreign_keys=ON")
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(
                conn.execute("SELECT version_num FROM alembic_version").fetchone()[0],
                expected_head,
            )

            # Preserved existing asset & relationship counts
            after_assets = conn.execute("SELECT org_id, asset_id, asset_name FROM assets ORDER BY asset_id").fetchall()
            self.assertEqual(after_assets, orig_assets)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM vulnerability_asset_mapping").fetchone()[0], orig_vam_count)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM risk_evaluations").fetchone()[0], orig_eval_count)

            # Verify composite PK and active partial unique indexes exist on assets
            pk_cols = [r[1] for r in sorted(conn.execute("PRAGMA table_info(assets)").fetchall(), key=lambda x: x[5]) if r[5] > 0]
            self.assertEqual(pk_cols, ["org_id", "asset_id"])
            idx_names = {r[1] for r in conn.execute("PRAGMA index_list(assets)").fetchall()}
            self.assertIn("uq_assets_org_active_name", idx_names)
            self.assertIn("uq_assets_org_active_hostname", idx_names)

            # Second org can now reuse existing ASSET-PROD-DMZ-01 cleanly on upgraded copy
            conn.execute(
                "INSERT INTO organizations (id, name, slug, is_active, created_at) "
                "VALUES ('org-mig-copy-b', 'Copy Org B', 'copy-org-b', 1, 1700000000.0)"
            )
            conn.execute(
                "INSERT INTO assets (asset_id, org_id, asset_name, asset_type, environment, criticality, "
                "internet_facing, contains_sensitive_data, business_criticality, affected_software, "
                "owner_team, patch_available, operating_environment, status, is_demo) "
                "VALUES ('ASSET-PROD-DMZ-01', 'org-mig-copy-b', 'Public Edge Ingress & API Gateway', 'Server', 'Production', 0.5, 0, 0, 'Medium', 'nginx', 'SecOps', 1, 'Linux', 'ACTIVE', 0)"
            )
            conn.commit()
        finally:
            if conn is not None:
                conn.close()
            if os.path.exists(copy_db):
                os.unlink(copy_db)


if __name__ == "__main__":
    unittest.main()
