import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.db.models import AuditLogRecord, IngestionJobRecord, VulnerabilityRecord
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _fake_nvd_get_cve(self, cve_id: str, db=None):
    if cve_id == "CVE-2021-44228":
        return {
            "cve_id": "CVE-2021-44228",
            "description": (
                "Apache Log4j2 JNDI features used in configuration, log messages, and parameters "
                "do not protect against attacker controlled LDAP and other JNDI related endpoints."
            ),
            "cvss_score": 10.0,
            "cvss_severity": "CRITICAL",
            "cpe_vendor": "apache",
            "cpe_product": "log4j",
            "cwe_id": "CWE-502",
            "source": "TEST_FIXTURE_NVD",
            "availability_status": "AVAILABLE",
            "last_updated_at": "2026-01-01T00:00:00Z",
        }
    return {
        "cve_id": cve_id,
        "availability_status": "UNAVAILABLE",
        "source": "TEST_FIXTURE_UNAVAILABLE",
    }


def _fake_epss_batch(self, cve_ids):
    out = {}
    for cid in cve_ids:
        if cid == "CVE-2021-44228":
            out[cid] = {
                "cve_id": cid,
                "epss_score": 0.9756,
                "epss_percentile": 0.9999,
                "source": "TEST_FIXTURE_EPSS",
                "status": "AVAILABLE_CACHED",
                "is_live_data": False,
                "fetched_at": "2026-01-01T00:00:00Z",
            }
        else:
            out[cid] = {
                "cve_id": cid,
                "epss_score": 0.12,
                "epss_percentile": 0.65,
                "source": "TEST_FIXTURE_EPSS",
                "status": "AVAILABLE_CACHED",
                "is_live_data": False,
                "fetched_at": "2026-01-01T00:00:00Z",
            }
    return out


class TestPhase3AssetsAndIngestion(unittest.TestCase):
    """
    Isolated Phase 3 test suite covering:
    - Alembic 0002 upgrade & downgrade reversibility
    - Asset CRUD, duplicate prevention, RBAC, and cross-organization isolation
    - Trivy & Grype valid/invalid/oversized ingestion + rejected records diagnostics
    - CycloneDX & SPDX SBOM parsing + honest UNRESOLVED component tracking
    - Cross-scanner correlation & deduplication preserving multi-source provenance
    - NVD/EPSS/KEV enrichment, strict t=0 ML eligibility guard, manual asset mapping, & audit logs
    - Ingestion failure recovery via retry
    """

    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_test_uploads_")
        cls._upload_patch = patch("backend.app.services.upload_security.UPLOAD_BASE_DIR", cls.upload_tmp)
        cls._upload_patch.start()
        cls.test_db = IsolatedTestDatabase(seed_demo_data=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.test_db.close()
        cls._upload_patch.stop()
        if os.path.exists(cls.upload_tmp):
            shutil.rmtree(cls.upload_tmp, ignore_errors=True)

    # ------------------------------------------------------------------
    # 1. Alembic Phase 3 Migration Reversibility
    # ------------------------------------------------------------------
    def test_01_alembic_phase3_upgrade_and_downgrade_reversible(self):
        fd, mig_db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            cfg = Config(os.path.abspath("alembic.ini"))
            cfg.set_main_option("sqlalchemy.url", f"sqlite:///{mig_db_path}")

            # Upgrade cleanly to Phase 2 first, insert a Phase-2 asset, then upgrade to head (0002)
            command.upgrade(cfg, "0001_phase2_foundation")
            conn = sqlite3.connect(mig_db_path)
            try:
                conn.execute(
                    "INSERT INTO organizations (id, name, slug, is_active, created_at) VALUES ('org-mig', 'Mig Org', 'mig-org', 1, 1700000000.0)"
                )
                conn.execute(
                    "INSERT INTO assets (asset_id, org_id, asset_name, asset_type, environment, criticality, internet_facing, contains_sensitive_data, business_criticality, affected_software, owner_team, patch_available, operating_environment, is_demo) "
                    "VALUES ('MIG-AST-1', 'org-mig', 'legacy-edge-gw', 'Server', 'Production', 0.9, 1, 1, 'Critical', 'nginx', 'SecOps', 1, 'Linux', 0)"
                )
                conn.commit()
            finally:
                conn.close()

            command.upgrade(cfg, "0002_phase3_assets_ingestion")
            conn = sqlite3.connect(mig_db_path)
            try:
                tables = {
                    row[0]
                    for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                self.assertTrue(
                    {"ingestion_jobs", "sbom_documents", "sbom_components", "findings"}.issubset(tables)
                )
                asset_row = conn.execute(
                    "SELECT asset_id, status FROM assets WHERE asset_id='MIG-AST-1'"
                ).fetchone()
                self.assertEqual(asset_row, ("MIG-AST-1", "ACTIVE"))
            finally:
                conn.close()

            # Verify downgrade back to Phase 2 and re-upgrade succeed cleanly
            command.downgrade(cfg, "0001_phase2_foundation")
            command.upgrade(cfg, "0002_phase3_assets_ingestion")
        finally:
            if os.path.exists(mig_db_path):
                os.remove(mig_db_path)

    # ------------------------------------------------------------------
    # 2. Asset CRUD, Duplicate Prevention & RBAC
    # ------------------------------------------------------------------
    def test_02_asset_crud_duplicate_prevention_and_rbac(self):
        admin_hdrs, _ = create_authenticated_headers(self.client, org_name="Asset Org", role="ADMIN")
        viewer_hdrs, _ = create_authenticated_headers(self.client, org_name="Viewer Asset Org", role="VIEWER")

        # Create an asset
        create_res = self.client.post(
            "/api/v1/assets",
            headers=admin_hdrs,
            json={
                "asset_name": "prod-checkout-api",
                "asset_type": "Container",
                "hostname": "checkout-api.internal",
                "ip_address": "10.0.4.18",
                "operating_system": "Alpine Linux 3.19",
                "environment": "Production",
                "business_criticality": "Critical",
                "owner": "Alice Smith",
                "owner_team": "Payments",
                "business_unit": "E-Commerce",
                "location": "us-east-1",
                "affected_software": ["log4j 2.14.1", "openssl 3.0.12"],
                "tags": ["pci", "tier-1"],
                "internet_facing": True,
                "contains_sensitive_data": True,
                "patch_available": True,
                "operating_environment": "Container",
            },
        )
        self.assertEqual(create_res.status_code, 201, create_res.text)
        created = create_res.json()
        asset_id = created["asset_id"]
        self.assertEqual(created["asset_name"], "prod-checkout-api")
        self.assertEqual(created["status"], "ACTIVE")

        # Duplicate asset name in same org must return 409
        dup_res = self.client.post(
            "/api/v1/assets",
            headers=admin_hdrs,
            json={
                "asset_name": "prod-checkout-api",
                "asset_type": "Container",
                "environment": "Production",
                "business_criticality": "High",
            },
        )
        self.assertEqual(dup_res.status_code, 409)

        # Paged search & filter
        paged_res = self.client.get(
            "/api/v1/assets/paged?search=checkout&environment=Production",
            headers=admin_hdrs,
        )
        self.assertEqual(paged_res.status_code, 200)
        self.assertEqual(paged_res.json()["total"], 1)

        # Detail endpoint includes audit history
        detail_res = self.client.get(f"/api/v1/assets/{asset_id}", headers=admin_hdrs)
        self.assertEqual(detail_res.status_code, 200)
        self.assertGreaterEqual(len(detail_res.json()["recent_history"]), 1)

        # Update asset
        patch_res = self.client.patch(
            f"/api/v1/assets/{asset_id}",
            headers=admin_hdrs,
            json={"location": "eu-west-1", "business_criticality": "High"},
        )
        self.assertEqual(patch_res.status_code, 200)
        self.assertEqual(patch_res.json()["location"], "eu-west-1")

        # Non-ADMIN (VIEWER) forbidden from creating assets
        forbid_res = self.client.post(
            "/api/v1/assets",
            headers=viewer_hdrs,
            json={"asset_name": "viewer-attempt", "asset_type": "Server", "environment": "Testing"},
        )
        self.assertEqual(forbid_res.status_code, 403)

        # Soft-archive asset
        del_res = self.client.delete(f"/api/v1/assets/{asset_id}", headers=admin_hdrs)
        self.assertEqual(del_res.status_code, 200)
        self.assertEqual(del_res.json()["status"], "ARCHIVED")
        after_archive = self.client.get("/api/v1/assets", headers=admin_hdrs)
        self.assertNotIn(asset_id, [a["asset_id"] for a in after_archive.json()])

    # ------------------------------------------------------------------
    # 3 & 4 & 5. Trivy, Grype, Cross-Scanner Correlation & Cross-Org Isolation
    # ------------------------------------------------------------------
    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_fake_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_fake_epss_batch)
    def test_03_trivy_grype_correlation_and_cross_org_isolation(self):
        org_a_hdrs, user_a = create_authenticated_headers(self.client, org_name="Org Alpha", role="ADMIN")
        org_b_hdrs, _ = create_authenticated_headers(self.client, org_name="Org Beta", role="ADMIN")

        # Create target asset in Org Alpha
        ast_res = self.client.post(
            "/api/v1/assets",
            headers=org_a_hdrs,
            json={
                "asset_name": "alpha-billing-svc",
                "asset_type": "Container",
                "hostname": "billing.alpha.local",
                "environment": "Production",
                "business_criticality": "Critical",
                "internet_facing": True,
                "contains_sensitive_data": True,
            },
        )
        self.assertEqual(ast_res.status_code, 201)
        asset_id = ast_res.json()["asset_id"]

        # Valid Trivy JSON report with 1 valid finding + 1 corrupted row -> Partially Completed
        trivy_payload = {
            "SchemaVersion": 2,
            "CreatedAt": "2026-01-15T10:00:00Z",
            "ArtifactName": "alpha-billing-svc:latest",
            "ArtifactType": "container_image",
            "Results": [
                {
                    "Target": "app/pom.xml",
                    "Type": "pom",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-44228",
                            "PkgName": "org.apache.logging.log4j:log4j-core",
                            "InstalledVersion": "2.14.1",
                            "FixedVersion": "2.17.1",
                            "Severity": "CRITICAL",
                            "Title": "Log4Shell Remote Code Execution",
                            "Description": (
                                "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints."
                            ),
                            "CweIDs": ["CWE-502"],
                            "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2021-44228",
                            "CVSS": {"nvd": {"V3Score": 10.0, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}},
                        },
                        {
                            "VulnerabilityID": "MISSING-PKG-TEST",
                            # Missing PkgName -> rejected row
                        },
                    ],
                }
            ],
        }
        trivy_res = self.client.post(
            "/api/v1/scans/trivy",
            headers=org_a_hdrs,
            data={"asset_id": asset_id},
            files={"file": ("trivy-billing.json", json.dumps(trivy_payload), "application/json")},
        )
        self.assertEqual(trivy_res.status_code, 202, trivy_res.text)
        trivy_job_id = trivy_res.json()["id"]

        # Background task has completed inside TestClient; verify status and rejected row errors
        job_detail = self.client.get(f"/api/v1/scans/{trivy_job_id}", headers=org_a_hdrs)
        self.assertEqual(job_detail.status_code, 200)
        self.assertEqual(job_detail.json()["processing_status"], "Partially Completed")
        self.assertEqual(job_detail.json()["accepted_records"], 1)
        self.assertEqual(job_detail.json()["rejected_records"], 1)

        err_res = self.client.get(f"/api/v1/scans/{trivy_job_id}/errors", headers=org_a_hdrs)
        self.assertEqual(err_res.status_code, 200)
        self.assertEqual(err_res.json()["rejected_records"], 1)

        # Now upload a Grype report for the SAME CVE + package + asset -> should deduplicate & merge provenance!
        grype_payload = {
            "descriptor": {"name": "grype", "timestamp": "2026-01-15T10:05:00Z"},
            "source": {"type": "image", "target": {"userInput": "alpha-billing-svc:latest"}},
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2021-44228",
                        "severity": "Critical",
                        "description": "Apache Log4j2 JNDI features do not protect against LDAP injection.",
                        "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                        "fix": {"versions": ["2.17.1"]},
                        "cvss": [{"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "metrics": {"baseScore": 10.0}}],
                    },
                    "artifact": {
                        "name": "org.apache.logging.log4j:log4j-core",
                        "version": "2.14.1",
                        "type": "java-archive",
                        "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                    },
                }
            ],
        }
        grype_res = self.client.post(
            "/api/v1/scans/grype",
            headers=org_a_hdrs,
            data={"asset_id": asset_id},
            files={"file": ("grype-billing.json", json.dumps(grype_payload), "application/json")},
        )
        self.assertEqual(grype_res.status_code, 202, grype_res.text)
        grype_job = self.client.get(f"/api/v1/scans/{grype_res.json()['id']}", headers=org_a_hdrs).json()
        self.assertEqual(grype_job["processing_status"], "Completed")
        self.assertEqual(grype_job["duplicate_records"], 1)

        # Verify single Finding exists and contains BOTH Trivy and Grype in sources + distinct scores
        findings_res = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=org_a_hdrs)
        self.assertEqual(findings_res.status_code, 200)
        findings_list = findings_res.json()["items"]
        self.assertEqual(len(findings_list), 1)
        fnd = findings_list[0]
        self.assertIn("Trivy", fnd["sources"])
        self.assertIn("Grype", fnd["sources"])
        self.assertEqual(fnd["scanner_severity"], "CRITICAL")
        self.assertEqual(fnd["cvss_score"], 10.0)
        self.assertEqual(fnd["ml_eligibility"], "ELIGIBLE_NVD_T0")
        self.assertIsNotNone(fnd["ml_predicted_severity"])
        self.assertGreater(fnd["contextual_risk_score"], 0.70)
        self.assertTrue(fnd["is_kev"])

        # Cross-organization isolation: Org Beta must NOT see Org Alpha's assets, scans, or findings
        self.assertEqual(self.client.get(f"/api/v1/assets/{asset_id}", headers=org_b_hdrs).status_code, 404)
        self.assertEqual(self.client.get(f"/api/v1/scans/{trivy_job_id}", headers=org_b_hdrs).status_code, 404)
        self.assertEqual(self.client.get(f"/api/v1/findings/{fnd['id']}", headers=org_b_hdrs).status_code, 404)
        self.assertEqual(self.client.get("/api/v1/findings", headers=org_b_hdrs).json()["total"], 0)
        # Org Beta cannot upload to Org Alpha's asset
        bad_asset_upload = self.client.post(
            "/api/v1/scans/trivy",
            headers=org_b_hdrs,
            data={"asset_id": asset_id},
            files={"file": ("trivy.json", json.dumps(trivy_payload), "application/json")},
        )
        self.assertEqual(bad_asset_upload.status_code, 404)

    # ------------------------------------------------------------------
    # 6. Upload Security Validation (Extensions, Malformed JSON, Oversized, Depth)
    # ------------------------------------------------------------------
    def test_04_upload_security_rejects_malformed_wrong_ext_and_oversized(self):
        hdrs, _ = create_authenticated_headers(self.client, org_name="Upload Sec Org", role="ADMIN")

        # 1. Wrong extension
        r1 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            files={"file": ("report.exe", b"{}", "application/json")},
        )
        self.assertEqual(r1.status_code, 400)

        # 2. Malformed JSON syntax
        r2 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            files={"file": ("broken.json", b"{not valid json", "application/json")},
        )
        self.assertEqual(r2.status_code, 400)

        # 3. Valid JSON but unsupported Trivy schema
        r3 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            files={"file": ("wrong-schema.json", b'{"hello": "world"}', "application/json")},
        )
        self.assertEqual(r3.status_code, 400)

        # 4. Oversized file (> MAX_UPLOAD_BYTES)
        with patch("backend.app.services.upload_security.DEFAULT_MAX_UPLOAD_BYTES", 50):
            # validate_and_store_json_upload default arg binds at import time unless passed or patched carefully,
            # so create a payload > 10MB? Better: pass normal small check vs patch default in __defaults__:
            from backend.app.services import upload_security
            orig_defaults = upload_security.validate_and_store_json_upload.__defaults__
            upload_security.validate_and_store_json_upload.__defaults__ = (50, None)
            try:
                r4 = self.client.post(
                    "/api/v1/scans/grype",
                    headers=hdrs,
                    files={"file": ("big.json", b'{"matches": [' + b"1," * 40 + b"1]}", "application/json")},
                )
                self.assertEqual(r4.status_code, 413)
            finally:
                upload_security.validate_and_store_json_upload.__defaults__ = orig_defaults

    # ------------------------------------------------------------------
    # 7 & 8. CycloneDX & SPDX SBOM Ingestion + Honest Unresolved Handling
    # ------------------------------------------------------------------
    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_fake_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_fake_epss_batch)
    def test_05_cyclonedx_and_spdx_sbom_parsing_and_unresolved_components(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="SBOM Org", role="SECURITY_ANALYST")

        # Seed a vulnerability matching vendor/product "apache" / "log4j" so SBOM correlation finds it cleanly
        db = self.test_db.SessionLocal()
        try:
            existing_v = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.cve_id == "CVE-2021-44228").first()
            if not existing_v:
                db.add(
                    VulnerabilityRecord(
                        cve_id="CVE-2021-44228",
                        description="Apache Log4j2 JNDI remote code execution vulnerability.",
                        vendor="apache",
                        product="log4j",
                        cvss_score=10.0,
                        cvss_severity="CRITICAL",
                        cwe_id="CWE-502",
                    )
                )
                db.commit()
        finally:
            db.close()

        cyclonedx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "checkout-web"}},
            "components": [
                {
                    "type": "library",
                    "name": "log4j2",
                    "version": "2.14.1",
                    "purl": "pkg:maven/apache/log4j2@2.14.1",
                    "cpe": "cpe:2.3:a:apache:log4j2:2.14.1:*:*:*:*:*:*:*",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                },
                {
                    "type": "library",
                    "name": "acme-internal-utils",
                    "version": "1.0.0",
                    # No PURL and no CPE -> must remain honestly UNRESOLVED
                },
            ],
        }
        cdx_res = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            files={"file": ("sbom-cdx.json", json.dumps(cyclonedx), "application/json")},
        )
        self.assertEqual(cdx_res.status_code, 202, cdx_res.text)

        sboms_list = self.client.get("/api/v1/sbom", headers=hdrs).json()["items"]
        self.assertEqual(len(sboms_list), 1)
        sbom_doc = sboms_list[0]
        self.assertEqual(sbom_doc["sbom_format"], "CycloneDX")
        self.assertEqual(sbom_doc["component_count"], 2)
        self.assertEqual(sbom_doc["vulnerable_component_count"], 1)
        self.assertEqual(sbom_doc["unresolved_component_count"], 1)

        comps = self.client.get(f"/api/v1/sbom/{sbom_doc['id']}/components", headers=hdrs).json()["items"]
        by_name = {c["name"]: c for c in comps}
        self.assertEqual(by_name["log4j2"]["match_status"], "MATCHED_VULNERABLE")
        self.assertEqual(by_name["acme-internal-utils"]["match_status"], "UNRESOLVED")
        self.assertIn("Missing CPE and PURL", by_name["acme-internal-utils"]["resolution_reason"])

        # SPDX JSON SBOM
        spdx_doc = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "payments-spdx",
            "packages": [
                {
                    "SPDXID": "SPDXRef-pkg-1",
                    "name": "flask",
                    "versionInfo": "3.0.2",
                    "licenseConcluded": "BSD-3-Clause",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": "pkg:pypi/flask@3.0.2",
                        }
                    ],
                }
            ],
            "relationships": [],
        }
        spdx_res = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            files={"file": ("sbom-spdx.json", json.dumps(spdx_doc), "application/json")},
        )
        self.assertEqual(spdx_res.status_code, 202, spdx_res.text)
        spdx_items = self.client.get("/api/v1/sbom?sbom_format=SPDX", headers=hdrs).json()["items"]
        self.assertEqual(len(spdx_items), 1)
        self.assertEqual(spdx_items[0]["spec_version"], "SPDX-2.3")

        # Invalid SBOM JSON rejected with 400
        bad_sbom = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            files={"file": ("not-sbom.json", b'{"foo": "bar"}', "application/json")},
        )
        self.assertEqual(bad_sbom.status_code, 400)

    # ------------------------------------------------------------------
    # 9 & 10. Manual Asset Assignment, ML Guard, Retry Recovery & Audit Logs
    # ------------------------------------------------------------------
    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_fake_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_fake_epss_batch)
    def test_06_manual_asset_assignment_ml_eligibility_guard_and_retry(self):
        admin_hdrs, user = create_authenticated_headers(self.client, org_name="Workflow Org", role="ADMIN")
        viewer_hdrs = None

        # Create high-exposure Production asset
        ast_res = self.client.post(
            "/api/v1/assets",
            headers=admin_hdrs,
            json={
                "asset_name": "critical-edge-proxy",
                "asset_type": "Server",
                "environment": "Production",
                "business_criticality": "Critical",
                "internet_facing": True,
                "contains_sensitive_data": True,
            },
        )
        self.assertEqual(ast_res.status_code, 201)
        asset_id = ast_res.json()["asset_id"]

        # Upload Trivy finding with NO CVE and SHORT description -> ML must mark INELIGIBLE (never fabricate ML prediction)
        short_trivy = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "Dockerfile",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-0000-short-test",
                            "PkgName": "mini-pkg",
                            "InstalledVersion": "0.1.0",
                            "Severity": "MEDIUM",
                            "Title": "Short advisory",
                            "Description": "Too short",
                        }
                    ],
                }
            ],
        }
        up_res = self.client.post(
            "/api/v1/scans/trivy",
            headers=admin_hdrs,
            files={"file": ("short-unmapped.json", json.dumps(short_trivy), "application/json")},
        )
        self.assertEqual(up_res.status_code, 202)

        fnds = self.client.get("/api/v1/findings", headers=admin_hdrs).json()["items"]
        self.assertEqual(len(fnds), 1)
        fnd = fnds[0]
        self.assertIsNone(fnd["asset_id"])
        self.assertIsNone(fnd["ml_predicted_severity"])
        self.assertEqual(fnd["ml_eligibility"], "INELIGIBLE_NO_ADVISORY_TEXT")
        initial_risk = fnd["contextual_risk_score"]

        # Manually assign critical production internet-facing asset -> risk score increases!
        assign_res = self.client.patch(
            f"/api/v1/findings/{fnd['id']}/assign-asset",
            headers=admin_hdrs,
            json={"asset_id": asset_id},
        )
        self.assertEqual(assign_res.status_code, 200, assign_res.text)
        updated = assign_res.json()
        self.assertEqual(updated["asset_id"], asset_id)
        self.assertGreater(updated["contextual_risk_score"], initial_risk)

        # Verify retry workflow on a Simulated Failed job
        job_id = up_res.json()["id"]
        db = self.test_db.SessionLocal()
        try:
            job = db.query(IngestionJobRecord).filter(IngestionJobRecord.id == job_id).first()
            job.processing_status = "Failed"
            job.error_summary = "Simulated transient interruption"
            db.commit()
        finally:
            db.close()

        retry_res = self.client.post(f"/api/v1/scans/{job_id}/retry", headers=admin_hdrs)
        self.assertEqual(retry_res.status_code, 202, retry_res.text)
        retried = self.client.get(f"/api/v1/scans/{job_id}", headers=admin_hdrs).json()
        self.assertEqual(retried["processing_status"], "Completed")

        # Audit events recorded for asset assignment and retry
        audits = self.client.get("/api/v1/audit-logs?action=FINDING_ASSET_ASSIGNED", headers=admin_hdrs)
        self.assertEqual(audits.status_code, 200)
        self.assertGreaterEqual(len(audits.json()), 1)
        _ = viewer_hdrs
