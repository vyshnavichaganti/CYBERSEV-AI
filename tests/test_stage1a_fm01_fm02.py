import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from backend.app.db.models import (
    AuditLogRecord,
    FindingRecord,
    IngestionJobRecord,
    SBOMComponentRecord,
    SBOMDocumentRecord,
    VerificationRecord,
    VulnerabilityRecord,
)
from backend.app.main import app
from backend.app.services.ingestion_service import execute_sbom_ingestion_job
from backend.app.services.remediation_service import _check_finding_against_scan_records
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _mock_nvd_get_cve(self, cve_id: str, db=None):
    return {
        "cve_id": cve_id,
        "description": "Mocked NVD advisory text for Stage 1A isolated verification tests.",
        "cvss_score": 8.2,
        "cvss_severity": "HIGH",
        "cpe_vendor": "apache",
        "cpe_product": "log4j",
        "cwe_id": "CWE-502",
        "source": "STAGE1A_TEST_FIXTURE",
        "availability_status": "AVAILABLE",
        "last_updated_at": "2026-12-10T00:00:00Z",
    }


def _mock_epss_batch(self, cve_ids):
    return {
        cid: {
            "cve_id": cid,
            "epss_score": 0.42,
            "epss_percentile": 0.85,
            "source": "STAGE1A_TEST_FIXTURE",
            "status": "AVAILABLE_CACHED",
            "is_live_data": False,
            "fetched_at": "2026-12-10T00:00:00Z",
        }
        for cid in cve_ids
    }


class TestStage1AFm01Fm02(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_stage1a_uploads_")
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

    def _create_asset(self, hdrs, name: str) -> str:
        res = self.client.post(
            "/api/v1/assets",
            headers=hdrs,
            json={
                "asset_name": name,
                "asset_type": "Application",
                "environment": "Production",
                "business_criticality": "High",
                "internet_facing": True,
                "contains_sensitive_data": False,
            },
        )
        self.assertEqual(res.status_code, 201, res.text)
        return res.json()["asset_id"]

    # ------------------------------------------------------------------
    # Alembic 0005 Migration Reversibility
    # ------------------------------------------------------------------
    def test_00_alembic_0005_upgrade_and_downgrade_reversible(self):
        fd, mig_db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            cfg = Config(os.path.abspath("alembic.ini"))
            cfg.set_main_option("sqlalchemy.url", f"sqlite:///{mig_db_path}")
            command.upgrade(cfg, "0004_phase5_reporting")
            command.upgrade(cfg, "head")
            command.downgrade(cfg, "0004_phase5_reporting")
            command.upgrade(cfg, "head")
        finally:
            if os.path.exists(mig_db_path):
                os.remove(mig_db_path)

    # ------------------------------------------------------------------
    # FM-01 REGRESSION SUITE
    # ------------------------------------------------------------------
    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_fm01_01_non_cve_ghsa_still_present_never_verified_fixed(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM01 Present Org", role="ADMIN")
        asset_id = self._create_asset(hdrs, "pip-service-present")

        trivy_vuln = {
            "SchemaVersion": 2,
            "ArtifactName": "pip-service-present",
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-34jh-p97f-mpxf",
                            "PkgName": "urllib3",
                            "InstalledVersion": "1.26.4",
                            "FixedVersion": "1.26.18",
                            "Severity": "HIGH",
                            "Title": "Cookie header leak in urllib3",
                            "Description": "urllib3 before 1.26.18 leaks Cookie headers across redirects.",
                            "PkgIdentifier": {"PURL": "pkg:pypi/urllib3@1.26.4"},
                        }
                    ],
                }
            ],
        }
        up1 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("ghsa1.json", json.dumps(trivy_vuln), "application/json")},
        )
        self.assertEqual(up1.status_code, 202)

        fnds = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"]
        self.assertEqual(len(fnds), 1)
        fnd = fnds[0]
        fid = fnd["id"]
        self.assertIsNone(fnd["cve_id"])
        self.assertEqual(fnd["advisory_id"], "GHSA-34JH-P97F-MPXF")

        self.client.post(f"/api/v1/findings/{fid}/assign", headers=hdrs, json={"assignee_user_id": user["id"]})
        self.client.post(f"/api/v1/findings/{fid}/transition", headers=hdrs, json={"target_status": "IN_PROGRESS"})
        self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=hdrs,
            data={"explanation": "Claimed upgrade", "fixed_version": "1.26.18", "submit_for_verification": "true"},
        )

        # Re-upload SAME vulnerable Trivy scan -> auto verification must say STILL_VULNERABLE!
        up2 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("ghsa2.json", json.dumps(trivy_vuln), "application/json")},
        )
        self.assertEqual(up2.status_code, 202)
        ver_hist = self.client.get(f"/api/v1/findings/{fid}/verification-history", headers=hdrs).json()
        self.assertEqual(len(ver_hist), 1)
        self.assertEqual(ver_hist[0]["outcome"], "STILL_VULNERABLE")
        self.assertTrue(ver_hist[0]["automated_details"]["still_detected"])
        self.assertEqual(ver_hist[0]["automated_details"]["matched_on"], "ADVISORY_PACKAGE")

        # Direct scanner verify against scan2 must also return STILL_VULNERABLE and reject VERIFIED_FIXED
        bad_verify = self.client.post(
            f"/api/v1/findings/{fid}/verify",
            headers=hdrs,
            json={"method": "SCANNER", "outcome": "VERIFIED_FIXED", "scan_id": up2.json()["id"], "note": "Check scan 2"},
        )
        self.assertEqual(bad_verify.status_code, 400)
        fnd_after = self.client.get(f"/api/v1/findings/{fid}", headers=hdrs).json()
        self.assertNotIn(fnd_after["status"], ("VERIFIED", "CLOSED"))

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_fm01_02_non_cve_absent_from_complete_reliable_scan_verifies_cleanly(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM01 Clean Org", role="ADMIN")
        asset_id = self._create_asset(hdrs, "pip-service-clean")

        trivy_vuln = {
            "SchemaVersion": 2,
            "ArtifactName": "pip-service-clean",
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-clean-1111-2222",
                            "PkgName": "urllib3",
                            "InstalledVersion": "1.26.4",
                            "FixedVersion": "1.26.18",
                            "Severity": "HIGH",
                            "Description": "Cookie header leak fixed in 1.26.18.",
                        }
                    ],
                }
            ],
        }
        self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("vuln.json", json.dumps(trivy_vuln), "application/json")},
        )
        fid = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"][0]["id"]
        self.client.post(f"/api/v1/findings/{fid}/assign", headers=hdrs, json={"assignee_user_id": user["id"]})
        self.client.post(f"/api/v1/findings/{fid}/transition", headers=hdrs, json={"target_status": "IN_PROGRESS"})
        ev = self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=hdrs,
            data={"explanation": "Upgraded urllib3 to 1.26.18", "fixed_version": "1.26.18", "submit_for_verification": "true"},
        ).json()

        trivy_clean = {
            "SchemaVersion": 2,
            "ArtifactName": "pip-service-clean",
            "Results": [{"Target": "requirements.txt", "Type": "pip", "Vulnerabilities": []}],
        }
        clean_up = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("clean.json", json.dumps(trivy_clean), "application/json")},
        )
        self.assertEqual(clean_up.status_code, 202)
        ver_hist = self.client.get(f"/api/v1/findings/{fid}/verification-history", headers=hdrs).json()
        self.assertEqual(ver_hist[0]["outcome"], "VERIFIED_FIXED")
        self.assertEqual(ver_hist[0]["automated_details"]["matched_on"], "ADVISORY_PACKAGE")

        # Manual sign-off + close preserved cleanly
        ver_man = self.client.post(
            f"/api/v1/findings/{fid}/verify",
            headers=hdrs,
            json={"method": "MANUAL", "outcome": "VERIFIED_FIXED", "evidence_ids": [ev["id"]], "note": "Verified clean scan"},
        )
        self.assertEqual(ver_man.status_code, 201)
        close_res = self.client.post(f"/api/v1/findings/{fid}/transition", headers=hdrs, json={"target_status": "CLOSED"})
        self.assertEqual(close_res.status_code, 200)
        self.assertEqual(close_res.json()["status"], "CLOSED")

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_fm01_03_incomplete_or_malformed_scan_returns_unresolved(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM01 Unresolved Scan Org", role="ADMIN")
        asset_id = self._create_asset(hdrs, "pip-service-incomplete")

        trivy_vuln = {
            "SchemaVersion": 2,
            "ArtifactName": "pip-service-incomplete",
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-partial-8888-9999",
                            "PkgName": "urllib3",
                            "InstalledVersion": "1.26.4",
                            "Severity": "HIGH",
                            "Description": "Redirect vulnerability in urllib3.",
                        }
                    ],
                }
            ],
        }
        self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("v1.json", json.dumps(trivy_vuln), "application/json")},
        )
        fid = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"][0]["id"]
        self.client.post(f"/api/v1/findings/{fid}/assign", headers=hdrs, json={"assignee_user_id": user["id"]})
        self.client.post(f"/api/v1/findings/{fid}/transition", headers=hdrs, json={"target_status": "IN_PROGRESS"})
        self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=hdrs,
            data={"explanation": "Attempted patch", "submit_for_verification": "true"},
        )

        # Incomplete empty Results=[] scan AND ecosystem-mismatch scan ("alpine" only) must both return UNRESOLVED
        for label, payload in [
            ("empty_results", {"SchemaVersion": 2, "ArtifactName": "pip-service-incomplete", "Results": []}),
            ("wrong_eco", {"SchemaVersion": 2, "ArtifactName": "pip-service-incomplete", "Results": [{"Target": "alpine", "Type": "alpine", "Vulnerabilities": []}]}),
        ]:
            up = self.client.post(
                "/api/v1/scans/trivy",
                headers=hdrs,
                data={"asset_id": asset_id},
                files={"file": (f"{label}.json", json.dumps(payload), "application/json")},
            )
            self.assertEqual(up.status_code, 202)
            # Explicit VERIFIED_FIXED attempt must fail 400; implicit verify records UNRESOLVED
            contradict = self.client.post(
                f"/api/v1/findings/{fid}/verify",
                headers=hdrs,
                json={"method": "SCANNER", "outcome": "VERIFIED_FIXED", "scan_id": up.json()["id"], "note": f"Verify {label}"},
            )
            self.assertEqual(contradict.status_code, 400)
            unres = self.client.post(
                f"/api/v1/findings/{fid}/verify",
                headers=hdrs,
                json={"method": "SCANNER", "scan_id": up.json()["id"], "note": f"Inspect {label}"},
            )
            self.assertEqual(unres.status_code, 201)
            self.assertEqual(unres.json()["outcome"], "UNRESOLVED")
            self.assertNotIn(self.client.get(f"/api/v1/findings/{fid}", headers=hdrs).json()["status"], ("VERIFIED", "CLOSED"))

    def test_fm01_04_missing_reliable_advisory_identity_never_auto_closes(self):
        db = self.test_db.SessionLocal()
        try:
            fnd = FindingRecord(
                id="fnd-noidentity1",
                org_id="org-default",
                cve_id=None,
                advisory_id=None,
                package_name="",
                scanner_source="Trivy",
                correlation_key="no-id-key",
                status="VERIFICATION_PENDING",
            )
            check = _check_finding_against_scan_records(
                fnd,
                [],
                payload={"SchemaVersion": 2, "Results": [{"Target": "app", "Vulnerabilities": []}]},
                parsed_meta={"errors": []},
                scan_job_status="Completed",
            )
            self.assertEqual(check["verification_outcome"], "UNRESOLVED")
            self.assertFalse(check["scan_reliable"])
        finally:
            db.close()

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_fm01_05_repeated_import_and_unmapped_remap_no_duplicates(self):
        hdrs, _ = create_authenticated_headers(self.client, org_name="FM01 Dedup Org", role="ADMIN")
        asset_id = self._create_asset(hdrs, "dedup-node-app")

        trivy_ghsa = {
            "SchemaVersion": 2,
            "ArtifactName": "unmapped-build",
            "Results": [
                {
                    "Target": "package-lock.json",
                    "Type": "npm",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-dup-5555-6666",
                            "PkgName": "lodash",
                            "InstalledVersion": "4.17.15",
                            "FixedVersion": "4.17.21",
                            "Severity": "HIGH",
                            "Description": "Prototype pollution in lodash.",
                        }
                    ],
                }
            ],
        }
        self.client.post("/api/v1/scans/trivy", headers=hdrs, files={"file": ("u1.json", json.dumps(trivy_ghsa), "application/json")})
        fnds = self.client.get("/api/v1/findings", headers=hdrs).json()["items"]
        self.assertEqual(len(fnds), 1)
        fid = fnds[0]["id"]

        # Map UNMAPPED GHSA finding to asset_id, then re-import exact same advisory targeting asset_id
        map_res = self.client.patch(f"/api/v1/findings/{fid}/assign-asset", headers=hdrs, json={"asset_id": asset_id})
        self.assertEqual(map_res.status_code, 200)
        rescan = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("u2.json", json.dumps(trivy_ghsa), "application/json")},
        )
        self.assertEqual(rescan.status_code, 202)
        rescan_job = self.client.get(f"/api/v1/scans/{rescan.json()['id']}", headers=hdrs).json()
        self.assertEqual(rescan_job["processing_status"], "Completed")
        self.assertEqual(rescan_job["duplicate_records"], 1)
        self.assertEqual(len(self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"]), 1)

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_fm01_06_cross_org_isolation_for_verification(self):
        hdrs_a, user_a = create_authenticated_headers(self.client, org_name="FM01 Org Alpha", role="ADMIN")
        hdrs_b, _ = create_authenticated_headers(self.client, org_name="FM01 Org Beta", role="ADMIN")
        ast_a = self._create_asset(hdrs_a, "alpha-app")
        ast_b = self._create_asset(hdrs_b, "beta-app")

        scan_a = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "Cargo.lock",
                    "Type": "cargo",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "RUSTSEC-2024-0001",
                            "PkgName": "smallvec",
                            "InstalledVersion": "1.6.0",
                            "Severity": "MEDIUM",
                            "Description": "Memory safety advisory in smallvec.",
                        }
                    ],
                }
            ],
        }
        self.client.post("/api/v1/scans/trivy", headers=hdrs_a, data={"asset_id": ast_a}, files={"file": ("a.json", json.dumps(scan_a), "application/json")})
        fid_a = self.client.get(f"/api/v1/assets/{ast_a}/findings", headers=hdrs_a).json()["items"][0]["id"]
        self.client.post(f"/api/v1/findings/{fid_a}/assign", headers=hdrs_a, json={"assignee_user_id": user_a["id"]})
        self.client.post(f"/api/v1/findings/{fid_a}/transition", headers=hdrs_a, json={"target_status": "IN_PROGRESS"})
        self.client.post(f"/api/v1/findings/{fid_a}/evidence", headers=hdrs_a, data={"explanation": "Patched", "submit_for_verification": "true"})

        # Org B uploads clean scan -> must NOT verify Org A finding
        clean_b = {"SchemaVersion": 2, "Results": [{"Target": "Cargo.lock", "Type": "cargo", "Vulnerabilities": []}]}
        up_b = self.client.post("/api/v1/scans/trivy", headers=hdrs_b, data={"asset_id": ast_b}, files={"file": ("b.json", json.dumps(clean_b), "application/json")})
        self.assertEqual(up_b.status_code, 202)
        self.assertEqual(self.client.get(f"/api/v1/findings/{fid_a}/verification-history", headers=hdrs_a).json(), [])

        # Org B cannot call verify on Org A finding OR pass Org B scan_id into Org A verify
        self.assertEqual(
            self.client.post(
                f"/api/v1/findings/{fid_a}/verify",
                headers=hdrs_b,
                json={"method": "SCANNER", "scan_id": up_b.json()["id"], "note": "Cross-org check"},
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.post(
                f"/api/v1/findings/{fid_a}/verify",
                headers=hdrs_a,
                json={"method": "SCANNER", "scan_id": up_b.json()["id"], "note": "Cross-org scan ref"},
            ).status_code,
            404,
        )

    # ------------------------------------------------------------------
    # FM-02 REGRESSION SUITE
    # ------------------------------------------------------------------
    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_fm02_sbom_cyclonedx_spdx_dedup_audit_and_isolated_post_hook(self):
        hdrs, _ = create_authenticated_headers(self.client, org_name="FM02 SBOM Org", role="ADMIN")
        asset_id = self._create_asset(hdrs, "fm02-service")

        cdx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm02-service"}},
            "components": [
                {"type": "library", "name": "django", "version": "4.2.1", "purl": "pkg:pypi/django@4.2.1"},
                {"type": "library", "name": "django", "version": "4.2.1", "purl": "pkg:pypi/django@4.2.1"},  # intra-SBOM dup
                {"type": "library", "name": "custom-lib", "version": "1.0.0"},
            ],
        }
        up_cdx = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("cdx.json", json.dumps(cdx), "application/json")},
        )
        self.assertEqual(up_cdx.status_code, 202)
        job_cdx = self.client.get(f"/api/v1/scans/{up_cdx.json()['id']}", headers=hdrs).json()
        # 1. Completed cleanly without KeyError: 'records'!
        self.assertEqual(job_cdx["processing_status"], "Completed")
        self.assertIsNone(job_cdx["error_summary"])

        # 2. Valid SPDX SBOM completes cleanly
        spdx = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "fm02-spdx",
            "packages": [
                {"SPDXID": "SPDXRef-1", "name": "flask", "versionInfo": "3.0.2", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/flask@3.0.2"}]}
            ],
        }
        up_spdx = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            files={"file": ("spdx.json", json.dumps(spdx), "application/json")},
        )
        self.assertEqual(up_spdx.status_code, 202)
        job_spdx = self.client.get(f"/api/v1/scans/{up_spdx.json()['id']}", headers=hdrs).json()
        self.assertEqual(job_spdx["processing_status"], "Completed")

        # 3 & 4. Components persisted & SBOM_INGESTION_COMPLETE audit recorded
        sboms = self.client.get(f"/api/v1/sbom?asset_id={asset_id}", headers=hdrs).json()["items"]
        self.assertEqual(len(sboms), 1)
        self.assertEqual(sboms[0]["component_count"], 2)  # intra-SBOM duplicate collapsed
        audits = self.client.get("/api/v1/audit-logs?action=SBOM_INGESTION_COMPLETE", headers=hdrs).json()
        self.assertGreaterEqual(len(audits), 2)

        # 5. Invalid SBOM fails cleanly without creating records
        bad = self.client.post("/api/v1/sbom/upload", headers=hdrs, files={"file": ("bad.json", b'{"invalid": true}', "application/json")})
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(len(self.client.get(f"/api/v1/sbom?asset_id={asset_id}", headers=hdrs).json()["items"]), 1)

        # 6. Re-importing identical CycloneDX SBOM does not create duplicate SBOM documents or components
        reup_cdx = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("cdx.json", json.dumps(cdx), "application/json")},
        )
        self.assertEqual(reup_cdx.status_code, 202)
        rejob = self.client.get(f"/api/v1/scans/{reup_cdx.json()['id']}", headers=hdrs).json()
        self.assertEqual(rejob["processing_status"], "Completed")
        self.assertEqual(len(self.client.get(f"/api/v1/sbom?asset_id={asset_id}", headers=hdrs).json()["items"]), 1)
        self.assertEqual(len(self.client.get(f"/api/v1/sbom/{sboms[0]['id']}/components", headers=hdrs).json()["items"]), 2)

        # 7. Failing optional post_ingestion_hook must NOT flip committed SBOM job to Failed
        cdx_new = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm02-hook-service"}},
            "components": [{"type": "library", "name": "click", "version": "8.1.7", "purl": "pkg:pypi/click@8.1.7"}],
        }
        fd, hook_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        with open(hook_path, "w", encoding="utf-8") as f:
            json.dump(cdx_new, f)

        db = self.test_db.SessionLocal()
        try:
            org_id = audits[0]["org_id"]
            hook_job = IngestionJobRecord(
                id="ing-hooktest1",
                org_id=org_id,
                asset_id=asset_id,
                ingestion_type="SBOM_CYCLONEDX",
                source_name="CycloneDX",
                filename="hook.json",
                file_hash="hookhash123",
                file_size_bytes=120,
                stored_path=hook_path,
                processing_status="Uploaded",
            )
            db.add(hook_job)
            db.commit()
        finally:
            db.close()

        def _failing_hook(sess, job_rec, sbom_rec, parsed_doc):
            raise RuntimeError("Simulated optional post-ingestion verifier outage")

        try:
            execute_sbom_ingestion_job("ing-hooktest1", self.test_db.SessionLocal, post_ingestion_hook=_failing_hook)
            res_job = self.client.get("/api/v1/scans/ing-hooktest1", headers=hdrs).json()
            self.assertEqual(res_job["processing_status"], "Completed")
            self.assertEqual(res_job["metadata"]["post_ingestion_status"], "FAILED")
            self.assertIn("Simulated optional post-ingestion verifier outage", res_job["metadata"]["post_ingestion_verification_error"])
            # Committed SBOM doc and component remained intact
            hook_sbom = self.client.get(f"/api/v1/sbom/{res_job['metadata']['sbom_id']}", headers=hdrs)
            self.assertEqual(hook_sbom.status_code, 200)
            self.assertEqual(hook_sbom.json()["component_count"], 1)
        finally:
            if os.path.exists(hook_path):
                os.remove(hook_path)
