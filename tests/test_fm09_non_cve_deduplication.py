import json
import shutil
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.db.models import (
    FindingRecord,
    RemediationActivityRecord,
    VulnerabilityRecord,
)
from backend.app.main import app
from backend.app.services.ingestion_service import enrich_and_upsert_finding
from src.threat_intelligence.kev_client import KEVClient
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _mock_nvd_get_cve(self, cve_id: str, db=None):
    return {
        "cve_id": cve_id,
        "description": "Mocked NVD advisory text for FM-09 isolated deduplication tests.",
        "cvss_score": 8.0,
        "cvss_severity": "HIGH",
        "cpe_vendor": "python",
        "cpe_product": "urllib3",
        "cwe_id": "CWE-200",
        "source": "FM09_TEST_FIXTURE",
        "availability_status": "AVAILABLE",
        "last_updated_at": "2026-12-10T00:00:00Z",
    }


def _mock_epss_batch(self, cve_ids):
    return {
        cid: {
            "cve_id": cid,
            "epss_score": 0.35,
            "epss_percentile": 0.80,
            "source": "FM09_TEST_FIXTURE",
            "status": "AVAILABLE_CACHED",
            "is_live_data": False,
            "fetched_at": "2026-12-10T00:00:00Z",
        }
        for cid in cve_ids
    }


class _NoOpNVD:
    def get_cve(self, cve_id: str, db=None):
        return {
            "cve_id": cve_id,
            "description": None,
            "cvss_score": None,
            "cvss_severity": None,
            "source": "FM09_NOOP",
            "availability_status": "UNAVAILABLE",
        }


class _StubPipeline:
    def predict_advisory(
        self,
        *,
        desc_text: str,
        cpe_vendor: str,
        cpe_product: str,
        cve_id: str,
        epss_score: float,
        asset_criticality: float,
    ):
        return {
            "ml_severity_prediction": {"predicted_severity": "HIGH", "confidence": 0.82},
            "explainability": {"top_tokens": ["cookie", "redirect"]},
        }


class TestFM09NonCveFindingDeduplication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_fm09_uploads_")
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

    def _create_asset(self, headers: dict, name: str) -> str:
        res = self.client.post(
            "/api/v1/assets",
            headers=headers,
            json={
                "asset_name": name,
                "asset_type": "Application",
                "environment": "Production",
                "business_criticality": "High",
            },
        )
        self.assertEqual(res.status_code, 201, res.text)
        return res.json()["asset_id"]

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_01_repeated_ghsa_and_cross_asset_cross_tenant_boundaries(self):
        hdrs_a, _ = create_authenticated_headers(self.client, org_name="FM09 Org A", role="ADMIN")
        hdrs_b, _ = create_authenticated_headers(self.client, org_name="FM09 Org B", role="ADMIN")
        ast_a1 = self._create_asset(hdrs_a, "fm09-app-a1")
        ast_a2 = self._create_asset(hdrs_a, "fm09-app-a2")
        ast_b1 = self._create_asset(hdrs_b, "fm09-app-b1")

        trivy_ghsa = {
            "SchemaVersion": 2,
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
                            "Title": "Cookie leak across redirects",
                            "Description": "urllib3 leaks Cookie headers on cross-origin redirects.",
                        }
                    ],
                }
            ],
        }

        # Repeated ingestion of same GHSA on asset A1 -> 1 FindingRecord
        u1 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_a,
            data={"asset_id": ast_a1},
            files={"file": ("s1.json", json.dumps(trivy_ghsa), "application/json")},
        )
        u2 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_a,
            data={"asset_id": ast_a1},
            files={"file": ("s2.json", json.dumps(trivy_ghsa), "application/json")},
        )
        self.assertEqual(u1.status_code, 202)
        self.assertEqual(u2.status_code, 202)
        job2 = self.client.get(f"/api/v1/scans/{u2.json()['id']}", headers=hdrs_a).json()
        self.assertEqual(job2["duplicate_records"], 1)
        self.assertEqual(job2["accepted_records"], 0)

        fnds_a1 = self.client.get(f"/api/v1/assets/{ast_a1}/findings", headers=hdrs_a).json()["items"]
        self.assertEqual(len(fnds_a1), 1)
        self.assertIsNone(fnds_a1[0]["cve_id"])
        self.assertEqual(fnds_a1[0]["advisory_id"], "GHSA-34JH-P97F-MPXF")

        # Same GHSA on different asset A2 -> separate finding
        u3 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_a,
            data={"asset_id": ast_a2},
            files={"file": ("s3.json", json.dumps(trivy_ghsa), "application/json")},
        )
        self.assertEqual(u3.status_code, 202)
        fnds_a2 = self.client.get(f"/api/v1/assets/{ast_a2}/findings", headers=hdrs_a).json()["items"]
        self.assertEqual(len(fnds_a2), 1)
        self.assertNotEqual(fnds_a1[0]["id"], fnds_a2[0]["id"])

        # Same GHSA in Tenant B -> isolated separate finding
        u4 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_b,
            data={"asset_id": ast_b1},
            files={"file": ("s4.json", json.dumps(trivy_ghsa), "application/json")},
        )
        self.assertEqual(u4.status_code, 202)
        self.assertEqual(len(self.client.get("/api/v1/findings", headers=hdrs_a).json()["items"]), 2)
        self.assertEqual(len(self.client.get("/api/v1/findings", headers=hdrs_b).json()["items"]), 1)

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_02_distinct_advisories_same_package_stay_separate_and_aliases_dedup_across_trivy_grype(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM09 Alias Org", role="ADMIN")
        ast_id = self._create_asset(hdrs, "fm09-alias-app")

        # 1. Trivy GHSA + unrelated GHSA on same package urllib3@1.26.4 -> 2 distinct findings
        trivy_two = {
            "SchemaVersion": 2,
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
                            "Description": "First advisory cookie leak across redirects in urllib3.",
                        },
                        {
                            "VulnerabilityID": "GHSA-v845-jxx5-vc9f",
                            "PkgName": "urllib3",
                            "InstalledVersion": "1.26.4",
                            "FixedVersion": "1.26.17",
                            "Severity": "MEDIUM",
                            "Description": "Second distinct advisory Request body leak in urllib3.",
                        },
                    ],
                }
            ],
        }
        up1 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": ast_id},
            files={"file": ("t1.json", json.dumps(trivy_two), "application/json")},
        )
        self.assertEqual(up1.status_code, 202)
        self.assertEqual(len(self.client.get(f"/api/v1/assets/{ast_id}/findings", headers=hdrs).json()["items"]), 2)

        # 2. Grype reports CVE-2023-45803 WITH relatedVulnerabilities=[GHSA-34jh-p97f-mpxf] -> deduplicates into GHSA-34JH-P97F-MPXF!
        grype_alias = {
            "source": {"type": "directory", "target": "fm09-alias-app"},
            "descriptor": {"name": "grype", "version": "0.80.0"},
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2023-45803",
                        "severity": "Medium",
                        "fix": {"versions": ["1.26.18"], "state": "fixed"},
                    },
                    "relatedVulnerabilities": [{"id": "GHSA-34jh-p97f-mpxf"}],
                    "artifact": {
                        "name": "urllib3",
                        "version": "1.26.4",
                        "type": "python",
                    },
                },
                {
                    "vulnerability": {"id": "CVE-2021-44228", "severity": "Critical"},
                    "artifact": {"name": "log4j-core", "version": "2.14.1", "type": "java-archive"},
                },
            ],
        }
        up2 = self.client.post(
            "/api/v1/scans/grype",
            headers=hdrs,
            data={"asset_id": ast_id},
            files={"file": ("g1.json", json.dumps(grype_alias), "application/json")},
        )
        self.assertEqual(up2.status_code, 202)
        job2 = self.client.get(f"/api/v1/scans/{up2.json()['id']}", headers=hdrs).json()
        self.assertEqual(job2["duplicate_records"], 1)
        self.assertEqual(job2["accepted_records"], 1)  # only CVE-2021-44228 is new

        fnds = self.client.get(f"/api/v1/assets/{ast_id}/findings", headers=hdrs).json()["items"]
        self.assertEqual(len(fnds), 3)
        by_adv = {f["advisory_id"]: f for f in fnds}
        self.assertIn("Trivy", by_adv["GHSA-34JH-P97F-MPXF"]["sources"])
        self.assertIn("Grype", by_adv["GHSA-34JH-P97F-MPXF"]["sources"])

        # 3. Repeated Trivy CVE-2021-44228 deduplicates with Grype CVE-2021-44228
        trivy_cve = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "pom.xml",
                    "Type": "pom",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-44228",
                            "PkgName": "log4j-core",
                            "InstalledVersion": "2.14.1",
                            "Severity": "CRITICAL",
                        }
                    ],
                }
            ],
        }
        up3 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": ast_id},
            files={"file": ("t2.json", json.dumps(trivy_cve), "application/json")},
        )
        self.assertEqual(up3.status_code, 202)
        self.assertEqual(len(self.client.get(f"/api/v1/assets/{ast_id}/findings", headers=hdrs).json()["items"]), 3)

    def test_03_missing_advisory_id_does_not_merge_and_reingestion_preserves_lifecycle_and_evidence(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM09 Preserve Org", role="ADMIN")
        ast_id = self._create_asset(hdrs, "fm09-preserve-app")

        db = self.test_db.SessionLocal()
        try:
            kev = KEVClient()
            nvd = _NoOpNVD()
            pipe = _StubPipeline()

            # 1. Two unrelated findings both missing cve_id & advisory_id on SAME package must NOT merge
            r1 = enrich_and_upsert_finding(
                db=db,
                org_id=user["org_id"],
                scan_id=None,
                raw_rec={
                    "cve_id": None,
                    "advisory_id": None,
                    "package_name": "custom-pkg",
                    "installed_version": "1.0.0",
                    "scanner_source": "CustomScan",
                    "title": "Buffer overflow in custom-pkg parser",
                },
                asset_rec=None,
                corr_method="EXPLICIT_ASSET_ID",
                corr_confidence=1.0,
                nvd_cache={},
                epss_map={},
                nvd_client=nvd,
                kev_client=kev,
                pipeline=None,
            )
            r2 = enrich_and_upsert_finding(
                db=db,
                org_id=user["org_id"],
                scan_id=None,
                raw_rec={
                    "cve_id": None,
                    "advisory_id": None,
                    "package_name": "custom-pkg",
                    "installed_version": "1.0.0",
                    "scanner_source": "CustomScan",
                    "title": "Auth bypass in custom-pkg session",
                },
                asset_rec=None,
                corr_method="EXPLICIT_ASSET_ID",
                corr_confidence=1.0,
                nvd_cache={},
                epss_map={},
                nvd_client=nvd,
                kev_client=kev,
                pipeline=None,
            )
            # Also two anonymous records (no title/description/advisory_id) must NOT merge blindly
            r3 = enrich_and_upsert_finding(
                db=db,
                org_id=user["org_id"],
                scan_id=None,
                raw_rec={"cve_id": None, "advisory_id": None, "package_name": "custom-pkg", "installed_version": "1.0.0", "scanner_source": "CustomScan"},
                asset_rec=None,
                corr_method="EXPLICIT_ASSET_ID",
                corr_confidence=1.0,
                nvd_cache={},
                epss_map={},
                nvd_client=nvd,
                kev_client=kev,
                pipeline=None,
            )
            db.commit()
            self.assertNotEqual(r1["finding_id"], r2["finding_id"])
            self.assertNotEqual(r1["finding_id"], r3["finding_id"])
            self.assertNotEqual(r2["finding_id"], r3["finding_id"])
        finally:
            db.close()

        # Upload rich Trivy GHSA finding via API -> assign -> transition to IN_PROGRESS -> upload incomplete Grype GHSA
        rich_trivy = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "Cargo.lock",
                    "Type": "cargo",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-pres-7777-8888",
                            "PkgName": "smallvec",
                            "InstalledVersion": "1.6.0",
                            "FixedVersion": "1.6.1",
                            "Severity": "HIGH",
                            "Title": "Double free in smallvec",
                            "Description": "Memory safety double-free vulnerability in smallvec insert_many when iterator panics.",
                        }
                    ],
                }
            ],
        }
        self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": ast_id},
            files={"file": ("rich.json", json.dumps(rich_trivy), "application/json")},
        )
        fid = self.client.get(f"/api/v1/assets/{ast_id}/findings", headers=hdrs).json()["items"][0]["id"]
        self.client.post(f"/api/v1/findings/{fid}/assign", headers=hdrs, json={"assignee_user_id": user["id"]})
        self.client.post(f"/api/v1/findings/{fid}/transition", headers=hdrs, json={"target_status": "IN_PROGRESS"})

        before = self.client.get(f"/api/v1/findings/{fid}", headers=hdrs).json()
        orig_due = before["sla_due_at"]
        orig_ml_exp = before["explanation"]["ml_explainability"]
        self.assertIsNotNone(orig_ml_exp)

        # Incomplete scan missing description, fixed_version, and severity -> must NOT wipe ML explanation or reset status!
        incomplete_grype = {
            "source": {"type": "directory", "target": "fm09-preserve-app"},
            "descriptor": {"name": "grype", "version": "0.80.0"},
            "matches": [
                {
                    "vulnerability": {"id": "GHSA-pres-7777-8888", "severity": "Unknown"},
                    "artifact": {"name": "smallvec", "version": "1.6.0", "type": "rust-crate"},
                }
            ],
        }
        re_up = self.client.post(
            "/api/v1/scans/grype",
            headers=hdrs,
            data={"asset_id": ast_id},
            files={"file": ("incomplete.json", json.dumps(incomplete_grype), "application/json")},
        )
        self.assertEqual(re_up.status_code, 202)
        after = self.client.get(f"/api/v1/findings/{fid}", headers=hdrs).json()
        self.assertEqual(after["status"], "IN_PROGRESS")
        self.assertEqual(after["assigned_to_user_id"], user["id"])
        self.assertEqual(after["sla_due_at"], orig_due)
        self.assertEqual(after["fixed_version"], "1.6.1")
        self.assertEqual(after["explanation"]["ml_explainability"], orig_ml_exp)
        self.assertGreaterEqual(len(self.client.get(f"/api/v1/findings/{fid}/activity", headers=hdrs).json()), 3)

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_04_sbom_reingestion_non_cve_advisory_no_duplicate_findings(self):
        hdrs, _ = create_authenticated_headers(self.client, org_name="FM09 SBOM Org", role="ADMIN")
        ast_id = self._create_asset(hdrs, "fm09-sbom-app")

        db = self.test_db.SessionLocal()
        try:
            if not db.query(VulnerabilityRecord).filter(VulnerabilityRecord.cve_id == "GHSA-FM09-SBOM-1234").first():
                db.add(
                    VulnerabilityRecord(
                        cve_id="GHSA-FM09-SBOM-1234",
                        description="Non-CVE advisory for dedup SBOM regression testing.",
                        vendor="python",
                        product="deduppkg",
                        cvss_score=7.8,
                        cvss_severity="HIGH",
                        affected_cpes_json=json.dumps(
                            [
                                {
                                    "product": "deduppkg",
                                    "ecosystem": "python",
                                    "versionStartIncluding": "1.0.0",
                                    "versionEndExcluding": "2.0.0",
                                }
                            ]
                        ),
                    )
                )
                db.commit()
        finally:
            db.close()

        cdx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm09-sbom-app"}},
            "components": [
                {"type": "library", "name": "deduppkg", "version": "1.4.0", "purl": "pkg:pypi/deduppkg@1.4.0"}
            ],
        }
        s1 = self.client.post("/api/v1/sbom/upload", headers=hdrs, data={"asset_id": ast_id}, files={"file": ("sb1.json", json.dumps(cdx), "application/json")})
        s2 = self.client.post("/api/v1/sbom/upload", headers=hdrs, data={"asset_id": ast_id}, files={"file": ("sb2.json", json.dumps(cdx), "application/json")})
        self.assertEqual(s1.status_code, 202)
        self.assertEqual(s2.status_code, 202)
        fnds = self.client.get(f"/api/v1/assets/{ast_id}/findings", headers=hdrs).json()["items"]
        self.assertEqual(len(fnds), 1)
        self.assertIsNone(fnds[0]["cve_id"])
        self.assertEqual(fnds[0]["advisory_id"], "GHSA-FM09-SBOM-1234")


if __name__ == "__main__":
    unittest.main()
