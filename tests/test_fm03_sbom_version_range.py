import json
import shutil
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.db.models import FindingRecord, SBOMComponentRecord, VulnerabilityRecord
from backend.app.main import app
from src.ingestion.correlation import (
    build_vulnerability_product_index,
    match_sbom_component_to_vulnerabilities,
)
from src.ingestion.version_ranges import compare_versions, evaluate_version_against_ranges
from src.threat_intelligence.kev_client import KEVClient
from src.threat_intelligence.nvd_client import NVDClient
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _mock_nvd_get_cve(self, cve_id: str, db=None):
    return {
        "cve_id": cve_id,
        "description": "Mocked NVD advisory text for FM-03 isolated tests.",
        "cvss_score": 7.5,
        "cvss_severity": "HIGH",
        "cpe_vendor": "psf",
        "cpe_product": "requests",
        "cwe_id": "CWE-522",
        "source": "FM03_TEST_FIXTURE",
        "availability_status": "AVAILABLE",
        "last_updated_at": "2026-12-10T00:00:00Z",
    }


def _mock_epss_batch(self, cve_ids):
    return {
        cid: {
            "cve_id": cid,
            "epss_score": 0.31,
            "epss_percentile": 0.78,
            "source": "FM03_TEST_FIXTURE",
            "status": "AVAILABLE_CACHED",
            "is_live_data": False,
            "fetched_at": "2026-12-10T00:00:00Z",
        }
        for cid in cve_ids
    }


class TestFM03SbomVersionRangeMatching(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_fm03_uploads_")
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
    def test_01_repro_requests_2323_not_flagged_for_cve_2018_18074_and_vulnerable_detected(self):
        """Repro: requests@2.32.3 must NOT be flagged for CVE-2018-18074 (<= 2.19.1); 2.19.1 MUST be flagged."""
        hdrs, user = create_authenticated_headers(
            self.client, org_name="FM03 Requests Org", role="ADMIN"
        )
        asset_safe = self._create_asset(hdrs, "fm03-patched-py-app")
        asset_vuln = self._create_asset(hdrs, "fm03-vuln-py-app")

        db = self.test_db.SessionLocal()
        try:
            if not db.query(VulnerabilityRecord).filter(VulnerabilityRecord.cve_id == "CVE-2018-18074").first():
                db.add(
                    VulnerabilityRecord(
                        cve_id="CVE-2018-18074",
                        description="The Requests package through 2.19.1 sends HTTP Authorization headers on redirect.",
                        vendor="python",
                        product="requests",
                        cvss_score=7.5,
                        cvss_severity="HIGH",
                        cwe_id="CWE-522",
                        affected_cpes_json=json.dumps(
                            {
                                "cpes": ["cpe:2.3:a:python:requests:*:*:*:*:*:*:*:*"],
                                "ranges": [
                                    {
                                        "criteria": "cpe:2.3:a:python:requests:*:*:*:*:*:*:*:*",
                                        "vendor": "python",
                                        "product": "requests",
                                        "ecosystem": "python",
                                        "versionEndIncluding": "2.19.1",
                                    }
                                ],
                            }
                        ),
                    )
                )
                db.commit()
        finally:
            db.close()

        sbom_patched = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm03-patched-py-app"}},
            "components": [
                {
                    "type": "library",
                    "name": "requests",
                    "version": "2.32.3",
                    "purl": "pkg:pypi/requests@2.32.3",
                    "cpe": "cpe:2.3:a:python:requests:2.32.3:*:*:*:*:*:*:*",
                }
            ],
        }
        up_safe = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            data={"asset_id": asset_safe},
            files={"file": ("safe.json", json.dumps(sbom_patched), "application/json")},
        )
        self.assertEqual(up_safe.status_code, 202, up_safe.text)
        job_safe = self.client.get(f"/api/v1/scans/{up_safe.json()['id']}", headers=hdrs).json()
        self.assertEqual(job_safe["processing_status"], "Completed")
        self.assertEqual(job_safe["metadata"]["findings_created"], 0)

        sbom_safe_doc = self.client.get(f"/api/v1/sbom/{job_safe['metadata']['sbom_id']}", headers=hdrs).json()
        self.assertEqual(sbom_safe_doc["vulnerable_component_count"], 0)
        comps_safe = self.client.get(f"/api/v1/sbom/{sbom_safe_doc['id']}/components", headers=hdrs).json()["items"]
        self.assertEqual(len(comps_safe), 1)
        self.assertEqual(comps_safe[0]["match_status"], "MATCHED_CLEAN")
        self.assertEqual(
            self.client.get(f"/api/v1/assets/{asset_safe}/findings", headers=hdrs).json()["items"],
            [],
        )

        # Vulnerable boundary version requests@2.19.1 MUST be flagged
        sbom_vuln = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm03-vuln-py-app"}},
            "components": [
                {
                    "type": "library",
                    "name": "requests",
                    "version": "2.19.1",
                    "purl": "pkg:pypi/requests@2.19.1",
                }
            ],
        }
        up_vuln = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            data={"asset_id": asset_vuln},
            files={"file": ("vuln.json", json.dumps(sbom_vuln), "application/json")},
        )
        self.assertEqual(up_vuln.status_code, 202, up_vuln.text)
        fnds_vuln = self.client.get(f"/api/v1/assets/{asset_vuln}/findings", headers=hdrs).json()["items"]
        self.assertEqual(len(fnds_vuln), 1)
        self.assertEqual(fnds_vuln[0]["cve_id"], "CVE-2018-18074")

    def test_02_inclusive_exclusive_exact_multiple_ranges_and_fixed_versions(self):
        # Inclusive bounds [2.0.0, 2.19.1]
        inc_range = [{"versionStartIncluding": "2.0.0", "versionEndIncluding": "2.19.1"}]
        self.assertEqual(evaluate_version_against_ranges("1.9.9", "python", inc_range)["status"], "OUT_OF_RANGE")
        self.assertEqual(evaluate_version_against_ranges("2.0.0", "python", inc_range)["status"], "IN_RANGE")
        self.assertEqual(evaluate_version_against_ranges("2.19.1", "python", inc_range)["status"], "IN_RANGE")
        self.assertEqual(evaluate_version_against_ranges("2.19.2", "python", inc_range)["status"], "OUT_OF_RANGE")

        # Exclusive bounds (2.0.0, 2.19.1)
        exc_range = [{"versionStartExcluding": "2.0.0", "versionEndExcluding": "2.19.1"}]
        self.assertEqual(evaluate_version_against_ranges("2.0.0", "python", exc_range)["status"], "OUT_OF_RANGE")
        self.assertEqual(evaluate_version_against_ranges("2.0.1", "python", exc_range)["status"], "IN_RANGE")
        self.assertEqual(evaluate_version_against_ranges("2.19.0", "python", exc_range)["status"], "IN_RANGE")
        self.assertEqual(evaluate_version_against_ranges("2.19.1", "python", exc_range)["status"], "OUT_OF_RANGE")

        # Exact version CPE
        exact_rng = [{"criteria": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*", "exact_version": "2.14.1"}]
        self.assertEqual(evaluate_version_against_ranges("2.14.1", "maven", exact_rng)["status"], "IN_RANGE")
        self.assertEqual(evaluate_version_against_ranges("2.14.2", "maven", exact_rng)["status"], "OUT_OF_RANGE")

        # Multiple disjoint ranges
        multi_rng = [
            {"versionStartIncluding": "1.0.0", "versionEndExcluding": "1.2.5"},
            {"versionStartIncluding": "2.0.0", "versionEndIncluding": "2.3.1"},
        ]
        self.assertEqual(evaluate_version_against_ranges("1.2.4", "npm", multi_rng)["status"], "IN_RANGE")
        self.assertEqual(evaluate_version_against_ranges("1.2.5", "npm", multi_rng)["status"], "OUT_OF_RANGE")
        self.assertEqual(evaluate_version_against_ranges("1.5.0", "npm", multi_rng)["status"], "OUT_OF_RANGE")
        self.assertEqual(evaluate_version_against_ranges("2.3.1", "npm", multi_rng)["status"], "IN_RANGE")
        self.assertEqual(evaluate_version_against_ranges("2.3.2", "npm", multi_rng)["status"], "OUT_OF_RANGE")

        # Fixed-version multi-branch evaluation
        fix_rng = [{"versionStartIncluding": "1.26.0", "fixed_versions": ["1.26.18", "2.0.7"]}]
        self.assertEqual(evaluate_version_against_ranges("1.26.4", "python", fix_rng)["status"], "IN_RANGE")
        self.assertEqual(evaluate_version_against_ranges("1.26.18", "python", fix_rng)["status"], "OUT_OF_RANGE")

    def test_03_missing_version_unsupported_syntax_and_ecosystem_isolation(self):
        # 1. Missing version fails closed as UNRESOLVED
        db = self.test_db.SessionLocal()
        try:
            kev = KEVClient()
            res_missing = match_sbom_component_to_vulnerabilities(
                db,
                {"name": "requests", "version": None, "purl": "pkg:pypi/requests", "ecosystem": "pypi"},
                kev,
            )
            self.assertEqual(res_missing["match_status"], "UNRESOLVED")
            self.assertEqual(res_missing["matched_cves"], [])

            # 2. Unsupported version syntax (git commit / wildcard / complex debian epoch) fails closed UNRESOLVED
            self.assertIsNone(compare_versions("git+abc1234", "2.19.1", "pypi"))
            self.assertIsNone(compare_versions("^1.2.3", "1.2.3", "npm"))
            self.assertIsNone(compare_versions("1:2.4.54-1~deb11u2", "2.4.56", "debian"))
            amb_res = evaluate_version_against_ranges(
                "git+abc1234", "python", [{"versionEndIncluding": "2.19.1"}]
            )
            self.assertEqual(amb_res["status"], "AMBIGUOUS")

            # 3. Ecosystem-specific comparison rules (SemVer vs PEP440 vs Maven)
            # SemVer prerelease < release; build metadata ignored
            self.assertEqual(compare_versions("1.0.0-alpha.1", "1.0.0", "npm"), -1)
            self.assertEqual(compare_versions("1.0.0+build.1", "1.0.0", "npm"), 0)
            # PEP440 '.post1' is valid in PyPI yet invalid in npm SemVer!
            self.assertEqual(compare_versions("1.0.0.post1", "1.0.0", "pypi"), 1)
            self.assertIsNone(compare_versions("1.0.0.post1", "1.0.0", "npm"))
            # Maven qualifiers
            self.assertEqual(compare_versions("2.14.1-SNAPSHOT", "2.14.1", "maven"), -1)
            self.assertEqual(compare_versions("2.14.1.Final", "2.14.1", "maven"), 0)

            # Ecosystem mismatch on range does not cross-contaminate
            eco_mismatch = evaluate_version_against_ranges(
                "1.2.0",
                "npm",
                [{"ecosystem": "python", "versionEndIncluding": "2.0.0"}],
            )
            self.assertEqual(eco_mismatch["status"], "ECOSYSTEM_MISMATCH")
        finally:
            db.close()

    def test_04_nvd_cpematch_extraction_ignores_non_vulnerable_and_preserves_bounds(self):
        parsed = NVDClient._parse_nvd_cve_item(
            {
                "id": "CVE-2018-18074",
                "descriptions": [{"lang": "en", "value": "Requests redirect credential leak."}],
                "metrics": {
                    "cvssMetricV31": [
                        {"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}
                    ]
                },
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:python:requests:*:*:*:*:*:*:*:*",
                                        "versionEndIncluding": "2.19.1",
                                    },
                                    {
                                        "vulnerable": False,
                                        "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                                    },
                                ]
                            }
                        ]
                    }
                ],
            }
        )
        self.assertEqual(parsed["affected_cpes"], ["cpe:2.3:a:python:requests:*:*:*:*:*:*:*:*"])
        self.assertEqual(len(parsed["cpe_version_ranges"]), 1)
        self.assertEqual(parsed["cpe_version_ranges"][0]["versionEndIncluding"], "2.19.1")
        self.assertEqual(parsed["cpe_version_ranges"][0]["product"], "requests")

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_05_ghsa_fm01_preservation_tenant_isolation_indexed_lookup_and_idempotency(self):
        hdrs_a, _ = create_authenticated_headers(self.client, org_name="FM03 Tenant A", role="ADMIN")
        hdrs_b, _ = create_authenticated_headers(self.client, org_name="FM03 Tenant B", role="ADMIN")
        ast_a = self._create_asset(hdrs_a, "fm03-ghsa-app")

        db = self.test_db.SessionLocal()
        try:
            if not db.query(VulnerabilityRecord).filter(VulnerabilityRecord.cve_id == "GHSA-FM03-9999-TEST").first():
                db.add(
                    VulnerabilityRecord(
                        cve_id="GHSA-FM03-9999-TEST",
                        description="Non-CVE GHSA advisory in samplepkg before 1.5.0.",
                        vendor="python",
                        product="samplepkg",
                        cvss_score=8.1,
                        cvss_severity="HIGH",
                        affected_cpes_json=json.dumps(
                            [
                                {
                                    "product": "samplepkg",
                                    "ecosystem": "python",
                                    "versionStartIncluding": "1.0.0",
                                    "versionEndExcluding": "1.5.0",
                                }
                            ]
                        ),
                    )
                )
                db.commit()
            v_index = build_vulnerability_product_index(db)
            self.assertIn("samplepkg", v_index)
        finally:
            db.close()

        cdx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm03-ghsa-app"}},
            "components": [
                {
                    "type": "library",
                    "name": "samplepkg",
                    "version": "1.2.0",
                    "purl": "pkg:pypi/samplepkg@1.2.0",
                }
            ],
        }
        up1 = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs_a,
            data={"asset_id": ast_a},
            files={"file": ("ghsa_sbom.json", json.dumps(cdx), "application/json")},
        )
        self.assertEqual(up1.status_code, 202, up1.text)
        sbom_id = self.client.get(f"/api/v1/scans/{up1.json()['id']}", headers=hdrs_a).json()["metadata"]["sbom_id"]

        # Duplicate SBOM re-import remains idempotent
        up2 = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs_a,
            data={"asset_id": ast_a},
            files={"file": ("ghsa_sbom.json", json.dumps(cdx), "application/json")},
        )
        self.assertEqual(up2.status_code, 202)

        fnds_a = self.client.get(f"/api/v1/assets/{ast_a}/findings", headers=hdrs_a).json()["items"]
        self.assertEqual(len(fnds_a), 1)
        self.assertIsNone(fnds_a[0]["cve_id"])
        self.assertEqual(fnds_a[0]["advisory_id"], "GHSA-FM03-9999-TEST")
        self.assertEqual(fnds_a[0]["fixed_version"], "1.5.0")

        # Tenant B isolation
        self.assertEqual(
            self.client.get(f"/api/v1/sbom/{sbom_id}/components", headers=hdrs_b).status_code,
            404,
        )
        self.assertEqual(
            self.client.get(f"/api/v1/assets/{ast_a}/findings", headers=hdrs_b).status_code,
            404,
        )


if __name__ == "__main__":
    unittest.main()
