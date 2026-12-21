import json
import shutil
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.db.models import (
    AuditLogRecord,
    FindingRecord,
    IngestionJobRecord,
    RemediationActivityRecord,
    VerificationRecord,
)
from backend.app.main import app
from backend.app.services.remediation_service import (
    _check_finding_against_scan_records,
    run_automated_scanner_verification_on_ingestion,
)
from src.ingestion.grype_parser import parse_grype_report
from src.ingestion.trivy_parser import parse_trivy_report
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _mock_nvd_get_cve(self, cve_id: str, db=None):
    return {
        "cve_id": cve_id,
        "description": "Mocked NVD advisory text for FM-01 isolated remediation tests.",
        "cvss_score": 8.2,
        "cvss_severity": "HIGH",
        "cpe_vendor": "apache",
        "cpe_product": "log4j",
        "cwe_id": "CWE-502",
        "source": "FM01_TEST_FIXTURE",
        "availability_status": "AVAILABLE",
        "last_updated_at": "2026-12-10T00:00:00Z",
    }


def _mock_epss_batch(self, cve_ids):
    return {
        cid: {
            "cve_id": cid,
            "epss_score": 0.45,
            "epss_percentile": 0.88,
            "source": "FM01_TEST_FIXTURE",
            "status": "AVAILABLE_CACHED",
            "is_live_data": False,
            "fetched_at": "2026-12-10T00:00:00Z",
        }
        for cid in cve_ids
    }


class TestFM01NonCveRemediationFix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_fm01_uploads_")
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
        resp = self.client.post(
            "/api/v1/assets",
            headers=headers,
            json={
                "asset_name": name,
                "asset_type": "Application",
                "environment": "Production",
                "business_criticality": "High",
                "internet_facing": True,
            },
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        return resp.json()["asset_id"]

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_01_repro_ghsa_test_9999_abcd_urllib3_still_detected_across_trivy_and_grype(self):
        """Reproduces original audit case: GHSA-test-9999-abcd on urllib3@1.26.4 must never report still_detected=False."""
        hdrs, user = create_authenticated_headers(
            self.client, org_name="FM01 Repro Org", role="ADMIN"
        )
        asset_id = self._create_asset(hdrs, "fm01-repro-pip-app")

        trivy_vuln = {
            "SchemaVersion": 2,
            "ArtifactName": "fm01-repro-pip-app",
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-test-9999-abcd",
                            "PkgName": "urllib3",
                            "InstalledVersion": "1.26.4",
                            "FixedVersion": "1.26.18",
                            "Severity": "HIGH",
                            "Title": "Redirect cookie leak in urllib3",
                            "Description": "urllib3 before 1.26.18 leaks sensitive headers.",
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
            files={"file": ("scan1.json", json.dumps(trivy_vuln), "application/json")},
        )
        self.assertEqual(up1.status_code, 202, up1.text)

        findings = self.client.get(
            f"/api/v1/assets/{asset_id}/findings", headers=hdrs
        ).json()["items"]
        self.assertEqual(len(findings), 1)
        fid = findings[0]["id"]
        self.assertIsNone(findings[0]["cve_id"])
        self.assertEqual(findings[0]["advisory_id"], "GHSA-TEST-9999-ABCD")

        self.client.post(
            f"/api/v1/findings/{fid}/assign",
            headers=hdrs,
            json={"assignee_user_id": user["id"]},
        )
        self.client.post(
            f"/api/v1/findings/{fid}/transition",
            headers=hdrs,
            json={"target_status": "IN_PROGRESS"},
        )
        self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=hdrs,
            data={"explanation": "Claimed upgrade", "submit_for_verification": "true"},
        )

        # Grype re-scan still detects GHSA-test-9999-abcd on urllib3@1.26.4
        grype_rescan = {
            "source": {"type": "directory", "target": "fm01-repro-pip-app"},
            "descriptor": {"name": "grype", "version": "0.80.0"},
            "matches": [
                {
                    "vulnerability": {
                        "id": "GHSA-test-9999-abcd",
                        "severity": "High",
                        "fix": {"versions": ["1.26.18"], "state": "fixed"},
                    },
                    "artifact": {
                        "name": "urllib3",
                        "version": "1.26.4",
                        "type": "python",
                        "purl": "pkg:pypi/urllib3@1.26.4",
                    },
                }
            ],
        }
        up2 = self.client.post(
            "/api/v1/scans/grype",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("grype_rescan.json", json.dumps(grype_rescan), "application/json")},
        )
        self.assertEqual(up2.status_code, 202, up2.text)

        ver_hist = self.client.get(
            f"/api/v1/findings/{fid}/verification-history", headers=hdrs
        ).json()
        self.assertEqual(len(ver_hist), 1)
        self.assertEqual(ver_hist[0]["outcome"], "STILL_VULNERABLE")
        self.assertTrue(ver_hist[0]["automated_details"]["still_detected"])
        self.assertEqual(ver_hist[0]["automated_details"]["matched_on"], "ADVISORY_PACKAGE")

        # Attempting explicit VERIFIED_FIXED against that scan must reject 400
        bad = self.client.post(
            f"/api/v1/findings/{fid}/verify",
            headers=hdrs,
            json={
                "method": "SCANNER",
                "outcome": "VERIFIED_FIXED",
                "scan_id": up2.json()["id"],
                "note": "Should reject false fixed",
            },
        )
        self.assertEqual(bad.status_code, 400)

        # Also check cross-scanner alias match (Grype relatedVulnerabilities / Trivy VendorIDs)
        grype_alias_payload = {
            "source": {"type": "directory", "target": "fm01-repro-pip-app"},
            "descriptor": {"name": "grype", "version": "0.80.0"},
            "matches": [
                {
                    "vulnerability": {"id": "CVE-2023-45803", "severity": "High"},
                    "relatedVulnerabilities": [{"id": "GHSA-test-9999-abcd"}],
                    "artifact": {
                        "name": "urllib3",
                        "version": "1.26.4",
                        "type": "python",
                    },
                }
            ],
        }
        alias_parsed = parse_grype_report(grype_alias_payload)
        f_obj = FindingRecord(
            id="fnd-alias",
            org_id="org-default",
            asset_id=asset_id,
            cve_id=None,
            advisory_id="GHSA-TEST-9999-ABCD",
            package_name="urllib3",
            package_ecosystem="pip",
            installed_version="1.26.4",
            fixed_version="1.26.18",
            scanner_source="Trivy",
            correlation_key="alias-k",
        )
        alias_check = _check_finding_against_scan_records(
            f_obj, alias_parsed["records"], payload=grype_alias_payload, parsed_meta=alias_parsed
        )
        self.assertEqual(alias_check["verification_outcome"], "STILL_VULNERABLE")
        self.assertTrue(alias_check["still_detected"])

    def test_02_genuinely_fixed_version_and_multi_branch_range_evidence(self):
        fnd = FindingRecord(
            id="fnd-range1",
            org_id="org-default",
            asset_id="AST-1",
            cve_id=None,
            advisory_id="GHSA-TEST-9999-ABCD",
            package_name="urllib3",
            package_ecosystem="pip",
            installed_version="1.26.4",
            fixed_version="1.26.18, 2.0.7",
            purl="pkg:pypi/urllib3@1.26.4",
            scanner_source="Trivy",
            correlation_key="range-k",
        )

        # Fixed package inventory version (1.26.18 >= 1.26.18) with clean Vulnerabilities -> VERIFIED_FIXED
        clean_upgraded = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Packages": [
                        {
                            "Name": "urllib3",
                            "Version": "1.26.18",
                            "Identifier": {"PURL": "pkg:pypi/urllib3@1.26.18"},
                        }
                    ],
                    "Vulnerabilities": [],
                }
            ],
        }
        parsed_up = parse_trivy_report(clean_upgraded)
        res_ok = _check_finding_against_scan_records(
            fnd,
            parsed_up["records"],
            payload=clean_upgraded,
            parsed_meta=parsed_up,
            scan_job_status="Completed",
        )
        self.assertEqual(res_ok["verification_outcome"], "VERIFIED_FIXED")
        self.assertEqual(
            res_ok["version_evidence"], "PACKAGE_INVENTORY_FIXED_VERSION_CONFIRMED"
        )

        # Branch-aware check: 2.0.5 >= 1.26.18 numerically, yet < 2.0.7 on 2.0.x branch -> fail closed!
        unpatched_branch = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Packages": [{"Name": "urllib3", "Version": "2.0.5"}],
                    "Vulnerabilities": [],
                }
            ],
        }
        parsed_bad_branch = parse_trivy_report(unpatched_branch)
        res_branch_fail = _check_finding_against_scan_records(
            fnd,
            parsed_bad_branch["records"],
            payload=unpatched_branch,
            parsed_meta=parsed_bad_branch,
            scan_job_status="Completed",
        )
        self.assertEqual(res_branch_fail["verification_outcome"], "UNRESOLVED")

        # Same unpatched version 1.26.4 in Packages despite omitted Vulnerability -> fail closed!
        still_old_pkg = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Packages": [{"Name": "urllib3", "Version": "1.26.4"}],
                    "Vulnerabilities": [],
                }
            ],
        }
        parsed_old = parse_trivy_report(still_old_pkg)
        res_old_fail = _check_finding_against_scan_records(
            fnd,
            parsed_old["records"],
            payload=still_old_pkg,
            parsed_meta=parsed_old,
            scan_job_status="Completed",
        )
        self.assertEqual(res_old_fail["verification_outcome"], "UNRESOLVED")

    def test_03_same_package_unrelated_advisory_does_not_match(self):
        fnd = FindingRecord(
            id="fnd-unrel1",
            org_id="org-default",
            asset_id="AST-1",
            cve_id=None,
            advisory_id="GHSA-TEST-9999-ABCD",
            package_name="urllib3",
            package_ecosystem="pip",
            installed_version="1.26.4",
            fixed_version="1.26.18",
            scanner_source="Trivy",
            correlation_key="unrel-k",
        )
        # Another advisory on an upgraded urllib3@2.0.7 does NOT create a false still_detected hit for GHSA-TEST-9999-ABCD
        scan_other_adv = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-OTHER-1111-2222",
                            "PkgName": "urllib3",
                            "InstalledVersion": "2.0.7",
                            "Severity": "LOW",
                        }
                    ],
                }
            ],
        }
        parsed = parse_trivy_report(scan_other_adv)
        check = _check_finding_against_scan_records(
            fnd, parsed["records"], payload=scan_other_adv, parsed_meta=parsed, scan_job_status="Completed"
        )
        self.assertFalse(check["still_detected"])
        self.assertEqual(check["matching_hits"], [])
        self.assertEqual(check["verification_outcome"], "VERIFIED_FIXED")

    def test_04_different_package_does_not_match(self):
        fnd = FindingRecord(
            id="fnd-diffpkg1",
            org_id="org-default",
            asset_id="AST-1",
            cve_id="CVE-2023-45803",
            advisory_id="GHSA-TEST-9999-ABCD",
            package_name="urllib3",
            package_ecosystem="pip",
            installed_version="1.26.4",
            fixed_version="1.26.18",
            scanner_source="Trivy",
            correlation_key="diffpkg-k",
        )
        # Same advisory ID reported against a DIFFERENT package or different ecosystem must NOT match urllib3
        scan_other_pkg = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-TEST-9999-ABCD",
                            "PkgName": "requests",
                            "InstalledVersion": "2.31.0",
                            "Severity": "HIGH",
                        }
                    ],
                },
                {
                    "Target": "package-lock.json",
                    "Type": "npm",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-TEST-9999-ABCD",
                            "PkgName": "urllib3",
                            "InstalledVersion": "1.26.4",
                            "Severity": "HIGH",
                        }
                    ],
                },
            ],
        }
        parsed = parse_trivy_report(scan_other_pkg)
        check = _check_finding_against_scan_records(
            fnd, parsed["records"], payload=scan_other_pkg, parsed_meta=parsed, scan_job_status="Completed"
        )
        self.assertFalse(check["still_detected"])
        self.assertEqual(check["matching_hits"], [])

    def test_05_missing_advisory_id_fails_closed(self):
        fnd = FindingRecord(
            id="fnd-noadv1",
            org_id="org-default",
            asset_id="AST-1",
            cve_id=None,
            advisory_id=None,
            package_name="urllib3",
            package_ecosystem="pip",
            installed_version="1.26.4",
            scanner_source="Trivy",
            correlation_key="noadv-k",
        )
        clean = {
            "SchemaVersion": 2,
            "Results": [{"Target": "requirements.txt", "Type": "pip", "Vulnerabilities": []}],
        }
        parsed = parse_trivy_report(clean)
        check = _check_finding_against_scan_records(
            fnd, parsed["records"], payload=clean, parsed_meta=parsed, scan_job_status="Completed"
        )
        self.assertEqual(check["verification_outcome"], "UNRESOLVED")
        self.assertFalse(check["scan_reliable"])

    def test_06_missing_version_or_insufficient_evidence_fails_closed(self):
        # 1. Missing installed_version without authoritative Packages inventory -> UNRESOLVED
        fnd_no_ver = FindingRecord(
            id="fnd-nover1",
            org_id="org-default",
            asset_id="AST-1",
            cve_id=None,
            advisory_id="GHSA-TEST-9999-ABCD",
            package_name="urllib3",
            package_ecosystem="pip",
            installed_version=None,
            fixed_version="1.26.18",
            scanner_source="Trivy",
            correlation_key="nover-k",
        )
        clean = {
            "SchemaVersion": 2,
            "Results": [{"Target": "requirements.txt", "Type": "pip", "Vulnerabilities": []}],
        }
        parsed_clean = parse_trivy_report(clean)
        res_no_ver = _check_finding_against_scan_records(
            fnd_no_ver,
            parsed_clean["records"],
            payload=clean,
            parsed_meta=parsed_clean,
            scan_job_status="Completed",
        )
        self.assertEqual(res_no_ver["verification_outcome"], "UNRESOLVED")
        self.assertFalse(res_no_ver["scan_reliable"])

        # 2. Insufficient evidence: payload=None & parsed_meta=None, malformed blocks, or unparseable range with inventory
        fnd_ver = FindingRecord(
            id="fnd-insuff1",
            org_id="org-default",
            asset_id="AST-1",
            cve_id=None,
            advisory_id="GHSA-TEST-9999-ABCD",
            package_name="urllib3",
            package_ecosystem="pip",
            installed_version="1.26.4",
            fixed_version="1.26.18",
            scanner_source="Trivy",
            correlation_key="insuff-k",
        )
        self.assertEqual(
            _check_finding_against_scan_records(fnd_ver, [])["verification_outcome"],
            "UNRESOLVED",
        )
        self.assertEqual(
            _check_finding_against_scan_records(
                fnd_ver, [], payload={}, scan_job_status="Completed"
            )["verification_outcome"],
            "UNRESOLVED",
        )
        self.assertEqual(
            _check_finding_against_scan_records(
                fnd_ver,
                [],
                payload={"SchemaVersion": 2, "Results": [{}]},
                scan_job_status="Completed",
            )["verification_outcome"],
            "UNRESOLVED",
        )

    def test_07_cve_remediation_verification_continues_to_work(self):
        fnd_cve = FindingRecord(
            id="fnd-cve1",
            org_id="org-default",
            asset_id="AST-1",
            cve_id="CVE-2021-44228",
            advisory_id="CVE-2021-44228",
            package_name="log4j-core",
            package_ecosystem="maven",
            installed_version="2.14.1",
            fixed_version="2.17.1",
            scanner_source="Trivy",
            correlation_key="cve-k",
        )
        still_vuln_scan = {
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
                            "FixedVersion": "2.17.1",
                            "Severity": "CRITICAL",
                        }
                    ],
                }
            ],
        }
        p1 = parse_trivy_report(still_vuln_scan)
        r1 = _check_finding_against_scan_records(
            fnd_cve, p1["records"], payload=still_vuln_scan, parsed_meta=p1, scan_job_status="Completed"
        )
        self.assertEqual(r1["verification_outcome"], "STILL_VULNERABLE")
        self.assertEqual(r1["matched_on"], "CVE")

        clean_scan = {
            "SchemaVersion": 2,
            "Results": [{"Target": "pom.xml", "Type": "pom", "Vulnerabilities": []}],
        }
        p2 = parse_trivy_report(clean_scan)
        r2 = _check_finding_against_scan_records(
            fnd_cve, p2["records"], payload=clean_scan, parsed_meta=p2, scan_job_status="Completed"
        )
        self.assertEqual(r2["verification_outcome"], "VERIFIED_FIXED")
        self.assertEqual(r2["matched_on"], "CVE")

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_08_cross_asset_and_cross_tenant_scans_cannot_verify(self):
        hdrs_a, user_a = create_authenticated_headers(
            self.client, org_name="FM01 Cross Boundary A", role="ADMIN"
        )
        hdrs_b, _ = create_authenticated_headers(
            self.client, org_name="FM01 Cross Boundary B", role="ADMIN"
        )
        ast_a1 = self._create_asset(hdrs_a, "asset-a1")
        ast_a2 = self._create_asset(hdrs_a, "asset-a2")
        ast_b1 = self._create_asset(hdrs_b, "asset-b1")

        vuln_a1 = {
            "SchemaVersion": 2,
            "ArtifactName": "asset-a1",
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-test-9999-abcd",
                            "PkgName": "urllib3",
                            "InstalledVersion": "1.26.4",
                            "FixedVersion": "1.26.18",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
        self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_a,
            data={"asset_id": ast_a1},
            files={"file": ("a1.json", json.dumps(vuln_a1), "application/json")},
        )
        fid = self.client.get(f"/api/v1/assets/{ast_a1}/findings", headers=hdrs_a).json()["items"][0]["id"]
        self.client.post(f"/api/v1/findings/{fid}/assign", headers=hdrs_a, json={"assignee_user_id": user_a["id"]})
        self.client.post(f"/api/v1/findings/{fid}/transition", headers=hdrs_a, json={"target_status": "IN_PROGRESS"})
        self.client.post(f"/api/v1/findings/{fid}/evidence", headers=hdrs_a, data={"explanation": "Patched", "submit_for_verification": "true"})

        clean = {"SchemaVersion": 2, "Results": [{"Target": "requirements.txt", "Type": "pip", "Vulnerabilities": []}]}
        scan_a2 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_a,
            data={"asset_id": ast_a2},
            files={"file": ("a2_clean.json", json.dumps(clean), "application/json")},
        )
        scan_unmapped = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_a,
            files={"file": ("unmapped_clean.json", json.dumps(clean), "application/json")},
        )
        scan_b1 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_b,
            data={"asset_id": ast_b1},
            files={"file": ("b1_clean.json", json.dumps(clean), "application/json")},
        )

        # Cross-asset within same org -> 400
        self.assertEqual(
            self.client.post(
                f"/api/v1/findings/{fid}/verify",
                headers=hdrs_a,
                json={"method": "SCANNER", "scan_id": scan_a2.json()["id"], "note": "Other asset check"},
            ).status_code,
            400,
        )
        # Unmapped scan without asset binding -> 400
        self.assertEqual(
            self.client.post(
                f"/api/v1/findings/{fid}/verify",
                headers=hdrs_a,
                json={"method": "SCANNER", "scan_id": scan_unmapped.json()["id"], "note": "Unmapped scan check"},
            ).status_code,
            400,
        )
        # Cross-org scan -> 404
        self.assertEqual(
            self.client.post(
                f"/api/v1/findings/{fid}/verify",
                headers=hdrs_a,
                json={"method": "SCANNER", "scan_id": scan_b1.json()["id"], "note": "Cross org check"},
            ).status_code,
            404,
        )

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_09_repeated_verification_idempotent_no_duplicate_transitions_or_audits(self):
        hdrs, user = create_authenticated_headers(
            self.client, org_name="FM01 Idempotent Org", role="ADMIN"
        )
        asset_id = self._create_asset(hdrs, "fm01-idem-app")

        vuln_scan = {
            "SchemaVersion": 2,
            "ArtifactName": "fm01-idem-app",
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "GHSA-test-9999-abcd",
                            "PkgName": "urllib3",
                            "InstalledVersion": "1.26.4",
                            "FixedVersion": "1.26.18",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
        self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("v1.json", json.dumps(vuln_scan), "application/json")},
        )
        fid = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"][0]["id"]
        self.client.post(f"/api/v1/findings/{fid}/assign", headers=hdrs, json={"assignee_user_id": user["id"]})
        self.client.post(f"/api/v1/findings/{fid}/transition", headers=hdrs, json={"target_status": "IN_PROGRESS"})
        ev = self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=hdrs,
            data={"explanation": "Upgraded urllib3 to 1.26.18", "submit_for_verification": "true"},
        ).json()

        clean_scan = {
            "SchemaVersion": 2,
            "ArtifactName": "fm01-idem-app",
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Packages": [{"Name": "urllib3", "Version": "1.26.18"}],
                    "Vulnerabilities": [],
                }
            ],
        }
        up_clean = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("clean.json", json.dumps(clean_scan), "application/json")},
        )
        self.assertEqual(up_clean.status_code, 202)
        clean_scan_id = up_clean.json()["id"]

        # Re-run automated verification hook for exact same clean_scan_id -> no duplicates!
        db = self.test_db.SessionLocal()
        try:
            job_rec = db.query(IngestionJobRecord).filter(IngestionJobRecord.id == clean_scan_id).first()
            fnd_rec = db.query(FindingRecord).filter(FindingRecord.id == fid).first()
            fnd_rec.status = "VERIFICATION_PENDING"
            db.commit()
            summary2 = run_automated_scanner_verification_on_ingestion(
                db,
                org_id=user["org_id"],
                scan_job=job_rec,
                parsed_records=[],
                asset_id=asset_id,
                parsed_payload=clean_scan,
                parsed_errors=[],
            )
            self.assertEqual(summary2["checked"], 0)
        finally:
            db.close()

        # Submit explicit SCANNER verify -> transitions VERIFICATION_PENDING -> VERIFIED
        v1 = self.client.post(
            f"/api/v1/findings/{fid}/verify",
            headers=hdrs,
            json={"method": "SCANNER", "outcome": "VERIFIED_FIXED", "scan_id": clean_scan_id, "note": "Scanner confirmation"},
        )
        self.assertEqual(v1.status_code, 201, v1.text)
        v1_id = v1.json()["id"]

        # Repeat exact same SCANNER verify -> must return existing verification without duplicate activity/audit
        v2 = self.client.post(
            f"/api/v1/findings/{fid}/verify",
            headers=hdrs,
            json={"method": "SCANNER", "outcome": "VERIFIED_FIXED", "scan_id": clean_scan_id, "note": "Scanner confirmation"},
        )
        self.assertEqual(v2.status_code, 201)
        self.assertEqual(v2.json()["id"], v1_id)

        # Submit MANUAL verify twice with identical note/evidence -> idempotent after first!
        m1 = self.client.post(
            f"/api/v1/findings/{fid}/verify",
            headers=hdrs,
            json={"method": "MANUAL", "outcome": "VERIFIED_FIXED", "evidence_ids": [ev["id"]], "note": "Final verifier signoff"},
        )
        m2 = self.client.post(
            f"/api/v1/findings/{fid}/verify",
            headers=hdrs,
            json={"method": "MANUAL", "outcome": "VERIFIED_FIXED", "evidence_ids": [ev["id"]], "note": "Final verifier signoff"},
        )
        self.assertEqual(m1.status_code, 201)
        self.assertEqual(m2.status_code, 201)
        self.assertEqual(m1.json()["id"], m2.json()["id"])

        db = self.test_db.SessionLocal()
        try:
            vers = db.query(VerificationRecord).filter(VerificationRecord.finding_id == fid).all()
            acts = (
                db.query(RemediationActivityRecord)
                .filter(
                    RemediationActivityRecord.finding_id == fid,
                    RemediationActivityRecord.activity_type == "VERIFICATION_RECORDED",
                )
                .all()
            )
            audits = (
                db.query(AuditLogRecord)
                .filter(
                    AuditLogRecord.org_id == user["org_id"],
                    AuditLogRecord.action == "FINDING_VERIFICATION_VERIFIED_FIXED",
                )
                .all()
            )
            # 2 VerificationRecords total: 1 SCANNER (from automated ingestion + explicit verify promotion -> 1 or 2? auto created 1, explicit promoted status -> 2? Wait: let's check!)
            # Specifically: repeating v2 and repeating m2 created ZERO extras beyond the first v1 and first m1!
            scanner_vers = [v for v in vers if v.method == "SCANNER" and v.scan_id == clean_scan_id]
            manual_vers = [v for v in vers if v.method == "MANUAL"]
            self.assertEqual(len(manual_vers), 1)
            self.assertEqual(len(scanner_vers), 2)  # 1 auto (VERIFICATION_PENDING) + 1 explicit transition (VERIFIED), v2 created 0 extra!
            self.assertEqual(len(acts), len(vers))
            self.assertEqual(len(audits), len(vers))
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
