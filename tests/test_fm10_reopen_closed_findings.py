import json
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.db.models import (
    AuditLogRecord,
    FindingRecord,
    IngestionJobRecord,
    NotificationRecord,
    RemediationActivityRecord,
    SLAHistoryRecord,
    VerificationRecord,
    VulnerabilityRecord,
)
from backend.app.main import app
from backend.app.services.ingestion_service import (
    enrich_and_upsert_finding,
    execute_sbom_ingestion_job,
    execute_scan_ingestion_job,
)
from backend.app.services.sla_service import DEFAULT_SLA_CONFIG
from tests.test_helpers import IsolatedTestDatabase, create_authenticated_headers


def _mock_nvd_get_cve(self, cve_id: str, db=None):
    if cve_id == "CVE-2023-25690":
        return {
            "cve_id": cve_id,
            "description": "HTTP Request Smuggling in Apache HTTP Server 2.4.0 through 2.4.55.",
            "cvss_score": 9.8,
            "cvss_severity": "CRITICAL",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cpe_vendor": "apache",
            "cpe_product": "http_server",
            "cwe_id": "CWE-444",
            "source": "FM10_TEST_FIXTURE",
            "availability_status": "AVAILABLE",
            "last_updated_at": "2026-12-10T00:00:00Z",
        }
    return {
        "cve_id": cve_id,
        "description": "Mocked NVD advisory text for FM-10 reopen tests.",
        "cvss_score": 8.1,
        "cvss_severity": "HIGH",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cpe_vendor": "python",
        "cpe_product": "requests",
        "cwe_id": "CWE-200",
        "source": "FM10_TEST_FIXTURE",
        "availability_status": "AVAILABLE",
        "last_updated_at": "2026-12-10T00:00:00Z",
    }


def _mock_epss_batch(self, cve_ids):
    return {
        cid: {
            "cve_id": cid,
            "epss_score": 0.42,
            "epss_percentile": 0.85,
            "source": "FM10_TEST_FIXTURE",
            "status": "AVAILABLE_CACHED",
            "is_live_data": False,
            "fetched_at": "2026-12-10T00:00:00Z",
        }
        for cid in cve_ids
    }


class _FixedHighMLPipeline:
    """Returns HIGH ML prediction even when authoritative CVSS is CRITICAL (FM-04 parity check)."""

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
            "ml_severity_prediction": {"predicted_severity": "HIGH", "confidence": 0.84},
            "explainability": {"top_tokens": ["request", "smuggling"]},
        }


def _trivy_payload(
    *,
    artifact_name: str,
    vuln_id: str,
    pkg_name: str,
    installed_version: str | None = "2.4.55",
    fixed_version: str = "2.4.56",
    severity: str = "CRITICAL",
    extra_vulns: list | None = None,
) -> dict:
    v_entry = {
        "VulnerabilityID": vuln_id,
        "PkgName": pkg_name,
        "FixedVersion": fixed_version,
        "Severity": severity,
        "Title": f"{vuln_id} affecting {pkg_name}",
        "Description": f"Vulnerability {vuln_id} in {pkg_name} before {fixed_version}.",
    }
    if installed_version is not None:
        v_entry["InstalledVersion"] = installed_version
    vulns = [v_entry] + (extra_vulns or [])
    return {
        "SchemaVersion": 2,
        "ArtifactName": artifact_name,
        "Results": [{"Target": artifact_name, "Type": "deb", "Vulnerabilities": vulns}],
    }


def _grype_payload(
    *,
    artifact_name: str,
    vuln_id: str,
    pkg_name: str,
    installed_version: str = "1.26.4",
    fixed_version: str = "1.26.18",
    severity: str = "High",
    related_ids: list[str] | None = None,
) -> dict:
    match_entry = {
        "vulnerability": {
            "id": vuln_id,
            "severity": severity,
            "fix": {"versions": [fixed_version], "state": "fixed"},
            "description": f"Advisory {vuln_id} impacting {pkg_name}.",
        },
        "artifact": {
            "name": pkg_name,
            "version": installed_version,
            "type": "python",
            "purl": f"pkg:pypi/{pkg_name}@{installed_version}",
        },
    }
    if related_ids:
        match_entry["relatedVulnerabilities"] = [{"id": r} for r in related_ids]
    return {
        "source": {"type": "directory", "target": artifact_name},
        "descriptor": {"name": "grype", "version": "0.80.0"},
        "matches": [match_entry],
    }


class TestFM10ReopenClosedFindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_tmp = tempfile.mkdtemp(prefix="cybersev_fm10_uploads_")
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
                "business_criticality": "Critical",
                "internet_facing": True,
            },
        )
        self.assertEqual(res.status_code, 201, res.text)
        return res.json()["asset_id"]

    def _close_finding_via_api(self, headers: dict, user_id: str, fid: str, *, close: bool = True):
        r1 = self.client.post(
            f"/api/v1/findings/{fid}/assign",
            headers=headers,
            json={"assignee_user_id": user_id},
        )
        self.assertEqual(r1.status_code, 201, r1.text)
        r2 = self.client.post(
            f"/api/v1/findings/{fid}/transition",
            headers=headers,
            json={"target_status": "IN_PROGRESS"},
        )
        self.assertEqual(r2.status_code, 200, r2.text)
        r3 = self.client.post(
            f"/api/v1/findings/{fid}/evidence",
            headers=headers,
            data={"explanation": "Applied patch and restarted service", "submit_for_verification": "true"},
        )
        self.assertEqual(r3.status_code, 201, r3.text)
        r4 = self.client.post(
            f"/api/v1/findings/{fid}/verify",
            headers=headers,
            json={
                "method": "MANUAL",
                "outcome": "VERIFIED_FIXED",
                "evidence_ids": [r3.json()["id"]],
                "note": "Initial remediation sign-off",
            },
        )
        self.assertEqual(r4.status_code, 201, r4.text)
        if close:
            r5 = self.client.post(
                f"/api/v1/findings/{fid}/transition",
                headers=headers,
                json={"target_status": "CLOSED", "reason": "Closing after verification"},
            )
            self.assertEqual(r5.status_code, 200, r5.text)

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    @patch(
        "backend.app.services.ingestion_service.get_inference_pipeline",
        return_value=_FixedHighMLPipeline(),
    )
    def test_01_closed_cve_reappears_in_trivy_reopens_preserves_history_and_recalculates_sla(self, _mock_pipe):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM10 Trivy Org", role="ADMIN")
        asset_id = self._create_asset(hdrs, "fm10-apache-prod")

        scan1 = _trivy_payload(
            artifact_name="fm10-apache-prod",
            vuln_id="CVE-2023-25690",
            pkg_name="apache2",
            installed_version="2.4.55",
            fixed_version="2.4.56",
            severity="CRITICAL",
        )
        up1 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("trivy1.json", json.dumps(scan1), "application/json")},
        )
        self.assertEqual(up1.status_code, 202, up1.text)

        items = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"]
        self.assertEqual(len(items), 1)
        fid = items[0]["id"]

        self._close_finding_via_api(hdrs, user["id"], fid, close=True)

        db = self.test_db.SessionLocal()
        try:
            closed_rec = db.query(FindingRecord).filter(FindingRecord.id == fid).first()
            self.assertEqual(closed_rec.status, "CLOSED")
            self.assertIsNotNone(closed_rec.closed_at)
            self.assertIsNotNone(closed_rec.verified_at)
            # Push old SLA back into the past to verify recalculation anchors to reopen time
            closed_rec.sla_due_at = time.time() - 7200.0
            closed_rec.sla_breached = True
            prior_act_count = db.query(RemediationActivityRecord).filter(RemediationActivityRecord.finding_id == fid).count()
            prior_ver_count = db.query(VerificationRecord).filter(VerificationRecord.finding_id == fid).count()
            prior_sla_count = db.query(SLAHistoryRecord).filter(SLAHistoryRecord.finding_id == fid).count()
            db.commit()
        finally:
            db.close()

        reopen_start = time.time()
        up2 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("trivy2.json", json.dumps(scan1), "application/json")},
        )
        self.assertEqual(up2.status_code, 202, up2.text)
        job2 = self.client.get(f"/api/v1/scans/{up2.json()['id']}", headers=hdrs).json()
        self.assertEqual(job2["processing_status"], "Completed")
        reopen_end = time.time()

        db = self.test_db.SessionLocal()
        try:
            all_findings = db.query(FindingRecord).filter(FindingRecord.asset_id == asset_id).all()
            self.assertEqual(len(all_findings), 1)
            f = all_findings[0]
            self.assertEqual(f.id, fid)
            self.assertEqual(f.status, "REOPENED")
            self.assertIsNone(f.closed_at)
            self.assertIsNone(f.verified_at)
            self.assertEqual(f.cvss_severity, "CRITICAL")
            self.assertEqual(f.ml_predicted_severity, "HIGH")
            self.assertEqual(f.remediation_priority_level, "CRITICAL")
            self.assertFalse(f.sla_breached)

            expected_window = DEFAULT_SLA_CONFIG["CRITICAL"]["target_seconds"]
            self.assertGreaterEqual(f.sla_due_at, reopen_start + expected_window - 5.0)
            self.assertLessEqual(f.sla_due_at, reopen_end + expected_window + 5.0)

            ver_records = db.query(VerificationRecord).filter(VerificationRecord.finding_id == fid).all()
            self.assertEqual(len(ver_records), prior_ver_count)
            self.assertEqual(ver_records[0].outcome, "VERIFIED_FIXED")

            acts = (
                db.query(RemediationActivityRecord)
                .filter(RemediationActivityRecord.finding_id == fid)
                .order_by(RemediationActivityRecord.created_at.asc())
                .all()
            )
            self.assertEqual(len(acts), prior_act_count + 1)
            reopen_act = acts[-1]
            self.assertEqual(reopen_act.activity_type, "FINDING_REOPENED")
            self.assertEqual(reopen_act.from_status, "CLOSED")
            self.assertEqual(reopen_act.to_status, "REOPENED")
            act_meta = json.loads(reopen_act.metadata_json)
            self.assertEqual(act_meta["detection_source"], "Trivy")
            self.assertEqual(act_meta["job_id"], job2["id"])
            self.assertEqual(act_meta["recalculated_sla_tier"], "CRITICAL")
            self.assertIsNotNone(act_meta["previous_closed_at"])

            sla_rows = (
                db.query(SLAHistoryRecord)
                .filter(SLAHistoryRecord.finding_id == fid)
                .order_by(SLAHistoryRecord.created_at.asc())
                .all()
            )
            self.assertEqual(len(sla_rows), prior_sla_count + 1)
            self.assertEqual(sla_rows[-1].event_type, "SLA_RECALCULATED_ON_REOPEN")

            audits = (
                db.query(AuditLogRecord)
                .filter(
                    AuditLogRecord.resource_id == fid,
                    AuditLogRecord.action == "FINDING_REOPENED_ON_RESCAN",
                )
                .all()
            )
            self.assertEqual(len(audits), 1)
            a_meta = json.loads(audits[0].metadata_json)
            self.assertEqual(a_meta["detection_source"], "Trivy")
            self.assertEqual(a_meta["job_id"], job2["id"])
            self.assertEqual(a_meta["from_status"], "CLOSED")
            self.assertEqual(a_meta["to_status"], "REOPENED")

            notifs = (
                db.query(NotificationRecord)
                .filter(
                    NotificationRecord.finding_id == fid,
                    NotificationRecord.notification_type == "FINDING_REOPENED",
                )
                .all()
            )
            self.assertEqual(len(notifs), 1)
            first_due_at = f.sla_due_at
        finally:
            db.close()

        # Idempotent 3rd scan upload: must NOT emit duplicate reopen activity/audit/SLA reset
        up3 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("trivy3.json", json.dumps(scan1), "application/json")},
        )
        self.assertEqual(up3.status_code, 202, up3.text)

        db = self.test_db.SessionLocal()
        try:
            f3 = db.query(FindingRecord).filter(FindingRecord.id == fid).first()
            self.assertEqual(f3.status, "REOPENED")
            self.assertAlmostEqual(f3.sla_due_at, first_due_at, places=4)
            reopen_acts = (
                db.query(RemediationActivityRecord)
                .filter(
                    RemediationActivityRecord.finding_id == fid,
                    RemediationActivityRecord.activity_type == "FINDING_REOPENED",
                )
                .count()
            )
            reopen_audits = (
                db.query(AuditLogRecord)
                .filter(
                    AuditLogRecord.resource_id == fid,
                    AuditLogRecord.action == "FINDING_REOPENED_ON_RESCAN",
                )
                .count()
            )
            reopen_sla = (
                db.query(SLAHistoryRecord)
                .filter(
                    SLAHistoryRecord.finding_id == fid,
                    SLAHistoryRecord.event_type == "SLA_RECALCULATED_ON_REOPEN",
                )
                .count()
            )
            self.assertEqual(reopen_acts, 1)
            self.assertEqual(reopen_audits, 1)
            self.assertEqual(reopen_sla, 1)
        finally:
            db.close()

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_02_closed_non_cve_advisory_reappears_in_grype_preserving_fm09_identity(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM10 Grype Org", role="ADMIN")
        asset_id = self._create_asset(hdrs, "fm10-grype-app")

        grype1 = _grype_payload(
            artifact_name="fm10-grype-app",
            vuln_id="GHSA-fm10-8888-wxyz",
            pkg_name="urllib3",
            installed_version="1.26.4",
            fixed_version="1.26.18",
            severity="High",
        )
        up1 = self.client.post(
            "/api/v1/scans/grype",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("grype1.json", json.dumps(grype1), "application/json")},
        )
        self.assertEqual(up1.status_code, 202, up1.text)

        items = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"]
        self.assertEqual(len(items), 1)
        fid = items[0]["id"]
        self.assertIsNone(items[0]["cve_id"])
        self.assertEqual(items[0]["advisory_id"], "GHSA-FM10-8888-WXYZ")

        self._close_finding_via_api(hdrs, user["id"], fid, close=True)

        # Duplicate record inside the same Grype scan must still reopen cleanly ONCE
        grype2 = _grype_payload(
            artifact_name="fm10-grype-app",
            vuln_id="GHSA-fm10-8888-wxyz",
            pkg_name="urllib3",
            installed_version="1.26.4",
            fixed_version="1.26.18",
            severity="High",
        )
        grype2["matches"].append(dict(grype2["matches"][0]))

        up2 = self.client.post(
            "/api/v1/scans/grype",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("grype2.json", json.dumps(grype2), "application/json")},
        )
        self.assertEqual(up2.status_code, 202, up2.text)
        job2 = up2.json()

        db = self.test_db.SessionLocal()
        try:
            findings = db.query(FindingRecord).filter(FindingRecord.asset_id == asset_id).all()
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f.id, fid)
            self.assertIsNone(f.cve_id)
            self.assertEqual(f.advisory_id, "GHSA-FM10-8888-WXYZ")
            self.assertEqual(f.status, "REOPENED")
            self.assertEqual(f.remediation_priority_level, "HIGH")

            reopen_acts = (
                db.query(RemediationActivityRecord)
                .filter(
                    RemediationActivityRecord.finding_id == fid,
                    RemediationActivityRecord.activity_type == "FINDING_REOPENED",
                )
                .all()
            )
            self.assertEqual(len(reopen_acts), 1)
            self.assertEqual(json.loads(reopen_acts[0].metadata_json)["detection_source"], "Grype")
            self.assertEqual(json.loads(reopen_acts[0].metadata_json)["job_id"], job2["id"])

            reopen_audits = (
                db.query(AuditLogRecord)
                .filter(
                    AuditLogRecord.resource_id == fid,
                    AuditLogRecord.action == "FINDING_REOPENED_ON_RESCAN",
                )
                .all()
            )
            self.assertEqual(len(reopen_audits), 1)
        finally:
            db.close()

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_03_closed_finding_reappears_via_sbom_correlation_and_clean_sbom_does_not_reopen(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM10 SBOM Org", role="ADMIN")
        asset_id = self._create_asset(hdrs, "fm10-sbom-service")

        db = self.test_db.SessionLocal()
        try:
            vuln = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.cve_id == "CVE-2018-18074").first()
            ranges_payload = {
                "cpes": ["cpe:2.3:a:python-requests:requests:*:*:*:*:*:*:*:*"],
                "ranges": [
                    {
                        "criteria": "cpe:2.3:a:python-requests:requests:*:*:*:*:*:*:*:*",
                        "vendor": "python-requests",
                        "product": "requests",
                        "versionEndIncluding": "2.19.1",
                    }
                ],
            }
            if vuln is None:
                vuln = VulnerabilityRecord(
                    cve_id="CVE-2018-18074",
                    description="The Requests package through 2.19.1 sends HTTP Authorization headers on redirect.",
                    vendor="python-requests",
                    product="requests",
                    cvss_score=7.5,
                    cvss_severity="HIGH",
                    affected_cpes_json=json.dumps(ranges_payload),
                )
                db.add(vuln)
            else:
                vuln.affected_cpes_json = json.dumps(ranges_payload)
                vuln.cvss_severity = "HIGH"
                vuln.cvss_score = 7.5
            db.commit()
        finally:
            db.close()

        vuln_sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm10-sbom-service"}},
            "components": [
                {
                    "type": "library",
                    "name": "requests",
                    "version": "2.19.1",
                    "purl": "pkg:pypi/requests@2.19.1",
                }
            ],
        }
        up1 = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("sbom1.json", json.dumps(vuln_sbom), "application/json")},
        )
        self.assertEqual(up1.status_code, 202, up1.text)
        job1_sbom = self.client.get(f"/api/v1/scans/{up1.json()['id']}", headers=hdrs).json()
        self.assertEqual(job1_sbom["processing_status"], "Completed")

        items = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"]
        self.assertEqual(len(items), 1)
        fid = items[0]["id"]
        self._close_finding_via_api(hdrs, user["id"], fid, close=True)

        # Clean patched version (FM-03) must NOT reopen CLOSED finding
        clean_sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"component": {"name": "fm10-sbom-service"}},
            "components": [
                {
                    "type": "library",
                    "name": "requests",
                    "version": "2.32.3",
                    "purl": "pkg:pypi/requests@2.32.3",
                }
            ],
        }
        up_clean = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("sbom_clean.json", json.dumps(clean_sbom), "application/json")},
        )
        self.assertEqual(up_clean.status_code, 202, up_clean.text)
        db = self.test_db.SessionLocal()
        try:
            self.assertEqual(db.query(FindingRecord).filter(FindingRecord.id == fid).first().status, "CLOSED")
        finally:
            db.close()

        # Re-appearing vulnerable SBOM component MUST reopen CLOSED -> REOPENED
        up2 = self.client.post(
            "/api/v1/sbom/upload",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("sbom2.json", json.dumps(vuln_sbom), "application/json")},
        )
        self.assertEqual(up2.status_code, 202, up2.text)
        job2 = self.client.get(f"/api/v1/scans/{up2.json()['id']}", headers=hdrs).json()
        self.assertEqual(job2["processing_status"], "Completed")

        db = self.test_db.SessionLocal()
        try:
            f = db.query(FindingRecord).filter(FindingRecord.id == fid).first()
            self.assertEqual(f.status, "REOPENED")
            reopen_acts = (
                db.query(RemediationActivityRecord)
                .filter(
                    RemediationActivityRecord.finding_id == fid,
                    RemediationActivityRecord.activity_type == "FINDING_REOPENED",
                )
                .all()
            )
            self.assertEqual(len(reopen_acts), 1)
            meta = json.loads(reopen_acts[0].metadata_json)
            self.assertEqual(meta["detection_source"], "SBOM-CycloneDX")
            self.assertEqual(meta["job_id"], job2["id"])
        finally:
            db.close()

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_04_incomplete_missing_version_and_failed_scans_never_reopen(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM10 Incomplete Org", role="ADMIN")
        asset_id = self._create_asset(hdrs, "fm10-incomplete-app")

        valid_scan = _trivy_payload(
            artifact_name="fm10-incomplete-app",
            vuln_id="CVE-2023-25690",
            pkg_name="apache2",
            installed_version="2.4.55",
            fixed_version="2.4.56",
        )
        up1 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("valid.json", json.dumps(valid_scan), "application/json")},
        )
        self.assertEqual(up1.status_code, 202, up1.text)
        fid = self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"][0]["id"]
        self._close_finding_via_api(hdrs, user["id"], fid, close=True)

        # Case A: Scan with parser errors -> Partially Completed -> must NOT reopen
        partial_scan = _trivy_payload(
            artifact_name="fm10-incomplete-app",
            vuln_id="CVE-2023-25690",
            pkg_name="apache2",
            installed_version="2.4.55",
            extra_vulns=[{"VulnerabilityID": "CVE-2024-9999"}],  # missing PkgName -> parser error
        )
        up_partial = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("partial.json", json.dumps(partial_scan), "application/json")},
        )
        self.assertEqual(up_partial.status_code, 202, up_partial.text)
        partial_job = self.client.get(f"/api/v1/scans/{up_partial.json()['id']}", headers=hdrs).json()
        self.assertEqual(partial_job["processing_status"], "Partially Completed")

        # Case B: Valid scan structure, but entry omits InstalledVersion when closed finding tracks one
        no_ver_scan = _trivy_payload(
            artifact_name="fm10-incomplete-app",
            vuln_id="CVE-2023-25690",
            pkg_name="apache2",
            installed_version=None,
        )
        up_nover = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("nover.json", json.dumps(no_ver_scan), "application/json")},
        )
        self.assertEqual(up_nover.status_code, 202, up_nover.text)

        # Case C: Mid-loop runtime failure after seeing the CLOSED record -> rolls back / stays CLOSED
        mid_fail_scan = _trivy_payload(
            artifact_name="fm10-incomplete-app",
            vuln_id="CVE-2023-25690",
            pkg_name="apache2",
            installed_version="2.4.55",
            extra_vulns=[
                {
                    "VulnerabilityID": "CVE-2024-0001",
                    "PkgName": "boom-pkg",
                    "InstalledVersion": "1.0.0",
                    "Severity": "HIGH",
                }
            ],
        )
        real_resolve = __import__(
            "src.ingestion.correlation", fromlist=["resolve_asset_for_ingestion"]
        ).resolve_asset_for_ingestion
        call_counter = {"n": 0}

        def _fail_second_record(*args, **kwargs):
            call_counter["n"] += 1
            if call_counter["n"] == 2:
                raise RuntimeError("Simulated mid-scan failure")
            return real_resolve(*args, **kwargs)

        with patch(
            "backend.app.services.ingestion_service.resolve_asset_for_ingestion",
            side_effect=_fail_second_record,
        ):
            up_midfail = self.client.post(
                "/api/v1/scans/trivy",
                headers=hdrs,
                data={"asset_id": asset_id},
                files={"file": ("midfail.json", json.dumps(mid_fail_scan), "application/json")},
            )
        self.assertEqual(up_midfail.status_code, 202, up_midfail.text)
        midfail_job = self.client.get(f"/api/v1/scans/{up_midfail.json()['id']}", headers=hdrs).json()
        self.assertEqual(midfail_job["processing_status"], "Partially Completed")

        # Case D: Complete Failed scan job (corrupted JSON on disk during execution)
        corrupt_path = tempfile.NamedTemporaryFile(delete=False, suffix=".json").name
        with open(corrupt_path, "w", encoding="utf-8") as bf:
            bf.write("{not-valid-json")
        db = self.test_db.SessionLocal()
        try:
            bad_job = IngestionJobRecord(
                id="job-fm10-failed",
                org_id=user["org_id"],
                asset_id=asset_id,
                ingestion_type="SCAN_TRIVY",
                source_name="Trivy",
                filename="corrupt.json",
                file_hash="0" * 64,
                file_size_bytes=15,
                stored_path=corrupt_path,
                processing_status="Uploaded",
                created_at=time.time(),
                updated_at=time.time(),
            )
            db.add(bad_job)
            db.commit()
        finally:
            db.close()

        execute_scan_ingestion_job("job-fm10-failed", self.test_db.SessionLocal)

        db = self.test_db.SessionLocal()
        try:
            failed_job = db.query(IngestionJobRecord).filter(IngestionJobRecord.id == "job-fm10-failed").first()
            self.assertEqual(failed_job.processing_status, "Failed")
            f = db.query(FindingRecord).filter(FindingRecord.id == fid).first()
            self.assertEqual(f.status, "CLOSED")
            self.assertEqual(
                db.query(RemediationActivityRecord)
                .filter(
                    RemediationActivityRecord.finding_id == fid,
                    RemediationActivityRecord.activity_type == "FINDING_REOPENED",
                )
                .count(),
                0,
            )
            self.assertEqual(
                db.query(AuditLogRecord)
                .filter(
                    AuditLogRecord.resource_id == fid,
                    AuditLogRecord.action == "FINDING_REOPENED_ON_RESCAN",
                )
                .count(),
                0,
            )
        finally:
            db.close()

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_05_false_positive_accepted_risk_active_and_verified_states_policy(self):
        hdrs, user = create_authenticated_headers(self.client, org_name="FM10 Policy Org", role="ADMIN")
        asset_id = self._create_asset(hdrs, "fm10-policy-app")

        scan = _trivy_payload(
            artifact_name="fm10-policy-app",
            vuln_id="CVE-2023-25690",
            pkg_name="apache2",
            installed_version="2.4.55",
            extra_vulns=[
                {
                    "VulnerabilityID": "CVE-2024-1111",
                    "PkgName": "openssl",
                    "InstalledVersion": "3.0.1",
                    "FixedVersion": "3.0.2",
                    "Severity": "HIGH",
                },
                {
                    "VulnerabilityID": "CVE-2024-2222",
                    "PkgName": "curl",
                    "InstalledVersion": "7.88.0",
                    "FixedVersion": "7.88.1",
                    "Severity": "HIGH",
                },
                {
                    "VulnerabilityID": "CVE-2024-3333",
                    "PkgName": "zlib",
                    "InstalledVersion": "1.2.12",
                    "FixedVersion": "1.2.13",
                    "Severity": "MEDIUM",
                },
            ],
        )
        up1 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("policy1.json", json.dumps(scan), "application/json")},
        )
        self.assertEqual(up1.status_code, 202, up1.text)
        findings = {
            f["cve_id"]: f["id"]
            for f in self.client.get(f"/api/v1/assets/{asset_id}/findings", headers=hdrs).json()["items"]
        }

        # 1) CVE-2023-25690 -> FALSE_POSITIVE
        r_fp = self.client.post(
            f"/api/v1/findings/{findings['CVE-2023-25690']}/transition",
            headers=hdrs,
            json={"target_status": "FALSE_POSITIVE", "reason": "Not reachable"},
        )
        self.assertEqual(r_fp.status_code, 200, r_fp.text)

        # 2) CVE-2024-1111 -> ACCEPTED_RISK
        ra_req = self.client.post(
            f"/api/v1/findings/{findings['CVE-2024-1111']}/risk-acceptance",
            headers=hdrs,
            json={
                "risk_owner": "SecOps Lead",
                "business_justification": "WAF mitigating control documented for 30 days",
                "compensating_controls": "Strict ingress WAF rule",
                "expires_at": time.time() + 86400 * 30,
            },
        )
        self.assertEqual(ra_req.status_code, 201, ra_req.text)
        ra_app = self.client.post(
            f"/api/v1/findings/{findings['CVE-2024-1111']}/risk-acceptance/{ra_req.json()['id']}/approve",
            headers=hdrs,
            json={"decision_note": "Approved for 30 days"},
        )
        self.assertEqual(ra_app.status_code, 200, ra_app.text)

        # 3) CVE-2024-2222 -> stays active IN_PROGRESS (DISCOVERED -> TRIAGED -> IN_PROGRESS)
        r_tri = self.client.post(
            f"/api/v1/findings/{findings['CVE-2024-2222']}/transition",
            headers=hdrs,
            json={"target_status": "TRIAGED"},
        )
        self.assertEqual(r_tri.status_code, 200, r_tri.text)
        r_prog = self.client.post(
            f"/api/v1/findings/{findings['CVE-2024-2222']}/transition",
            headers=hdrs,
            json={"target_status": "IN_PROGRESS"},
        )
        self.assertEqual(r_prog.status_code, 200, r_prog.text)

        # 4) CVE-2024-3333 -> VERIFIED (pre-close, must reopen if re-detected!)
        self._close_finding_via_api(hdrs, user["id"], findings["CVE-2024-3333"], close=False)

        up2 = self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs,
            data={"asset_id": asset_id},
            files={"file": ("policy2.json", json.dumps(scan), "application/json")},
        )
        self.assertEqual(up2.status_code, 202, up2.text)

        db = self.test_db.SessionLocal()
        try:
            self.assertEqual(
                db.query(FindingRecord).filter(FindingRecord.id == findings["CVE-2023-25690"]).first().status,
                "FALSE_POSITIVE",
            )
            self.assertEqual(
                db.query(FindingRecord).filter(FindingRecord.id == findings["CVE-2024-1111"]).first().status,
                "ACCEPTED_RISK",
            )
            self.assertEqual(
                db.query(FindingRecord).filter(FindingRecord.id == findings["CVE-2024-2222"]).first().status,
                "IN_PROGRESS",
            )
            self.assertEqual(
                db.query(FindingRecord).filter(FindingRecord.id == findings["CVE-2024-3333"]).first().status,
                "REOPENED",
            )
            for protected_fid in (
                findings["CVE-2023-25690"],
                findings["CVE-2024-1111"],
                findings["CVE-2024-2222"],
            ):
                self.assertEqual(
                    db.query(RemediationActivityRecord)
                    .filter(
                        RemediationActivityRecord.finding_id == protected_fid,
                        RemediationActivityRecord.activity_type == "FINDING_REOPENED",
                    )
                    .count(),
                    0,
                )
        finally:
            db.close()

    @patch("src.threat_intelligence.nvd_client.NVDClient.get_cve", new=_mock_nvd_get_cve)
    @patch("src.threat_intelligence.epss_client.EPSSClient.get_batch_epss", new=_mock_epss_batch)
    def test_06_cross_tenant_and_cross_asset_isolation_on_reopen(self):
        hdrs_a, user_a = create_authenticated_headers(self.client, org_name="FM10 Iso Org A", role="ADMIN")
        hdrs_b, _ = create_authenticated_headers(self.client, org_name="FM10 Iso Org B", role="ADMIN")
        ast_a1 = self._create_asset(hdrs_a, "fm10-iso-a1")
        ast_a2 = self._create_asset(hdrs_a, "fm10-iso-a2")
        ast_b1 = self._create_asset(hdrs_b, "fm10-iso-b1")

        scan_a1 = _trivy_payload(
            artifact_name="fm10-iso-a1",
            vuln_id="CVE-2023-25690",
            pkg_name="apache2",
            installed_version="2.4.55",
        )
        self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_a,
            data={"asset_id": ast_a1},
            files={"file": ("a1.json", json.dumps(scan_a1), "application/json")},
        )
        fid_a1 = self.client.get(f"/api/v1/assets/{ast_a1}/findings", headers=hdrs_a).json()["items"][0]["id"]
        self._close_finding_via_api(hdrs_a, user_a["id"], fid_a1, close=True)

        # Scan same CVE on another asset (ast_a2) in Org A and on ast_b1 in Org B
        self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_a,
            data={"asset_id": ast_a2},
            files={"file": ("a2.json", json.dumps(scan_a1), "application/json")},
        )
        self.client.post(
            "/api/v1/scans/trivy",
            headers=hdrs_b,
            data={"asset_id": ast_b1},
            files={"file": ("b1.json", json.dumps(scan_a1), "application/json")},
        )

        db = self.test_db.SessionLocal()
        try:
            f_a1 = db.query(FindingRecord).filter(FindingRecord.id == fid_a1).first()
            self.assertEqual(f_a1.status, "CLOSED")
            self.assertEqual(
                db.query(RemediationActivityRecord)
                .filter(
                    RemediationActivityRecord.finding_id == fid_a1,
                    RemediationActivityRecord.activity_type == "FINDING_REOPENED",
                )
                .count(),
                0,
            )
            self.assertEqual(db.query(FindingRecord).filter(FindingRecord.asset_id == ast_a2).first().status, "DISCOVERED")
            self.assertEqual(db.query(FindingRecord).filter(FindingRecord.asset_id == ast_b1).first().status, "DISCOVERED")
        finally:
            db.close()

    def test_07_direct_upsert_preserves_idempotency_and_blocks_missing_advisory_evidence(self):
        from src.threat_intelligence.kev_client import KEVClient
        from tests.test_fm09_non_cve_deduplication import _NoOpNVD, _StubPipeline

        hdrs, user = create_authenticated_headers(self.client, org_name="FM10 Unit Org", role="ADMIN")
        asset_id = self._create_asset(hdrs, "fm10-unit-asset")
        db = self.test_db.SessionLocal()
        try:
            from backend.app.db.models import AssetRecord

            for sid in ("scan-u1", "scan-u2", "scan-u3", "scan-u4"):
                if db.query(IngestionJobRecord).filter(IngestionJobRecord.id == sid).first() is None:
                    db.add(
                        IngestionJobRecord(
                            id=sid,
                            org_id=user["org_id"],
                            asset_id=asset_id,
                            ingestion_type="SCAN_TRIVY",
                            source_name="Trivy",
                            filename=f"{sid}.json",
                            file_hash="a" * 64,
                            file_size_bytes=128,
                            processing_status="Completed",
                            created_at=time.time(),
                            updated_at=time.time(),
                        )
                    )
            db.flush()
            asset_rec = db.query(AssetRecord).filter(AssetRecord.asset_id == asset_id).first()
            kev = KEVClient()
            pipe = _StubPipeline()
            nvd = _NoOpNVD()
            raw_ghsa = {
                "cve_id": None,
                "advisory_id": "GHSA-unit-1234-5678",
                "advisory_aliases": ["GHSA-UNIT-1234-5678"],
                "package_name": "urllib3",
                "package_ecosystem": "pip",
                "installed_version": "1.26.4",
                "fixed_version": "1.26.18",
                "scanner_source": "Trivy",
                "scanner_severity": "HIGH",
                "title": "GHSA-unit-1234-5678",
                "description": "Cookie redirect vulnerability in urllib3.",
            }
            r1 = enrich_and_upsert_finding(
                db, user["org_id"], "scan-u1", raw_ghsa, asset_rec, "EXACT_ASSET_ID", 1.0, {}, {}, nvd, kev, pipe
            )
            fnd = db.query(FindingRecord).filter(FindingRecord.id == r1["finding_id"]).first()
            fnd.status = "CLOSED"
            fnd.closed_at = time.time() - 500
            db.commit()

            # Calling with allow_reopen=False must not reopen
            r2 = enrich_and_upsert_finding(
                db,
                user["org_id"],
                "scan-u2",
                raw_ghsa,
                asset_rec,
                "EXACT_ASSET_ID",
                1.0,
                {},
                {},
                nvd,
                kev,
                pipe,
                allow_reopen=False,
            )
            self.assertFalse(r2["reopened"])
            self.assertEqual(db.query(FindingRecord).filter(FindingRecord.id == fnd.id).first().status, "CLOSED")

            # Calling with allow_reopen=True immediately reopens and returns reopened=True once
            r3 = enrich_and_upsert_finding(
                db, user["org_id"], "scan-u3", raw_ghsa, asset_rec, "EXACT_ASSET_ID", 1.0, {}, {}, nvd, kev, pipe
            )
            self.assertTrue(r3["reopened"])
            self.assertEqual(db.query(FindingRecord).filter(FindingRecord.id == fnd.id).first().status, "REOPENED")

            # Repeated call returns reopened=False
            r4 = enrich_and_upsert_finding(
                db, user["org_id"], "scan-u4", raw_ghsa, asset_rec, "EXACT_ASSET_ID", 1.0, {}, {}, nvd, kev, pipe
            )
            self.assertFalse(r4["reopened"])
            db.commit()
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
